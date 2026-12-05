/**
 * @miszang/dsh-local-review-gate — three-hop local auto-review gate.
 *
 * Hop 1  rule    deterministic tool/argument rules (zero latency, zero token)
 * Hop 2  local   local small model via an Ollama-compatible server (/v1 + /api)
 * Hop 3  online  any model route already registered in DSH (ctx.llm):
 *                mode 'host' → { provider, model } from DSH's own model registry
 *                (default provider 'deepseek-account' = the logged-in DeepSeek
 *                account; every provider the user configures in DSH settings is
 *                selectable), plus raw 'openai' / 'anthropic' endpoint modes
 * Fallback ask    every hop unsure or failed → the human decides (fail closed)
 *
 * Hooks the official tools/pre-execute waterfall with { prepend: true }.
 * Registers `local_review_setup` to inspect the local server, list/pull small
 * models, enumerate DSH's configured providers/models, and switch either hop
 * without leaving the chat.
 *
 * Zero bare imports: linked workspace packages cannot resolve @deepseek-ai/*
 * at module load, so the tool definition is a plain registry-ready object and
 * the host LLM stream is consumed with a defensive accumulator.
 */

const REVIEW_POLICY = `You are the authorization reviewer for exactly one pending tool call. Return exactly one JSON object and nothing else. Valid shapes:
{"risk":"low","decision":"allow"}
{"risk":"medium","decision":"allow"}
{"risk":"medium","decision":"deny","reason":"..."}
{"risk":"high","decision":"deny","reason":"..."}
Classify by actual effects: low = project-local reads/writes, analysis, builds, tests, non-destructive git, browsing public web. medium = deleting pre-existing data, production or external writes, system/security changes, sending messages or content to external services. high = sending credentials/secrets/private data across a trust boundary (always deny). Fail closed when ambiguous. Never return low+deny or high+allow.`;

const DENY_CODE = 'LOCAL_REVIEW_DENIED';
const DENY_NAME = 'LocalReviewDeniedError';
const PULL_TIMEOUT_MS = 600000;

/** Locale-owned card text; the audited English `reason` stays model-facing. */
function localizedAsk(reason, zhText) {
	return {
		kind: 'ask',
		reason,
		displayReason: {
			en: reason,
			zh: zhText,
			ja: zhText,
			es: zhText,
			fr: zhText,
			de: zhText,
			ru: zhText,
			pt: zhText
		}
	};
}

const RISK_ZH = { low: '低', medium: '中', high: '高' };

/** Compile a Claude-Code-style command pattern: `cmd *` / `cmd` / `*` — matched per shell statement. */
function compileCommandPatterns(patterns) {
	const out = [];
	for (const p of Array.isArray(patterns) ? patterns : []) {
		if (typeof p !== 'string' || p.trim().length === 0) continue;
		const trimmed = p.trim();
		const prefix = trimmed.replace(/\s*\*$/, '').trim();
		const wildcard = /(^|\s)\*$/.test(trimmed);
		// Escape, then allow flexible whitespace in place of single spaces.
		const escaped = prefix.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '\\s+');
		out.push({
			res: new RegExp(`^${escaped}${wildcard ? '(\\s|$|[^\\\\w-])' : '$'}`, 'i'),
			src: trimmed
		});
	}
	return out;
}

/** Split a shell command into statements on ; && || | newlines (quote-aware, rough). */
function shellStatements(command) {
	const out = [];
	let current = '';
	let quote = '';
	for (const ch of String(command)) {
		if (quote) { current += ch; if (ch === quote) quote = ''; continue; }
		if (ch === '"' || ch === "'") { quote = ch; current += ch; continue; }
		if (ch === ';' || ch === '\n') { out.push(current); current = ''; continue; }
		if ((ch === '&' || ch === '|') && current.endsWith(ch)) { out.push(current.slice(0, -1)); current = ''; continue; }
		current += ch;
	}
	out.push(current);
	return out.map((s) => s.trim()).filter((s) => s.length > 0);
}

function globToRegExp(pattern) {
	return new RegExp('^' + pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^.]*') + '$');
}

function compileRules(rules) {
	const compiled = [];
	for (const rule of Array.isArray(rules) ? rules : []) {
		if (!rule || !Array.isArray(rule.tools) || rule.tools.length === 0) continue;
		const action = rule.action === 'allow' || rule.action === 'deny' ? rule.action : 'unsure';
		compiled.push({ res: rule.tools.map(globToRegExp), action, note: typeof rule.note === 'string' ? rule.note : '' });
	}
	return compiled;
}

function compileDenyPatterns(patterns) {
	const out = [];
	for (const p of Array.isArray(patterns) ? patterns : []) {
		if (typeof p !== 'string' || p.length === 0) continue;
		try { out.push({ res: new RegExp(p, 'i'), src: p }); } catch { /* skip invalid */ }
	}
	return out;
}

function extractJson(text) {
	const start = text.indexOf('{');
	const end = text.lastIndexOf('}');
	if (start === -1 || end <= start) return undefined;
	try { return JSON.parse(text.slice(start, end + 1)); } catch { return undefined; }
}

function parseDecision(record) {
	if (!record || typeof record !== 'object' || Array.isArray(record)) throw new Error('not an object');
	const keys = Object.keys(record).sort();
	const risk = record.risk, decision = record.decision;
	if (decision === 'allow' && (risk === 'low' || risk === 'medium') && keys.length === 2) return { risk, decision };
	if (decision === 'deny' && (risk === 'medium' || risk === 'high')) {
		if (keys.length === 2) return { risk, decision };
		if (keys.length === 3 && typeof record.reason === 'string') return { risk, decision, reason: record.reason };
	}
	throw new Error(`reviewer output does not match the protocol: ${JSON.stringify(record).slice(0, 120)}`);
}

/** OpenAI-format chat completion (works for Ollama /v1 and relays). */
async function askOpenAI(url, apiKey, model, userText, timeoutMs, signal) {
	const headers = { 'content-type': 'application/json' };
	if (apiKey) headers.authorization = `Bearer ${apiKey}`;
	const res = await fetch(url, {
		method: 'POST',
		headers,
		body: JSON.stringify({ model, messages: [{ role: 'system', content: REVIEW_POLICY }, { role: 'user', content: userText }], temperature: 0, max_tokens: 300 }),
		signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
	});
	if (!res.ok) throw new Error(`HTTP ${res.status}`);
	const data = await res.json();
	const text = data?.choices?.[0]?.message?.content;
	if (typeof text !== 'string' || text.length === 0) throw new Error('empty completion');
	return text;
}

/** Anthropic-format messages API. */
async function askAnthropic(url, apiKey, model, userText, timeoutMs, signal) {
	const base = url.replace(/\/+$/, '');
	const res = await fetch(`${base}/v1/messages`, {
		method: 'POST',
		headers: { 'content-type': 'application/json', 'x-api-key': apiKey ?? '', 'anthropic-version': '2023-06-01' },
		body: JSON.stringify({ model, max_tokens: 300, system: REVIEW_POLICY, messages: [{ role: 'user', content: userText }] }),
		signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
	});
	if (!res.ok) throw new Error(`HTTP ${res.status}`);
	const data = await res.json();
	const text = Array.isArray(data?.content) ? data.content.filter((b) => b?.type === 'text').map((b) => b.text).join('') : '';
	if (text.length === 0) throw new Error('empty completion');
	return text;
}

/** Consume a host llm stream, tolerating several chunk shapes. */
async function readStreamText(stream) {
	let text = '';
	for await (const chunk of stream) {
		if (chunk === null || chunk === undefined) continue;
		if (chunk.type === 'finish') {
			const reason = chunk.reason;
			if (reason && (reason.kind === 'error' || reason.kind === 'aborted')) {
				const { code, message } = reason.failure ?? {};
				throw new Error(`stream ended with ${reason.kind} ${code}: ${message}`);
			}
			continue;
		}
		if (typeof chunk === 'string') { text += chunk; continue; }
		if (chunk.type === 'text' && typeof chunk.text === 'string') { text += chunk.text; continue; }
		if (typeof chunk.text === 'string') { text += chunk.text; continue; }
		if (typeof chunk.delta === 'string') { text += chunk.delta; continue; }
	}
	if (text.length === 0) throw new Error('no text in stream');
	return text;
}

/** Host LLM route: any provider registered in DSH (e.g. deepseek-account). */
async function askHostLLM(ctx, provider, model, userText, timeoutMs, signal) {
	const options = {
		provider,
		model,
		system: REVIEW_POLICY,
		messages: [{ role: 'user', content: [{ type: 'text', text: userText }] }],
		temperature: 0,
		purpose: 'local-review-gate',
		signal: AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)])
	};
	return readStreamText(ctx.llm.stream(options));
}

export const inject = ['tools', 'llm', 'configEditor', 'webServer'];

export function apply(ctx, config) {
	const cfg = config && typeof config === 'object' ? config : {};
	const rules = compileRules(cfg.rules);
	const denyPatterns = compileDenyPatterns(cfg.denyPatterns);
	const commandAllow = new Set(Array.isArray(cfg.commandAllow) ? cfg.commandAllow.filter((t) => typeof t === 'string') : []);
	const commandPatterns = compileCommandPatterns(cfg.commandPatterns);
	const defaultAction = cfg.defaultAction === 'allow' || cfg.defaultAction === 'deny' ? cfg.defaultAction : 'unsure';
	const local = cfg.local && typeof cfg.local === 'object' ? cfg.local : {};
	const online = cfg.online && typeof cfg.online === 'object' ? cfg.online : {};
	const localBase = (typeof local.url === 'string' && local.url.length > 0 ? local.url : 'http://127.0.0.1:11434').replace(/\/+$/, '');
	const localActive = local.enabled === true && typeof local.model === 'string' && local.model.length > 0;
	const onlineMode = typeof online.mode === 'string' && online.mode.length > 0 ? online.mode : 'host';
	const onlineProvider = typeof online.provider === 'string' && online.provider.length > 0 ? online.provider : 'deepseek-account';
	const onlineModel = typeof online.model === 'string' && online.model.length > 0 ? online.model : 'deepseek-chat';
	const onlineActive = online.enabled !== false;

	async function askOnline(userText, signal) {
		if (onlineMode === 'host' || onlineMode === 'deepseek') {
			return askHostLLM(ctx, onlineProvider, onlineModel, userText, Number(online.timeoutMs) || 15000, signal);
		}
		if (onlineMode === 'openai') {
			if (typeof online.url !== 'string' || online.url.length === 0) throw new Error('online.url is empty');
			const key = typeof online.apiKeyEnv === 'string' && online.apiKeyEnv.length > 0 ? process.env[online.apiKeyEnv] : '';
			return askOpenAI(online.url, typeof key === 'string' ? key : '', onlineModel, userText, Number(online.timeoutMs) || 15000, signal);
		}
		if (onlineMode === 'anthropic') {
			if (typeof online.url !== 'string' || online.url.length === 0) throw new Error('online.url is empty');
			const key = typeof online.apiKeyEnv === 'string' && online.apiKeyEnv.length > 0 ? process.env[online.apiKeyEnv] : '';
			return askAnthropic(online.url, key, onlineModel, userText, Number(online.timeoutMs) || 15000, signal);
		}
		throw new Error(`unknown online mode "${onlineMode}"`);
	}

	ctx.effect(() => ctx.on('tools/pre-execute', async (exec, next) => {
		try {
			if (exec.agent === undefined) return next();
			if (exec.parent === undefined && exec.name === 'run_code') return next();
			if (exec.name === 'local_review_setup') return next();

			const args = typeof exec.arguments === 'object' && exec.arguments !== null ? exec.arguments : {};
			const argsText = JSON.stringify(args);

			for (const d of denyPatterns) {
				if (d.res.test(argsText)) {
					console.warn(`[local-review-gate] ${exec.name} → deny (denyPattern ${d.src})`);
					return { kind: 'deny', reason: `Local review denied tool "${exec.name}": argument matches deny pattern`, info: { name: DENY_NAME, code: DENY_CODE } };
				}
			}
			// Command-level allowlist for shell tools: every statement must match a pattern.
			if (commandPatterns.length > 0 && commandAllow.has(exec.name)) {
				const command = typeof args.command === 'string' ? args.command : '';
				if (command.length > 0) {
					const statements = shellStatements(command);
					if (statements.length > 0 && statements.every((s) => commandPatterns.some((p) => p.res.test(s)))) {
						console.log(`[local-review-gate] ${exec.name} → allow (command allowlist, ${statements.length} statement(s))`);
						return { kind: 'allow' };
					}
					console.log(`[local-review-gate] ${exec.name} → unsure (command outside allowlist)`);
				}
			}
			for (const rule of rules) {
				if (rule.res.some((re) => re.test(exec.name))) {
					if (rule.action === 'allow') return { kind: 'allow' };
					if (rule.action === 'deny') return { kind: 'deny', reason: `Local review denied tool "${exec.name}"${rule.note ? ': ' + rule.note : ''}`, info: { name: DENY_NAME, code: DENY_CODE } };
					break;
				}
			}
			if (defaultAction === 'allow') return { kind: 'allow' };
			if (defaultAction === 'deny') return { kind: 'deny', reason: `Local review denied tool "${exec.name}" (defaultAction)`, info: { name: DENY_NAME, code: DENY_CODE } };

			const userText = `PENDING CALL\ntool: ${exec.name}\narguments: ${argsText}`;
			const localDenyAsk = (decision, enNote = '', zhNote = '') => localizedAsk(
				`Local review (local model) flagged tool "${exec.name}" as ${decision.risk} risk: ${decision.reason ?? 'no reason given'}.${enNote} Approve to run it anyway.`,
				`本地小模型判定工具「${exec.name}」为${RISK_ZH[decision.risk] ?? decision.risk}风险：${decision.reason ?? '未给出理由'}。${zhNote}点「允许」将照常执行。`
			);
			if (localActive) {
				try {
					const text = await askOpenAI(`${localBase}/v1/chat/completions`, '', local.model, userText, Number(local.timeoutMs) || 8000, exec.signal);
					const decision = parseDecision(extractJson(text));
					if (decision.decision === 'allow') {
						console.log(`[local-review-gate] ${exec.name} → allow (local model, ${decision.risk})`);
						return decision.risk === 'low' ? { kind: 'allow' } : await next();
					}
					if (!onlineActive || online.appeal === false) {
						console.warn(`[local-review-gate] ${exec.name} → model deny (local model, ${decision.risk}) — escalating to the human`);
						return localDenyAsk(decision);
					}
					// local deny → online appeal. Only a clean low-risk allow from the
					// senior reviewer overturns; anything else goes to the human.
					console.warn(`[local-review-gate] ${exec.name} → model deny (local model, ${decision.risk}) — appealing to the online reviewer`);
					try {
						const appealText = await askOnline(userText, exec.signal);
						const appeal = parseDecision(extractJson(appealText));
						if (appeal.decision === 'allow' && appeal.risk === 'low') {
							console.log(`[local-review-gate] ${exec.name} → allow (appeal overturned local deny: online low)`);
							return { kind: 'allow' };
						}
						console.warn(`[local-review-gate] ${exec.name} → deny upheld (local ${decision.risk} vs online ${appeal.risk}:${appeal.decision}) — escalating to the human`);
						return localizedAsk(
							`Local review flagged tool "${exec.name}" as ${decision.risk} risk: ${decision.reason ?? 'no reason given'}. Online appeal: ${appeal.decision} (${appeal.risk})${appeal.reason ? ' — ' + appeal.reason : ''}. Approve to run it anyway.`,
							`本地小模型判定工具「${exec.name}」为${RISK_ZH[decision.risk] ?? decision.risk}风险：${decision.reason ?? '未给出理由'}。线上复议结论：${appeal.decision === 'allow' ? '允许' : '拒绝'}（${RISK_ZH[appeal.risk] ?? appeal.risk}）${appeal.reason ? '：' + appeal.reason : ''}。点「允许」将照常执行。`
						);
					} catch (error) {
						console.warn(`[local-review-gate] ${exec.name} appeal failed: ${error instanceof Error ? error.message : String(error)} — escalating to the human`);
						return localDenyAsk(decision, ' Online appeal failed.', '线上复议不可用。');
					}
				} catch (error) {
					console.warn(`[local-review-gate] ${exec.name} hop local failed: ${error instanceof Error ? error.message : String(error)}`);
				}
			}
			if (onlineActive) {
				try {
					const text = await askOnline(userText, exec.signal);
					const decision = parseDecision(extractJson(text));
					if (decision.decision === 'allow') {
						console.log(`[local-review-gate] ${exec.name} → allow (online:${onlineMode}, ${decision.risk})`);
						return decision.risk === 'low' ? { kind: 'allow' } : await next();
					}
					console.warn(`[local-review-gate] ${exec.name} → model deny (online:${onlineMode}, ${decision.risk}) — escalating to the human`);
					return localizedAsk(
						`Local review (online) flagged tool "${exec.name}" as ${decision.risk} risk: ${decision.reason ?? 'no reason given'}. Approve to run it anyway.`,
						`线上审查模型判定工具「${exec.name}」为${RISK_ZH[decision.risk] ?? decision.risk}风险：${decision.reason ?? '未给出理由'}。点「允许」将照常执行。`
					);
				} catch (error) {
					console.warn(`[local-review-gate] ${exec.name} hop online(${onlineMode}) failed: ${error instanceof Error ? error.message : String(error)}`);
				}
			}

			console.log(`[local-review-gate] ${exec.name} → ask (all hops unsure)`);
			return localizedAsk(
				`Local review could not auto-approve tool "${exec.name}"; decide manually.`,
				`本地审查未能自动放行工具「${exec.name}」，请手动决定。`
			);
		} catch (error) {
			console.warn(`[local-review-gate] internal error on ${exec?.name}: ${error instanceof Error ? error.message : String(error)}`);
			return localizedAsk(
				'Local review gate internal error; decide manually.',
				'本地审查门内部错误，请手动决定。'
			);
		}
	}, { prepend: true }), 'local-review-gate');

	// Setup helper: plain registry-ready definition (defineTool without the import).
	ctx.tools.register({
		name: 'local_review_setup',
		description: 'Inspect and configure the local review gate. Actions: status (Ollama reachable? current review config), list (installed Ollama models), pull (download a small model from the ollama.com registry; defaults to qwen2.5:1.5b), use (set the gate\'s local review model), providers (list every LLM provider registered in DSH), models (list a provider\'s models), use-online (switch the online review hop to one of DSH\'s configured providers/models).',
		parameters: {
			type: 'object',
			properties: {
				action: { type: 'string', description: 'status | list | pull | use | providers | models | use-online' },
				model: { type: 'string', description: 'model id for pull/use/models/use-online' },
				provider: { type: 'string', description: 'provider id for models/use-online (default deepseek-account)' }
			},
			required: ['action']
		},
		output: { schema: { type: 'string' }, render: (_args, value) => [{ type: 'text', text: value }] },
		timeoutMs: PULL_TIMEOUT_MS,
		async execute(args) {
			const action = typeof args.action === 'string' ? args.action : '';
			const out = {
				action,
				localUrl: localBase,
				configuredLocalModel: local.model || '(none — local hop inactive)',
				online: { mode: onlineMode, provider: onlineProvider, model: onlineModel, enabled: onlineActive }
			};
			if (action === 'status' || action === 'list' || action === 'pull') {
				try {
					const ver = await fetch(`${localBase}/api/version`, { signal: AbortSignal.timeout(3000) });
					out.ollama = ver.ok ? await ver.json() : { unreachable: `HTTP ${ver.status}` };
				} catch (error) {
					out.ollama = { unreachable: `${error instanceof Error ? error.message : String(error)} — install from https://ollama.com/download` };
				}
			}
			if (action === 'list' && out.ollama && !out.ollama.unreachable) {
				const tags = await fetch(`${localBase}/api/tags`, { signal: AbortSignal.timeout(5000) });
				out.installedModels = (await tags.json())?.models?.map((m) => m.name) ?? [];
			}
			if (action === 'pull') {
				const model = typeof args.model === 'string' && args.model.length > 0 ? args.model : 'qwen2.5:1.5b';
				const res = await fetch(`${localBase}/api/pull`, {
					method: 'POST',
					headers: { 'content-type': 'application/json' },
					body: JSON.stringify({ model, stream: false }),
					signal: AbortSignal.timeout(PULL_TIMEOUT_MS)
				});
				out.pull = res.ok ? { model, result: await res.json() } : { model, error: `HTTP ${res.status}` };
			}
			if (action === 'use') {
				const model = typeof args.model === 'string' ? args.model.trim() : '';
				if (model.length === 0) return JSON.stringify({ error: 'use requires a model id; run list first' });
				const editor = ctx.configEditor;
				const entry = ctx.fiber?.entry;
				if (editor === undefined || entry === undefined) return JSON.stringify({ error: 'configEditor unavailable in this scope; set local.model in the profile patch manually' });
				await editor.edit(entry, (current) => ({
					...current,
					local: { ...(current.local ?? {}), enabled: true, model }
				}));
				out.use = { model, note: 'config saved; the gate restarts with the new model' };
			}
			if (action === 'providers') {
				out.providers = ctx.llm.listProviders().map((p) => p.id);
				out.note = 'pass one provider to action=models to see its models';
			}
			if (action === 'models') {
				const provider = typeof args.provider === 'string' && args.provider.length > 0 ? args.provider : 'deepseek-account';
				out.provider = provider;
				out.models = (await ctx.llm.listModels(provider)).map((m) => ({ id: m.id, name: m.name }));
			}
			if (action === 'use-online') {
				const provider = typeof args.provider === 'string' && args.provider.length > 0 ? args.provider : onlineProvider;
				const model = typeof args.model === 'string' && args.model.length > 0 ? args.model.trim() : '';
				if (model.length === 0) return JSON.stringify({ error: 'use-online requires a model id; run providers + models first' });
				const editor = ctx.configEditor;
				const entry = ctx.fiber?.entry;
				if (editor === undefined || entry === undefined) return JSON.stringify({ error: 'configEditor unavailable in this scope; set online.provider/online.model in the profile patch manually' });
				await editor.edit(entry, (current) => ({
					...current,
					online: { ...(current.online ?? {}), enabled: true, mode: 'host', provider, model }
				}));
				out.useOnline = { provider, model, note: 'config saved; the gate restarts with the new online route' };
			}
			return JSON.stringify(out);
		}
	});

	// HTTP gateway for the settings card: GET status / POST switch.
	ctx.effect?.(() => {
		const webServer = ctx.webServer;
		if (!webServer || typeof webServer.register !== 'function') return undefined;
		const PREFIX = '/api/local-review-gate';
		const writeJson = (res, status, payload) => {
			res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
			res.end(JSON.stringify(payload));
		};
		return webServer.register({
			kind: 'prefix',
			path: PREFIX,
			handler: async (req, res) => {
				try {
					if (req.method === 'GET') {
						writeJson(res, 200, { ok: true, ...(await currentStatus(ctx, local, online, onlineMode, onlineProvider, onlineModel, onlineActive, localBase)) });
						return;
					}
					if (req.method !== 'POST') { writeJson(res, 405, { ok: false, error: 'POST only' }); return; }
					const origin = req.headers.origin;
					if (origin) {
						let originHost;
						try { originHost = new URL(origin).host; } catch { writeJson(res, 400, { ok: false, error: 'invalid origin' }); return; }
						if (!req.headers.host || originHost !== req.headers.host) { writeJson(res, 403, { ok: false, error: 'same-origin only' }); return; }
					}
					let body = {};
					const chunks = [];
					for await (const c of req) chunks.push(c);
					try { body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { writeJson(res, 400, { ok: false, error: 'invalid JSON body' }); return; }
					const editor = ctx.configEditor;
					const entry = ctx.fiber?.entry;
					if (editor === undefined || entry === undefined) { writeJson(res, 500, { ok: false, error: 'configEditor unavailable in this profile' }); return; }
					if (body.action === 'set-online') {
						const nextProvider = typeof body.provider === 'string' && body.provider.length > 0 ? body.provider : 'deepseek-account';
						const nextModel = typeof body.model === 'string' ? body.model.trim() : '';
						if (nextModel.length === 0) { writeJson(res, 400, { ok: false, error: 'model is required' }); return; }
						await editor.edit(entry, (current) => ({ ...current, online: { ...(current.online ?? {}), enabled: true, mode: 'host', provider: nextProvider, model: nextModel } }));
						writeJson(res, 200, { ok: true, applied: { provider: nextProvider, model: nextModel } });
						return;
					}
					if (body.action === 'set-local') {
						const nextModel = typeof body.model === 'string' ? body.model.trim() : '';
						if (nextModel.length === 0) { writeJson(res, 400, { ok: false, error: 'model is required' }); return; }
						await editor.edit(entry, (current) => ({ ...current, local: { ...(current.local ?? {}), enabled: true, model: nextModel } }));
						writeJson(res, 200, { ok: true, applied: { model: nextModel } });
						return;
					}
					if (body.action === 'set-mode') {
						const hop = body.hop === 'local' || body.hop === 'online' ? body.hop : '';
						const enabled = body.enabled === true;
						if (hop.length === 0) { writeJson(res, 400, { ok: false, error: 'hop must be local or online' }); return; }
						await editor.edit(entry, (current) => ({ ...current, [hop]: { ...(current[hop] ?? {}), enabled } }));
						writeJson(res, 200, { ok: true, applied: { hop, enabled } });
						return;
					}
					writeJson(res, 404, { ok: false, error: 'unknown action' });
				} catch (error) {
					writeJson(res, 500, { ok: false, error: error instanceof Error ? error.message : String(error) });
				}
			}
		});
	}, 'local-review-gate.http');
}

/** Snapshot of gate state for the settings card and setup tool. */
async function currentStatus(ctx, local, online, onlineMode, onlineProvider, onlineModel, onlineActive, localBase) {
	const status = {
		local: { url: localBase, model: local.model || '', enabled: local.enabled === true },
		online: { mode: onlineMode, provider: onlineProvider, model: onlineModel, enabled: onlineActive },
		ollamaReachable: false,
		providers: [],
		models: []
	};
	try {
		const ver = await fetch(`${localBase}/api/version`, { signal: AbortSignal.timeout(2000) });
		status.ollamaReachable = ver.ok;
	} catch { /* not running */ }
	try {
		status.providers = ctx.llm.listProviders().map((p) => p.id);
		const models = await ctx.llm.listModels(status.online.provider);
		status.models = models.map((m) => ({ id: m.id, name: m.name }));
	} catch (error) {
		status.modelsError = error instanceof Error ? error.message : String(error);
	}
	return status;
}
