import test from 'node:test';
import assert from 'node:assert/strict';
import {
	apply,
	buildProtectedContext,
	compileCommandPatterns,
	compileDenyPatterns,
	denySubjectFor,
	extractPathTargets,
	fileToolGuard,
	inject,
	localReviewPrompt,
	localVerdictAction,
	normalizePathToken,
	normalizeVerdictKey,
	parseDecision,
	protectedPathForFile,
	protectedPathHit,
	redirectLeavesWorkspace,
	salvageReviewerJson,
	shellStatements,
	strictReviewerJson,
} from '../index.js';

const WIN_ENV = {
	SystemRoot: 'C:\\Windows',
	SystemDrive: 'C:',
	ProgramFiles: 'C:\\Program Files',
	'ProgramFiles(x86)': 'C:\\Program Files (x86)',
	ProgramData: 'C:\\ProgramData',
	APPDATA: 'C:\\Users\\alice\\AppData\\Roaming',
	USERPROFILE: 'C:\\Users\\alice',
	HOME: 'C:\\Users\\alice',
};

const WIN_CWD = 'C:\\Users\\alice\\Documents\\deepseek-harness\\default-workspace';

const BASE_PROTECTED_CFG = {
	enabled: true,
	roots: [
		'%SystemRoot%',
		'%ProgramFiles%',
		'%ProgramFiles(x86)%',
		'%ProgramData%',
		'C:\\Boot',
		'%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup',
	],
	excludes: ['%ProgramFiles%\\nodejs'],
	credentialRoots: [
		'%USERPROFILE%\\.ssh',
		'%USERPROFILE%\\.aws',
		'%USERPROFILE%\\.gnupg',
		'C:\\Windows\\System32\\config',
	],
};

const APPLY_PROTECTED_CFG = {
	enabled: true,
	roots: [
		'C:\\Windows',
		'C:\\Program Files',
		'C:\\Program Files (x86)',
		'C:\\ProgramData',
		'C:\\Boot',
	],
	excludes: ['C:\\Program Files\\nodejs'],
	credentialRoots: [
		'C:\\Users\\alice\\.ssh',
		'C:\\Users\\alice\\.aws',
		'C:\\Users\\alice\\.gnupg',
		'C:\\Windows\\System32\\config',
	],
};

/** Helper: create a mock DSH context and capture registered hooks, tools, and HTTP handlers. */
function createMockCtx(overrides = {}) {
	let preExecuteHandler = null;
	let setupTool = null;
	let httpHandler = null;
	const configEdits = [];
	const effectDisposers = [];

	const ctx = {
		effect(fn) {
			const disposer = fn();
			if (typeof disposer === 'function') effectDisposers.push(disposer);
			return disposer;
		},
		on(event, handler) {
			if (event === 'tools/pre-execute') preExecuteHandler = handler;
			return () => {};
		},
		tools: {
			register(tool) {
				setupTool = tool;
				return () => {};
			},
		},
		...(overrides.permissionPresets !== undefined ? { permissionPresets: overrides.permissionPresets } : {}),
		...(overrides.approval !== undefined ? { approval: overrides.approval } : {}),
		workingDirectory: overrides.workingDirectory ?? {
			get() {
				return WIN_CWD;
			},
			async ensure() {
				return WIN_CWD;
			},
		},
		llm: overrides.llm ?? {
			listProviders() {
				return [{ id: 'glm' }, { id: 'telecommunications' }, { id: 'deepseek-account' }];
			},
			async listModels(provider) {
				if (provider === 'glm') return [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }];
				if (provider === 'telecommunications') return [{ id: 'xing4.0-29b-a4b', name: 'xing4.0-29b-a4b' }];
				return [{ id: 'deepseek-chat', name: 'deepseek-chat' }];
			},
			stream() {
				throw new Error('llm.stream not stubbed');
			},
		},
		configEditor: {
			async edit(entry, updater) {
				const next = updater(structuredClone(entry.options.config));
				entry.options.config = next;
				configEdits.push(next);
			},
		},
		fiber: {
			entry: {
				options: {
					config: structuredClone(overrides.initialConfig ?? {}),
				},
			},
		},
		webServer: {
			register(route) {
				httpHandler = route.handler;
				return () => {};
			},
		},
	};

	return {
		ctx,
		get preExecute() { return preExecuteHandler; },
		get setupTool() { return setupTool; },
		get httpHandler() { return httpHandler; },
		configEdits,
		async disposeAll() {
			for (const d of [...effectDisposers].reverse()) await d();
		},
	};
}

function makeExec(name, args, extra = {}) {
	const controller = extra.controller ?? new AbortController();
	return {
		name,
		arguments: args,
		signal: extra.signal ?? controller.signal,
		agent: {
			session: {
				id: 'sess-1',
				requestHeader: extra.requestHeader ?? (() => ({ config: { provider: 'glm', model: 'GLM-5.3-Flash' } })),
				projections: extra.projections,
			},
		},
	};
}

/** Invoke the registered HTTP handler with a minimal mock req/res. */
async function invokeHttp(handler, { method = 'GET', headers = {}, body } = {}) {
	const chunks = body === undefined ? [] : [Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8')];
	const req = {
		method,
		headers,
		async *[Symbol.asyncIterator]() {
			for (const c of chunks) yield c;
		},
	};
	let statusCode = 0;
	let rawBody = '';
	const res = {
		writeHead(code) { statusCode = code; },
		end(data = '') { rawBody += data; },
	};
	await handler(req, res);
	return { status: statusCode, body: JSON.parse(rawBody) };
}

// ---------------------------------------------------------------------------
// 1. Online stream protocol: text-delta / block-end / reasoning-delta
// ---------------------------------------------------------------------------
test('online hop consumes DSH text-delta and block-end without duplicating or including reasoning-delta', async () => {
	const chunks = [
		{ type: 'block-start', index: 0, blockType: 'reasoning' },
		{ type: 'reasoning-delta', index: 0, text: 'Let me think carefully about this command... {"risk":"high","decision":"deny","reason":"fake inside thinking"}' },
		{ type: 'block-end', index: 0, block: { type: 'reasoning', text: 'Let me think carefully...' } },
		{ type: 'block-start', index: 1, blockType: 'text' },
		{ type: 'text-delta', index: 1, text: '{"risk":"low",' },
		{ type: 'text-delta', index: 1, text: '"decision":"allow","reason":"工作区内常规检查。"}' },
		// dsh-llm-pi-ai emits BOTH text-delta AND block-end for the same block index:
		{ type: 'block-end', index: 1, block: { type: 'text', text: '{"risk":"low","decision":"allow","reason":"工作区内常规检查。"}' } },
		{ type: 'finish', reason: { kind: 'stop' } },
	];

	const harness = createMockCtx({
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async *stream() {
				for (const c of chunks) yield c;
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});

	const res = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res, { kind: 'allow' });
});

test('online hop uses prepareCall to select low/minimal reasoning effort when model supports reasoning', async () => {
	let capturedOptions = null;
	const harness = createMockCtx({
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async prepareCall(config, _signal, configure) {
				const modelInfo = {
					reasoning: {
						efforts: [
							{ id: 'off', name: 'Off' },
							{ id: 'low', name: 'Low' },
							{ id: 'medium', name: 'Medium' },
							{ id: 'high', name: 'High' },
						],
					},
				};
				const proposed = configure ? { ...configure({ ...config }, modelInfo), provider: config.provider, model: config.model } : config;
				return {
					config: proposed,
					stream(opts) {
						capturedOptions = opts;
						return (async function* () {
							yield { type: 'text-delta', index: 0, text: '{"risk":"low","decision":"allow","reason":"安全操作。"}' };
							yield { type: 'finish', reason: { kind: 'stop' } };
						})();
					},
				};
			},
			stream() {
				throw new Error('should have used prepareCall');
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});

	const res = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res, { kind: 'allow' });
	assert.equal(capturedOptions.reasoningEffort, 'low');
});

test('online hop does not pass reasoningEffort to models that do not support reasoning', async () => {
	let capturedOptions = null;
	const harness = createMockCtx({
		llm: {
			listProviders: () => [{ id: 'telecommunications' }],
			listModels: async () => [{ id: 'xing4.0-29b-a4b', name: 'xing4.0-29b-a4b' }],
			async prepareCall(config, _signal, configure) {
				const modelInfo = {}; // no reasoning field
				const proposed = configure ? { ...configure({ ...config }, modelInfo), provider: config.provider, model: config.model } : config;
				if (proposed.reasoningEffort !== undefined) {
					throw new Error('UNSUPPORTED_REASONING_EFFORT');
				}
				return {
					config: proposed,
					stream(opts) {
						capturedOptions = opts;
						return (async function* () {
							yield { type: 'text-delta', index: 0, text: '{"risk":"low","decision":"allow","reason":"安全操作。"}' };
							yield { type: 'finish', reason: { kind: 'stop' } };
						})();
					},
				};
			},
			stream() {
				throw new Error('should have used prepareCall');
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: false, mode: 'host', provider: 'telecommunications', model: 'xing4.0-29b-a4b', timeoutMs: 5000 },
	});

	const res = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res, { kind: 'allow' });
	assert.equal(capturedOptions.reasoningEffort, undefined);
});

// ---------------------------------------------------------------------------
// 2. compileCommandPatterns: git status* and bare *
// ---------------------------------------------------------------------------
test('compileCommandPatterns treats trailing * without space as wildcard while keeping word boundary', () => {
	const compiled = compileCommandPatterns(['git status*', 'git log*', 'git diff*', 'dir *', '*']);
	const match = (src, cmd) => compiled.find((p) => p.src === src).res.test(cmd);

	assert.equal(match('git status*', 'git status'), true);
	assert.equal(match('git status*', 'git status -s'), true);
	assert.equal(match('git status*', 'git status --short --branch'), true);
	assert.equal(match('git status*', 'git statusfoo'), false);

	assert.equal(match('git log*', 'git log -n 5 --oneline'), true);
	assert.equal(match('git diff*', 'git diff HEAD~1'), true);
	assert.equal(match('dir *', 'dir'), true);
	assert.equal(match('dir *', 'dir foo'), true);
	assert.equal(match('dir *', 'dirname foo'), false);
	assert.equal(match('*', 'echo hi'), true);
});

// ---------------------------------------------------------------------------
// 3. Relative paths & Windows path normalization bypasses
// ---------------------------------------------------------------------------
test('protectedPathHit resolves relative paths against cwd and catches credential/system traversal', () => {
	const ctx = buildProtectedContext(BASE_PROTECTED_CFG, WIN_ENV, 'win32');

	// Relative traversal to ~/.ssh/id_rsa must escalate as credential
	const credHit = protectedPathHit(ctx, 'cat ..\\..\\..\\.ssh\\id_rsa', WIN_CWD);
	assert.equal(credHit.kind, 'credential');

	// Relative traversal to C:\Windows\System32 (5 levels up from C:\Users\alice\Documents\deepseek-harness\default-workspace)
	const sysHit = protectedPathHit(ctx, 'del ..\\..\\..\\..\\..\\Windows\\System32\\evil.dll', WIN_CWD);
	assert.equal(sysHit.kind, 'protected');

	// Relative redirect into C:\Windows\System32 must deny as protected even with echo
	const redirHit = protectedPathHit(ctx, 'echo x > ..\\..\\..\\..\\..\\Windows\\System32\\evil.txt', WIN_CWD);
	assert.equal(redirHit.kind, 'protected');

	// Normal workspace relative path stays kind=none
	const safeHit = protectedPathHit(ctx, 'del src\\tmp.txt', WIN_CWD);
	assert.equal(safeHit.kind, 'none');
});

test('normalizePathToken handles //?/, \\\\.\\, ${env:VAR}, $HOME, relative paths, and URL %20 without false positives', () => {
	const ctx = buildProtectedContext(BASE_PROTECTED_CFG, WIN_ENV, 'win32');

	// Forward-slash extended prefix and Win32 device prefix must not bypass protectedPaths
	assert.equal(protectedPathHit(ctx, 'del //?/C:/Windows/System32/evil.dll', WIN_CWD).kind, 'protected');
	assert.equal(protectedPathHit(ctx, 'del \\\\.\\C:\\Windows\\System32\\evil.dll', WIN_CWD).kind, 'protected');

	// PowerShell ${env:VAR} and $HOME on Windows
	assert.equal(protectedPathHit(ctx, 'del "${env:SystemRoot}\\System32\\evil.dll"', WIN_CWD).kind, 'protected');
	assert.equal(protectedPathHit(ctx, 'del "${env:ProgramFiles(x86)}\\app\\x.exe"', WIN_CWD).kind, 'protected');
	assert.equal(protectedPathHit(ctx, 'cat $HOME\\.ssh\\id_rsa', WIN_CWD).kind, 'credential');

	// Case-insensitive env lookup on plain JS env objects
	assert.equal(protectedPathHit(ctx, 'del %systemroot%\\System32\\evil.dll', WIN_CWD).kind, 'protected');

	// Parameter-attached paths and FileSystem:: provider prefix
	assert.equal(protectedPathHit(ctx, 'Set-Content -Path:C:\\Windows\\System32\\evil.txt -Value hi', WIN_CWD).kind, 'protected');
	assert.equal(protectedPathHit(ctx, 'Get-Content -Path:C:\\Users\\alice\\.ssh\\id_rsa', WIN_CWD).kind, 'credential');
	assert.equal(protectedPathHit(ctx, 'Set-Content FileSystem::C:\\Windows\\System32\\evil.txt -Value hi', WIN_CWD).kind, 'protected');
	assert.equal(protectedPathHit(ctx, 'curl --output=C:\\Windows\\System32\\evil.exe https://example.com', WIN_CWD).kind, 'protected');

	// URL %20 encoding must not false-trigger unresolved env var
	assert.equal(protectedPathHit(ctx, 'curl https://example.com/a%20b%20c', WIN_CWD).kind, 'none');

	// Relative Windows path without cwd must not gain a bogus leading backslash
	const rel = normalizePathToken('src\\app.js', WIN_ENV, 'win32');
	assert.equal(rel.absolute, false);
	assert.equal(rel.text, 'src\\app.js');
});

test('protectedPathForFile resolves relative paths against cwd', () => {
	const ctx = buildProtectedContext(BASE_PROTECTED_CFG, WIN_ENV, 'win32');
	const hit = protectedPathForFile(ctx, '../../../../../Windows/System32/drivers/etc/hosts', WIN_CWD);
	assert.ok(hit !== null);
	assert.equal(hit.root, 'c:\\windows');
});

// ---------------------------------------------------------------------------
// 4. fileToolGuard & redirectLeavesWorkspace edge cases
// ---------------------------------------------------------------------------
test('fileToolGuard cannot pop Windows drive letter via .. and handles UNC / POSIX root', () => {
	const escape = fileToolGuard('write', { file_path: '../../../C:/workspace/pwned.txt' }, 'C:\\workspace', 'win32');
	assert.equal(escape.verdict, 'review');

	const uncInside = fileToolGuard('write', { file_path: '\\\\server\\share\\proj\\src\\a.js' }, '\\\\server\\share\\proj', 'win32');
	assert.equal(uncInside.verdict, 'allow');

	const posixRoot = fileToolGuard('write', { file_path: '/tmp/a.txt' }, '/', 'linux');
	assert.equal(posixRoot.verdict, 'allow');
});

test('redirectLeavesWorkspace prevents drive-letter pop, handles case-insensitive Windows relative paths, root cwd, and /dev/null', () => {
	// Drive-letter pop must still count as leaving workspace
	assert.equal(redirectLeavesWorkspace('echo hi > ..\\..\\..\\c:\\workspace\\pwn.txt', 'C:\\workspace', WIN_ENV, 'win32'), true);

	// Case-insensitive relative redirect inside workspace on Windows
	assert.equal(redirectLeavesWorkspace('echo hi > ..\\Workspace\\out.txt', 'C:\\workspace', WIN_ENV, 'win32'), false);

	// Root cwd C:\ on Windows
	assert.equal(redirectLeavesWorkspace('echo hi > foo.txt', 'C:\\', WIN_ENV, 'win32'), false);

	// /dev/null on POSIX and $null / NUL on Windows are discard sinks, not external writes
	assert.equal(redirectLeavesWorkspace('ls 2> /dev/null', '/workspace', { HOME: '/home/u' }, 'linux'), false);
	assert.equal(redirectLeavesWorkspace('dir 2> NUL', 'C:\\workspace', WIN_ENV, 'win32'), false);
	assert.equal(redirectLeavesWorkspace('dir 2> $null', 'C:\\workspace', WIN_ENV, 'win32'), false);

	// Relative redirect using an env var that escapes workspace
	assert.equal(
		redirectLeavesWorkspace('echo hi > %ESC%\\out.txt', 'C:\\workspace', { ...WIN_ENV, ESC: '..\\..\\outside' }, 'win32'),
		true
	);
});

// ---------------------------------------------------------------------------
// 5. Shell splitting, escaped/unclosed quotes, denyPatterns, nested $(...)
// ---------------------------------------------------------------------------
test('shellStatements handles escaped quotes and does not swallow chained commands', () => {
	// Bash escaped quote inside double quotes
	const bashStmts = shellStatements('echo "a\\""; rm -rf /tmp/x', { shell: 'bash' });
	assert.deepEqual(bashStmts, ['echo "a\\""', 'rm -rf /tmp/x']);

	// PowerShell backtick-escaped quote inside double quotes
	const pwshStmts = shellStatements('echo "a`""; Remove-Item -Recurse -Force C:\\foo', { shell: 'pwsh' });
	assert.deepEqual(pwshStmts, ['echo "a`""', 'Remove-Item -Recurse -Force C:\\foo']);

	// PowerShell trailing backslash in quoted path is NOT an escape
	const pwshTrail = shellStatements('dir "C:\\foo\\"; Remove-Item -Recurse -Force C:\\foo', { shell: 'pwsh' });
	assert.deepEqual(pwshTrail, ['dir "C:\\foo\\"', 'Remove-Item -Recurse -Force C:\\foo']);
});

test('hook catches escaped-quote chaining, unclosed quotes, and nested $() while not false-killing literal quoted text', async () => {
	const harness = createMockCtx();
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		commandAllow: ['pwsh', 'bash'],
		commandPatterns: ['echo *', 'Add-Content *', 'git commit *', 'cat *'],
		denyPatterns: [
			'rm\\s+(-[a-zA-Z]*r[a-zA-Z]*f|/s /q)', // deliberately unanchored (like profile config)
			'^\\s*Remove-Item\\s+[^\\n]*-Recurse[^\\n]*-Force',
			'new-item\\s[^\\n]*-itemtype\\s+(junction|symboliclink)',
		],
		protectedPaths: APPLY_PROTECTED_CFG,
		local: { enabled: false },
		online: { enabled: false },
	});

	// Escaped quote attack in bash must be DENIED, not allowlisted by `echo *`
	const escAttack = await harness.preExecute(makeExec('bash', { command: 'echo "a\\""; rm -rf /tmp/x' }), async () => ({ kind: 'allow' }));
	assert.equal(escAttack.kind, 'deny');

	// Unclosed quote attack must NOT be allowlisted and must deny dangerous tail
	const unclosed = await harness.preExecute(makeExec('pwsh', { command: "echo don't; Remove-Item -Recurse -Force C:\\foo" }), async () => ({ kind: 'allow' }));
	assert.equal(unclosed.kind, 'deny');

	// Nested $() substitution must be caught by denyPatterns
	const nested = await harness.preExecute(makeExec('bash', { command: 'echo "$( (rm -rf /tmp/x) )"' }), async () => ({ kind: 'allow' }));
	assert.equal(nested.kind, 'deny');

	// Literal quoted text inside echo / Add-Content / git commit must NOT false-kill even with unanchored denyPatterns
	const safeEcho = await harness.preExecute(makeExec('pwsh', { command: 'echo "别用 rm -rf /tmp/x"' }), async () => ({ kind: 'allow' }));
	assert.equal(safeEcho.kind, 'allow');

	const safeCommit = await harness.preExecute(makeExec('pwsh', { command: 'git commit -m "fix new-item x -itemtype junction false positive"' }), async () => ({ kind: 'allow' }));
	assert.equal(safeCommit.kind, 'allow');

	// Relative path to .ssh via cat must escalate (not be allowlisted by `cat *`)
	const sshRead = await harness.preExecute(makeExec('pwsh', { command: 'cat ..\\..\\..\\.ssh\\id_rsa' }), async () => ({ kind: 'allow' }));
	assert.equal(sshRead.kind, 'ask');
});

// ---------------------------------------------------------------------------
// 6. read/write credential protection, apply_patch/str_replace_editor & computer_do non-call gate
// ---------------------------------------------------------------------------
test('read/write/apply_patch/str_replace_editor respect protectedPaths & credentialRoots and computer_do gates non-call actions', async () => {
	const harness = createMockCtx({
		workingDirectory: {
			get: () => 'C:\\Users\\alice',
			ensure: async () => 'C:\\Users\\alice',
		},
	});
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		rules: [
			{ tools: ['read', 'glob', 'grep', 'computer_do'], action: 'allow' },
		],
		protectedPaths: APPLY_PROTECTED_CFG,
		local: { enabled: false },
		online: { enabled: false },
	});

	// Reading ~/.ssh/id_rsa via `read` must escalate (not fast-allow)
	const readSsh = await harness.preExecute(makeExec('read', { file_path: 'C:\\Users\\alice\\.ssh\\id_rsa' }), async () => ({ kind: 'allow' }));
	assert.equal(readSsh.kind, 'ask');

	// Writing ~/.ssh/authorized_keys even when cwd === C:\Users\alice must escalate (not fast-allow)
	const writeSsh = await harness.preExecute(makeExec('write', { file_path: '.ssh\\authorized_keys', content: 'ssh-ed25519 ...' }), async () => ({ kind: 'allow' }));
	assert.equal(writeSsh.kind, 'ask');

	// apply_patch updating a file inside C:\Windows must hard-deny deterministically
	const patchSys = await harness.preExecute(
		makeExec('apply_patch', { input: '*** Begin Patch\n*** Update File: C:\\Windows\\System32\\drivers\\etc\\hosts\n@@\n+1.2.3.4 evil\n*** End Patch' }),
		async () => ({ kind: 'allow' })
	);
	assert.equal(patchSys.kind, 'deny');

	// str_replace_editor modifying a file inside C:\Windows must hard-deny deterministically
	const strEditSys = await harness.preExecute(
		makeExec('str_replace_editor', { command: 'str_replace', path: 'C:\\Windows\\System32\\drivers\\etc\\hosts', old_str: 'a', new_str: 'b' }),
		async () => ({ kind: 'allow' })
	);
	assert.equal(strEditSys.kind, 'deny');

	// Non-read computer_do action must NOT be blanket-allowed even if computer_do is in rules
	const compClick = await harness.preExecute(makeExec('computer_do', { action: 'click', x: 10, y: 20 }), async () => ({ kind: 'allow' }));
	assert.equal(compClick.kind, 'ask');
});

// ---------------------------------------------------------------------------
// 7. User cancellation returns { kind: 'cancel' } instead of calling online / asking
// ---------------------------------------------------------------------------
test('aborted exec.signal returns cancel without calling online hop or popping ask', async () => {
	let onlineCalled = false;
	const controller = new AbortController();
	const harness = createMockCtx({
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async *stream() {
				onlineCalled = true;
				yield { type: 'text-delta', index: 0, text: '{"risk":"low","decision":"allow","reason":"ok"}' };
				yield { type: 'finish', reason: { kind: 'stop' } };
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});

	controller.abort(new Error('user stopped'));
	const res = await harness.preExecute(makeExec('custom_tool', {}, { controller }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res, { kind: 'cancel' });
	assert.equal(onlineCalled, false);
});

// ---------------------------------------------------------------------------
// 8. workingDirectory.get preferred over serialized ensure()
// ---------------------------------------------------------------------------
test('pre-execute uses synchronous workingDirectory.get without calling ensure on every tool call', async () => {
	let ensureCalls = 0;
	const harness = createMockCtx({
		workingDirectory: {
			get() { return WIN_CWD; },
			async ensure() { ensureCalls += 1; return WIN_CWD; },
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		rules: [{ tools: ['read'], action: 'allow' }],
		local: { enabled: false },
		online: { enabled: false },
	});

	const res = await harness.preExecute(makeExec('read', { file_path: 'README.md' }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res, { kind: 'allow' });
	assert.equal(ensureCalls, 0);
});

// ---------------------------------------------------------------------------
// 9. HTTP API: set-online provider switch resolves valid model & set-follow-session works
// ---------------------------------------------------------------------------
test('POST /api/local-review-gate set-online resolves valid model when switching provider and supports set-follow-session', async () => {
	const initialConfig = {
		debugLog: false,
		online: { enabled: true, mode: 'host', provider: 'telecommunications', model: 'xing4.0-29b-a4b', followSession: true },
		local: { enabled: true, url: 'http://127.0.0.1:8756', model: 'qwen2.5-3b' },
	};
	const harness = createMockCtx({ initialConfig });
	apply(harness.ctx, initialConfig);

	const postHeaders = { origin: 'http://127.0.0.1:3080', host: '127.0.0.1:3080', 'content-type': 'application/json' };

	// Switching provider without passing model (or passing stale old model) must select new provider's valid model
	const r1 = await invokeHttp(harness.httpHandler, {
		method: 'POST',
		headers: postHeaders,
		body: { action: 'set-online', provider: 'glm', model: 'xing4.0-29b-a4b' },
	});
	assert.equal(r1.status, 200);
	assert.equal(r1.body.ok, true);
	assert.equal(r1.body.applied.provider, 'glm');
	assert.equal(r1.body.applied.model, 'GLM-5.3-Flash');
	assert.equal(harness.configEdits.at(-1).online.followSession, false);

	// Toggling followSession back ON via HTTP API
	const r2 = await invokeHttp(harness.httpHandler, {
		method: 'POST',
		headers: postHeaders,
		body: { action: 'set-follow-session', enabled: true },
	});
	assert.equal(r2.status, 200);
	assert.equal(r2.body.ok, true);
	assert.equal(harness.configEdits.at(-1).online.followSession, true);
});

// ---------------------------------------------------------------------------
// 10. Local server probe supports OpenAI-compatible /v1/models fallback
// ---------------------------------------------------------------------------
test('GET /api/local-review-gate detects OpenAI-compatible local server via /v1/models when /api/version returns 404', async () => {
	const origFetch = globalThis.fetch;
	globalThis.fetch = async (url) => {
		const u = String(url);
		if (u.endsWith('/api/version')) return new Response('Not Found', { status: 404 });
		if (u.endsWith('/v1/models')) {
			return new Response(JSON.stringify({ data: [{ id: 'qwen2.5-3b' }] }), {
				status: 200,
				headers: { 'content-type': 'application/json' },
			});
		}
		throw new Error(`unexpected fetch: ${u}`);
	};
	try {
		const initialConfig = {
			debugLog: false,
			online: { enabled: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', followSession: true },
			local: { enabled: true, url: 'http://127.0.0.1:8756', model: 'qwen2.5-3b' },
		};
		const harness = createMockCtx({ initialConfig });
		apply(harness.ctx, initialConfig);

		const res = await invokeHttp(harness.httpHandler, { method: 'GET' });
		assert.equal(res.status, 200);
		assert.equal(res.body.ollamaReachable, true);
		assert.equal(res.body.localReachable, true);
		assert.deepEqual(res.body.localModels, ['qwen2.5-3b']);
	} finally {
		globalThis.fetch = origFetch;
	}
});

// ---------------------------------------------------------------------------
// 11. sessionRoute checks modelSelection projection & local_review_setup fixes
// ---------------------------------------------------------------------------
test('sessionRoute prefers modelSelection projection and local_review_setup falls back to /v1/models and onlineProvider', async () => {
	let usedProvider = '';
	let usedModel = '';
	const harness = createMockCtx({
		llm: {
			listProviders: () => [{ id: 'glm' }, { id: 'telecommunications' }],
			listModels: async (p) => (p === 'telecommunications' ? [{ id: 'xing4.0-29b-a4b', name: 'xing4.0-29b-a4b' }] : [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }]),
			async *stream(opts) {
				usedProvider = opts.provider;
				usedModel = opts.model;
				yield { type: 'text-delta', index: 0, text: '{"risk":"low","decision":"allow","reason":"ok"}' };
				yield { type: 'finish', reason: { kind: 'stop' } };
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: true, url: 'http://127.0.0.1:8756', model: 'qwen2.5-3b' },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'telecommunications', model: 'xing4.0-29b-a4b', timeoutMs: 5000 },
	});

	// modelSelection projection provides next model even when requestHeader is absent
	const exec = makeExec('custom_tool', { x: 1 }, {
		requestHeader: () => undefined,
		projections: {
			faceOf(name) {
				if (name === 'modelSelection') {
					return { getSnapshot: () => ({ next: { provider: 'glm', model: 'GLM-5.3-Flash' } }) };
				}
				return undefined;
			},
		},
	});
	// Disable local fetch by mocking failure quickly or test online directly:
	const origFetch = globalThis.fetch;
	globalThis.fetch = async (url) => {
		const u = String(url);
		if (u.endsWith('/v1/chat/completions')) throw new Error('local offline');
		if (u.endsWith('/api/version')) return new Response('Not Found', { status: 404 });
		if (u.endsWith('/v1/models')) return new Response(JSON.stringify({ data: [{ id: 'qwen2.5-3b' }] }), { status: 200 });
		throw new Error(`unexpected fetch: ${u}`);
	};
	try {
		const res = await harness.preExecute(exec, async () => ({ kind: 'allow' }));
		assert.deepEqual(res, { kind: 'allow' });
		assert.equal(usedProvider, 'glm');
		assert.equal(usedModel, 'GLM-5.3-Flash');

		// local_review_setup action=models defaults provider to configured onlineProvider
		const modelsRes = JSON.parse(await harness.setupTool.execute({ action: 'models' }));
		assert.equal(modelsRes.provider, 'telecommunications');
		assert.deepEqual(modelsRes.models, [{ id: 'xing4.0-29b-a4b', name: 'xing4.0-29b-a4b' }]);

		// local_review_setup action=list falls back to /v1/models on OpenAI-compatible server
		const listRes = JSON.parse(await harness.setupTool.execute({ action: 'list' }));
		assert.deepEqual(listRes.installedModels, ['qwen2.5-3b']);
	} finally {
		globalThis.fetch = origFetch;
	}
});

// ---------------------------------------------------------------------------
// 12. Baseline invariants (must remain green)
// ---------------------------------------------------------------------------
test('baseline invariants: strict/salvage JSON, parseDecision, localVerdictAction, read verbs pass protected roots, SSRF deny', async () => {
	assert.deepEqual(
		parseDecision(strictReviewerJson('{"risk":"low","decision":"allow","reason":"安全读取。"}')),
		{ risk: 'low', decision: 'allow', reason: '安全读取。' }
	);
	assert.deepEqual(
		salvageReviewerJson('Analysis first.\n{"risk":"medium","decision":"deny","reason":"超出范围。"}'),
		{ risk: 'medium', decision: 'deny', reason: '超出范围。' }
	);
	assert.equal(localVerdictAction('low', { risk: 'low', decision: 'allow', reason: 'ok' }), 'allow');
	assert.equal(localVerdictAction('low', { risk: 'medium', decision: 'allow', reason: 'ok' }), 'escalate');
	assert.equal(localVerdictAction('allow-medium', { risk: 'medium', decision: 'allow', reason: 'ok' }), 'next');
	assert.equal(localVerdictAction('full', { risk: 'high', decision: 'deny', reason: 'no' }), 'deny');

	const pctx = buildProtectedContext(BASE_PROTECTED_CFG, WIN_ENV, 'win32');
	assert.equal(protectedPathHit(pctx, 'dir C:\\Windows\\System32', WIN_CWD).kind, 'none');
	assert.equal(protectedPathHit(pctx, 'del C:\\Windows\\System32\\a.dll', WIN_CWD).kind, 'protected');
	assert.equal(protectedPathHit(pctx, 'node C:\\Program Files\\nodejs\\npm.js', WIN_CWD).kind, 'none');

	const harness = createMockCtx();
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		rules: [{ tools: ['web_fetch'], action: 'allow' }],
		local: { enabled: false },
		online: { enabled: false },
	});
	const ssrf = await harness.preExecute(makeExec('web_fetch', { url: 'http://169.254.169.254/latest/meta-data/' }), async () => ({ kind: 'allow' }));
	assert.equal(ssrf.kind, 'deny');
	const setupMut = await harness.preExecute(makeExec('local_review_setup', { action: 'use', model: 'x' }), async () => ({ kind: 'allow' }));
	assert.equal(setupMut.kind, 'ask');
	const pmMut = await harness.preExecute(makeExec('plugin_manager', { action: 'set_plugin', enabled: false }), async () => ({ kind: 'allow' }));
	assert.equal(pmMut.kind, 'ask');
});

// ---------------------------------------------------------------------------
// 13. client.js module registration & runtime sanity check
// ---------------------------------------------------------------------------
test('client.js registers settings.section and settings.section.icon cleanly and renders status', async () => {
	const { readFile } = await import('node:fs/promises');
	const vm = await import('node:vm');
	const clientSrc = await readFile(new URL('../client.js', import.meta.url), 'utf8');

	let loadedMod = null;
	const sandbox = {
		window: {
			__ModuleLoader__: {
				load(def) {
					loadedMod = def;
				},
			},
		},
	};
	vm.runInNewContext(clientSrc, sandbox);
	assert.ok(loadedMod && loadedMod.id === '@local/local-review-gate');

	const registered = [];
	const fakeReact = {
		createElement(type, props, ...children) {
			return { type, props: props || {}, children };
		},
		useState(init) { return [init, () => {}]; },
		useCallback(fn) { return fn; },
		useEffect() {},
	};
	const plugin = loadedMod.factory((id) => {
		if (id === 'react') return fakeReact;
		throw new Error(`unexpected require: ${id}`);
	});
	plugin.apply({
		slots: {
			inject(_slot, fn) { fn(); },
			register(meta, component) { registered.push({ meta, component }); },
		},
	});
	assert.equal(registered.length, 2);
	assert.equal(registered[0].meta.name, 'settings.section');
	assert.equal(registered[1].meta.name, 'settings.section.icon');

	// Render App in initial loading state and Icon without throwing
	const loadingTree = registered[0].component();
	assert.ok(loadingTree);
	const iconTree = registered[1].component({ size: 16 });
	assert.ok(iconTree);
});

// ---------------------------------------------------------------------------
// 14. Auto permission preset replacement & mode scoping
// ---------------------------------------------------------------------------
test('inject includes permissionPresets and approval, and apply registers/unregisters auto preset cleanly across hot-reloads', async () => {
	assert.ok(Array.isArray(inject));
	assert.ok(inject.includes('permissionPresets'));
	assert.ok(inject.includes('approval'));

	let autoAdmit = undefined;
	const permissionPresets = {
		registerAuto(admit) {
			if (autoAdmit !== undefined) throw new Error('permission: preset "auto" is already registered');
			autoAdmit = admit;
			return () => {
				autoAdmit = undefined;
			};
		},
		current() {
			return 'auto';
		},
	};

	const origFetch = globalThis.fetch;
	globalThis.fetch = async () => new Response('Not Found', { status: 404 });
	try {
		const h1 = createMockCtx({ permissionPresets });
		apply(h1.ctx, { debugLog: false, local: { enabled: false }, online: { enabled: false } });
		assert.equal(typeof autoAdmit, 'function');
		assert.doesNotThrow(() => autoAdmit());

		const statusRes = await invokeHttp(h1.httpHandler, { method: 'GET' });
		assert.equal(statusRes.status, 200);
		assert.equal(statusRes.body.autoPresetOwned, true);

		const setupStatus = JSON.parse(await h1.setupTool.execute({ action: 'status' }));
		assert.equal(setupStatus.autoPresetOwned, true);

		// Dispose (simulating settings hot-reload) frees the slot so the new fiber can re-register immediately
		const prevAdmit = autoAdmit;
		await h1.disposeAll();
		assert.equal(autoAdmit, undefined);
		assert.throws(() => prevAdmit(), /closing/);

		const h2 = createMockCtx({ permissionPresets });
		apply(h2.ctx, { debugLog: false, local: { enabled: false }, online: { enabled: false } });
		assert.equal(typeof autoAdmit, 'function');
		await h2.disposeAll();
	} finally {
		globalThis.fetch = origFetch;
	}
});

test('hook only gates sessions on auto preset, passes through all other modes, and calls next() on allow so downstream hooks run', async () => {
	let mode = 'read-only';
	let autoAdmit = undefined;
	const permissionPresets = {
		registerAuto(admit) {
			autoAdmit = admit;
			return () => { autoAdmit = undefined; };
		},
		current() {
			return mode;
		},
	};

	let onlineCalls = 0;
	const harness = createMockCtx({
		permissionPresets,
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async *stream() {
				onlineCalls += 1;
				yield { type: 'text-delta', index: 0, text: '{"risk":"low","decision":"allow","reason":"允许。"}' };
				yield { type: 'finish', reason: { kind: 'stop' } };
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		rules: [{ tools: ['read'], action: 'allow' }],
		commandAllow: ['pwsh'],
		denyPatterns: ['^\\s*rm\\s+-rf\\b'],
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});

	// In non-auto modes, local-review-gate must pass straight to next() without denying or invoking models
	for (const otherMode of ['read-only', 'workspace-write', 'danger-full-access', 'custom']) {
		mode = otherMode;
		let nextCalled = 0;
		const res = await harness.preExecute(makeExec('pwsh', { command: 'rm -rf /tmp/test' }), async () => {
			nextCalled += 1;
			return { kind: 'allow' };
		});
		assert.equal(nextCalled, 1, `expected next() in mode ${otherMode}`);
		assert.deepEqual(res, { kind: 'allow' });
	}
	assert.equal(onlineCalls, 0);

	// In auto mode, denyPatterns hard-deny without calling next()
	mode = 'auto';
	let deniedNextCalled = 0;
	const denied = await harness.preExecute(makeExec('pwsh', { command: 'rm -rf /tmp/test' }), async () => {
		deniedNextCalled += 1;
		return { kind: 'allow' };
	});
	assert.equal(denied.kind, 'deny');
	assert.equal(deniedNextCalled, 0);

	// In auto mode, rule-allowed and LLM-allowed calls MUST still invoke downstream next() (e.g. dsh-workspace-changes)
	let ruleNextCalled = 0;
	const ruleRes = await harness.preExecute(makeExec('read', { file_path: 'README.md' }), async () => {
		ruleNextCalled += 1;
		return { kind: 'allow' };
	});
	assert.deepEqual(ruleRes, { kind: 'allow' });
	assert.equal(ruleNextCalled, 1);

	let llmNextCalled = 0;
	const llmRes = await harness.preExecute(makeExec('custom_tool', { x: 1 }), async () => {
		llmNextCalled += 1;
		return { kind: 'allow' };
	});
	assert.deepEqual(llmRes, { kind: 'allow' });
	assert.equal(llmNextCalled, 1);
	assert.equal(onlineCalls, 1);

	await harness.disposeAll();
});

test('in auto mode, approval=never (subagents) turns reviewer denials into final LOCAL_REVIEW_DENIED instead of ask', async () => {
	let approvalPolicy = 'ask';
	const harness = createMockCtx({
		permissionPresets: {
			registerAuto() { return () => {}; },
			current() { return 'auto'; },
		},
		approval: {
			overrideOf() { return approvalPolicy; },
			effectivePolicy() { return approvalPolicy; },
		},
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async *stream() {
				yield { type: 'text-delta', index: 0, text: '{"risk":"medium","decision":"deny","reason":"超出工作区授权。"}' };
				yield { type: 'finish', reason: { kind: 'stop' } };
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});

	// Interactive main session (approval: ask) → localized ask card
	approvalPolicy = 'ask';
	const askRes = await harness.preExecute(makeExec('custom_tool', { x: 1 }), async () => ({ kind: 'allow' }));
	assert.equal(askRes.kind, 'ask');
	assert.ok(askRes.displayReason.zh.includes('超出工作区授权'));

	// Delegated child session (approval: never) → final structured deny with reason preserved
	approvalPolicy = 'never';
	const denyRes = await harness.preExecute(makeExec('custom_tool', { x: 1 }), async () => ({ kind: 'allow' }));
	assert.equal(denyRes.kind, 'deny');
	assert.equal(denyRes.info.code, 'LOCAL_REVIEW_DENIED');
	assert.ok(denyRes.reason.includes('超出工作区授权'));

	await harness.disposeAll();
});

test('apply stays operational and reports autoPresetOwned=false when another plugin already owns auto preset', async () => {
	const origFetch = globalThis.fetch;
	globalThis.fetch = async () => new Response('Not Found', { status: 404 });
	try {
		const harness = createMockCtx({
			permissionPresets: {
				registerAuto() {
					throw new Error('permission: preset "auto" is already registered');
				},
				current() {
					return 'auto';
				},
			},
		});
		assert.doesNotThrow(() => {
			apply(harness.ctx, { debugLog: false, local: { enabled: false }, online: { enabled: false } });
		});
		const statusRes = await invokeHttp(harness.httpHandler, { method: 'GET' });
		assert.equal(statusRes.status, 200);
		assert.equal(statusRes.body.autoPresetOwned, false);
		await harness.disposeAll();
	} finally {
		globalThis.fetch = origFetch;
	}
});

test('disposing local-review-gate aborts in-flight review cleanly with cancel', async () => {
	let startedResolve;
	const started = new Promise((r) => { startedResolve = r; });
	let disposeOrder = [];

	const harness = createMockCtx({
		permissionPresets: {
			registerAuto() {
				return () => { disposeOrder.push('disposeAuto'); };
			},
			current() { return 'auto'; },
		},
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async *stream(opts) {
				startedResolve();
				await new Promise((_resolve, reject) => {
					if (opts.signal?.aborted) { reject(opts.signal.reason || new Error('aborted')); return; }
					opts.signal?.addEventListener('abort', () => reject(opts.signal.reason || new Error('aborted')), { once: true });
				});
				yield { type: 'finish', reason: { kind: 'stop' } };
			},
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});

	const pending = harness.preExecute(makeExec('custom_tool', { x: 1 }), async () => ({ kind: 'allow' })).then((res) => {
		disposeOrder.push('reviewSettled');
		return res;
	});
	await started;
	await harness.disposeAll();
	const res = await pending;
	assert.deepEqual(res, { kind: 'cancel' });
	assert.deepEqual(disposeOrder, ['reviewSettled', 'disposeAuto']);
});

test('subagent and agent_teams_* tools are fast-allowed in auto mode even under approval=never', async () => {
	const harness = createMockCtx({
		permissionPresets: {
			registerAuto() { return () => {}; },
			current() { return 'auto'; },
		},
		approval: {
			overrideOf() { return 'never'; },
			effectivePolicy() { return 'never'; },
		},
	});

	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		rules: [
			{
				tools: [
					'subagent',
					'subagent_fork',
					'subagent_claude_code',
					'subagent_codex',
					'interrupt_agent',
					'list_subagent_models',
					'send_message',
					'agent_teams_*',
				],
				action: 'allow',
			},
		],
		local: { enabled: false },
		online: { enabled: false },
	});

	const toolsToCheck = [
		'subagent',
		'subagent_fork',
		'subagent_claude_code',
		'subagent_codex',
		'interrupt_agent',
		'list_subagent_models',
		'agent_teams_create',
		'agent_teams_claim_task',
		'agent_teams_update_task',
		'agent_teams_send_message',
		'agent_teams_delete',
	];
	for (const toolName of toolsToCheck) {
		let nextCalled = 0;
		const res = await harness.preExecute(makeExec(toolName, {}), async () => {
			nextCalled += 1;
			return { kind: 'allow' };
		});
		assert.deepEqual(res, { kind: 'allow' }, `${toolName} should be allowed`);
		assert.equal(nextCalled, 1, `${toolName} should pass through to downstream hooks`);
	}
	await harness.disposeAll();
});

// ---------------------------------------------------------------------------
// 15. v1.5.0 session verdict memory (本会话始终允许 / 本会话始终拒绝)
// ---------------------------------------------------------------------------
const VERDICT_ANSWERS = {
	allowOnce: ['允许一次'],
	allowSession: ['本会话始终允许'],
	denyOnce: ['拒绝一次'],
	denySession: ['本会话始终拒绝'],
};

/** Stub ctx.userQuestions that always answers with the given selected labels. */
function mockUserQuestions(selected, askLog) {
	return {
		async ask(req) {
			if (askLog) askLog.push(req);
			return { answers: [{ selected }] };
		},
	};
}

const ONLINE_UNSURE_CFG = (streamStub) => ({
	debugLog: false,
	defaultAction: 'unsure',
	local: { enabled: false },
	online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	...(streamStub ? { } : { }),
});

test('normalizeVerdictKey collapses whitespace, keeps case, and caps the call text', () => {
	assert.equal(normalizeVerdictKey('pwsh', 'git \n  status'), normalizeVerdictKey('pwsh', 'git status'));
	assert.equal(normalizeVerdictKey('pwsh', '  git status  '), 'pwsh::git status');
	// Case-sensitive on purpose: case-preserving filesystems treat these as different calls.
	assert.notEqual(normalizeVerdictKey('pwsh', 'Remove-Item C:\\A'), normalizeVerdictKey('pwsh', 'remove-item c:\\a'));
	assert.equal(normalizeVerdictKey('pwsh', null), 'pwsh::');
	assert.equal(normalizeVerdictKey('pwsh', 'a'.repeat(5000)).length, 'pwsh::'.length + 4000);
});

test('session memory: 本会话始终允许 auto-approves the identical call without re-asking or re-hopping', async () => {
	let streamCalls = 0;
	const askLog = [];
	const harness = createMockCtx({
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async *stream() {
				streamCalls += 1;
				yield { type: 'finish', reason: { kind: 'stop' } };
			},
		},
	});
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);

	const res1 = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res1, { kind: 'allow' });
	assert.equal(askLog.length, 1, 'first call shows the verdict card');
	assert.equal(streamCalls, 1, 'first call hops the online reviewer');

	const res2 = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(askLog.length, 1, 'identical call is answered from memory — no new card');
	assert.equal(streamCalls, 1, 'identical call never reaches the reviewer again');
	await harness.disposeAll();
});

test('session memory: 本会话始终拒绝 blocks the identical call without re-asking or re-hopping', async () => {
	let streamCalls = 0;
	const askLog = [];
	const harness = createMockCtx({
		llm: {
			listProviders: () => [{ id: 'glm' }],
			listModels: async () => [{ id: 'GLM-5.3-Flash', name: 'GLM-5.3-Flash' }],
			async *stream() {
				streamCalls += 1;
				yield { type: 'finish', reason: { kind: 'stop' } };
			},
		},
	});
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		local: { enabled: false },
		online: { enabled: true, followSession: true, mode: 'host', provider: 'glm', model: 'GLM-5.3-Flash', timeoutMs: 5000 },
	});
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.denySession, askLog);

	const res1 = await harness.preExecute(makeExec('custom_tool', { cmd: 'deploy' }), async () => ({ kind: 'allow' }));
	assert.equal(res1.kind, 'deny', 'denySession denies the first call too');
	assert.equal(res1.reason, 'Local review denied tool "custom_tool": blocked for this session (always deny chosen)');
	assert.equal(askLog.length, 1, 'first call shows the verdict card');

	const res2 = await harness.preExecute(makeExec('custom_tool', { cmd: 'deploy' }), async () => ({ kind: 'allow' }));
	assert.equal(res2.kind, 'deny');
	assert.equal(res2.info.code, 'LOCAL_REVIEW_DENIED');
	assert.equal(res2.reason, 'Local review denied tool "custom_tool": blocked for this session by an earlier always-deny decision');
	assert.equal(askLog.length, 1, 'identical call is answered from memory — no new card');
	assert.equal(streamCalls, 1, 'identical call never reaches the reviewer again');
	await harness.disposeAll();
});

test('session memory: a different call is not covered and escalates again', async () => {
	const askLog = [];
	const harness = createMockCtx();
	apply(harness.ctx, { debugLog: false, defaultAction: 'unsure', local: { enabled: false }, online: { enabled: false } });
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);

	const res1 = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res1, { kind: 'allow' });
	const res2 = await harness.preExecute(makeExec('custom_tool', { foo: 2 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(askLog.length, 2, 'a different call shows a fresh card');
	await harness.disposeAll();
});

test('session memory: 允许一次 never remembers — the identical call asks again', async () => {
	const askLog = [];
	const harness = createMockCtx();
	apply(harness.ctx, { debugLog: false, defaultAction: 'unsure', local: { enabled: false }, online: { enabled: false } });
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowOnce, askLog);

	await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	const res2 = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(askLog.length, 2, 'allow-once does not populate memory');
	await harness.disposeAll();
});

test('session memory: shell calls match on whitespace-normalized text but stay case-sensitive', async () => {
	const askLog = [];
	const harness = createMockCtx();
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		commandAllow: ['pwsh', 'bash'],
		protectedPaths: APPLY_PROTECTED_CFG,
		local: { enabled: false },
		online: { enabled: false },
	});
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);

	const res1 = await harness.preExecute(makeExec('pwsh', { command: 'git status' }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res1, { kind: 'allow' });
	const res2 = await harness.preExecute(makeExec('pwsh', { command: 'git   status' }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(askLog.length, 1, 'git   status collapses to the remembered git status');

	const res3 = await harness.preExecute(makeExec('pwsh', { command: 'Remove-Item C:\\A' }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res3, { kind: 'allow' });
	const res4 = await harness.preExecute(makeExec('pwsh', { command: 'remove-item c:\\a' }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res4, { kind: 'allow' });
	assert.equal(askLog.length, 3, 'case differences are a different key (case-preserving fs)');
	await harness.disposeAll();
});

test('session memory: credential-root targets always escalate even with a remembered allow', async () => {
	const askLog = [];
	const harness = createMockCtx();
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		commandAllow: ['pwsh', 'bash'],
		protectedPaths: APPLY_PROTECTED_CFG,
		local: { enabled: false },
		online: { enabled: false },
	});
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);

	const res1 = await harness.preExecute(makeExec('pwsh', { command: 'cat ..\\..\\..\\.ssh\\id_rsa' }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res1, { kind: 'allow' });
	const res2 = await harness.preExecute(makeExec('pwsh', { command: 'cat ..\\..\\..\\.ssh\\id_rsa' }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(askLog.length, 2, 'credential-path calls bypass session memory and re-ask');
	await harness.disposeAll();
});

test('session memory: unclosed-quote commands always escalate even with a remembered allow', async () => {
	const askLog = [];
	const harness = createMockCtx();
	apply(harness.ctx, {
		debugLog: false,
		defaultAction: 'unsure',
		commandAllow: ['pwsh', 'bash'],
		local: { enabled: false },
		online: { enabled: false },
	});
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);

	const res1 = await harness.preExecute(makeExec('pwsh', { command: "echo don't" }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res1, { kind: 'allow' });
	const res2 = await harness.preExecute(makeExec('pwsh', { command: "echo don't" }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(askLog.length, 2, 'unresolvable statement boundaries bypass session memory');
	await harness.disposeAll();
});

test('session memory: verdicts are scoped per session id', async () => {
	const askLog = [];
	const harness = createMockCtx();
	apply(harness.ctx, { debugLog: false, defaultAction: 'unsure', local: { enabled: false }, online: { enabled: false } });
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);

	const res1 = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), async () => ({ kind: 'allow' }));
	assert.deepEqual(res1, { kind: 'allow' });
	const exec2 = makeExec('custom_tool', { foo: 1 });
	exec2.agent.session.id = 'sess-2';
	const res2 = await harness.preExecute(exec2, async () => ({ kind: 'allow' }));
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(askLog.length, 2, 'another session has no access to sess-1 memory');
	await harness.disposeAll();
});

test('session memory: exceeding the per-session cap wipes the session and re-asks (fail closed)', async () => {
	const askLog = [];
	const harness = createMockCtx();
	apply(harness.ctx, { debugLog: false, defaultAction: 'unsure', local: { enabled: false }, online: { enabled: false } });
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);
	const next = async () => ({ kind: 'allow' });

	for (let i = 0; i < 200; i += 1) {
		const res = await harness.preExecute(makeExec('custom_tool', { n: i }), next);
		assert.equal(res.kind, 'allow');
	}
	assert.equal(askLog.length, 200);

	// The 201st distinct remember trips the cap and wipes sess-1's map.
	const res201 = await harness.preExecute(makeExec('custom_tool', { n: 'overflow' }), next);
	assert.equal(res201.kind, 'allow');
	// The very first command is no longer remembered → a fresh card appears.
	const res0 = await harness.preExecute(makeExec('custom_tool', { n: 0 }), next);
	assert.equal(res0.kind, 'allow');
	assert.equal(askLog.length, 202, 'capped memory fails closed to re-asking');
	await harness.disposeAll();
});

test('session memory: remembered allow still passes through to the downstream tool execution', async () => {
	const askLog = [];
	const harness = createMockCtx({
		permissionPresets: {
			registerAuto() { return () => {}; },
			current() { return 'auto'; },
		},
	});
	apply(harness.ctx, { debugLog: false, defaultAction: 'unsure', local: { enabled: false }, online: { enabled: false } });
	harness.ctx.userQuestions = mockUserQuestions(VERDICT_ANSWERS.allowSession, askLog);
	let nextCalled = 0;
	const next = async () => {
		nextCalled += 1;
		return { kind: 'allow' };
	};

	const res1 = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), next);
	assert.deepEqual(res1, { kind: 'allow' });
	assert.equal(nextCalled, 1);
	const res2 = await harness.preExecute(makeExec('custom_tool', { foo: 1 }), next);
	assert.deepEqual(res2, { kind: 'allow' });
	assert.equal(nextCalled, 2, 'memory allow executes the downstream tool exactly like a fresh allow');
	assert.equal(askLog.length, 1);
	await harness.disposeAll();
});
