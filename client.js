window.__ModuleLoader__.load({
  id: '@local/local-review-gate',
  factory(require) {
    const React = require('react');
    const h = React.createElement;

    const CARD = { border: '1px solid var(--dsw-border, #e2e5ea)', borderRadius: 12, padding: 16, display: 'flex', flexDirection: 'column', gap: 14, maxWidth: 640 };
    const ROW = { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 };
    const LABEL = { fontSize: 13, fontWeight: 600 };
    const HINT = { fontSize: 12, opacity: 0.65, marginTop: 2, lineHeight: 1.5 };
    const SELECT = { fontSize: 13, padding: '6px 10px', borderRadius: 8, border: '1px solid var(--dsw-border, #d6dae0)', background: 'var(--dsw-bg, #fff)', color: 'inherit', maxWidth: 320 };
    const BTN = { fontSize: 12, padding: '5px 12px', borderRadius: 8, border: '1px solid var(--dsw-border, #d6dae0)', background: 'transparent', color: 'inherit', cursor: 'pointer' };

    function Toggle(props) {
      const { on, onChange } = props;
      return h('button', {
        onClick: () => onChange(!on),
        role: 'switch', 'aria-checked': on,
        style: { width: 38, height: 22, borderRadius: 999, border: 'none', cursor: 'pointer', padding: 0, position: 'relative', background: on ? '#30d158' : 'rgba(128,128,128,.35)', transition: 'background .18s' }
      }, h('span', { style: { position: 'absolute', top: 2, left: on ? 18 : 2, width: 18, height: 18, borderRadius: '50%', background: '#fff', transition: 'left .18s', boxShadow: '0 1px 3px rgba(0,0,0,.25)' } }));
    }

    function App() {
      const [status, setStatus] = React.useState(null);
      const [error, setError] = React.useState('');
      const [saving, setSaving] = React.useState('');
      const [saved, setSaved] = React.useState('');
      const [localModel, setLocalModel] = React.useState('');

      const refresh = React.useCallback(async () => {
        try {
          const res = await fetch('/api/local-review-gate', { cache: 'no-store' });
          const data = await res.json();
          if (!data.ok) throw new Error(data.error || '加载失败');
          setStatus(data);
          setLocalModel((data.local && data.local.model) || '');
          setError('');
        } catch (e) { setError(String(e.message || e)); }
      }, []);
      React.useEffect(() => { refresh(); }, [refresh]);

      const post = async (body, tag) => {
        setSaving(tag);
        setSaved('');
        try {
          const res = await fetch('/api/local-review-gate', {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
          });
          const data = await res.json();
          if (!data.ok) throw new Error(data.error || '保存失败');
          await refresh();
          setSaved(tag);
        } catch (e) { setError(String(e.message || e)); } finally { setSaving(''); }
      };

      if (error && !status) return h('div', { style: CARD }, h('div', { style: { color: '#ff453a', fontSize: 13 } }, '加载失败：' + error));

      if (!status) return h('div', { style: CARD }, h('div', { style: HINT }, '加载中…'));

      const online = status.online || {};
      const local = status.local || {};
      const followSession = online.followSession !== false;
      const localReachable = status.localReachable === true || status.ollamaReachable === true;
      const localKindLabel = status.localServerKind === 'openai' ? 'OpenAI 兼容服务' : 'Ollama';
      const localUrlDisplay = local.url || 'http://127.0.0.1:11434';
      const localModels = Array.isArray(status.localModels) ? status.localModels : [];
      const providerOptions = Array.isArray(status.providers) && status.providers.length > 0 ? status.providers : [online.provider || 'deepseek-account'];
      const rawModels = Array.isArray(status.models) && status.models.length > 0
        ? status.models
        : [{ id: online.model || 'deepseek-chat', name: online.model || 'deepseek-chat' }];
      const modelOptions = online.model && !rawModels.some((m) => m.id === online.model)
        ? [{ id: online.model, name: online.model }, ...rawModels]
        : rawModels;

      const saveLocalModel = () => {
        const trimmed = localModel.trim();
        if (!trimmed) { setError('请先填写本地模型名'); return; }
        post({ action: 'set-local', model: trimmed }, '本地模型');
      };

      const toggleLocal = (nextOn) => {
        if (!nextOn) {
          post({ action: 'set-mode', hop: 'local', enabled: false }, '本地审查开关');
          return;
        }
        const effectiveModel = (local.model || localModel || '').trim();
        if (!effectiveModel) {
          setError('请先填写并保存本地模型名后再开启');
          return;
        }
        if (effectiveModel !== local.model) {
          post({ action: 'set-local', model: effectiveModel }, '本地模型');
        } else {
          post({ action: 'set-mode', hop: 'local', enabled: true }, '本地审查开关');
        }
      };

      return h('div', { style: CARD },
        error ? h('div', { style: { color: '#ff453a', fontSize: 12 } }, error) : null,
        // ---- online hop ----
        h('div', { style: { display: 'flex', flexDirection: 'column', gap: 8 } },
          h('div', { style: ROW },
            h('div', null,
              h('div', { style: LABEL }, '线上大模型审查'),
              h('div', { style: HINT }, '规则与本地模型拿不准时用 DSH 已配置的模型判断；模型拒绝会转问你，不会硬拒。')
            ),
            h(Toggle, { on: online.enabled === true, onChange: (v) => post({ action: 'set-mode', hop: 'online', enabled: v }, '线上审查开关') })
          ),
          online.enabled === true ? h('div', { style: { display: 'flex', flexDirection: 'column', gap: 8 } },
            h('div', { style: ROW },
              h('div', null,
                h('div', { style: { fontSize: 12, fontWeight: 500 } }, '跟随当前会话模型'),
                h('div', { style: HINT }, followSession
                  ? '已开启：优先使用当前对话模型审查；下方路由仅在无会话模型时作为兜底。'
                  : '已关闭：始终使用下方固定的 Provider 与模型审查。')
              ),
              h(Toggle, { on: followSession, onChange: (v) => post({ action: 'set-follow-session', enabled: v }, '跟随会话模型') })
            ),
            h('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap' } },
              h('select', {
                style: SELECT,
                value: online.provider || providerOptions[0],
                disabled: !!saving,
                onChange: (e) => post({ action: 'set-online', provider: e.target.value }, '线上 Provider')
              }, providerOptions.map((p) => h('option', { key: p, value: p }, p))),
              h('select', {
                style: SELECT,
                value: online.model || modelOptions[0].id,
                disabled: !!saving,
                onChange: (e) => post({ action: 'set-online', provider: online.provider || providerOptions[0], model: e.target.value }, '线上模型')
              }, modelOptions.map((m) => h('option', { key: m.id, value: m.id }, m.name || m.id)))
            )
          ) : null
        ),
        // ---- local hop ----
        h('div', { style: { display: 'flex', flexDirection: 'column', gap: 8, borderTop: '1px solid var(--dsw-border, #eceef2)', paddingTop: 12 } },
          h('div', { style: ROW },
            h('div', null,
              h('div', { style: LABEL }, '本地小模型审查'),
              h('div', { style: HINT }, '当前地址：' + localUrlDisplay + ' · ' + (localReachable ? '✅ ' + localKindLabel + ' 已连接' : '⚠️ 未检测到本地模型服务（Ollama / OpenAI 兼容端点）'))
            ),
            h(Toggle, { on: local.enabled === true && !!local.model, onChange: toggleLocal })
          ),
          h('div', { style: ROW },
            h('input', {
              style: { ...SELECT, flex: 1 },
              list: localModels.length > 0 ? 'local-review-gate-models' : undefined,
              placeholder: local.model || '模型名，如 qwen2.5-3b 或 qwen2.5:1.5b',
              value: localModel,
              onChange: (e) => setLocalModel(e.target.value),
              onKeyDown: (e) => { if (e.key === 'Enter') saveLocalModel(); }
            }),
            localModels.length > 0 ? h('datalist', { id: 'local-review-gate-models' },
              localModels.map((id) => h('option', { key: id, value: id }))
            ) : null,
            h('button', { style: BTN, disabled: !!saving, onClick: saveLocalModel }, saving === '本地模型' ? '保存中…' : '保存')
          )
        ),
        // ---- footer ----
        h('div', { style: { fontSize: 11, opacity: 0.6, lineHeight: 1.5 } },
          (status.autoPresetOwned === true
            ? '✅ 已接管「自动审查」模式（仅在自动审查下生效）· '
            : (status.autoPresetOwned === false
              ? '⚠️ 未接管「自动审查」槽位（请确认已关闭内置自动审查插件）· '
              : ''))
          + '三层顺序：规则 → 本地小模型 → 线上大模型 → 转问用户。'
          + (saving ? ' 正在保存：' + saving + '…' : (saved ? ' 已保存：' + saved : '')))
      );
    }

    return {
      inject: ['slots'],
      apply(ctx) {
        if (!ctx.slots) return;
        ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: 'local-review-gate',
          order: 220,
          label: () => '本地审查门',
          inject: () => ({})
        }, App), 'local-review-gate: settings section');
        ctx.slots.inject('settings.section.icon', () => ctx.slots.register({
          name: 'settings.section.icon',
          id: 'local-review-gate',
          order: 220,
          inject: () => ({})
        }, function Icon(props) {
          const size = typeof props.size === 'number' && props.size > 0 ? props.size : 16;
          return h('span', { style: { display: 'inline-flex', width: size, height: size, alignItems: 'center', justifyContent: 'center' }, dangerouslySetInnerHTML: { __html: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="100%" height="100%"><path d="M12 3l8 3v6c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6l8-3z"/><path d="M9 12l2 2 4-4.5"/></svg>' } });
        }), 'local-review-gate: settings icon');
      }
    };
  },
});
