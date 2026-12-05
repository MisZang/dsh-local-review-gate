window.__ModuleLoader__.load({
  id: '@miszang/dsh-local-review-gate',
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

      const refresh = React.useCallback(async () => {
        try {
          const res = await fetch('/api/local-review-gate', { cache: 'no-store' });
          const data = await res.json();
          if (!data.ok) throw new Error(data.error || '加载失败');
          setStatus(data);
          setError('');
        } catch (e) { setError(String(e.message || e)); }
      }, []);
      React.useEffect(() => { refresh(); }, [refresh]);

      const post = async (body, tag) => {
        setSaving(tag);
        try {
          const res = await fetch('/api/local-review-gate', {
            method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
          });
          const data = await res.json();
          if (!data.ok) throw new Error(data.error || '保存失败');
          await refresh();
        } catch (e) { setError(String(e.message || e)); } finally { setSaving(''); }
      };

      if (error && !status) return h('div', { style: CARD }, h('div', { style: { color: '#ff453a', fontSize: 13 } }, '加载失败：' + error));

      if (!status) return h('div', { style: CARD }, h('div', { style: HINT }, '加载中…'));

      const online = status.online || {};
      const local = status.local || {};
      const providerOptions = Array.isArray(status.providers) && status.providers.length > 0 ? status.providers : ['deepseek-account'];
      const modelOptions = Array.isArray(status.models) && status.models.length > 0 ? status.models : [{ id: online.model || 'deepseek-chat', name: online.model || 'deepseek-chat' }];

      return h('div', { style: CARD },
        error ? h('div', { style: { color: '#ff453a', fontSize: 12 } }, error) : null,
        // ---- online hop ----
        h('div', { style: { display: 'flex', flexDirection: 'column', gap: 8 } },
          h('div', { style: ROW },
            h('div', null,
              h('div', { style: LABEL }, '线上大模型审查'),
              h('div', { style: HINT }, '规则拿不准时用 DSH 已配置的模型判断；模型拒绝会转问你，不会硬拒。')
            ),
            h(Toggle, { on: online.enabled === true, onChange: (v) => post({ action: 'set-mode', hop: 'online', enabled: v }, 'online-toggle') })
          ),
          online.enabled === true ? h('div', { style: { display: 'flex', gap: 8, flexWrap: 'wrap' } },
            h('select', {
              style: SELECT, value: online.provider || 'deepseek-account',
              onChange: (e) => post({ action: 'set-online', provider: e.target.value, model: online.model }, 'provider')
            }, providerOptions.map((p) => h('option', { key: p, value: p }, p))),
            h('select', {
              style: SELECT, value: online.model || '',
              onChange: (e) => post({ action: 'set-online', provider: online.provider, model: e.target.value }, 'model')
            }, modelOptions.map((m) => h('option', { key: m.id, value: m.id }, m.name || m.id)))
          ) : null
        ),
        // ---- local hop ----
        h('div', { style: { display: 'flex', flexDirection: 'column', gap: 8, borderTop: '1px solid var(--dsw-border, #eceef2)', paddingTop: 12 } },
          h('div', { style: ROW },
            h('div', null,
              h('div', { style: LABEL }, '本地小模型审查'),
              h('div', { style: HINT }, '需要一个本地 Ollama 服务（默认 http://127.0.0.1:11434）。' + (status.ollamaReachable ? '✅ Ollama 已连接' : '⚠️ 未检测到 Ollama——从 ollama.com/download 安装后刷新。'))
            ),
            h(Toggle, { on: local.enabled === true && !!local.model, onChange: (v) => post({ action: 'set-mode', hop: 'local', enabled: v && !!local.model }, 'local-toggle') })
          ),
          h('div', { style: ROW },
            h('input', {
              style: { ...SELECT, flex: 1 },
              placeholder: local.model || '模型名，如 qwen2.5:1.5b',
              defaultValue: local.model || '',
              onKeyDown: (e) => { if (e.key === 'Enter') post({ action: 'set-local', model: e.target.value }, 'local-model'); }
            }),
            h('button', { style: BTN, onClick: (e) => post({ action: 'set-local', model: e.target.previousSibling.value }, 'local-model') }, saving === 'local-model' ? '保存中…' : '保存')
          )
        ),
        // ---- footer ----
        h('div', { style: { fontSize: 11, opacity: 0.5 } },
          '三层顺序：规则 → 本地小模型 → 线上大模型 → 转问用户。' + (saving ? '已保存：' + saving : ''))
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
