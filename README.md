# dsh-local-review-gate

[English](#english) | [中文](#中文)

---

## 中文

DeepSeek Harness（DSH）的**三层自动审查门**插件。AI 每次调用工具之前，请求都要先过这道闸：

```
工具调用
   │
   ▼
① 规则层 ──── denyPatterns 命中？ ──► 直接拒绝（零延迟，零 token）
   │         commandPatterns 命令白名单全命中？ ──► 直接放行
   │         rules 工具规则命中 allow / deny？ ──► 放行 / 拒绝
   ▼
② 本地小模型 ─ Ollama（可选）。判 low 放行，判 deny 转问用户
   │
   ▼
③ 线上审查模型 ─ DSH 已配置的任意模型路由。同上
   │
   ▼
④ 都拿不准 / 全部失败 ──► 转问用户（fail closed，宁可打扰不放过）
```

### 特性

- **规则层零成本**：危险命令硬拒绝、信任工具静默放行，不花一个 token、不弹一次窗
- **本地优先**：接一个 Ollama 小模型（如 `qwen2.5:1.5b`）即可挡住大部分判断，不联网
- **线上兜底**：审查模型可选用 DSH 里配置的任何供应商/模型（DeepSeek 账号、OpenAI 兼容中转、Anthropic 等）
- **fail closed**：模型不可达、超时、输出不合协议 → 全部转问用户，绝不静默放行
- **设置界面**：DSH 设置面板内置卡片，切换审查模型即时生效，无需重启
- **自带运维工具**：`local_review_setup` 可在对话里直接查状态、拉模型、切换审查路由

### 安装

纯 JS 插件，无需构建，直接从 GitHub 源安装：

```sh
dsh plugin add github:MisZang/dsh-local-review-gate
```

安装后刷新页面即可生效，无需重启 DSH。

> 想在插件市场里搜到它：市场目录由 [awesome-dsh-plugin](https://github.com/awesome-dsh-plugin/awesome-dsh-plugin) 维护，需要在那里提交一个 PR 收录本插件（收录后市场与官网自动同步）。

### 审查协议

模型层收到的系统提示要求其只返回一个 JSON 对象：

```json
{"risk":"low",  "decision":"allow"}
{"risk":"medium","decision":"allow"}
{"risk":"medium","decision":"deny","reason":"..."}
{"risk":"high", "decision":"deny","reason":"..."}
```

判 `low + allow` 静默放行；判 `deny` 弹卡转问用户（用户可点"允许"强行放行）；判 `medium + allow` 继续瀑布（由后续跳或用户决定）。

### 配置参考

```yaml
- id: local-review-gate
  name: "@miszang/dsh-local-review-gate"
  config:
    defaultAction: unsure        # 无规则命中时的兜底：allow / deny / unsure(继续瀑布)
    rules:                       # 按工具名 glob 匹配
      - tools: ['read', 'glob', 'grep', 'write', 'edit']
        action: allow            # allow / deny / unsure
        note: workspace-local work
      - tools: ['mcp__github__get_*', 'mcp__github__list_*']   # 只匹配读操作
        action: allow
        note: read-only MCP queries; writes stay gated
    commandAllow: ['pwsh', 'bash']   # 适用命令白名单的 shell 工具
    commandPatterns:             # 每条 shell 语句都必须命中其一（前缀匹配，星号结尾）
      - 'git *'
      - 'npm *'
      - 'dir *'
    denyPatterns:                # 对工具参数全文做正则匹配，命中即硬拒
      - 'rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|/s /q)'
      - 'git\s+push\s+[^\n]*--force'
    local:                       # ② 本地小模型（Ollama）
      enabled: true
      url: http://127.0.0.1:11434
      model: qwen2.5:1.5b        # 留空 = 本地跳关闭
      timeoutMs: 8000
    online:                      # ③ 线上审查模型
      enabled: true
      mode: host                 # host(DSH 模型路由) / openai / anthropic
      provider: deepseek-account # mode=host 时的 DSH 供应商 id
      model: deepseek-chat
      url: ''                    # mode=openai/anthropic 时的端点
      apiKeyEnv: ''              # 从环境变量读 key（明文不进配置）
      timeoutMs: 15000
```

> ⚠️ **YAML 转义警告**（v1.1.0 及更早版本的默认配置曾踩此坑）：正则写在
> **无引号或单引号** YAML 纯量里时用**单反斜杠**（`rm\s+`）；写在**双引号**里时
> YAML 会先做一层转义，必须写 `\\s`。若在单引号纯量里写成双反斜杠，编译出的
> 正则只会匹配字面的反斜杠加 s 文本，整条规则**永久失效**。修好后可用一条含
> 注册表删除字样的无害 echo 命令验证 denyPatterns 是否真的在拦。

### 对话内运维

让 AI 调用 `local_review_setup` 工具：

| action | 作用 |
|---|---|
| `status` | Ollama 是否可达、当前两层审查路由 |
| `list` / `pull` | 列出 / 拉取 Ollama 模型（默认拉 `qwen2.5:1.5b`） |
| `use <model>` | 切换本地审查模型（写回配置，即时生效） |
| `providers` / `models` | 列出 DSH 已配置的供应商 / 某供应商的模型 |
| `use-online <provider> <model>` | 切换线上审查路由 |

### 无需 Ollama：便携 llama-server + 随 DSH 自启停

本地跳只要求一个 OpenAI 兼容的 `/v1/chat/completions` 端点——**不装 Ollama 也行**。用 llama.cpp 的 `llama-server` 单目录部署（约 2.4GB，建议放在 profile 的 `tools\` 下）：

1. 下载 [llama.cpp release](https://github.com/ggml-org/llama.cpp/releases) 的 `llama-bXXXX-bin-win-cuda-12.4-x64.zip` 与配套 `cudart-llama-bin-win-cuda-12.4-x64.zip`，解压到同一 `bin\` 目录（国内可经 gh-proxy 类镜像加速）
2. 下载模型 GGUF（推荐 `qwen2.5-3b-instruct-q4_k_m.gguf`，HuggingFace 或国内 ModelScope 镜像）放入 `models\`
3. 启动：`bin\llama-server.exe -m models\qwen2.5-3b-instruct-q4_k_m.gguf --alias qwen2.5-3b --host 127.0.0.1 --port 8756 -ngl 99 -c 2048 --log-file gate-llm.log`（RTX 3070 上全链路判定约 300–500ms；窗口可隐藏，日志落盘 `gate-llm.log`）
4. 审查门配置 `local.url: http://127.0.0.1:8756`、`local.model: qwen2.5-3b`

> ⚠️ **杀软提示**：用 `-WindowStyle Hidden` 隐藏窗口启动可能被火绒等 HIPS 类杀软**静默删除启动脚本**（实测）。若脚本莫名消失：把 `tools\gate-llm\` 目录加入杀软信任区，或退回 `start /min` 最小化方式（牺牲一点桌面整洁）。

**随 DSH 自启停**（看门狗）：一个计划任务每分钟跑一次单发状态检查（wscript 包 PowerShell，无窗口闪现）——

| 状态 | 动作 |
|---|---|
| DSH 在跑，llama 没跑 | 拉起 llama，记录 PID |
| DSH 在跑，llama 在跑 | 什么都不做 |
| DSH 消失 ≤ 90 秒 | 宽限计时（躲开 DSH 重启/更新间隙） |
| DSH 消失 > 90 秒 | 只停掉自己记录 PID 的 llama，清簿记 |

按 PID 簿记管理：你手动启动的 llama 实例看门狗永远不会碰；DSH 崩溃/被杀同样覆盖。注册（用户级，无需管理员）：`Register-ScheduledTask -TaskName 'gate-llm-watchdog' -Action (New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '"...\run-hidden.vbs"') -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)) -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2))`；撤销用 `Unregister-ScheduledTask -TaskName 'gate-llm-watchdog' -Confirm:$false`。

### 隐私

审查请求只包含**工具名和参数 JSON**，不包含对话内容、文件内容或凭据。mode=host 时走 DSH 自己的模型路由（复用你已登录/已配置的供应商）。

### 版本记录

- **1.4.0** — 本地拒绝先送线上复议：仅线上 `low + allow` 翻案放行，其余转问用户（`online.appeal: false` 可关闭）；新增便携 llama-server 部署与随 DSH 自启停看门狗文档
- **1.3.1** — 默认规则新增上下文读取类工具（`skill` / `read_image` / `enhance_prompt` / `find_inspiration` / `job_kill`）
- **1.3.0** — 默认规则新增会话内委派与元数据读取工具（`subagent` / `send_message` / MCP 资源列表读取），零主机副作用
- **1.2.0** — 修复默认 denyPatterns 的 YAML 转义失效问题；`ask_user_question` / `wait_agent` 加入默认放行规则；补充元数据与文档
- **1.1.0** — 设置卡片、`local_review_setup` 运维工具、host 模式线上审查
- **1.0.0** — 首版：规则 + Ollama + OpenAI/Anthropic 三层瀑布

---

## English

A **three-hop auto-review gate** for DeepSeek Harness (DSH). Every AI tool call passes through before execution:

```
tool call
   │
   ▼
① Rules ───── denyPatterns hit? ──► hard deny (zero latency, zero tokens)
   │         every shell statement matches commandPatterns? ──► allow
   │         a tools-rule matches allow / deny? ──► allow / deny
   ▼
② Local model ─ Ollama (optional). low → allow, deny → ask the human
   │
   ▼
③ Online model ─ any provider route already registered in DSH. same logic
   │
   ▼
④ all unsure / all failed ──► ask the human (fail closed)
```

### Highlights

- **Zero-cost rule hop**: hard-deny dangerous commands, silently allow trusted tools — no tokens, no prompts
- **Local first**: point it at an Ollama model (e.g. `qwen2.5:1.5b`) and most decisions never leave your machine
- **Online fallback**: the reviewer can be any model route configured in DSH (DeepSeek account, OpenAI-compatible relays, Anthropic…)
- **Fail closed**: unreachable model, timeout, malformed output → always escalate to the human, never silently allow
- **Settings card**: switch reviewer models in the DSH settings panel, effective immediately, no restart
- **Built-in ops tool**: `local_review_setup` inspects status, pulls models, and switches routes from the chat

### Install

Pure JavaScript, no build step — install straight from the GitHub source:

```sh
dsh plugin add github:MisZang/dsh-local-review-gate
```

Refresh the page after installing; no DSH restart needed.

> To see it in the plugin market search: the catalog is curated at [awesome-dsh-plugin](https://github.com/awesome-dsh-plugin/awesome-dsh-plugin) — open a PR there to add this plugin (market and site pick it up automatically once merged).

### Review protocol

The reviewer model must answer with exactly one JSON object:

```json
{"risk":"low",  "decision":"allow"}
{"risk":"medium","decision":"allow"}
{"risk":"medium","decision":"deny","reason":"..."}
{"risk":"high", "decision":"deny","reason":"..."}
```

`low + allow` silently allows; `deny` shows an approval card (the human may still allow); `medium + allow` falls through to the next hop.

### Configuration

See the YAML reference in the 中文 section above — field names are identical. **YAML escaping warning**: in unquoted/single-quoted scalars write single backslashes (`rm\s+`); inside double quotes YAML eats one level, so `\\s`. A pattern written with doubled backslashes in a single-quoted scalar compiles to a regex matching a literal backslash-s — the rule never fires (this shipped broken in v1.1.0 defaults). Tool-name rules accept globs — `mcp__github__get_*` matches every read-only GitHub query while every write tool stays gated.

### No-Ollama option: portable llama-server + DSH-lifecycle watchdog

The local hop only needs an OpenAI-compatible `/v1/chat/completions` endpoint — **Ollama itself is optional**. Deploy llama.cpp's `llama-server` as a single folder (~2.4GB, e.g. under your profile's `tools\`):

1. Unpack `llama-bXXXX-bin-win-cuda-12.4-x64.zip` + the matching `cudart-*.zip` from the [llama.cpp releases](https://github.com/ggml-org/llama.cpp/releases) into one `bin\` folder
2. Put a model GGUF into `models\` (recommended: `qwen2.5-3b-instruct-q4_k_m.gguf` from HuggingFace or the ModelScope mirror)
3. Start: `bin\llama-server.exe -m models\qwen2.5-3b-instruct-q4_k_m.gguf --alias qwen2.5-3b --host 127.0.0.1 --port 8756 -ngl 99 -c 2048 --log-file gate-llm.log` (~300–500ms per verdict on an RTX 3070; the window can be hidden, logs land in `gate-llm.log`)
4. Point the gate at it: `local.url: http://127.0.0.1:8756`, `local.model: qwen2.5-3b`

> ⚠️ **Antivirus note**: launching with a hidden window can get your start script **silently deleted** by HIPS-class AV (Huorong in our testing). If the script vanishes: add the `tools\gate-llm\` folder to your AV's trust list, or fall back to `start /min`.

**Start/stop with DSH** (watchdog): a scheduled task runs a stateless check every minute (wscript-wrapped PowerShell, no console flash) — DSH running + llama missing → start it (recording its PID); DSH gone for > 90s → stop only the managed instance (never one you started by hand; covers crashes too). Register with `Register-ScheduledTask` on a 1-minute repetition; undo with `Unregister-ScheduledTask -TaskName 'gate-llm-watchdog'`.

### Privacy

Review requests contain only the **tool name and its argument JSON** — never conversation content, file contents, or credentials.

### Changelog

- **1.4.0** — local denials are now appealed to the online reviewer first: only a clean low-risk allow overturns, otherwise the human decides (`online.appeal: false` to opt out); docs for portable llama-server deployment and the DSH-lifecycle watchdog
- **1.3.1** — default rules now also allow context-read tools (`skill` / `read_image` / `enhance_prompt` / `find_inspiration` / `job_kill`)
- **1.3.0** — default rules now also allow in-session delegation and metadata-read tools (`subagent` / `send_message` / MCP resource listing), zero host side effects
- **1.2.0** — fix default denyPatterns YAML-escaping failure; allow `ask_user_question` / `wait_agent` by default; metadata + docs
- **1.1.0** — settings card, `local_review_setup` ops tool, host-mode online review
- **1.0.0** — initial release: rules + Ollama + OpenAI/Anthropic waterfall

## License

[Apache-2.0](LICENSE)
