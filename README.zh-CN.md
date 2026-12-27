<div align="center">

# WinPilot

**用 5 个 MCP 工具丝滑操控任意 Windows 桌面软件与网页 —— 告别满屏截图烧干 Token。**

一个轻量、省 Token、开箱即用的 Windows 桌面 + 浏览器统一 MCP 控制层：支持原生 Windows 应用（Win32 / WinForms / WPF / Electron / Qt）与网页结构化读取。通过过滤后的 UIA 控件树、紧凑 DOM/表格 JSON 以及多区域精准裁剪 + `region_delta`，让 AI Agent 用极少上下文跑完真实复杂流程。

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=flat-square&logo=windows)](https://github.com/lshxzhy/winpilot)
[![Python](https://img.shields.io/badge/python-%3E%3D3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://github.com/lshxzhy/winpilot)
[![MCP](https://img.shields.io/badge/MCP-5%20Tools-10B981?style=flat-square)](docs/mcp-tools.md)
[![Zero VS Build](https://img.shields.io/badge/native%20build-csc.exe%20(Zero%20VS)-F59E0B?style=flat-square)](docs/native-build.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[English](README.md) · **简体中文** · [MCP 工具文档](docs/mcp-tools.md) · [架构说明](docs/architecture.md) · [原生构建](docs/native-build.md) · [安全模型](SECURITY.md)

</div>

---

## 为什么选择 WinPilot？

传统的内置电脑操作工具或纯截图自动化方案，往往每点一下就截一张几 MB 的 1080p/4K 全屏 PNG 塞进模型上下文，填一张表单动辄来回 5–10 轮，额度烧得极快；而纯浏览器 MCP 又往往挂着 30–50 个臃肿工具定义，且根本碰不到 Windows 原生软件。

WinPilot 从底层围绕**结构化优先读取、批量单轮执行、原生快速抓取**设计，让你用更少 Token、更少轮次把 Windows 桌面与网页任务稳稳办成：

- **比纯截图电脑操作工具省得多** —— 不用每步发整屏大图，桌面用 `observe(mode="uia", uia_view="find", uia_filter=...)` 只抓你关心的按钮和输入框，网页用 `extract(compact=True)` 直接拿紧凑表格、可交互元素或正文 JSON（通常仅几 KB）。
- **极简 5 工具面，几乎零 Schema 负担** —— 只有 `session`、`observe`、`extract`、`act`、`stop` 五个正交原语，不占每轮系统提示词体积，模型也不再猜错该调哪个工具。
- **桌面原生应用 + 网页一套打通** —— 同一个 MCP 服务既能通过 UI Automation 与 WGC 操控 Win32、WinForms、WPF、Electron、Qt 桌面软件，也能无缝切到隔离网页做结构化抽取与填表。
- **多步编辑一次下发（`sequence`）** —— 填多个表单项、选下拉框、滚动页面合并进 **1 次 `act` 调用**，告别每输入一格就多烧一轮大模型推理。
- **精准多区域截帧 + 自动 `region_delta`** —— 遇到图表、画布或复杂自定义界面确实需要看画面时，只需裁剪 1–8 个关注区域；配合 `verify_after="frame"` 直接在操作回执里返回 `region_delta.changed_indices`，零额外抓帧就能精准知道哪一块真变了。
- **30 秒装完，零 Visual Studio** —— 直接调用 Windows 自带 `.NET Framework 4.x` `csc.exe`，约 3 秒从纯 C# 源码编出 3 个轻量原生助手，无需装十几个 GB 的开发套件，也不分发来路不明的预编译 `.exe`。

| 维度 | 纯截图类电脑操作工具（通用 / 内置 CUA） | 纯浏览器多工具 MCP（30+ 工具） | WinPilot v0.2 |
| :--- | :--- | :--- | :--- |
| **每轮工具 Schema 开销** | 视觉/坐标动作 | 每轮注入 30–50 个工具定义 | **仅 5 个工具**（`session`/`observe`/`extract`/`act`/`stop`） |
| **主要观测负载** | 每步整屏高分辨率截图 | 冗长全量 DOM / 无障碍树 | **过滤 UIA JSON、紧凑表格/DOM JSON 或 1–8 个精准裁剪区** |
| **覆盖范围** | 仅靠视觉看桌面 | 仅限浏览器 | **Windows 原生应用（UIA + WGC）+ 隔离网页一套搞定** |
| **表单填写 / 局部编辑** | 1 步 = 1 轮模型调用 | 1 步 = 1 轮模型调用 | **`sequence` 批处理 = 多步操作 1 轮搞定** |
| **动作后变化判断** | 重截全屏再让模型重读 | 手动再次查询 | **内置 `verify_after="frame"` + `region_delta.changed_indices`** |
| **界面偏移 / 过期恢复** | 坐标漂移盲点 | 泛化选择器报错 | **封闭枚举精确报错**（一眼定位失配字段，1 轮恢复） |
| **安装与构建门槛** | 云端沙箱或重型运行时 | 仅浏览器驱动 | **Windows 自带 `csc.exe`**（约 3 秒构建，零 Visual Studio） |

---

## 核心好用功能一览

### 1. 过滤式 UIA 读取（免全屏截图，直达目标控件）

只筛选当前需要的控件类型、名称或数量，直接拿句柄操作，不用猜像素坐标：

```json
{
  "sid": "s_win_01",
  "mode": "uia",
  "uia_view": "find",
  "uia_filter": {
    "roles": ["Edit", "Button"],
    "limit": 12
  }
}
```

### 2. 多步局部编辑合并为 1 轮（`sequence`）

把连续填表和滚动合成 **1 次 MCP 调用**，大幅减少模型往返轮次和 Token 消耗：

```json
{
  "sid": "s_web_01",
  "op_id": "op_form_01",
  "rev": 3,
  "expect": "res_72f10a",
  "steps": ["sequence"],
  "sequence": [
    {"op": "fill_ref", "ref": "@e3", "text": "Quarterly Report"},
    {"op": "fill_ref", "ref": "@e4", "text": "Finance"},
    {"op": "scroll", "direction": "down", "pixels": 300}
  ]
}
```

### 3. 紧凑网页结构化抽取（`extract`）

直接抽取干净的表格、可点击元素、正文或增量变化（支持 `dom_interactive`、`table`、`article`、`records`、`ax_diff`、`tabs`、`downloads`、`screenshot`）：

```json
{
  "sid": "s_web_01",
  "mode": "table",
  "compact": true
}
```

### 4. 多区域精准截帧 + `region_delta` 变化定位

遇到图表或自定义渲染界面，只抓最多 8 个关键小区域，不截整块屏幕：

```json
{
  "sid": "s_win_01",
  "mode": "frame",
  "regions": [[0, 0, 600, 400], [600, 0, 400, 400]]
}
```

动作携带 `verify_after="frame"` 时，内部自动比对前后区域哈希（零额外截屏），直接告诉你哪一块变了：

```json
"region_delta": {
  "base_frame_id": 7,
  "changed_indices": [1]
}
```

*（例如右边区域 `1` 的计时器在跳动，不会被误判成左边区域 `0` 的列表已翻页。）*

---

## v0.2 新特性

- **跨进程嵌入子画布统一命中（`surface_ref`）** —— 自动识别跨进程嵌入子窗/画布并签发代次绑定的 `surface_ref` 令牌，支持统一命中校验、焦点检查与精确阶段回执。
- **显式焦点仲裁（`focus_policy`）** —— 窗口动作支持 `auto_when_idle`（默认）、`keep_background`、`require_focused` 三种策略，后台观测不抢焦点，前台干扰可控。
- **单一权威 Set 1 键表与命名 `key_hold`** —— Schema 与原生输入层共享同一份 IBM Set 1 键表；`key_hold` 既支持规范键名（按目标窗口键盘布局实时解析），也支持原始 `scancode` + `extended`（二选一互斥）。
- **普通窗口与 `#32770` 文件框 `sequence` 分离** —— 已确认的普通窗口可在单轮 `sequence` 中使用扩展编辑快捷键（`Ctrl+Z/Y/C/V/X`、`Backspace`、`Delete`、`Tab`、`Shift+Tab`、`Escape`、方向/翻页键），同时保持系统文件框严格受控。
- **高精度 `frame_physical` 坐标映射与严格三态新鲜度** —— 帧观测输出 `coord_meta`（支持预览像素中心点反算物理坐标），并严格校验三态 `content_changed`（`true` / `false` / `"unknown"`）。
- **运行时版本溯源（`meta`）** —— 所有响应统一附带 `meta.service_build`、`meta.contract_version` 与 `meta.native_build_id`，同时完整 `tools/list` stdio 载荷严格控制在 `13.5 KB` 以内。

---

## 30 秒快速上手

**环境要求：** Windows 10/11 x64，Python 3.12+。无需安装 Visual Studio。

```powershell
git clone https://github.com/lshxzhy/winpilot.git
cd winpilot
python scripts/quickstart.py
# 随时重新执行只读自检：
.\.venv\Scripts\winpilot-doctor.exe
```

`quickstart.py` 会自动完成：
1. 创建本地 `.venv` 并安装 `winpilot`（含浏览器依赖）。
2. 调用 Windows 自带 `.NET Framework 4.x` `csc.exe` 编译 `WinPilotObserve.exe`、`WinPilotInput.exe`、`WinPilotWatchdog.exe` 并生成 `MANIFEST.json`。
3. 运行 `winpilot-doctor` 核验运行环境、原生助手与数据目录就绪。

---

## 接入你的 MCP 客户端

WinPilot 通过 `winpilot --mcp`（或 `python -m winpilot --mcp`）提供标准 `stdio` MCP 服务。

<details open>
<summary><strong>Codex / 通用 Stdio MCP 客户端</strong></summary>

```json
{
  "mcpServers": {
    "winpilot": {
      "command": "winpilot",
      "args": ["--mcp"]
    }
  }
}
```

</details>

<details>
<summary><strong>Claude Desktop</strong>（<code>%APPDATA%\Claude\claude_desktop_config.json</code>）</summary>

```json
{
  "mcpServers": {
    "winpilot": {
      "command": "winpilot",
      "args": ["--mcp"]
    }
  }
}
```

> 运行数据默认存放在 `%LOCALAPPDATA%\winpilot-mcp\v1`。如需在 JSON 配置中自定义目录，请设置 `"env": { "WINPILOT_DATA_DIR": "<绝对路径>" }`（JSON 客户端不会自动展开 `%VAR%` 环境变量）。

</details>

<details>
<summary><strong>Cursor</strong>（<code>.cursor/mcp.json</code>）</summary>

```json
{
  "mcpServers": {
    "winpilot": {
      "command": "python",
      "args": ["-m", "winpilot", "--mcp"]
    }
  }
}
```

</details>

---

## 5 个 MCP 工具速查

| 工具 | 职责 | 亮点 |
| :--- | :--- | :--- |
| **`session`** | `probe`、`list_windows`、`open`（`window` / `web`）、`status`、`reconcile`、`close` | 查找窗口 HWND、绑定桌面应用、打开隔离工作页、按 `op_id` 核对状态 |
| **`observe`** | 读取过滤后的 `uia` 控件树或 WGC 多区域 `frame` | `uia_view="find"` + `uia_filter` 省上下文；支持 1–8 个裁剪 `regions` |
| **`extract`** | 结构化抽取网页（`dom_interactive`、`table`、`article`、`records`、`ax_diff`、`screenshot`） | `compact: true` 与过滤读取，直出干净 JSON |
| **`act`** | 执行 UIA 调用/设值、DPI 感知键鼠、网页点击或批量 `sequence` | `verify_after="frame"` 返回 `region_delta`；网页提交支持 `allow_commit: true` |
| **`stop`** | 立即取消在途自动化 | 配合原生 0ms 物理双击 `Esc` 急停 |

**受保护网页提交示例与真实 `reply()` 返回结构：**

```json
{
  "sid": "s_web_01",
  "op_id": "op_8b3f2c1a9d4e",
  "rev": 4,
  "expect": "res_91a7c0",
  "steps": ["click_ref"],
  "ref": "@e12",
  "allow_commit": true
}
```

```json
{
  "v": 1,
  "rid": "r_3d8a19c0",
  "sid": "s_web_01",
  "op_id": "op_8b3f2c1a9d4e",
  "status": "done",
  "code": "OK",
  "effect": "dispatched",
  "data": {
    "transport_state": "sent",
    "business_result": "unknown"
  }
}
```

*（桌面 UIA 按钮使用 `"steps": ["uia_invoke"]` 并传入 `observe(mode="uia")` 返回的 64 位十六进制 `uia_ref`，不传 `allow_commit`。）*

完整参数见 [docs/mcp-tools.md](docs/mcp-tools.md)。

---

## 系统架构

<p align="center">
  <img src="docs/assets/architecture.svg" alt="WinPilot v0.1 架构图" width="100%" />
</p>

```mermaid
flowchart LR
    Client["MCP 客户端\n(Codex / Claude / Cursor / CLI)"] -->|stdio JSON-RPC\n5 个工具| Server["WinPilot MCP 服务\n与核心守护进程"]
    Server --> Ledger["状态令牌与 op_id 账本"]
    Server -->|Framed IPC| Observe["WinPilotObserve.exe\n过滤 UIA + 区域 WGC"]
    Server -->|Framed IPC| Input["WinPilotInput.exe\nHWND 绑定 UIA / 输入"]
    Server -->|共享内存| Watchdog["WinPilotWatchdog.exe\n0ms 双击 Esc 与真人让行"]
    Server -->|隔离上下文| Browser["临时工作浏览器\n紧凑 DOM / 表格抽取"]
```

---

## 2 秒本地体验（零 API Key）

无需任何大模型 API Key，也不连外网，一行命令即可在本地编译并体验完整的 WinForms 桌面 + 本地回环网页流程：

<p align="center">
  <img src="docs/assets/demo-scenarios.svg" alt="CardDesk Demo 验证场景" width="100%" />
</p>

```powershell
# 无头自检：自动用 csc.exe 编译 CardDeskDemo.cs 并跑通 3 组场景
python examples/card_desk_demo/run_demo.py --self-test

# 启动真实合成 WinForms 窗口 + 本地回环后端，配合 MCP 交互体验
python examples/card_desk_demo/run_demo.py --scenario fake-success
```

详细步骤见 [examples/card_desk_demo/README.md](examples/card_desk_demo/README.md)。

---

## 内置零打扰保护（顺手兜底，不添负担）

在不打断正常自动化流畅度的前提下，WinPilot 默认为你兜住真实桌面场景最怕踩的坑：

- **0ms 硬件急停**：随时物理双击键盘 `Esc`，通过共享内存立即终止在途自动化（`WinPilotWatchdog.exe`）。
- **真人键鼠自动让行**：你一动鼠标或敲键盘，工具立刻让权，绝不跟你抢光标和焦点。
- **严格 HWND 绑定与 `rev`/`expect` 校验**：弹窗突然抢焦点时绝不误敲进别的窗口；画面变化时精确指出失配字段，一轮即可刷新重试。
- **防重复提交**：写入操作绑定唯一 `op_id` 本地 SQLite 账本，超时断连可先 `reconcile` 再决定是否重试。
- **干净隔离与脱敏**：网页默认跑在独立临时配置（不碰个人标签和 Cookie）、原生层自动脱敏密码框、原生助手执行前做 `MANIFEST.json` SHA-256 校验。

完整安全设计见 [SECURITY.md](SECURITY.md)。

---

## 范围说明与路线图

### v0.1 已包含
- **Windows x64 原生桌面控制**：过滤式 UIA 读取与操作、多区域 WGC 截帧、`region_delta`、HWND 绑定与 DPI 感知输入、0ms Watchdog。
- **隔离临时工作浏览器**：紧凑 `dom_interactive`、`table`、`article`、`records`、`ax_diff` 抽取与 `sequence` 批量局部编辑。
- **零 Visual Studio 纯源码构建**（Windows 自带 `.NET 4.x` `csc.exe`）、801 项自动化测试与零 API Key 本地 Demo。

### 当前边界
- **仅支持 Windows x64（Python 3.12+）**：暂不支持 macOS 与 Linux。
- **v0.1 仅使用隔离浏览器**：不附着、不修改个人日常浏览器配置。
- **如实回报结果**：通用界面点击返回 `business_result="unknown"`，需通过 `observe`/`extract` 回读确认最终业务落盘。
- **命名说明**：本项目为独立开源的 Windows MCP 服务端，与其他可能重名的项目无关联。

### v0.2 路线图
- 更细粒度的 UIA / AX 增量 Diff 与紧凑结构化变化摘要。
- 可选非抢焦状态指示与只读急停历史诊断。
- 面向多栏复杂桌面工作流的更多零 API Key 基准样例。

---

## 文档与协议

- [MCP 工具参考](docs/mcp-tools.md)
- [架构说明](docs/architecture.md)
- [原生构建与 SHA-256 校验](docs/native-build.md)
- [安全模型](SECURITY.md)
- [贡献指南](CONTRIBUTING.md)

本项目基于 [MIT License](LICENSE) 开源。
