<div align="center">

# WinPilot

**真的保存成功了吗？验证结果本身，而不是轻信弹窗。**

面向 Windows AI Agent 的安全、可验证 MCP 电脑操作层 —— 融合 WGC + UI Automation 观测、0ms 本地硬件急停、真人键鼠自动让行、密码框脱敏、`op_id` 幂等账本与隔离临时浏览器回读。

[![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?style=flat-square&logo=windows)](https://github.com/lshxzhy/winpilot)
[![Python](https://img.shields.io/badge/python-%3E%3D3.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://github.com/lshxzhy/winpilot)
[![MCP](https://img.shields.io/badge/MCP-5%20Tools-10B981?style=flat-square)](docs/mcp-tools.md)
[![Zero VS Build](https://img.shields.io/badge/native%20build-csc.exe%20(Zero%20VS)-F59E0B?style=flat-square)](docs/native-build.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

[English](README.md) · **简体中文** · [架构说明](docs/architecture.md) · [MCP 工具参考](docs/mcp-tools.md) · [原生构建与校验](docs/native-build.md) · [安全模型](SECURITY.md)

</div>

---

## 为什么做 WinPilot？

传统的电脑操作 Agent 多半是**“全屏截图 + 猜坐标盲点”**：截张图、点下去、看到绿色 `"Saved!"` 提示就以为大功告成。但在真实办公场景里，只要遇到假成功提示、提交后断网、或者弹窗抢焦点，盲点方案就会悄悄丢数据、重复提交表单，甚至把内容打进错误的窗口。

WinPilot 把 Windows 操作设计成**可验证的状态机**，而不是盲目的宏录制器：

| 能力维度 | 传统“截图 + 盲点”方案 | WinPilot v0.1 |
| :--- | :--- | :--- |
| **本地急停** | 软件轮询或终端 `Ctrl+C`（容易被排队输入拖慢） | **0ms 原生硬件急停**（`WinPilotWatchdog.exe` 监听物理双击 `Esc`，通过共享内存版本位瞬间撤销在途授权） |
| **真人接管** | 和用户抢鼠标、抢焦点 | **真人键鼠自动让行** —— 检测到物理鼠标或键盘输入立即暂停自动化 |
| **密码防泄露** | 原图截图或 UI 树导出容易暴露敏感口令 | **原生层密码框脱敏**，观测阶段屏蔽敏感字段 |
| **防重复提交** | 超时后盲目重试导致重复落盘 | **`op_id` 幂等账本** + 重试前 `reconcile` 核对 + 显式 `allow_commit` 写入闸门 |
| **窗口防误点** | 弹窗抢焦点后直接误点或误输 | **严格 HWND 句柄绑定** + `rev` 与 `expect` 前置状态令牌校验 |
| **供应链与构建** | 分发黑盒预编译 EXE，或要求安装数 GB Visual Studio | **仓库零预编译 EXE** —— 用 Windows 自带 `.NET 4.x csc.exe` 一键源码编译 3 个原生助手，每次调用前严格校验 **`MANIFEST.json` SHA-256** |
| **浏览器隔离** | 附着或污染日常个人浏览器配置 | **默认隔离临时浏览器**（`work` + `ephemeral`），绝不碰个人浏览器配置与 Cookie |

---

## 系统架构

<p align="center">
  <img src="docs/assets/architecture.svg" alt="WinPilot v0.1 架构图" width="100%" />
</p>

```mermaid
flowchart LR
    Client["MCP 宿主客户端\n(Claude Desktop / Cursor / CLI)"] -->|stdio JSON-RPC\n5 个工具| Server["WinPilot MCP 服务\n与核心守护进程"]
    Server --> Ledger["op_id SQLite 账本\n与状态校验"]
    Server -->|SHA-256 校验\n分帧 IPC| Observe["WinPilotObserve.exe\nWGC + UIA + 密码框脱敏"]
    Server -->|SHA-256 校验\n分帧 IPC| Input["WinPilotInput.exe\nHWND 绑定输入与 UIA"]
    Server -->|共享内存租约| Watchdog["WinPilotWatchdog.exe\n0ms 双击 Esc 急停与真人让行"]
    Server -->|干净临时配置| Browser["隔离临时工作浏览器\nDOM / 表格回读核验"]
```

---

## 30 秒快速上手

**环境要求：** Windows 10/11 x64，Python 3.12+。无需安装 Visual Studio 或 C++ 构建工具 —— WinPilot 直接调用 Windows 自带的 `.NET Framework 4.x` `csc.exe` 从纯 C# 源码编译 3 个原生助手。

```powershell
git clone https://github.com/lshxzhy/winpilot.git
cd winpilot
python scripts/quickstart.py
# 随时重新执行只读自检：
.\.venv\Scripts\winpilot-doctor.exe
```

`quickstart.py` 会依次完成：
1. 在当前 Python 3.12+ 环境中安装 `winpilot`。
2. 调用 `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe` 编译 `WinPilotObserve.exe`、`WinPilotInput.exe`、`WinPilotWatchdog.exe`，并生成 `MANIFEST.json` 的 SHA-256 清单。
3. 运行只读自检工具 `winpilot-doctor`，校验二进制哈希、运行环境与隔离数据目录（`WINPILOT_DATA_DIR`，默认 `%LOCALAPPDATA%\winpilot-mcp\v1`）。

---

## 接入你的 MCP 客户端

WinPilot 通过 `winpilot --mcp`（或 `python -m winpilot --mcp`）提供标准 `stdio` MCP 服务。

<details open>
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

<details>
<summary><strong>通用 Stdio MCP 客户端 / CLI Agent</strong></summary>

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

---

## 5 个 MCP 工具速查

WinPilot 刻意将 MCP 工具面收敛为 5 个正交原语，让模型把上下文用在“核对结果”而不是“猜该调哪个工具”：

| 工具 | 职责 | 核心安全护栏 |
| :--- | :--- | :--- |
| **`session`** | `probe`、`open`（`window` / `web`）、`status`、`reconcile`、`close` | 默认 `work` + `ephemeral` 隔离浏览器；重试前用 `reconcile` 按原 `op_id` 核对状态 |
| **`observe`** | 通过 `uia` 控件树或 `frame`（WGC 区域）观测窗口真实状态 | 密码框自动脱敏；返回 `rev` 与 `result_ref` 前置令牌 |
| **`extract`** | 结构化抽取（`dom_interactive`、`table`、`article`、`records`、`ax_diff`、`screenshot`） | 支持 `compact` 与过滤读取，便于验证后端或页面实际落盘状态 |
| **`act`** | 执行单步受保护操作或同窗/同页局部编辑 `sequence` | 强制携带 `op_id`、最新 `rev` 与 `expect` 令牌；服务端提交须显式传 `allow_commit: true` |
| **`stop`** | 立即取消在途自动化动作 | 与原生 0ms 物理双击 `Esc` 急停互为补充 |

**受保护网页提交调用示例（`act` + `allow_commit: true`）：**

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

*（桌面 UIA 按钮使用 `"steps": ["uia_invoke"]` 并传入 `observe(mode="uia")` 返回的 64 位十六进制 `uia_ref`，不传 `allow_commit`。）*

**诚实返回示例（真实 `reply()` 结构）：**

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

完整参数与返回结构见 [docs/mcp-tools.md](docs/mcp-tools.md)。

---

## 零 API Key 合成验证 Demo

无需任何大模型 API Key，也不连外网，2 秒即可在本地复现三大真实故障与安全场景：

<p align="center">
  <img src="docs/assets/demo-scenarios.svg" alt="CardDesk Demo 三大验证场景" width="100%" />
</p>

```powershell
# 无头自检：自动用 csc.exe 编译 CardDeskDemo.cs 并校验 3 大场景
python examples/card_desk_demo/run_demo.py --self-test

# 启动真实合成 WinForms 窗口 + 本地回环后端，配合 WinPilot MCP 交互式演示
python examples/card_desk_demo/run_demo.py --scenario fake-success
```

详细说明见 [examples/card_desk_demo/README.md](examples/card_desk_demo/README.md)。

---

## 诚实边界与路线图

### v0.1 已包含
- **Windows x64 桌面自动操作**：WGC 区域捕获、UI Automation 观测与调用、HWND 绑定输入、0ms 原生硬件 Watchdog。
- **多区域操作后变化索引（`region_delta`）与封闭枚举失配诊断**：精确定位首个未匹配的视图字段（零回显敏感值），明确区分哪几块区域像素发生了变化。
- **隔离临时工作浏览器**：`surface="work"` + `isolation="ephemeral"`，用于干净环境网页读取与回环结果核验。
- **`op_id` 幂等账本**、`allow_commit` 写入确认闸门、密码框脱敏与 `MANIFEST.json` SHA-256 校验。

### v0.1 明确不支持与边界说明
- **不做通用网页业务自动对账**：在任意第三方网页上点击按钮，客户端无法凭单次点击证明服务端真实落盘 —— WinPilot 会如实返回 `business_result="unknown"`，要求通过回读确认。
- **不接管日常个人浏览器**：v0.1 不附着、不修改用户日常使用的浏览器配置文件。
- **仅支持 Windows x64**：暂不支持 macOS 与 Linux。
- **命名说明**：本项目是独立的开源 Windows MCP 桌面控制工具，与其他可能重名的项目无关联。

### v0.2 路线图
- 更细粒度的 UIA / AX 增量 Diff 与紧凑结构化变化摘要。
- 可选非抢焦状态指示与只读急停历史诊断。
- 面向多栏复杂桌面应用的更多零 API Key 验证样例。

---

## 文档与协议

- [架构说明](docs/architecture.md)
- [MCP 工具参考](docs/mcp-tools.md)
- [原生构建与 SHA-256 校验](docs/native-build.md)
- [安全模型与漏洞报告](SECURITY.md)
- [贡献指南](CONTRIBUTING.md)

本项目基于 [MIT License](LICENSE) 开源。
