# Skill 与大模型插件

同一目录包含 Agent Plugins 插件清单、stdio MCP 定义和审计 Skill。已支持 MCP 的本地客户端可以调用扫描工具。安装 Skill 后，模型按证据、风险和修复顺序审查；具备本地终端能力的模型也可通过原有 CLI 执行该工作流。

| 入口 | 路径 |
| --- | --- |
| 插件清单 | 项目根目录的 plugin.json |
| MCP 连接 | 项目根目录的 mcp.json |
| 扫描 Skill | skills/audit-project-ip |
| MCP 本地进程 | mcp_server.py |

插件以 Python 3.8+ 启动。宿主需要支持本地 stdio。使用插件目录导入时配置授权根目录的环境变量。如果宿主提供独立的 MCP 服务器设置，直接指定 Python、入口脚本和启动参数。

## 配置授权范围

| 参数 | 等效环境变量 | 用途 |
| --- | --- | --- |
| --root | IPGUARD_MCP_ROOT | 允许扫描的目录 |
| --evidence-root | IPGUARD_MCP_EVIDENCE_ROOT | 可选，允许导入的 SBOM、ScanCode 和参考库目录 |
| --report-dir | IPGUARD_MCP_REPORT_DIR | 可选，已创建且位于扫描范围之外的报告输出目录 |

工具参数使用授权根目录下的相对路径，路径分隔符使用正斜杠。用 "." 扫描授权根目录本身。根目录由操作者预设。缺少扫描根目录时，工具会返回配置错误。缺少报告目录时，宿主工具列表里只显示扫描及读取工具。

## 本地客户端

以下 Codex 配置适用于注册裸 MCP 服务。替换脚本、项目、证据与报告目录为实际路径；证据、报告目录为可选项。

~~~toml
[mcp_servers.ip-compliance]
command = "python"
args = [
  "D:/tools/ip-compliance/mcp_server.py",
  "--root", "D:/audit/projects",
  "--evidence-root", "D:/audit/evidence",
  "--report-dir", "D:/audit/reports"
]
tool_timeout_sec = 120
~~~

以下 Claude Code 示例从 ip-compliance 目录注册合成样本，实际使用时更换授权根目录。

~~~powershell
$entry = (Resolve-Path .\mcp_server.py).Path
$scanRoot = (Resolve-Path .\examples).Path
claude mcp add --transport stdio --scope project ip-compliance -- python "$entry" --root "$scanRoot"
~~~

也可将 skills/audit-project-ip 放到客户端支持的项目 Skills 目录，保留其整体结构。Windows 可用 python，Linux 若没有该命令可设为 python3。客户端配置位置与安装入口见宿主说明。[Agent Plugins 打包规范](https://developers.openai.com/plugins/build/plugins) · [Claude Code MCP](https://code.claude.com/docs/en/mcp)

## 一次典型调用

1. 使用审计 Skill 扫描 release-sample，按商业对外交付处理，目标市场为 CN 和 US。
2. scan_project 返回发布门槛、覆盖范围和 run_id。用 list_findings 分页读取，优先查阻断、高风险和待复核项。
3. 用 get_finding 获取选定发现的依据和整改动作。商标和专利按目标市场另做登记及法律状态复核。
4. 在请求交付报告且已配置输出目录时调用 export_report，获得 HTML、JSON 和 CSV。

本地进程保留最近四次扫描，使用 run_id 对应结果。模型能读取证据摘要，无法通过 MCP 写入项目、创建审批或修改发布门槛。MCP 服务进程离线，宿主仍可能把工具返回的路径、证据和摘要发送给所配置的模型。对保密项目使用允许接触这些数据的宿主和模型。

已实现 2026-07-28 版发现流程以及 2025-11-25、2025-06-18 版初始化流程。公开插件目录的提交及云端连接需要相应的宿主支持和部署配置。[MCP stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) · [OpenAI 桌面插件](https://developers.openai.com/plugins/deploy/desktop-only)

## 验证

~~~powershell
python -m unittest discover -s tests -p test_mcp.py -v
~~~

测试通过真实子进程的输入输出读取 MCP 消息，检查清单入口、两代协议、扫描结果与原引擎一致、分页、证据导入、越界拒绝和三种报告导出。
