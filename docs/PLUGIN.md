# IPGuard installation · 安装说明

## 简体中文

| 入口 | 选择的文件 |
| --- | --- |
| 独立本地工作台和 CLI | `ip-compliance-local-1.3.0.zip` |
| CodeBuddy 或 WorkBuddy 的插件导入 | `ip-compliance-codebuddy-plugin-1.3.0.zip` |
| WorkBuddy 的独立技能上传 | `ip-compliance-workbuddy-1.3.0.zip` |
<<<<<<< HEAD
| WorkBuddy 开放平台投稿 | `ip-compliance-workbuddy-market-1.3.0.zip` |
| WorkBuddy 开放平台「配置专家」 | `ip-compliance-workbuddy-expert-1.3.0.zip` |
=======
>>>>>>> ebf567e3c272b5dee9bae3515cd22c00df62038c
| Codex 本地插件 | `ip-compliance-codex-1.3.0.zip` |

如果插件入口要求目录，请解压插件包并选择直接包含 `.codebuddy-plugin` 的目录。该目录内的清单是 `.codebuddy-plugin/plugin.json`。技能包适用于独立技能上传入口。 [CodeBuddy 插件规范](https://www.codebuddy.cn/docs/cli/plugins) · [WorkBuddy 技能说明](https://www.codebuddy.cn/docs/workbuddy/From-Beginner-to-Expert-Guide/Function-Description/Skills-Market)

<<<<<<< HEAD
WorkBuddy 客户端从「专家·技能·连接器 → 技能 → 添加技能 → 上传技能」导入本地技能包。公开市场创建技能时上传技能投稿 ZIP。「配置专家」页面上传专家 ZIP，平台从压缩包根目录读取 `.codebuddy-plugin/plugin.json` 并解析专家资料。 [WorkBuddy 开放平台](https://open.workbuddy.cn/) · [技能规范](https://open.workbuddy.cn/docs/skill) · [专家规范](https://open.workbuddy.cn/docs/expert)

=======
>>>>>>> ebf567e3c272b5dee9bae3515cd22c00df62038c
运行需要 Python 3.8 或以上，并能通过 `python` 命令访问。从解压根目录运行以下命令，指定一个已授权、实际存在的扫描目录，再启动 CodeBuddy CLI。

~~~powershell
$env:IPGUARD_MCP_ROOT = 'D:/audit/projects'
codebuddy --plugin-dir .
~~~

扫描时给 MCP 工具 `scan_project` 传相对于授权根目录的路径，`.` 表示该根目录。需要导入外部 SBOM 时配置 `IPGUARD_MCP_EVIDENCE_ROOT`，需要从 MCP 导出时配置扫描范围以外、已创建的 `IPGUARD_MCP_REPORT_DIR`。

也可直接离线运行。扫描输出中的 HTML 供人工阅读，JSON 和 CSV 供归档、自动化和对账。默认退出码 `1` 表示仍有触发门槛的发现，报告仍会生成。

~~~powershell
python -m ipguard scan 'D:/audit/projects/my-app'
~~~

## English

| Import surface | Bundle |
| --- | --- |
| Standalone local workbench and CLI | `ip-compliance-local-1.3.0.zip` |
| CodeBuddy or WorkBuddy plugin importer | `ip-compliance-codebuddy-plugin-1.3.0.zip` |
| WorkBuddy standalone skill uploader | `ip-compliance-workbuddy-1.3.0.zip` |
<<<<<<< HEAD
| WorkBuddy Open Platform submission | `ip-compliance-workbuddy-market-1.3.0.zip` |
| WorkBuddy Open Platform Configure Expert | `ip-compliance-workbuddy-expert-1.3.0.zip` |
=======
>>>>>>> ebf567e3c272b5dee9bae3515cd22c00df62038c
| Codex local plugin | `ip-compliance-codex-1.3.0.zip` |

If the importer asks for a directory, extract the plugin ZIP and select the folder directly containing `.codebuddy-plugin/plugin.json`. The manifest, `mcp.json`, and `skills/` are packaged for the plugin importer. [CodeBuddy plugin reference](https://www.codebuddy.cn/docs/cli/plugins-reference)

<<<<<<< HEAD
Use Skills → Add Skill → Upload Skill in the desktop client to import the local skill. For a public skill, upload the marketplace ZIP when creating a skill. Use the expert ZIP at Configure Expert so the platform can resolve `.codebuddy-plugin/plugin.json` at the archive root. [WorkBuddy Open Platform](https://open.workbuddy.cn/) · [Skill package reference](https://open.workbuddy.cn/docs/skill) · [Expert package reference](https://open.workbuddy.cn/en/docs/expert)

=======
>>>>>>> ebf567e3c272b5dee9bae3515cd22c00df62038c
Install Python 3.8 or newer. If your system exposes only `python3`, use it in shell examples and set `command` to `python3` in the extracted `mcp.json` before loading the plugin. Start the CodeBuddy CLI from the extracted folder with an existing, authorized scan root.

~~~sh
IPGUARD_MCP_ROOT=/path/to/authorized/projects codebuddy --plugin-dir .
python3 -m ipguard scan /path/to/authorized/projects/my-app
~~~

Call `scan_project` with a relative path beneath the scan root. Set `IPGUARD_MCP_EVIDENCE_ROOT` for optional SBOM inputs and `IPGUARD_MCP_REPORT_DIR` to an existing directory outside the scan root to enable MCP report export. The CLI writes a report when a release gate blocks, and returns exit code `1`.

Install the bundled `requirements-optional.txt` for font metadata, image matching, or TOML parsing before Python 3.11. The core scans locally without an account. Review [the coverage matrix](https://github.com/aikjx/ip-compliance/blob/main/docs/COVERAGE.md) before using findings in a release decision.

The CodeBuddy and standalone archives include `docs/FONT-BUSINESS.md` for font evidence, commercial terms and copyright review. CodeBuddy 插件包和独立版均随附字体与商务合规手册。
