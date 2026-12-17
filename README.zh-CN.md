# IPGuard 项目知识产权预检

[English](README.md)

> 统一名称：中文显示名 **IPGuard 项目知识产权预检**，英文显示名 **IPGuard Project IP Review**，品牌简称 **IPGuard**。仓库与技术标识保留 `ip-compliance`、`audit-project-ip`、`aikjx-ip-compliance` 以保持命令与链接兼容。

离线扫描源代码或交付目录，生成带文件位置、证据、整改动作和处理角色的报告。适用于售前项目审查、商业交付验收、依赖升级和素材采购。大模型可选，用于整理复核步骤，发布结果由规则和受控审批计算。

## 一键启动

需要 Python 3.8 或以上，日常使用建议 Python 3.11 或以上。Windows 双击 **start.bat**，Linux 执行 **sh start.sh**。打开后填写项目的本机绝对路径，选择交付场景、目标市场、商业用途和是否修改素材，再点击 **开始扫描**。

需要分析 OpenType 字体元数据、图片相似度或在旧版 Python 上解析 TOML 时，从本目录安装相应扩展。

~~~powershell
python -m pip install -r requirements-optional.txt
~~~

本地工作台默认使用 127.0.0.1 和随机端口。需要限制可读取范围时指定 **serve --root <父目录> --open**。退出终端内的进程即可停止服务。

## 命令行

从本目录运行。Windows 使用 **python**，Linux 若未提供该命令则使用 **python3**。

~~~powershell
python -m ipguard scan .\examples\release-sample
python -m ipguard scan "D:\work\delivery" --scenario distribution --markets CN,US,EU --out "D:\audit\ipguard"
python -m ipguard scan "D:\work\delivery" --sbom "D:\audit\release.cdx.json" --sbom "D:\audit\scancode.json"
python -m ipguard scan "D:\work\delivery" --reference "D:\audit\reference-db.json" --approvals "D:\audit\approved.json"
~~~

默认在命令执行目录下的 **reports/ip-compliance** 新建每次运行的报告目录。每次生成 **report.html**、**report.json** 和 **findings.csv**。演示包含故意触发的商业限制、强互惠许可、LOGO 和专利候选。

| 退出码 | 含义 |
| --- | --- |
| 0 | 本次扫描达到配置的门槛 |
| 1 | 报告成功生成，仍有发现达到阻断门槛 |
| 2 | 输入、运行或输出失败 |
| 130 | 人工中断 |

默认按商业对外交付、可能修改资源、市场 CN/EU/US 扫描，所有待复核、高风险、禁用项均触发发布门槛。在线服务使用 **--scenario saas**，内部使用选 **internal**。可显式选择 **--noncommercial**、**--unmodified** 或调整 **--gate**。完整参数见 **python -m ipguard scan --help**。

## 大模型复核

工具还提供可单独使用的 **audit-project-ip** Skill 和本地 MCP 插件。Skill 指导模型组织扫描与整改，MCP 调用本项目的离线规则。见[大模型接入手册](docs/MODEL-INTEGRATION.md)。发布平台清单与一键发布流程见[发布指南](docs/PUBLISH.md)。

运行 `python scripts/package_public.py` 生成 ChatGPT 免费报告复核插件投稿包和独立报告站。见 [ChatGPT 投稿与独立站部署](docs/CHATGPT-AND-SHOP.md)。

需要在 CI 核对交付 SBOM 时，运行 **python -m ipguard scan project --standards-profile enterprise --sbom product.cdx.json**。分发包、支持版本及开源工具对照见[企业应用与分发指南](docs/ADOPTION.md)。CodeBuddy 插件安装见[中英文说明](docs/PLUGIN.md)。

支持提供 Chat Completions 接口的模型服务，包括 OpenAI、企业兼容网关和 Ollama。使用实际模型名，按需设置密钥。

~~~powershell
$env:IPGUARD_MODEL_URL = 'http://127.0.0.1:11434/v1/chat/completions'
$env:IPGUARD_MODEL = '你的已安装模型名'
python -m ipguard scan "D:\work\delivery" --model
~~~

远程服务使用 HTTPS，密钥读取自 **IPGUARD_MODEL_API_KEY**。默认仅传最多 12 项的规则类别、严重度和通用建议。输入仅包含筛查场景及规则数据。经内部授权可加 **--model-detail**，它会附上选中发现的相对路径和证据摘要。模型结果只出现在报告的复核建议中。

## 验证与设计

~~~powershell
python -m unittest discover -s tests -v
~~~

查看[企业级设计与操作手册](docs/ENTERPRISE.md)了解检测范围、法务证据、整改流程、审批机制和样本验收。商标和专利的风险结论需结合实际产品、目标市场及权威登记信息进行人工复核。

查看[中英文覆盖矩阵](docs/COVERAGE.md)了解离线识别库、证据与人工复核要求。[贡献指南](CONTRIBUTING.md)列出了可扩展的测试和适配器。

字体族名、嵌入授权及商务条款的自动发现和整改方式见[字体与商务合规手册](docs/FONT-BUSINESS.md)。

## 许可证

本项目代码按 [MIT 许可证](LICENSE) 发布。内置 SPDX 名录保留[第三方来源及条款](ipguard/spdx_catalog.py)。演示使用合成数据，示例许可标记用于触发测试场景。
