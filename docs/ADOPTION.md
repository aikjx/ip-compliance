# 企业应用与分发指南

## 已有开源项目

| 项目 | 许可证 | 强项 | 在本项目中的位置 |
| --- | --- | --- | --- |
| ScanCode Toolkit | 工具主项目 Apache-2.0，参考数据 CC-BY-4.0，部分第三方文件另有条款 | 许可证文本、版权、第三方包和来源线索 | 按已核对的版本运行，导入 JSON 作为补充证据。[仓库及许可说明](https://github.com/aboutcode-org/scancode-toolkit) |
| Syft | Apache-2.0 | 容器、归档、文件系统及多语言包清单，输出 CycloneDX 或 SPDX | 优先扫描实际交付物并显式导入 SBOM。[仓库](https://github.com/anchore/syft) · [许可证](https://github.com/anchore/syft/blob/main/LICENSE) |
| OSS Review Toolkit | Apache-2.0 | 依赖树、扫描协调、策略即代码和归属文件 | 有开源治理团队时利用其企业流水线和人工决策记录。[项目](https://oss-review-toolkit.org/) · [许可证](https://github.com/oss-review-toolkit/ort/blob/main/LICENSE) |
| FOSSology | GPL-2.0、LGPL-2.1，具体看文件 | 归档许可分析及审核工作流 | 作为已有合规系统的独立服务使用，打包前逐项核对条款。[许可说明](https://www.fossology.org/about/license/) |
| cargo-deny | MIT OR Apache-2.0 | Rust 依赖的许可证、来源、重复版本和公告策略 | 在 Rust CI 中运行，对 Cargo 依赖做二次判断。[检查项与许可证](https://github.com/EmbarkStudios/cargo-deny) |

IPGuard 负责归并本地清单、来源线索、受控 SBOM 与人工审批，再输出能复核的发布证据。现有项目覆盖通用依赖或许可证扫描，IPGuard 还将商用场景、字体与品牌线索归进同一次项目检查。专利和商标候选进入人工检索流程。

## 标准证据与企业门槛

| 对象 | 自动检查范围 | 交付证据 |
| --- | --- | --- |
| CycloneDX JSON 1.4–1.7 | BOM 标识、版本、组件关键字段、版本与许可声明 | 路径、SHA-256、关键字段缺口及组件计数。[CycloneDX 规范](https://cyclonedx.org/specification/overview/) |
| SPDX 2.x JSON | 支持 2.2、2.3 系列的文档头、包标识、包版本与许可声明关键检查 | 同上。SPDX 3.x JSON-LD 读取官方上下文标识，显示当前证据抽取不支持。[SPDX 2.3 文档](https://spdx.github.io/spdx-spec/v2.3.1/document-creation-information/) · [SPDX 3 JSON-LD](https://spdx.github.io/spdx-spec/v3.0/serializations/) |
| OpenChain、ECMA-424、REUSE | 从文本找到可定位的标准声明 | 文件、首次引用行号、指纹、官方参考。OpenChain 3.3.1 的清单与 3.3.2 的开源许可复核可利用这些证据，过程执行和组织符合性由企业评估。[OpenChain 2.1](https://github.com/OpenChain-Project/License-Compliance-Specification/blob/master/Official/en/2.1/openchainspec-2.1.md) · [ECMA-424](https://ecma-international.org/publications-and-standards/standards/ecma-424/) · [REUSE](https://reuse.software/spec-3.3/) |

常规档维持历史导入路径。企业档至少要求显式导入一份支持版本的非空 SBOM，所列组件具备明确版本和可解析的许可声明，文档及组件通过当前关键字段检查。目录中自动发现的候选只作为定位线索。企业档的缺失证据属于不可豁免的阻断项，未满足企业档要求的 SBOM 不用于补齐许可证。完整 JSON Schema、SPDX 3 语义验证、签名和构建真实性需要额外证据。

~~~powershell
syft dir:.\artifact -o cyclonedx-json=artifact.cdx.json
python -m ipguard scan .\artifact --standards-profile enterprise --sbom .\artifact.cdx.json
~~~

在本地工作台选 **企业发布**。MCP 使用 **standards_profile=enterprise**。机器可在 JSON 输出读取 **standards**。HTML 和工作台显示清单、结构缺口和声明。升级规则版本后应重扫，并复核按旧版本生成的审批 ID。[企业覆盖矩阵](COVERAGE.md)

## 性能与库选型

优先组合成熟引擎。由 Syft 负责产物包识别，由 ScanCode 负责深度许可证文本识别，由 IPGuard 执行版本级对账和发布策略。保持引擎之间的本地 JSON 边界，锁定生产版本，保存工具版本和清单指纹。全量重写会失去成熟工具的历史样本覆盖，还会增加跨生态识别语义回归成本。

Rust 的首选验证库是 **spdx**，提供许可证表达式、官方 ID 清单及可选的文本探测。Rust 仓库可以直接用现成的 **cargo-deny** 复核实际依赖图。等现网测量明确了热点，再把可独立回归的文本检索放进 Rust，优先考虑 **regex/Aho-Corasick** 和有界批处理。用同一语料验证命中与证据位置完全一致，再比较吞吐、峰值内存及启动开销。[Rust spdx](https://docs.rs/spdx/latest/spdx/) · [cargo-deny](https://github.com/EmbarkStudios/cargo-deny)

已有团队许可策略的 Rust 项目可在锁文件已生成且缓存齐全的 CI 环境运行 `cargo deny --frozen --config deny.toml check licenses`。该命令根据 `deny.toml` 的允许范围检查项目实际解析的 Cargo 依赖图。

## Codex 和 WorkBuddy 分发

~~~powershell
python scripts/package_channels.py
~~~

| 输出 | 使用方式 |
| --- | --- |
| ip-compliance-local-1.4.6.zip | 解压后运行本地工作台或 CLI，包含双语说明与演示样本 |
| ip-compliance-codex-1.4.6.zip | Codex／ChatGPT 本地 MCP 插件包，包括清单、MCP 服务、Skill 和引擎 |
| ip-compliance-codebuddy-plugin-1.4.6.zip | CodeBuddy／WorkBuddy 插件导入包，根目录含 `.codebuddy-plugin/plugin.json`、`mcp.json` 和 `skills/` |
| ip-compliance-workbuddy-1.4.6.zip | WorkBuddy 的技能上传包，包括离线引擎和启动说明 |
| ip-compliance-workbuddy-market-1.4.6.zip | WorkBuddy 开放平台投稿包，包含中英文展示字段及可执行脚本 |
| ip-compliance-workbuddy-expert-1.4.6.zip | WorkBuddy「配置专家」投稿包，包含专家清单、Agent、头像及技能 |
| aikjx-ip-compliance-1.4.6 | 带 SkillHub 发布元数据的目录，可用于免费技能投稿 |

Codex 公开目录要求开发者或企业验证。本地 stdio MCP 的公开投稿另需 OpenAI 批准，远端 MCP 投稿使用稳定 HTTPS 域名。现有本地包可以配合授权工作目录试用。平台审核和实际公开状态以发布后台为准。[OpenAI 投稿](https://developers.openai.com/plugins/deploy/submission) · [桌面插件资格](https://developers.openai.com/plugins/deploy/desktop-only)

仓库提供 Codex 自定义目录 `aikjx-tools`。源代码可先在本机通过 `codex plugin marketplace add .` 加入目录。GitHub 同步 `v1.4.6` 后，可以用下面两条命令安装仓库版。扫描前按[大模型接入说明](MODEL-INTEGRATION.md)配置授权目录。[Codex 自定义目录](https://developers.openai.com/plugins/build/plugins)

~~~powershell
codex plugin marketplace add aikjx/ip-compliance --ref v1.4.6
codex plugin add ip-compliance@aikjx-tools
~~~

CodeBuddy 插件与 WorkBuddy 独立技能的安装步骤见[中英文安装说明](PLUGIN.md)。

免费技能投稿使用支持 publish 的发行版 CLI，按平台流程完成实名和工具登录，再提交以下目录。首次提交和后续版本均应核对审核状态。[SkillHub 发布规范](https://skillhub.cn/tutorials)

~~~powershell
skillhub publish .\dist\aikjx-ip-compliance-1.4.6 --dry-run
skillhub publish .\dist\aikjx-ip-compliance-1.4.6 --changelog "扩充 SPDX 识别库及中英文使用说明"
~~~

## 一键发布

~~~powershell
python scripts/release_all.py
~~~

依次执行版本与冲突标记检查、全量单元测试、各平台打包、ZIP 完整性与示例扫描校验、USD 1.00 计价校验、提交并推送分支与标签、上传 GitHub Releases 资产，并在 `dist/SUBMISSION-CHECKLIST.md` 生成其余平台的人工投稿清单。`--dry-run` 只做本地测试、打包与校验，不提交、不推送。运行前需在本机配置 GitHub 凭证。

## 10 元一次的产品结构

免费渠道提供本地扫描。将付费 SKU 定义为一份项目版本的 **企业发布证据报告**，按交付的报告计费，¥10.00 在服务端以 CNY 1000 分记录。报告应有清单指纹、标准检查范围、缺失字段、来源与整改项。客户可向服务提交必要的 SBOM 和经授权的元数据。本地代码继续可以直接使用。

- **WorkBuddy 方向**通过 SkillHub 的 SkillPay 申报 Pay Skill。技术上线需企业主体认证、微信支付商户号、商户服务和接口联调。实际可售客户端及类目以平台审核为准。当前分发包面向本地和免费投稿。[SkillPay](https://www.skillhub.cn/skillpay) · [微信支付接入条件](https://pay.wechatpay.cn/doc/v3/merchant/4035576711)
- **Codex 方向**保留免费工具。OpenAI 的插件目录规则目前限制数字商品和数字服务交易，包括间接促销。免费包内保持扫描和报告流程，收费服务独立运营。[OpenAI 商业规则](https://developers.openai.com/plugins/plugin-guidelines)
- **服务端履约**按项目版本创建唯一订单和审计工作单，固定价格、币种、租户、清单摘要与规则版本。服务端验签或查单成功后，在同一事务内确认支付和登记待交付事项。重复回调、运行重试、再次下载复用同一订单。模型的自然语言反馈不作为支付凭据。[微信支付开发指引](https://pay.wechatpay.cn/doc/v3/merchant/4035576716) · [支付结果与发货](https://pay.wechatpay.cn/doc/v3/merchant/4035576771)

上架前应实测授权范围、重复支付回调、金额不匹配、报告可交付性、退款路径及租户隔离。当前没有接入真实支付、创建收费订单或提交收费版本。

## ChatGPT 上架与美元定价

ChatGPT 和 Codex 使用 OpenAI 插件目录。当前公开目录仅开放实体商品交易，数字扫描、报告、订阅和额度受限。独立站的收费应在独立站完成，插件内的搜索、报告及整改建议可作为可单独使用的功能提供。插件界面和对话流程不接入数字报告付款或导购。[OpenAI 插件商业规则](https://developers.openai.com/plugins/plugin-guidelines)

| 发布形态 | IPGuard 的交付方式 | 提交前核对 |
| --- | --- | --- |
| ChatGPT 桌面插件 | 使用现有 Codex ZIP，扫描用户授权的本机目录 | OpenAI 须批准本地 MCP 投稿资格。验证开发者身份和组织的应用管理写入权限，实测桌面安装、扫描、拒绝越权路径和报告导出 |
| ChatGPT 远端插件 | 如需网页端自动审查，部署可公开访问的 HTTPS MCP，并明确接收的用户输入 | 验证域名和开发者身份，准备隐私政策、服务条款、支持入口和审查用例 |
| 独立报告服务 | 备选价 USD 1.00 对应一次成功交付的报告 | 需确定收款和运营主体。以 100 美分记录金额，核对幂等交付、失败处置、重试下载和退款 |

插件包、提交身份及连接方式符合要求后，由发布后台发起审核。现有 v1.4.6 ZIP 的连接方式为本地 stdio。[正式投稿](https://developers.openai.com/plugins/deploy/submission) · [桌面插件资格](https://developers.openai.com/plugins/deploy/desktop-only) · [远端 MCP 审核](https://developers.openai.com/plugins/deploy/app-review)
