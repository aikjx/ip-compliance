# Enterprise coverage · 企业覆盖矩阵

| Check / 检查域 | Automated evidence / 自动证据 | Release review / 发布复核 |
| --- | --- | --- |
| Dependencies / 软件与 SDK | Manifest and lockfile signals for npm, Cargo, Python, Go, Maven, Composer and NuGet. Explicit SBOM import enriches exact package versions. / 识别清单与锁文件，按精确版本补充授权。 | Scan the artifact with Syft and reconcile unresolved versions, sources and redistribution terms. / 盘点实际交付物，核对版本、来源和再分发授权。 |
| Licenses / 许可证 | SPDX markers, 721 license IDs, 72 exception IDs, selected text signatures and ScanCode imports. / 识别声明、固定名录、常见许可文本特征和 ScanCode 证据。 | Verify the license text for the delivered version and document notice, source or other duties. / 复核交付版本的原文和履约要求。 |
| Code and design / 代码与架构 | Vendor and Git submodule clues and optional local text fingerprints. / 发现第三方目录、子模块及本地参考库相似线索。 | Trace code, architecture diagrams and design documents to their sources. / 核查代码、架构图及设计文档来源。 |
| Fonts / 字体 | Font files, SFNT signatures, visible family names, recognised web-font hosts, OpenType flags and document clues. / 检查字体文件、签名、引用、嵌入限制及文档线索。 | Check web, app, document and standalone distribution grants against the actual contract. / 按真实合同核对各交付渠道的字库授权。 |
| Media and branding / 素材与品牌 | Image, audio and video paths, source clues, local hashes and optional image similarity. / 记录资源路径、来源、本地指纹和可选图片相似度。 | Validate authorship, redistribution, likeness and music rights. Search mark and product classes in target markets. / 核查作者、再分发、肖像与音乐权利，在目标市场检索标识及类别。 |
| Patents and proprietary software / 专利与商业软件 | Patent references, proprietary notices, binary and container base image clues. / 定位专利号、商业许可、二进制与基础镜像线索。 | Use actual product features, jurisdictions, active claims and supplier agreements. / 根据真实功能、地域、有效权利要求和供应商合同复核。 |
| AI and data / 模型与数据 | Weight, dataset and archive file signals. / 定位权重、数据集和归档线索。 | Check code, weights, data, usage restrictions and terms independently. / 分别核对代码、权重、数据、使用限制和服务条款。 |
| Standards / 标准证据 | CycloneDX 1.4–1.7 and SPDX 2.2/2.3 JSON key field checks, SPDX 3 format recognition, OpenChain/ISO/REUSE declaration locations. / 核验支持版本的关键字段，识别 SPDX 3 格式并定位标准声明。 | Use schema validators, signed build evidence and internal control records where required. / 根据要求执行原始 Schema、签名构建证据和组织控制审查。 |
| Commercial controls / 商务控制 | Static restrictions, ownership, service provider, privacy, payment, advertising, trade and accessibility signals. / 识别条款、权属及其他已知静态线索。 | Validate actual terms, product flows and target-market obligations. / 以合同、实际运行和目标市场规则复核。[Details / 详情](FONT-BUSINESS.md) |

## Catalog sources · 名录来源

| Dataset / 数据 | Build snapshot / 固定来源 | Scope / 范围 |
| --- | --- | --- |
| License IDs / 许可标识 | `spdx-license-ids 3.0.23`, CC0-1.0 | 695 active and 26 deprecated IDs in that snapshot / 该快照中的 695 个有效和 26 个已弃用 ID |
| Exception IDs / 例外标识 | PyPA `packaging 24.2`, SPDX 3.25.0 dataset, BSD-2-Clause | 72 exception IDs / 72 个例外 ID |

The snapshot resolves registered IDs to canonical spelling and authoritative URLs. A registered ID with no local policy stays in review. Unlisted exceptions retain the underlying risk severity and require evidence. The report records the catalog counts under `standards.license_catalog`. The chosen snapshots are bundled with notices and require no runtime download. [Catalog source and notices](../ipguard/spdx_catalog.py) · [SPDX data releases](https://github.com/spdx/license-list-data/releases)

内置名录用于规范化标识并定位官方条目。已入册但尚无本地策略的许可仍需复核，未入册例外保留原风险等级。它不包含所有全文检测规则、商业合同、专利或商标注册数据。深度许可文本识别可导入 ScanCode 结果。[企业操作手册](ENTERPRISE.md) · [开源工具组合](ADOPTION.md)

## Release workflow · 发布流程

1. Define the artifact, use case, jurisdictions and accountable reviewers. / 锁定交付物、用途、司法辖区与负责人。
2. Generate the SBOM from the artifact and record the build and SBOM digests. / 从产物生成 SBOM，保存构建及清单指纹。
3. Run the enterprise gate and attach the HTML, JSON and CSV to the release record. / 运行企业档并归档报告。
4. Resolve, replace or document each gated issue and approve only where evidence supports it. Re-scan the corrected build. / 逐项整改、替换或审批，再扫描修复后的构建。
