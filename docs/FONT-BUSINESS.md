# Fonts and commercial review · 字体与商务合规

## Font evidence · 字体证据

| Evidence / 证据 | Checks / 检查 | Change or verify / 整改和验证 |
| --- | --- | --- |
| OpenType and SFNT | Locates TTF, OTF, TTC, OTC, WOFF and WOFF2. Common SFNT headers also surface files without a font extension. Basic SFNT/TTC inspection reads OS/2 flags without an extra dependency. Install fontTools for full names, vendor, version and declared license metadata. / 检测常见文件及签名。无扩展依然可以发现部分字体。 | Match the actual binaries and SHA-256 to the publisher's release and license. Install the optional parser and re-scan if metadata is incomplete. / 对照供应商版本和指纹，补解析扩展后重扫。 |
| Legacy and design formats / 旧格式和设计源 | EOT, Type 1, bitmap, dfont, SFD, Glyphs and UFO records are surfaced as candidates. / 按扩展名或路径收集候选。 | Use the original design tools or vendor metadata for unsupported formats. / 用原始工具检查授权和版本。 |
| Family and sources / 字体族与来源 | Recognises common CSS, SVG and inline style declarations, local fonts, embedded data and selected hosts. Curated system aliases include Microsoft YaHei, SimSun and PingFang. Unknown family declarations still surface. / 对常见 CSS、SVG 和内联引用与系统别名提示。 | Distinguish client fallback, online CDN, server-side copying and redistribution. Check the actual built CSS and files. / 区分本机回退、在线托管、服务端复制和再分发。 |
| Embedding / 嵌入 | Flags restricted embedding, preview/print or editable modes, no-subsetting, bitmap-only and reserved or conflicting bits. Reads selected Office package entries and visible PDF font stream references. / 检查嵌入位和文档候选。 | Check the applicable EULA before exporting, embedding outlines, modifying glyphs or distributing fonts. Use a dedicated document tool for compressed or encrypted content. / 对照 EULA 和实际导出动作，并用专用工具核查压缩或加密文档。 |
| Open fonts / 开放字体 | Parses explicit OFL version metadata and flags reserved-name clauses when visible. / 识别明确的 OFL 版本及可见的保留名称条款。 | Keep license notices with the font. When redistributing modified fonts, verify any reserved name requirements and rerun layout and glyph tests. / 保留许可通知，修改后复核保留名称及字形、布局。 |

A system family name is a source clue. A flag value describes embedding metadata. Verify publication rights against the supplied license, exact font version and release channel. Downloaded CSS, generated bundles, PDF compressed objects and platform-resolved fonts can require additional evidence. [OpenType OS/2](https://learn.microsoft.com/en-us/typography/opentype/spec/os2) · [Windows font licensing](https://learn.microsoft.com/en-us/typography/fonts/font-faq) · [Adobe web fonts](https://helpx.adobe.com/fonts/web/font-licensing/webfont-licensing.html) · [OFL reserved names](https://openfontlicense.org/ofl-reserved-font-names/)

例如，发现随安装包分发的微软雅黑时，先确认能否改成仅使用系统已有字体。如果必须随包分发，可评估从上游获取具有 OFL 许可的思源黑体发行版，保留许可证和权利通知，并验收字形、换行、间距和 PDF 导出。修改字体文件时另查保留名称约束。 [Source Han Sans license](https://github.com/adobe-fonts/source-han-sans/blob/master/LICENSE.txt)

## Commercial evidence · 商务与版权

| Scope / 范围 | Review and remediation / 复核和整改 |
| --- | --- |
| Copyright and ownership / 版权与权属 | Link source files, vendor documents, assets and user submissions to the relevant license or written grant. Record the exact rights holder, version, term and scope. Remove or replace assets with missing rights. / 将代码、文档、图像、音视频和用户投稿对应权利方、书面许可与版本。 |
| Deployment and contracts / 交付与合同 | Resolve trial and noncommercial terms, seats, geography, OEM redistribution, source obligations, resale and sublicensing. Amend the order or use a replacement with sufficient rights. / 对照实际商业模式复核试用、席位、地域、OEM、开源履约、转售及转授权。 |
| Data and services / 数据与服务 | Record data flows to vendors, lawful basis, retention, deletion and cross-border paths. Validate API and model terms and use anonymised customer-safe fixtures. / 盘点数据流、处理协议、出境、训练及留存，使用脱敏夹具。 |
| Transactions and promotion / 交易与宣传 | Verify checkout text, recurring charges, cancellation, refunds and tax obligations by market. Acquire consent and evidence for brand endorsements, paid promotions and marketing claims. / 对目标市场检查续费提示、退款、税务及发票，保存宣传和代言依据。 |
| Market controls / 市场控制 | Check trademark classes, patent claims, export requirements, sanctions and accessibility against products and jurisdictions. Keep test records for declared conformance. / 按产品与市场复核商标、专利、出口、制裁和无障碍。 |

Each finding records path, line when available, fingerprint, severity, owner and a remediation step. The checklist still prompts applicable manual checks when static scanning does not produce a signal. The scanner never fetches font URLs or copies raw contract lines into these commercial findings. [WIPO copyright](https://www.wipo.int/en/web/copyright/protection) · [EU data protection](https://eur-lex.europa.eu/eli/reg/2016/679) · [EU consumer rights](https://eur-lex.europa.eu/eli/dir/2011/83/oj/eng) · [FTC advertising guidance](https://www.ftc.gov/business-guidance/resources/advertising-faqs-guide-small-business) · [BIS export controls](https://www.bis.gov/regulations/ear/742) · [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

发布前保存权利台账并按标识或 SHA-256 回链。每条记录建议写明权利主体、许可版本、购买凭据、到期、市场、分发渠道、是否可修改和谁负责复核。整改后对实际交付目录重扫，审批应按新版本报告确认。
