"""Versioned detection rules and concrete remediation text."""

from .licenses import CC, OFL, SPDX

TRADEMARK = "https://www.wipo.int/en/web/global-brand-database/index"
PATENTS = "https://www.wipo.int/publications/en/details.jsp?id=4501"
COPYRIGHT = "https://www.copyright.gov/register/tx-programs.html"
FONTS = "https://learn.microsoft.com/en-us/typography/opentype/spec/os2"
PRIVACY = "https://eur-lex.europa.eu/eli/reg/2016/679"
ADVERTISING = "https://www.ftc.gov/business-guidance/resources/advertising-faqs-guide-small-business"
MARKET = {
    "CN": {"商标": "https://wcjs.sbj.cnipa.gov.cn/", "专利": "https://pss-system.cponline.cnipa.gov.cn/conventionalSearch"},
    "US": {"商标": "https://www.uspto.gov/trademarks/search", "专利": "https://www.uspto.gov/patents/search/patent-public-search"},
    "EU": {"商标": "https://www.tmdn.org/tmview/", "专利": "https://register.epo.org/"},
    "JP": {"商标与专利": "https://www.j-platpat.inpit.go.jp/"},
    "GB": {"商标": "https://www.gov.uk/search-for-trademark", "专利": "https://www.gov.uk/search-for-patent"},
    "WIPO": {"商标": TRADEMARK, "专利": "https://patentscope.wipo.int/"},
}


def parse_markets(text):
    regions = tuple(sorted({part.strip().upper() for part in text.split(",") if part.strip()}))
    if not regions or any(region not in MARKET for region in regions):
        raise ValueError("目标市场可选择 " + "、".join(MARKET))
    return regions


RULES = {
    "SCAN_GAP": ("review", "扫描覆盖", "检查未读取或解析的内容，调整扫描范围或导入独立清单后重扫。", ""),
    "SCAN_EXCLUDED": ("info", "扫描覆盖", "核对排除项是否进入最终交付物，对交付物单独运行扫描。", ""),
    "MISSING_LICENSE": ("review", "软件依赖", "核对精确版本与发布物的许可证，导入带版本许可的 SBOM 或链接上游条款。", SPDX),
    "STANDARD_SBOM_REQUIRED": ("block", "软件依赖", "从受控构建产物生成带明确版本和许可声明的 CycloneDX 或 SPDX 2.x JSON，显式导入后重扫。", "https://openchainproject.org/license-compliance"),
    "PROJECT_GRANT": ("review", "代码与架构", "为项目建立自有著作权、委托合同及第三方贡献档案，或补充适用的许可证。", COPYRIGHT),
    "LICENSE_CONFLICT": ("high", "软件依赖", "核对该版本的原始发布物和合同。消除清单中的冲突声明后重新导入。", SPDX),
    "MULTIPLE_MARKERS": ("review", "代码与架构", "确认许可声明适用于哪些文件或片段，并明确它们是备选条款还是叠加条款。", SPDX),
    "GRANT_UNRECOGNIZED": ("review", "代码与架构", "保留原始条款，请负责人判定其中的授权范围、版本和适用文件。", SPDX),
    "NO_GRANT_NOTICE": ("high", "代码与架构", "保留通知，核对权利归属及许可范围。无法取得复用授权时，替换该实现或独立重写。", COPYRIGHT),
    "EXTERNAL_CODE": ("review", "代码与架构", "定位准确上游文件、版本和复制范围；保留来源与许可，必要时替换或独立重写。", COPYRIGHT),
    "VENDORED_CODE": ("review", "代码与架构", "补登记上游版本、适用许可证和第三方通知，逐个复核被复制的文件。", SPDX),
    "ARCHITECTURE_REVIEW": ("review", "代码与架构", "比对具体实现、图示和文档的来源，记录独立设计过程。对功能性专利单独做权利要求分析。", COPYRIGHT),
    "FONT_PROVENANCE": ("review", "字体", "核对字体版本、权利方和实际使用场景，保留网页、应用内嵌、文档嵌入、再分发或加工授权。", OFL),
    "FONT_RESTRICTED": ("high", "字体", "暂停相关字体的打包或嵌入，联系权利方取得书面许可，或替换为有可验证授权的字体。", FONTS),
    "FONT_EMBEDDING": ("review", "字体", "区分文档嵌入和重新分发。核对预览打印、可编辑、子集化或位图限制及正版 EULA。", FONTS),
    "FONT_METADATA": ("review", "字体", "用字体工具解析文件并获取原始发行物中的许可。必要时安装字体解析扩展。", FONTS),
    "FONT_FACE_IDENTIFIED": ("info", "字体", "把子字体、版本和发行渠道对应到许可证明，再核对实际嵌入或分发方式。", FONTS),
    "FONT_REFERENCE": ("review", "字体", "确认字体通过系统回退、在线服务、内嵌数据还是分发文件加载，并核对具体渠道授权。", OFL),
    "FONT_NAMED_REFERENCE": ("review", "字体", "定位实际加载的字体文件及来源，核对该版本和渠道的授权。需要随包分发时保存上游许可证或采购证据。", OFL),
    "FONT_SYSTEM_REFERENCE": ("notice", "字体", "核对是否仅引用客户系统自带字库。若网页自托管、应用打包或服务器复制，先核对对应分发或服务器授权。", FONTS),
    "FONT_SYSTEM_FILE": ("review", "字体", "确认该字库实际发行版本及授权方。仅有系统安装许可时，向权利方核对扩展许可或改用已核验的替代字库。", FONTS),
    "FONT_EMBEDDING_FLAGS": ("review", "字体", "确认厂商许可与 OS/2 表版本，复查互斥位和保留位。涉及子集化或轮廓嵌入时核对实际交付流程。", FONTS),
    "DOCUMENT_FONT_EMBEDDING": ("review", "字体", "用文档检查工具列出实际嵌入字体，按编辑、预览打印、子集化和交付方式匹配授权，必要时重新导出。", FONTS),
    "ADOBE_FONT_HOST": ("review", "字体", "核对线上项目的订阅和授权主体。客户交付时验证客户自己的 Web Project，若需本地分发则核对字库厂商授权。", "https://helpx.adobe.com/fonts/web/font-licensing/webfont-licensing.html"),
    "COMMERCIAL_RESTRICTION": ("high", "商务许可", "记录限制条款所覆盖的文件和版本。暂停相关商用、生产或交付范围，补采购许可、移除或替换后重扫。", COPYRIGHT),
    "CONTRACT_SCOPE_REVIEW": ("review", "商务许可", "把授权主体、地域、席位、期限、生产、再分发和转授权逐项对应合同及交付清单。", COPYRIGHT),
    "RIGHTS_CHAIN_REVIEW": ("review", "权属与版权", "保留职务或委托作品合同、权利转让、转载、肖像、音乐或用户内容授权，无法证明时移除或换用可授权素材。", "https://www.wipo.int/en/web/copyright/protection"),
    "PRIVACY_REVIEW": ("review", "数据合规", "形成实际数据流与供应商台账，核对收集目的、权利告知、留存、删除、处理协议及出境要求。", PRIVACY),
    "SERVICE_TERMS_REVIEW": ("review", "外部服务", "按供应商核对商用套餐、调用额度、转售限制、数据访问、归属与客户迁移条款。", PRIVACY),
    "BILLING_REVIEW": ("review", "交易合规", "核对目标市场的订阅披露、确认、退订和退款路径，用测试订单验证并保存结果。", "https://eur-lex.europa.eu/eli/dir/2011/83/oj/eng"),
    "ADVERTISING_REVIEW": ("review", "宣传合规", "保留宣传承诺、合作关系、客户评价的证据及同意记录，审查夸大表述和商业关系披露。", ADVERTISING),
    "TRADE_CONTROL_REVIEW": ("review", "贸易合规", "由合规人员核对产品分类、目的地、最终用户和用途，留存授权或适用例外的依据。", "https://www.bis.gov/regulations/ear/742"),
    "ACCESSIBILITY_REVIEW": ("review", "无障碍", "核对声明版本和覆盖范围，保存键盘、读屏、文本替代和颜色对比的实际测试记录。", "https://www.w3.org/TR/WCAG22/"),
    "PICTURE_PROVENANCE": ("review", "视觉素材", "追查原图、作者、采购订单及用途，检查署名、改编、转售、人员肖像和地域限制。", CC),
    "MEDIA_PROVENANCE": ("review", "音视频", "核对素材授权及发行范围。视用途验证音乐词曲、录音、同步、演出或肖像权限。", CC),
    "TRADEMARK_REVIEW": ("review", "商标与 LOGO", "按目标地区检索文字、读音、图样及商品服务。核对品牌授权和误认关联风险。", TRADEMARK),
    "PATENT_REVIEW": ("review", "专利", "记录相关功能与专利号，查目标地区同族和法律状态，逐项映射独立权利要求后做 FTO 复核。", PATENTS),
    "DATA_PROVENANCE": ("review", "模型与数据", "查数据来源及收集许可、隐私、训练、再分发和商业限制。保留版本、契约与数据卡。", CC),
    "MODEL_PROVENANCE": ("review", "模型与数据", "核对基座、权重、代码、微调数据和服务条款各自的许可及商业、用途与再分发限制。", SPDX),
    "BINARY_PROVENANCE": ("review", "商业软件", "查发布者、版本、签名、OEM 或再分发许可，生成最终交付物 SBOM。", SPDX),
    "ARCHIVE_COVERAGE": ("review", "扫描覆盖", "在隔离构建流程中取得解包目录或最终成品 SBOM 后扫描，核对嵌套第三方组件。", SPDX),
    "EXTERNAL_ASSET": ("review", "外部资源", "记录实际下载版本和权利方，核对链接、热链、复制和再分发范围并保存授权证明。", CC),
    "REFERENCE_EXACT": ("high", "参考库命中", "按内容哈希复核来源和适用许可，取得针对交付用途的权利证明或替换。", COPYRIGHT),
    "REFERENCE_TEXT": ("review", "参考库命中", "人工对照相似片段、通用模板和独立实现记录，复核来源、授权与具体表达。", COPYRIGHT),
    "REFERENCE_IMAGE": ("review", "参考库命中", "人工对照图样、构图及文字，检查图片版权和目标地区商标。", TRADEMARK),
}

ASSET_RULE = {"font": "FONT_PROVENANCE", "image": "PICTURE_PROVENANCE", "logo": "TRADEMARK_REVIEW",
              "media": "MEDIA_PROVENANCE", "data": "DATA_PROVENANCE", "model": "MODEL_PROVENANCE",
              "binary": "BINARY_PROVENANCE", "archive": "ARCHIVE_COVERAGE", "architecture": "ARCHITECTURE_REVIEW"}
