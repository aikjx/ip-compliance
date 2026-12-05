"""Static signals and human review prompts for commercial delivery."""

import re
from collections import Counter
from pathlib import PurePosixPath

TERMS_FILE = re.compile(
    r"^(?:licen[cs]e|licensing|copying|ofl|eula|commercial[-_ ]licen[cs]e|terms|contract|agreement|subscription|"
    r"privacy|cookie|pricing|refund|checkout|marketing|third[-_ ]party|授权协议|许可协议|商业许可|使用条款|"
    r"隐私政策|授权|许可|合同|条款|隐私|订阅|退款|宣传)(?:[._ -]|$)", re.I)
POLICY_SUFFIXES = {".md", ".rst", ".txt", ".html", ".htm"}

# Record matching terms by rule and line number. Contract contents and values stay out of findings.
SIGNALS = {
    "COMMERCIAL_RESTRICTION": (r"\b(?:personal use only|non[- ]commercial(?: use)? only|no commercial use|"
                               r"commercial use (?:is )?(?:prohibited|not permitted)|"
                               r"(?:evaluation|trial|educational) use only)\b|仅限个人使用|仅供个人使用|"
                               r"仅限非商[用业]|禁止商[用业]|不得用于商业|仅供试用", True),
    "CONTRACT_SCOPE_REVIEW": (r"\b(?:no redistribution|no sublicensing|non[- ]transferable|per[- ]seat licen[cs]e|"
                              r"territorial restrictions?|OEM licen[cs]e|no resale|not for resale|"
                              r"production use prohibited|reserved font names?)\b|禁止转授权|不得再分发|"
                              r"不得转售|限制地域|按席位授权|禁止生产使用|保留字体名称", True),
    "RIGHTS_CHAIN_REVIEW": (r"\b(?:work[- ]for[- ]hire|copyright assignment|model release|"
                            r"property release|user[- ]generated content|synchronization rights)\b|"
                            r"著作权转让|委托创作|肖像授权|演员授权|用户生成内容|音乐同步权", True),
    "PRIVACY_REVIEW": (r"\b(?:data processing agreement|cross[- ]border data transfers?|"
                       r"personal data(?: retention)?|tracking cookies|privacy policy)\b|"
                       r"个人信息(?:出境|处理|保护)|跨境传输|隐私政策|第三方SDK|追踪 Cookie", False),
    "BILLING_REVIEW": (r"\b(?:auto[- ]renew(?:al|s|ing)?|recurring billing|non[- ]refundable|"
                       r"refund policy|subscription renewal)\b|自动续费|自动续订|不予退款|退款政策|循环扣费", True),
    "ADVERTISING_REVIEW": (r"\b(?:official partner|sponsored endorsement|guaranteed results|"
                           r"guaranteed returns|customer testimonials?|sponsored content)\b|"
                           r"官方合作伙伴|保本保收益|保证收益|广告代言|官方指定|付费推荐", True),
    "TRADE_CONTROL_REVIEW": (r"\b(?:ECCN\s+[0-9A-Z.]+|export controls?|"
                             r"sanctions compliance)\b|出口管制|两用物项|贸易制裁", False),
    "ACCESSIBILITY_REVIEW": (r"\b(?:WCAG\s*2\.[012](?:\s*A{1,3})?|VPAT|"
                             r"accessibility conformance report)\b|无障碍合规|符合无障碍标准", False),
}
PATTERNS = {code: (re.compile(pattern, re.I), terms_only) for code, (pattern, terms_only) in SIGNALS.items()}
SERVICES = {
    "www.googletagmanager.com": "追踪服务",
    "www.google-analytics.com": "追踪服务",
    "cdn.segment.com": "追踪服务",
    "api.stripe.com": "支付服务",
    "api.openai.com": "模型服务",
    "api.anthropic.com": "模型服务",
    "api.mapbox.com": "地图服务",
}

DOMAINS = (
    ("权属与版权", {"代码与架构", "视觉素材", "音视频", "权属与版权", "参考库命中"},
     "核对员工和委托作品、第三方版权、图片音乐、肖像及再分发权限。"),
    ("字体与字库", {"字体"}, "核对具体字库版本、网页自托管、应用打包、文档嵌入和改字形授权。"),
    ("依赖与商业许可", {"软件依赖", "商业软件", "商务许可"},
     "把交付清单逐项对应版本、采购证据、席位、客户转授及通知义务。"),
    ("商标与专利", {"商标与 LOGO", "专利"}, "按目标地区、商品服务及实际功能复核登记和权利要求。"),
    ("隐私、模型与外部服务", {"数据合规", "模型与数据", "外部服务", "外部资源"},
     "盘点数据流、供应商、转移、训练与留存，核对合同、公告和所需同意。"),
    ("收费、订阅与消费者保护", {"交易合规"},
     "核对客户类型、价格币种、自动续费披露、取消、退款、税务与发票。"),
    ("宣传与平台条款", {"宣传合规"},
     "为营销承诺准备证据和授权，核对赞助披露、渠道政策及行业准入。"),
    ("出口与无障碍", {"贸易合规", "无障碍"},
     "按交付地区审查适用的出口、制裁、采购和无障碍要求。"),
)


def line_patterns(label):
    name = PurePosixPath(label)
    policy = TERMS_FILE.match(name.name) or name.suffix.lower() in POLICY_SUFFIXES
    return {code: pattern for code, (pattern, restricted) in PATTERNS.items() if policy or not restricted}


def review_checklist(findings):
    totals = Counter(item["category"] for item in findings)
    return [{"domain": title, "signals": sum(totals[category] for category in categories), "review": next_step}
            for title, categories, next_step in DOMAINS]
