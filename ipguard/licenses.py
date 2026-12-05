"""Bounded SPDX syntax and context-sensitive release policy."""

import re
from dataclasses import dataclass

from .spdx_catalog import EXCEPTION_IDS, LICENSE_IDS

SPDX = "https://spdx.org/licenses/"
GNU = "https://www.gnu.org/licenses/gpl-faq.html"
CC = "https://creativecommons.org/cc-licenses/"
OFL = "https://openfontlicense.org/ofl-faq/"

PERMISSIVE = set("MIT MIT-0 Apache-1.1 Apache-2.0 BSD-2-Clause BSD-3-Clause BSD-2-Clause-Patent 0BSD ISC Zlib BSL-1.0 Unlicense CC0-1.0 Python-2.0 PSF-2.0 BlueOak-1.0.0 UPL-1.0 WTFPL Unicode-3.0 Unicode-DFS-2016 curl PostgreSQL MS-PL NCSA OFL-1.0 OFL-1.1 OFL-1.0-RFN OFL-1.0-no-RFN OFL-1.1-RFN OFL-1.1-no-RFN Artistic-2.0".split())
ALIASES = {"GPL-2.0": "GPL-2.0-only", "GPL-3.0": "GPL-3.0-only",
           "LGPL-2.1": "LGPL-2.1-only", "LGPL-3.0": "LGPL-3.0-only",
           "AGPL-3.0": "AGPL-3.0-only", "GPL-2.0+": "GPL-2.0-or-later",
           "GPL-3.0+": "GPL-3.0-or-later", "LGPL-2.1+": "LGPL-2.1-or-later",
           "LGPL-3.0+": "LGPL-3.0-or-later", "AGPL-3.0+": "AGPL-3.0-or-later",
           "Apache License, Version 2.0": "Apache-2.0", "MIT License": "MIT",
           "Apache 2.0": "Apache-2.0", "SIL Open Font License 1.1": "OFL-1.1"}
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:+_-]*|[()]")


@dataclass(frozen=True)
class Context:
    scenario: str = "distribution"
    commercial: bool = True
    markets: tuple = ("CN", "EU", "US")
    modified: bool = True


@dataclass(frozen=True)
class Decision:
    severity: str
    code: str
    advice: str
    source: str


LEVEL = {"info": 0, "notice": 1, "review": 2, "high": 3, "block": 4}


def canonical_license(identifier):
    canonical = LICENSE_IDS.get(identifier.lower(), identifier)
    if canonical.endswith("+"):
        canonical = LICENSE_IDS.get(canonical[:-1].lower(), canonical[:-1]) + "+"
    return ALIASES.get(canonical, canonical)


def atom(identifier, context):
    normalized = canonical_license(identifier)
    if normalized == "UNLICENSED":
        return Decision("high", "NO_PUBLIC_GRANT", "确认组件是自有代码还是第三方材料。第三方材料须提供合同授权或替换。", SPDX)
    if normalized in {"NONE", "NOASSERTION"}:
        return Decision("review", "LICENSE_UNKNOWN", "核对该版本上游发布物的授权文本和使用范围。", SPDX)
    if normalized in PERMISSIVE:
        if normalized.startswith("OFL-"):
            return Decision("notice", "LICENSE_OBLIGATION", "随字体保留许可和版权声明。核对保留字体名称、修改和单独销售条款。", OFL)
        return Decision("notice", "LICENSE_OBLIGATION", "核对该版本的实际许可证，交付时按条款保留版权、许可和适用的 NOTICE。", SPDX)
    if normalized.lower() in LICENSE_IDS and re.fullmatch(r"CC-BY(?:-(?:NC|ND|SA)){0,2}-[1-4]\.0(?:-[A-Za-z-]+)?", normalized):
        parts = normalized.split("-")
        if "NC" in parts and context.commercial:
            return Decision("block", "NONCOMMERCIAL", "停止商业交付，获取覆盖该用途的书面授权，或改用具有明确商业授权的素材。", CC)
        if "ND" in parts and context.modified and context.scenario != "internal":
            return Decision("high", "NO_DERIVATIVES", "核对实际改动是否构成改编以及是否对外分享。必要时改用原件、补充授权或替换。", CC)
        if "SA" in parts and context.modified and context.scenario != "internal":
            return Decision("review", "SHARE_ALIKE", "确认对外分享的改编作品及相同方式共享义务，保留署名和修改记录。", CC)
        return Decision("notice", "LICENSE_OBLIGATION", "记录作者、许可、链接和修改信息，并核查实际交付范围。", CC)
    agpl = re.fullmatch(r"AGPL-[13]\.0-(?:only|or-later)", normalized)
    gpl = re.fullmatch(r"GPL-[123]\.0-(?:only|or-later)", normalized)
    if agpl or gpl:
        if context.scenario == "distribution" or (agpl and context.scenario == "saas" and context.modified):
            return Decision("high", "COPYLEFT", "核对组合与修改边界、接收方和对应源码义务，准备履约材料或评估替代依赖。", GNU)
        return Decision("review", "COPYLEFT_SCOPE", "核对客户端交付、容器交付和网络交互。保留使用边界与源码义务判断记录。", GNU)
    if re.fullmatch(r"LGPL-(?:2\.[01]|3\.0)-(?:only|or-later)|MPL-[12]\.\d|EPL-[12]\.0|CDDL-1\.[01]", normalized):
        return Decision("review", "LIMITED_COPYLEFT", "核对修改文件、分发、链接或重新链接要求。记录对应源码和通知文件的交付方式。", SPDX)
    if normalized in {"BUSL-1.1", "SSPL-1.0", "ELv2", "PolyForm-Noncommercial-1.0.0", "PolyForm-Small-Business-1.0.0", "Elastic-2.0", "FSL-1.1-MIT", "FSL-1.1-Apache-2.0"}:
        severity = "block" if normalized == "PolyForm-Noncommercial-1.0.0" and context.commercial else "high"
        return Decision(severity, "SOURCE_AVAILABLE", "逐版本核对生产、托管、竞争用途、额外使用授权或转许可日期。取得书面批准或替换。", SPDX)
    if normalized.lower() in LICENSE_IDS:
        return Decision("review", "LICENSE_LISTED_REVIEW", "SPDX 名录中可定位该许可证。核对交付版本的原始文本和适用条款。",
                        SPDX + normalized + ".html")
    return Decision("review", "LICENSE_UNKNOWN", "从该版本的权威发布物取得完整条款。自定义许可、模型限制或许可证例外需人工复核。", SPDX)


def evaluate(expression, context):
    """Apply SPDX operator precedence and select a documented OR branch."""
    if not isinstance(expression, str) or len(expression) > 512:
        return Decision("review", "LICENSE_INVALID", "修正或补全许可证声明。", SPDX), ""
    expression = expression.strip()
    expression = ALIASES.get(expression, expression)
    tokens = TOKEN.findall(expression)
    if not tokens or len(tokens) > 100 or "".join(tokens) != re.sub(r"\s+", "", expression):
        return Decision("review", "LICENSE_INVALID", "修正或补全许可证声明。", SPDX), ""

    def parse_primary(index):
        token = tokens[index]
        if token == "(":
            result, end = parse_group(index + 1, "OR")
            if tokens[end] != ")":
                raise ValueError
            return result, end + 1
        if token in {"AND", "OR", "WITH", ")"}:
            raise ValueError
        token = canonical_license(token)
        result = (atom(token, context), token)
        end = index + 1
        if tokens[end:end + 1] == ["WITH"]:
            exception = tokens[end + 1]
            if exception in {"(", ")", "AND", "OR", "WITH"}:
                raise ValueError
            decision = result[0]
            canonical_exception = EXCEPTION_IDS.get(exception.lower())
            severity = max("review", decision.severity, key=LEVEL.get)
            if canonical_exception:
                decision = Decision(severity, decision.code, "核对例外的适用范围。" + decision.advice,
                                    SPDX + canonical_exception + ".html")
            else:
                decision = Decision(severity, "LICENSE_EXCEPTION_UNKNOWN", "许可例外未匹配内置名录。核对原始条款。" + decision.advice,
                                    SPDX + "exceptions-index.html")
            result = (decision, token + " WITH " + (canonical_exception or exception))
            end += 2
        return result, end

    def parse_group(index, operator):
        parse_next = parse_primary if operator == "AND" else lambda start: parse_group(start, "AND")
        result, end = parse_next(index)
        while tokens[end:end + 1] == [operator]:
            right, end = parse_next(end + 1)
            if operator == "AND":
                child = max(result[0], right[0], key=lambda candidate: LEVEL[candidate.severity])
                advice = " ".join(dict.fromkeys((result[0].advice, right[0].advice)))
                result = (Decision(child.severity, child.code, advice, child.source),
                          "(" + result[1] + " AND " + right[1] + ")")
            else:
                result = min(result, right, key=lambda candidate: (LEVEL[candidate[0].severity], candidate[1]))
        return result, end

    try:
        result, end = parse_group(0, "OR")
        if end != len(tokens):
            raise ValueError
        return result
    except (ValueError, IndexError):
        return Decision("review", "LICENSE_INVALID", "修正 SPDX 表达式及括号，或附原始许可条款供复核。", SPDX), ""


LICENSE_TEXT = (
    (r"permission is hereby granted, free of charge, to any person obtaining a copy", "MIT"),
    (r"apache license\s+version 2\.0", "Apache-2.0"),
    (r"sil open font license\s+version 1\.1", "OFL-1.1"),
    (r"gnu affero general public license\s+version 3", "AGPL-3.0-only"),
    (r"gnu lesser general public license\s+version 3", "LGPL-3.0-only"),
    (r"gnu lesser general public license\s+version 2\.1", "LGPL-2.1-only"),
    (r"gnu general public license\s+version 3", "GPL-3.0-only"),
    (r"gnu general public license\s+version 2", "GPL-2.0-only"),
    (r"mozilla public license\s+version 2\.0", "MPL-2.0"),
    (r"creative commons attribution[- ]noncommercial[- ]noderivatives 4\.0", "CC-BY-NC-ND-4.0"),
    (r"creative commons attribution[- ]noncommercial[- ]sharealike 4\.0", "CC-BY-NC-SA-4.0"),
    (r"creative commons attribution[- ]noncommercial 4\.0", "CC-BY-NC-4.0"),
    (r"creative commons attribution[- ]noderivatives 4\.0", "CC-BY-ND-4.0"),
    (r"creative commons attribution[- ]sharealike 4\.0", "CC-BY-SA-4.0"),
    (r"creative commons attribution 4\.0", "CC-BY-4.0"),
)
