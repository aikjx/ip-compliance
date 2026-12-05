"""Recognize inventory formats and evaluate a bounded release-evidence profile."""

import re
from datetime import datetime
from urllib.parse import urlsplit

from .licenses import Context, evaluate

PROFILES = {"standard": "常规扫描", "enterprise": "企业发布"}
STATUS_LABELS = {
    "checked": "关键结构已检查",
    "incomplete": "关键结构有缺口",
    "unsupported": "已识别，版本未纳入检查",
    "tool-report": "补充扫描证据",
    "invalid": "文件未能识别",
}
CYCLONEDX = "https://cyclonedx.org/specification/overview/"
SPDX = "https://spdx.github.io/spdx-spec/"
OPENCHAIN = "https://openchainproject.org/license-compliance"
MAX_DISCOVERED = 100
MAX_DECLARATIONS = 100
CDX_VERSIONS = {"1.4", "1.5", "1.6", "1.7"}
SPDX_VERSIONS = {"2.2", "2.2.1", "2.3", "2.3.1"}
SPDX_CONTEXT = re.compile(r"https://spdx\.org/rdf/([3]\.\d+(?:\.\d+)?)/spdx-context\.jsonld\Z", re.I)
EXACT_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._!+~-]{0,199}\Z")
UNKNOWN = {"", "NONE", "NOASSERTION", "UNKNOWN", "UNLICENSED", "N/A", "UNSPECIFIED"}
UNPINNED = UNKNOWN | {"LATEST", "HEAD", "UNVERSIONED", "MASTER", "MAIN", "ANY", "X"}
FORMAT_FIELDS = {
    "CycloneDX": ("components", "version"),
    "SPDX": ("packages", "versionInfo"),
}
DECLARATIONS = [
    (re.compile(r"\bISO\s*/\s*IEC\s+5230(?::2020)?\b(?!:\d)", re.I | re.A), "ISO/IEC 5230:2020", OPENCHAIN),
    (re.compile(r"\bISO\s*/\s*IEC\s+18974(?::2023)?\b(?!:\d)", re.I | re.A), "ISO/IEC 18974:2023", "https://openchainproject.org/security-assurance"),
    (re.compile(r"\bISO\s*/\s*IEC\s+5962(?::2021)?\b", re.I | re.A), "ISO/IEC 5962", "https://www.iso.org/standard/81870.html"),
    (re.compile(r"\bECMA[-\s]+424\b", re.I | re.A), "ECMA-424", "https://ecma-international.org/publications-and-standards/standards/ecma-424/"),
    (re.compile(r"\bREUSE\s+(?:Specification\s+)?v?3\.3\b(?!\.\d)", re.I | re.A), "REUSE 3.3", "https://reuse.software/spec-3.3/"),
]


def text(value):
    return value.strip() if isinstance(value, str) else ""


def declared_standard_refs(content, path, checksum):
    for pattern, name, source in DECLARATIONS:
        match = pattern.search(content)
        if match:
            yield {"standard": name, "path": path, "line": content.count("\n", 0, match.start()) + 1,
                   "sha256": checksum, "source": source, "status": "declared"}


def is_candidate(filename):
    return filename in {"bom.json", "sbom.json"} or filename.endswith(
        (".bom.json", ".sbom.json", "-sbom.json", ".cdx.json", ".spdx.json", ".spdx.jsonld"))


def recognition(document):
    if not isinstance(document, dict):
        return "未知", "", "", "invalid"
    has_cdx = document.get("bomFormat") == "CycloneDX"
    version_value = document.get("spdxVersion")
    spdx_version = re.fullmatch(r"SPDX-([23]\.\d+(?:\.\d+)?)", version_value) if isinstance(version_value, str) else None
    contexts = document.get("@context", [])
    contexts = contexts if isinstance(contexts, list) else [contexts]
    spdx_context = next((match for value in contexts if isinstance(value, str)
                         for match in [SPDX_CONTEXT.fullmatch(value)] if match), None)
    if sum(map(bool, (has_cdx, spdx_version or spdx_context))) > 1:
        return "格式冲突", "", "", "invalid"
    if has_cdx:
        version = text(document.get("specVersion"))
        if not re.fullmatch(r"\d{1,3}\.\d{1,3}", version):
            return "CycloneDX", "", CYCLONEDX, "incomplete"
        return "CycloneDX", version, CYCLONEDX, "checked" if version in CDX_VERSIONS else "unsupported"
    if spdx_version or spdx_context:
        version = (spdx_version or spdx_context).group(1)
        if spdx_version and spdx_context and spdx_version.group(1) != spdx_context.group(1):
            return "格式冲突", "", "", "invalid"
        return "SPDX", version, SPDX, "checked" if version in SPDX_VERSIONS else "unsupported"
    if isinstance(document.get("headers"), list) and isinstance(document.get("files"), list):
        return "ScanCode", "", "https://scancode-toolkit.readthedocs.io/", "tool-report"
    return "未知", "", "", "invalid"


def spdx_header(document):
    creation = document.get("creationInfo")
    creation = creation if isinstance(creation, dict) else {}
    creators = creation.get("creators")
    namespace = text(document.get("documentNamespace"))
    try:
        uri = urlsplit(namespace)
        valid_namespace = uri.scheme in {"http", "https"} and bool(uri.hostname) and not uri.fragment
        valid_namespace = valid_namespace and re.search(r"\s", namespace) is None
    except ValueError:
        valid_namespace = False
    try:
        datetime.strptime(text(creation.get("created")), "%Y-%m-%dT%H:%M:%SZ")
        valid_timestamp = True
    except ValueError:
        valid_timestamp = False
    return {
        "SPDXID": document.get("SPDXID") == "SPDXRef-DOCUMENT",
        "dataLicense": document.get("dataLicense") == "CC0-1.0",
        "name": bool(text(document.get("name"))),
        "documentNamespace": valid_namespace,
        "creationInfo.created": valid_timestamp,
        "creationInfo.creators": isinstance(creators, list) and bool(creators) and all(text(value) for value in creators),
        "files[]": isinstance(document.get("files", []), list) and all(
            isinstance(item, dict) for item in document.get("files", [])),
    }


def component_rows(document, standard):
    field = FORMAT_FIELDS[standard][0]
    pending = [document.get(field, [])]
    while pending:
        entries = pending.pop()
        if not isinstance(entries, list):
            yield None
            continue
        for entry in entries:
            yield entry if isinstance(entry, dict) else None
            if standard == "CycloneDX" and isinstance(entry, dict) and "components" in entry:
                pending.append(entry["components"])


def declared_licenses(row, standard):
    if standard == "SPDX":
        return [text(row.get("licenseConcluded")), text(row.get("licenseDeclared"))], True
    entries = row.get("licenses", [])
    if not isinstance(entries, list):
        return [], False
    declarations = []
    valid = True
    for item in entries:
        if not isinstance(item, dict):
            valid = False
            continue
        expression = text(item.get("expression"))
        inline = item.get("license", {})
        if expression and "license" not in item:
            declarations.append(expression)
        elif "expression" not in item and isinstance(inline, dict):
            value = text(inline.get("id")) or text(inline.get("name"))
            valid &= bool(value)
            declarations.append(value)
        else:
            valid = False
    return declarations, valid


def inspect_bom(document, path, checksum, imported):
    standard, version, source, status = recognition(document)
    structure_gaps = []
    component_count = missing_version = missing_license = 0
    if status == "incomplete":
        structure_gaps.append("specVersion")
    if status == "checked":
        checks = spdx_header(document) if standard == "SPDX" else {}
        if standard == "CycloneDX" and "version" in document:
            checks["version"] = type(document["version"]) is int and document["version"] >= 1
        structure_gaps.extend(name for name, valid in checks.items() if not valid)
        version_field = FORMAT_FIELDS[standard][1]
        malformed = malformed_licenses = malformed_refs = False
        ids = set()
        for row in component_rows(document, standard):
            if row is None:
                malformed = True
                continue
            component_count += 1
            if standard == "SPDX":
                ref = text(row.get("SPDXID"))
                correct = bool(re.fullmatch(r"SPDXRef-[A-Za-z0-9.-]+", ref))
                correct = correct and ref != "SPDXRef-DOCUMENT" and ref not in ids and bool(text(row.get("downloadLocation")))
                ids.add(ref)
                external = row.get("externalRefs", [])
                malformed_refs |= not isinstance(external, list) or any(not isinstance(item, dict) for item in external)
            else:
                correct = bool(text(row.get("type")))
            malformed |= not correct or not text(row.get("name"))
            value = text(row.get(version_field))
            missing_version += not EXACT_VERSION.fullmatch(value) or value.upper() in UNPINNED or value.lower().endswith(".x")
            expressions, license_structure = declared_licenses(row, standard)
            malformed_licenses |= not license_structure
            declarations = [item for item in expressions if item.upper() not in UNKNOWN]
            missing_license += not declarations or any(evaluate(item, Context())[0].code in {
                "LICENSE_INVALID", "LICENSE_EXCEPTION_UNKNOWN"} for item in declarations)
        if malformed:
            structure_gaps.append(FORMAT_FIELDS[standard][0] + "[]")
        if malformed_licenses:
            structure_gaps.append("components[].licenses")
        if malformed_refs:
            structure_gaps.append("packages[].externalRefs")
        if structure_gaps:
            status = "incomplete"
    qualifies = imported and status == "checked" and component_count > 0 and not (missing_version or missing_license)
    return {
        "standard": standard, "version": version, "status": status, "status_label": STATUS_LABELS[status], "source": source, "path": path,
        "sha256": checksum, "origin": "imported" if imported else "discovered", "structural_gaps": structure_gaps,
        "components": component_count, "missing_versions": missing_version, "missing_licenses": missing_license,
        "qualifies": qualifies,
    }
