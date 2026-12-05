"""Orchestrate a read-only repository scan and build a reproducible evidence report."""

import hashlib
import json
import os
import re
import stat
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import date, datetime
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from . import VERSION, assets, business, evidence, font_evidence, inventory, standards
from .licenses import Context, LEVEL, LICENSE_TEXT, SPDX, evaluate
from .rules import ASSET_RULE, MARKET, RULES
from .spdx_catalog import EXCEPTION_IDS, LICENSE_IDS

GATE_SEVERITIES = ("review", "high", "block")
NON_WAIVABLE = {"SCAN_GAP", "STANDARD_SBOM_REQUIRED"}
EXCLUDED = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "target", ".pytest_cache", ".mypy_cache", ".ipguard"}
SECRET_DIRS = {".ssh", ".aws", ".gnupg"}
SECRET_NAMES = {".npmrc", ".pypirc", ".netrc", "credentials", "credentials.json", "id_rsa", "id_ed25519"}
SECRET_SUFFIXES = {".pem", ".pfx", ".p12", ".key", ".keystore"}
TEXT = assets.CODE | {".md", ".rst", ".txt", ".html", ".htm", ".css", ".scss", ".less", ".json", ".toml", ".xml",
                      ".yml", ".yaml", ".properties", ".conf", ".svg", ".vue", ".lock", ".sass", ".styl",
                      ".svelte", ".astro", ".qss", ".xaml"}
MARKERS = re.compile(r"(?im)^\s*(?:(?:[#;/*-]+|<!--)\s*)?SPDX-License-Identifier:\s*([^\r\n]+)")
COPY_CONTEXT = re.compile(r"(?:adapted from|copied from|based on|derived from|source code from|modified from|移植自|复制自|改编自|参考实现)", re.I)
COPYRIGHT = re.compile(r"(?:copyright\s*(?:©|\(c\))?\s*(?:19|20)\d{2}|©\s*(?:19|20)\d{2})", re.I)
NO_GRANT = re.compile(r"(?:all rights reserved|版权所有[，, ]*保留所有权利|未经授权[，, ]*禁止(?:转载|使用))", re.I)
PATENT_NUMBER = re.compile(r"(?<![A-Za-z0-9])(?:US\s?\d{7,11}(?:[A-Z][0-9]?)?|CN\s?\d{8,13}(?:\.\d|[A-Z][0-9]?)?|(?:WO|EP|JP|GB|DE|KR)\s?\d{6,12}(?:[A-Z][0-9]?)?|ZL\s?\d{8,13}(?:\.\d)?)(?![A-Za-z0-9])", re.I)
PATENT_TERM = re.compile(r"(?:\bpatent(?:ed| pending)\b|\bpatent no\.?|专利号|专利申请|专利保护|已获专利|自由实施分析|\bclaim chart\b)", re.I)
MARK_TOKENS = re.compile(r"(?:[®™]|registered trademark|注册商标|商标申请)", re.I)
URL = re.compile(r'''(?:https?:)?//[^\s)\]>"']+''', re.I)
ASSET_CDN = {"images.unsplash.com", "images.pexels.com", "i.imgur.com"}
FONT_CDN = {"fonts.googleapis.com", "fonts.gstatic.com", "use.typekit.net", "p.typekit.net"}
FONT_SOURCE = re.compile(r"@font-face|data:\s*(?:font/|application/(?:font|x-font))|<font(?:-face)?\b|local\(", re.I)
URL_ASSET = re.compile(r"\.(?:svg|png|jpe?g|webp|avif|gif|ico|mp[34]|wav|ogg|flac|webm|zip|wasm|jar|dll)$", re.I)
OFL_VERSION = re.compile(r"\b(?:OFL[- ]?|SIL Open Font License(?:,?\s+Version)?\s+)(1\.[01])\b", re.I)
VENDOR = {"vendor", "third_party", "third-party", "extern", "external", "vendored", "3rdparty"}
RIGHTS_NAME = re.compile(r"^(?:licen[cs]e|licensing|copying|copyright|ofl|eula|notice|third[-_ ]party[-_ ]notices)(?:[._-]|$)", re.I)
EULA_NAME = re.compile(r"^(?:eula|commercial[-_ ]licen[cs]e)(?:[._-]|$)", re.I)
DIGITS = re.compile(r"^[0-9][A-Za-z0-9._+-]{0,127}$")
OWNER_BY_CATEGORY = {
    "软件依赖": "工程／软件供应链", "扫描覆盖": "构建／发布", "商标与 LOGO": "品牌／知识产权",
    "专利": "研发／专利代理师", "字体": "设计／采购", "视觉素材": "设计／采购",
    "音视频": "内容／采购", "模型与数据": "数据治理／法务", "商业软件": "采购／发布",
    "商务许可": "采购／法务", "权属与版权": "采购／知识产权", "数据合规": "隐私／法务",
    "外部服务": "供应商管理／法务", "交易合规": "产品／财务／法务",
    "宣传合规": "市场／法务", "贸易合规": "出口管制／法务", "无障碍": "产品／测试",
}


@dataclass(frozen=True)
class Limits:
    files: int = 25000
    bytes_per_file: int = 16 * 1024 * 1024
    bytes_total: int = 256 * 1024 * 1024


class Scan:
    def __init__(self, root, context, limits, exclude, threshold, as_of=None, project_id=None, standards_profile="standard"):
        self.root = Path(root).resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("扫描目标必须是目录")
        self.context = context
        self.project_id = project_id or self.root.name
        if len(self.project_id) > 180 or not self.project_id.strip() or not self.project_id.isprintable():
            raise ValueError("项目标识须是 1 到 180 个可打印字符")
        self.limits = limits
        self.exclude = tuple(exclude)
        if threshold not in GATE_SEVERITIES:
            raise ValueError("发布阈值无效")
        self.threshold = threshold
        if standards_profile not in standards.PROFILES:
            raise ValueError("未知标准校验档位")
        self.standards_profile = standards_profile
        self.standard_boms = []
        self.standard_refs = []
        self.as_of = as_of or datetime.now().astimezone().date()
        self.counts = Counter()
        self.skipped = Counter()
        self.category_counts = Counter()
        self.findings = {}
        self.components = []
        self.input_hashes = {}
        self.catalog = []
        self.reference = None
        self.project_grant = False
        self.examples = defaultdict(list)

    def issue(self, code, path, proof, checksum="", line=None, rule=None, **extra):
        severity, category, advice, source = rule or RULES[code]
        if len(self.findings) >= 20000 and code not in NON_WAIVABLE:
            self.skipped["finding_limit"] += 1
            return
        proof = "".join(char if char.isprintable() else " " for char in str(proof))[:900]
        record = {"code": code, "category": category, "severity": severity, "path": path, "line": line,
                  "evidence": proof, "sha256": checksum, "recommendation": advice, "source": source,
                  "owner": OWNER_BY_CATEGORY.get(category, "研发／法务"), **extra}
        identifier = {"version": VERSION, "project": self.project_id, "context": asdict(self.context), "record": record}
        stamp = hashlib.sha256(json.dumps(identifier, ensure_ascii=True, sort_keys=True).encode("ascii")).hexdigest()
        self.findings[stamp] = {"id": stamp, **record}

    def license(self, expression, path, sha, line=None, category="代码与架构", detail="", certainty="声明"):
        decision, branch = evaluate(expression, self.context)
        self.issue(decision.code, path, (detail + " | " if detail else "") + certainty + "：" + expression,
                   sha, line, (decision.severity, category, decision.advice, decision.source),
                   license=expression[:512], selected_branch=branch)

    def skip(self, reason, path):
        self.skipped[reason] += 1
        if len(self.examples[reason]) < 5:
            self.examples[reason].append(path)

    def controls(self, sboms, reference):
        for index, path in enumerate(sboms, start=1):
            doc, checksum = evidence.json_file(path)
            source = "外部清单 {}/{}".format(index, Path(path).name)
            checked = standards.inspect_bom(doc, source, checksum, imported=True)
            self.standard_boms.append(checked)
            if checked["status"] == "invalid":
                raise ValueError("外部清单无法识别或声明了互相冲突的格式")
            spdx3 = checked["standard"] == "SPDX" and checked["version"].startswith("3.")
            enterprise_gap = (self.standards_profile == "enterprise" and checked["standard"] in standards.FORMAT_FIELDS
                              and not checked["qualifies"])
            if spdx3 or enterprise_gap:
                self.issue("SCAN_GAP", source, "该清单未用于关联许可证。请检查标准证据详情并提供合适的构建清单。", checksum)
                comps, files, kind = [], [], checked["standard"]
            else:
                comps, files, kind = inventory.import_inventory(doc, source)
                if not comps and not files:
                    self.issue("SCAN_GAP", source, "导入清单未列出组件或文件，核对构建清单的生成范围。", checksum)
            self.input_hashes[source] = checksum
            self.catalog.append({"kind": kind, "path": source, "sha256": checksum,
                                 "components": len(comps), "file_records": len(files)})
            self.components.extend(comps)
            for filename, expression in files:
                if filename and expression not in {"", "NONE", "NOASSERTION"}:
                    self.license(expression, source, checksum, detail=filename, certainty=kind + " 声明")
        if reference:
            doc, checksum = evidence.json_file(reference)
            self.reference = evidence.References(evidence.validate_rows(doc, "entries", 200))
            self.catalog.append({"kind": "本地参考库", "path": Path(reference).name, "sha256": checksum})
            if self.reference.visual and assets.Image is None:
                self.issue("SCAN_GAP", "（参考库）", "当前环境缺少 Pillow，图片相似度筛查未运行。", checksum)

    def walk(self):
        def on_error(error):
            try:
                name = Path(error.filename).relative_to(self.root).as_posix()
            except (TypeError, ValueError):
                name = "（扫描目录）"
            self.skip("unreadable", name)

        count = 0
        for folder, dirs, files in os.walk(self.root, topdown=True, followlinks=False, onerror=on_error):
            base = Path(folder)
            keep = []
            for name in sorted(dirs):
                path = base / name
                label = path.relative_to(self.root).as_posix()
                if name.lower() in EXCLUDED | SECRET_DIRS or self.ignored(label):
                    self.skip("excluded", label)
                    continue
                try:
                    if evidence.is_link(path.lstat()):
                        self.skip("link", label)
                    else:
                        keep.append(name)
                except OSError:
                    self.skip("unreadable", label)
            dirs[:] = keep
            for name in sorted(files):
                path = base / name
                label = path.relative_to(self.root).as_posix()
                if count >= self.limits.files:
                    self.skip("file_limit", label)
                    return
                count += 1
                low = name.lower()
                if self.ignored(label) or low in SECRET_NAMES or low == ".env" or low.startswith(".env.") or path.suffix.lower() in SECRET_SUFFIXES:
                    self.skip("excluded", label)
                    continue
                self.file(path, label, low)

    def ignored(self, label):
        return any(fnmatchcase(label, pattern) or label == pattern.rstrip("/") for pattern in self.exclude)

    def file(self, path, label, name):
        extension = path.suffix.lower()
        category = assets.category(label)
        is_manifest = name in inventory.MANIFESTS or (name.startswith("requirements") and name.endswith(".txt"))
        is_bom = standards.is_candidate(name)
        is_container = name in {"dockerfile", "containerfile"} or name.endswith((".dockerfile", ".containerfile"))
        is_document = extension in font_evidence.DOCUMENTS
        text_candidate = (is_manifest or is_bom or extension in TEXT or RIGHTS_NAME.match(name) or EULA_NAME.match(name)
                          or business.TERMS_FILE.match(name) and not is_document
                          or is_container or name in {".gitmodules", "makefile"})
        if not (category or text_candidate or is_document or self.reference):
            try:
                if font_evidence.has_sfnt_signature(evidence.regular_bytes(path, 12, prefix=True)):
                    category = "font"
            except (OSError, ValueError):
                self.skip("font_probe_unreadable", label)
                return
        if not (category or text_candidate or is_document):
            self.counts["unclassified_files"] += 1
            if not self.reference:
                return
        try:
            info = path.lstat()
            if evidence.is_link(info):
                self.skip("link", label)
                return
            if not stat.S_ISREG(info.st_mode):
                self.skip("special_file", label)
                return
            if info.st_size > self.limits.bytes_per_file:
                self.skip("per_file_limit", label)
                return
            available = self.limits.bytes_total - self.counts["bytes_read"]
            if info.st_size > available:
                self.skip("total_bytes_limit", label)
                return
            data = evidence.regular_bytes(path, min(self.limits.bytes_per_file, available))
        except (OSError, ValueError):
            self.skip("unreadable", label)
            return
        self.counts["scanned_files"] += 1
        self.counts["bytes_read"] += len(data)
        checksum = hashlib.sha256(data).hexdigest()
        if font_evidence.has_sfnt_signature(data):
            category = "font"
        content = ""
        if text_candidate and category != "font":
            try:
                content = evidence.decode(data)
            except UnicodeError:
                self.skip("encoding", label)
        if category:
            self.category_counts[category] += 1
            if category in ASSET_RULE:
                self.issue(ASSET_RULE[category], label, "交付范围内发现候选文件", checksum)
        if category == "font":
            self.font(label, data, checksum)
        elif is_document:
            self.counts["font_documents_examined"] += 1
            proof, gap = font_evidence.document_fonts(label, data)
            if gap:
                self.issue("FONT_METADATA", label, proof, checksum)
            elif proof:
                self.issue("DOCUMENT_FONT_EMBEDDING", label, proof, checksum)
        if self.reference:
            before = bool(self.reference.visual and extension in assets.RASTER and assets.Image)
            if before:
                self.counts["visual_candidates"] += 1
            for code, match, reference_checksum in self.reference.matches(label, checksum, data, content):
                self.issue(code, label, match, checksum, reference_sha256=reference_checksum)
        if is_manifest and content:
            try:
                components, missing = inventory.components(label, content)
                self.components.extend(components)
                self.input_hashes[label] = checksum
                self.counts["manifests"] += 1
                if missing:
                    self.issue("SCAN_GAP", label, missing, checksum)
            except (ValueError, LookupError, TypeError, AttributeError, ET.ParseError, RecursionError):
                self.issue("SCAN_GAP", label, "清单结构错误或格式超出解析范围。", checksum)
        elif is_manifest:
            self.issue("SCAN_GAP", label, "清单为空或无法解析。", checksum)
        if is_bom:
            self.discover_bom(label, content, checksum)
        if extension in {".md", ".rst", ".txt"} and content:
            for item in standards.declared_standard_refs(content, label, checksum):
                if len(self.standard_refs) < standards.MAX_DECLARATIONS:
                    self.standard_refs.append(item)
                else:
                    self.counts["standards_declarations_omitted"] += 1
        if content:
            self.text_signals(label, name, category, content, checksum)
            if is_container:
                images = set()
                for match in re.finditer(r"(?im)^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?([^\s]+)(?:[ \t]+AS[ \t]+([^\s]+))?", content):
                    image, stage = match.groups()
                    if image.lower() != "scratch" and image.lower() not in images:
                        value = safe_name(image) or "变量或私有镜像引用"
                        self.issue("BINARY_PROVENANCE", label, "容器基础镜像 " + value, checksum,
                                   content.count("\n", 0, match.start()) + 1)
                    if stage:
                        images.add(stage.lower())
            elif name == ".gitmodules":
                self.issue("VENDORED_CODE", label, "发现 Git 子模块声明，需核对固定提交及实际交付内容", checksum)

    def discover_bom(self, label, content, checksum):
        if self.counts["standards_boms_discovered"] >= standards.MAX_DISCOVERED:
            self.counts["standards_boms_omitted"] += 1
            return
        try:
            document = json.loads(content)
        except (ValueError, RecursionError):
            document = None
        self.standard_boms.append(standards.inspect_bom(document, label, checksum, imported=False))
        self.counts["standards_boms_discovered"] += 1

    def font(self, label, data, checksum):
        metadata, gap = assets.font_metadata(data)
        if gap:
            self.issue("FONT_METADATA", label, gap, checksum)
        family, source = font_evidence.system_family(PurePosixPath(label).stem, filename=True)
        if family:
            self.issue("FONT_SYSTEM_FILE", label, "文件名与系统字库候选匹配 " + family, checksum,
                       rule=(*RULES["FONT_SYSTEM_FILE"][:3], source))
        for index, face in enumerate(metadata, start=1):
            self.counts["font_faces_parsed"] += 1
            flags = face["embedding_flags"]
            proof = " | ".join([f"子字体 {index}", face["family"][:100] or "名称缺失",
                                f"fsType=0x{flags:04x}" if flags is not None else "fsType 缺失",
                                *(face[key][:100] for key in ("postscript", "version", "manufacturer") if face[key])])
            self.issue("FONT_FACE_IDENTIFIED", label, proof, checksum)
            resolved, source = font_evidence.system_family(face["family"])
            if resolved and resolved != family:
                self.issue("FONT_SYSTEM_FILE", label, proof + " | 系统字库候选 " + resolved, checksum,
                           rule=(*RULES["FONT_SYSTEM_FILE"][:3], source))
            mode = flags & 0xF if flags is not None else None
            if mode == 2:
                self.issue("FONT_RESTRICTED", label, proof, checksum)
            elif mode != 0:
                self.issue("FONT_EMBEDDING", label, proof, checksum)
            if flags is not None:
                restrictions = [message for bit, message in ((0x100, "禁止子集化"), (0x200, "仅允许嵌入位图")) if flags & bit]
                if (flags & ~0x30E) or mode not in {0, 2, 4, 8}:
                    restrictions.append(f"OS/2 v{face['os2_version']} 存在保留位或多个嵌入模式位")
                if restrictions:
                    self.issue("FONT_EMBEDDING_FLAGS", label, proof + " | " + "、".join(restrictions), checksum)
            declared = OFL_VERSION.search(face["license"])
            if declared:
                self.license("OFL-" + declared[1], label, checksum, category="字体", detail=proof, certainty="字体元数据")
            restricted = business.PATTERNS["COMMERCIAL_RESTRICTION"][0].search(face["license"])
            if restricted or re.search(r"prohibited from embedding|不得嵌入", face["license"], re.I):
                self.issue("FONT_RESTRICTED", label, proof + " | 内嵌许可元数据含用途限制", checksum)

    def text_signals(self, label, name, category, content, checksum):
        if RIGHTS_NAME.match(name):
            recognized = next((license_id for expression, license_id in LICENSE_TEXT if re.search(expression, content[:32768], re.I)), "")
            if recognized:
                self.license(recognized, label, checksum, certainty="许可证文本特征")
                self.project_grant |= "/" not in label
            elif name.startswith(("license", "licence", "copying", "ofl", "eula")):
                self.issue("GRANT_UNRECOGNIZED", label, "独立许可文件需要人工识别", checksum)
            if EULA_NAME.match(name):
                self.issue("BINARY_PROVENANCE", label, "发现商业许可或 EULA 文件", checksum)
        markers = {}
        for match in MARKERS.finditer(content):
            expression = re.sub(r"\s*(?:\*/|-->)\s*$", "", match[1]).strip()
            if expression and expression not in markers:
                markers[expression] = content.count("\n", 0, match.start(1)) + 1
                self.license(expression, label, checksum, markers[expression])
            if len(markers) >= 20:
                self.skip("marker_limit", label)
                break
        if len(markers) > 1:
            self.issue("MULTIPLE_MARKERS", label, "同一文件发现多个不同的 SPDX 声明", checksum)
        parts = {part.lower() for part in PurePosixPath(label).parts[:-1]}
        if category == "code" and (parts & VENDOR):
            self.issue("VENDORED_CODE", label, "文件路径指向供应商或第三方代码目录", checksum)
        seen = set()
        families = set()
        styles = category == "code" or extension_is_style(label)
        compliance_patterns = business.line_patterns(label)
        for line_number, line in enumerate(content.splitlines(), 1):
            def signal(code, proof):
                if code not in seen:
                    self.issue(code, label, proof, checksum, line_number)
                    seen.add(code)

            header = line_number <= 100
            if header and NO_GRANT.search(line) and not markers and not RIGHTS_NAME.match(name):
                signal("NO_GRANT_NOTICE", "文件头含权利保留或未经授权禁止使用声明")
            if header and COPYRIGHT.search(line) and parts & VENDOR:
                signal("VENDORED_CODE", "第三方目录文件头含版权归属声明")
            if COPY_CONTEXT.search(line) and category in {"code", "architecture"}:
                signal("EXTERNAL_CODE", "代码或架构说明中存在外部来源措辞")
            if MARK_TOKENS.search(line) and category not in {"data", "font"}:
                signal("TRADEMARK_REVIEW", "检测到商标声明或符号")
            patent = PATENT_NUMBER.search(line)
            if patent:
                number = re.sub(r"\s+", "", patent[0]).upper()
                token = "patent:" + number
                if token not in seen:
                    self.issue("PATENT_REVIEW", label, "专利号候选 " + number, checksum, line_number, query=number)
                    seen.add(token)
            elif PATENT_TERM.search(line):
                signal("PATENT_REVIEW", "存在专利措辞，需确认对应功能和文件")
            if styles and FONT_SOURCE.search(line):
                signal("FONT_REFERENCE", "发现字库加载声明、字体内嵌或本地字库引用")
            if styles:
                for key, family, known, source in font_evidence.style_families(line):
                    identity = known or key
                    if identity in families:
                        continue
                    if len(families) >= 80:
                        signal("SCAN_GAP", "单文件字体族候选超过 80 项，请单独检查生成的样式清单")
                        break
                    families.add(identity)
                    code = "FONT_SYSTEM_REFERENCE" if known else "FONT_NAMED_REFERENCE"
                    rule = (*RULES[code][:3], source) if source else None
                    self.issue(code, label, "字库族名候选 " + family + (f" ({known})" if known else ""),
                               checksum, line_number, rule=rule)
            for code, pattern in compliance_patterns.items():
                if code not in seen and pattern.search(line):
                    if code == "COMMERCIAL_RESTRICTION" and (not self.context.commercial or not business.TERMS_FILE.match(name)):
                        self.issue(code, label, "检测到用途限制条款候选", checksum, line_number,
                                   ("review", *RULES[code][1:]))
                        seen.add(code)
                    else:
                        signal(code, "检测到与审查事项相关的条款或声明，核对文件原文和实际适用范围")
            for host, code in remote_assets(line):
                token = code + ":" + host
                if token not in seen:
                    detail = business.SERVICES.get(host, "外部资源")
                    self.issue(code, label, detail + "主机 " + host, checksum, line_number)
                    seen.add(token)

    def review_components(self):
        groups = defaultdict(list)
        resolved = set()
        for item in self.components:
            if item.scope != "project" and exact_version(item):
                resolved.add((item.ecosystem, package_name(item), str(PurePosixPath(item.path).parent)))
            if item.ecosystem and item.license and item.scope != "project" and exact_version(item):
                groups[(item.ecosystem, package_name(item), exact_version(item))].append(item)
        known_conflicts = set()
        for item in sorted(set(self.components), key=lambda entry: (entry.ecosystem, package_name(entry), entry.version, entry.path, entry.scope, entry.license)):
            sha = self.input_hashes.get(item.path, "")
            exact = exact_version(item)
            version = item.version if exact else ("" if not item.version else "（范围或来源引用）")
            name = safe_name(item.name)
            if not name:
                continue
            pkg = " ".join(filter(None, (item.ecosystem, name, version, "[" + item.scope + "]")))
            identity = (item.ecosystem, package_name(item), exact)
            known = groups.get(identity, [])
            distinct = {entry.license for entry in known}
            if item.license:
                limitation = len(distinct) > 1
                self.license(item.license, item.path, sha, category="软件依赖", detail=pkg)
                if limitation:
                    if identity not in known_conflicts:
                        self.issue("LICENSE_CONFLICT", item.path, pkg + " | " + " / ".join(sorted(distinct)), sha)
                        known_conflicts.add(identity)
            elif item.scope != "project" and not known and not (
                not exact and
                (item.ecosystem, package_name(item), str(PurePosixPath(item.path).parent)) in resolved
            ):
                self.issue("MISSING_LICENSE", item.path, pkg, sha)
            if item.scope == "project" and item.license and "/" not in item.path:
                self.project_grant = True

    def finish(self, approvals):
        self.review_components()
        ready_boms = sum(item["qualifies"] for item in self.standard_boms)
        if self.standards_profile == "enterprise" and not ready_boms:
            self.issue("STANDARD_SBOM_REQUIRED", "（发布证据）", "缺少满足本工具企业档关键字段和组件证据要求的显式导入 SBOM。")
        if self.category_counts["code"] and not self.project_grant:
            self.issue("PROJECT_GRANT", "（项目根目录）", "存在源代码，根许可证或受支持的项目级许可未识别")
        if not self.counts["scanned_files"] and not self.catalog:
            self.issue("SCAN_GAP", "（扫描目录）", "本次扫描未读取可识别文件或外部清单")
        for reason in sorted(self.skipped):
            code = "SCAN_EXCLUDED" if reason == "excluded" else "SCAN_GAP"
            proof = "{}: {}，示例 {}".format(reason, self.skipped[reason], "、".join(self.examples[reason]) or "无")
            self.issue(code, "（扫描范围）", proof, skip_reason=reason)
        records = sorted(self.findings.values(), key=lambda finding: (-LEVEL[finding["severity"]], finding["category"],
                                                                      finding["path"], finding["line"] or 0, finding["id"]))
        approval_status = self.apply_approvals(records, approvals)
        active = Counter(record["severity"] for record in records if not record.get("approval"))
        blockers = sum(count for severity, count in active.items() if LEVEL[severity] >= LEVEL[self.threshold])
        market_links = {market: MARKET[market] for market in self.context.markets if market in MARKET}
        market_links["WIPO"] = MARKET["WIPO"]
        return {
            "schema_version": 1, "scanner_version": VERSION, "project": self.root.name, "project_id": self.project_id,
            "as_of": self.as_of.isoformat(),
            "context": asdict(self.context), "gate": {"threshold": self.threshold, "blocked": bool(blockers), "blocking_count": blockers},
            "counts": dict(self.counts), "coverage": {"skipped": dict(self.skipped), "categories": dict(self.category_counts),
                                                      "exclude_globs": self.exclude, "limits": asdict(self.limits),
                                                      "imports": self.catalog, "local_reference": bool(self.reference),
                                                      "image_engine": bool(assets.Image), "font_engine": bool(assets.TTFont)},
            "component_records": len(self.components), "summary": {level: active[level] for level in LEVEL},
            "standards": {"profile": self.standards_profile, "qualifying_imports": ready_boms,
                          "license_catalog": {"license_ids": len(LICENSE_IDS), "exception_ids": len(EXCEPTION_IDS)},
                          "sboms": self.standard_boms, "declarations": self.standard_refs},
            "approval_status": approval_status, "market_links": market_links, "findings": records,
            "commercial_review": business.review_checklist(records),
        }

    def apply_approvals(self, records, approvals):
        result = {"applied": 0, "expired": 0, "unmatched": 0, "ineligible": 0}
        if not approvals:
            return result
        doc, checksum = evidence.json_file(approvals)
        result["sha256"] = checksum
        by_id = {record["id"]: record for record in records}
        seen = set()
        for row in evidence.validate_rows(doc, "approvals", 5000):
            identifier = evidence.required_text(row, "id")
            if not evidence.HEX64.fullmatch(identifier) or identifier in seen:
                raise ValueError("审批 ID 格式非法或重复")
            seen.add(identifier)
            expires = date.fromisoformat(evidence.required_text(row, "expires"))
            approval = {key: evidence.required_text(row, key, 500) for key in ("reviewer", "evidence", "reason", "expires")}
            record = by_id.get(identifier)
            if expires < self.as_of:
                result["expired"] += 1
            elif record is None:
                result["unmatched"] += 1
            elif record["code"] in NON_WAIVABLE:
                result["ineligible"] += 1
            else:
                result["applied"] += 1
                record["approval"] = approval
        return result


def safe_name(name):
    return name[:180] if re.fullmatch(r"[\w@./:+-]{1,180}", name) and "://" not in name else ""


def package_name(item):
    return re.sub(r"[-_.]+", "-", item.name.lower()) if item.ecosystem == "pypi" else item.name


def exact_version(item):
    candidate = item.version[1:] if item.ecosystem in {"golang", "composer"} and item.version.startswith("v") else item.version
    return candidate if DIGITS.fullmatch(candidate) else ""


def extension_is_style(path):
    return PurePosixPath(path).suffix.lower() in {".css", ".scss", ".sass", ".less", ".styl", ".html", ".htm",
                                                ".svg", ".vue", ".svelte", ".astro", ".qss", ".xaml"}


def remote_assets(line):
    for match in URL.finditer(line):
        try:
            url = urlsplit(match[0])
            host = url.hostname or ""
        except ValueError:
            continue
        if not re.fullmatch(r"[a-z0-9.-]{1,253}", host):
            continue
        if host in {"use.typekit.net", "p.typekit.net"}:
            yield host, "ADOBE_FONT_HOST"
        elif host in FONT_CDN or PurePosixPath(url.path).suffix.lower() in assets.FONTS:
            yield host, "FONT_REFERENCE"
        elif host in business.SERVICES:
            yield host, "SERVICE_TERMS_REVIEW"
        elif host in ASSET_CDN or URL_ASSET.search(url.path):
            yield host, "EXTERNAL_ASSET"


def scan(root, context=Context(), limits=Limits(), exclude=(), threshold="review", sboms=(), reference=None, approvals=None,
         as_of=None, project_id=None, standards_profile="standard"):
    root = Path(root).resolve(strict=True)
    exact_exclusions = list(exclude)
    for control in filter(None, (reference, approvals, *sboms)):
        try:
            exact_exclusions.append(Path(control).resolve().relative_to(root).as_posix())
        except ValueError:
            pass
    engine = Scan(root, context, limits, exact_exclusions, threshold, as_of, project_id, standards_profile)
    engine.controls(sboms, reference)
    engine.walk()
    return engine.finish(approvals)
