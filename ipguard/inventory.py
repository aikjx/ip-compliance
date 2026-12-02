"""Read ecosystem metadata without invoking package managers."""

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import PurePosixPath

try:
    import tomllib
except ImportError:
    try:
        import tomli as tomllib
    except ImportError:
        tomllib = None

MANIFESTS = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "cargo.toml", "cargo.lock",
    "pyproject.toml", "poetry.lock", "uv.lock", "go.mod", "composer.json", "composer.lock",
    "pom.xml", "packages.lock.json", "project.assets.json", "pnpm-lock.yaml", "yarn.lock",
    "gemfile.lock", "pipfile.lock",
}
NEED_SBOM = {"pnpm-lock.yaml", "yarn.lock", "gemfile.lock"}


@dataclass(frozen=True)
class Component:
    name: str
    version: str = ""
    license: str = ""
    scope: str = "unknown"
    ecosystem: str = ""
    path: str = ""


def records(items):
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError("记录列表的结构不正确")
    return items


def value(item, key):
    candidate = item.get(key)
    return candidate if isinstance(candidate, str) else ""


def combine(items):
    parts = [part for part in items if part]
    return " AND ".join("(" + part + ")" for part in parts) if len(parts) > 1 else next(iter(parts), "")


def components(path, content):
    name = PurePosixPath(path).name.lower()
    results = []

    def add(package, version="", license_id="", scope="unknown", ecosystem="", location=path):
        if isinstance(package, str) and package.strip():
            results.append(Component(package, version if isinstance(version, str) else "",
                                     license_id if isinstance(license_id, str) else "", scope, ecosystem, location))

    if name in {"cargo.toml", "cargo.lock", "pyproject.toml", "poetry.lock", "uv.lock"}:
        if not tomllib:
            return results, "需要 Python 3.11+ 或 tomli 才能解析 TOML 元数据。"
        data = tomllib.loads(content)
        ecosystem = "cargo" if name.startswith("cargo.") else "pypi"
        if name.endswith(".lock"):
            for entry in records(data.get("package", [])):
                if ecosystem == "cargo" and not entry.get("source"):
                    continue
                add(entry.get("name"), value(entry, "version"), value(entry, "license"), ecosystem=ecosystem)
        elif name == "cargo.toml":
            pkg = data.get("package", {})
            if pkg and pkg.get("license"):
                add(pkg.get("name"), value(pkg, "version"), value(pkg, "license"), "project", ecosystem)
            for section, scope in (("dependencies", "runtime"), ("build-dependencies", "build"), ("dev-dependencies", "dev")):
                for dep, spec in pkg_dependencies(data, section).items():
                    add(spec.get("package", dep) if isinstance(spec, dict) else dep,
                        spec.get("version", "") if isinstance(spec, dict) else spec, scope=scope, ecosystem=ecosystem)
        else:
            project = data.get("project", {})
            poetry = data.get("tool", {}).get("poetry", {})
            add(project.get("name") or poetry.get("name"), project.get("version"), project.get("license") or poetry.get("license"), "project", ecosystem)
            for spec in project.get("dependencies", []):
                requirement(spec, add, "runtime")
            for group in project.get("optional-dependencies", {}).values():
                for spec in group:
                    requirement(spec, add, "optional")
            for dep, spec in poetry.get("dependencies", {}).items():
                if dep.lower() != "python":
                    add(dep, spec, scope="runtime", ecosystem=ecosystem)
    elif name in NEED_SBOM:
        return results, "该锁文件需导入 CycloneDX 或 SPDX JSON 以补齐版本和许可。"
    elif name == "go.mod":
        block = False
        replaced = False
        for line in content.splitlines():
            line = line.split("//", 1)[0].strip()
            if line.startswith("replace "):
                replaced = True
            if line == "require (":
                block = True
            elif line == ")":
                block = False
            elif block or line.startswith("require "):
                parts = re.sub(r"^require\s+", "", line).split()
                if len(parts) >= 2:
                    add(parts[0], parts[1], ecosystem="golang")
        if replaced:
            return results, "检测到 Go replace，需核对实际模块来源并导入最终构建清单。"
    elif name.startswith("requirements") and name.endswith(".txt"):
        ambiguous = False
        for line in content.splitlines():
            line = re.split(r"\s+#", line.strip(), maxsplit=1)[0]
            if not line or line.startswith("#"):
                continue
            if not requirement(line, add, "declared"):
                ambiguous = True
        if ambiguous:
            return results, "requirements 含 URL、递归引用或安装选项，需用解析后的 SBOM 补齐。"
    elif name == "pom.xml":
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", content, re.I):
            raise ValueError("XML 文档声明超出支持范围")
        root = ET.fromstring(content)
        for node in root.iter():
            node.tag = node.tag.rsplit("}", 1)[-1]
        add(root.findtext("artifactId"), root.findtext("version"), combine(
            node.findtext("name") for node in root.findall("./licenses/license")), "project", "maven")
        for node in root.findall("./dependencies/dependency"):
            group, artifact = node.findtext("groupId"), node.findtext("artifactId")
            if group and artifact:
                add(group + ":" + artifact, node.findtext("version"), scope=node.findtext("scope", "runtime"), ecosystem="maven")
    else:
        data = json.loads(content)
        if not isinstance(data, dict):
            raise ValueError("清单必须是 JSON 对象")
        if name == "package.json":
            add(data.get("name"), data.get("version"), data.get("license"), "project", "npm")
            for section, scope in (("dependencies", "runtime"), ("devDependencies", "dev"), ("optionalDependencies", "optional"), ("peerDependencies", "peer")):
                for dep, spec in data.get(section, {}).items():
                    add(dep, spec, scope=scope, ecosystem="npm")
        elif name in {"package-lock.json", "npm-shrinkwrap.json"}:
            if not ("packages" in data or "dependencies" in data or data.get("lockfileVersion") in {1, 2, 3}):
                raise ValueError("缺少 npm 锁文件结构")
            if "packages" in data:
                for key, entry in data["packages"].items():
                    if not key:
                        continue
                    if not isinstance(entry, dict):
                        raise ValueError("锁文件组件格式不正确")
                    dep = entry.get("name") or key.rsplit("node_modules/", 1)[-1]
                    scope = "linked" if entry.get("link") else "dev" if entry.get("dev") else "runtime"
                    add(dep, entry.get("version"), entry.get("license"), scope, "npm")
            else:
                def legacy(dependencies):
                    for dep, entry in dependencies.items():
                        add(dep, entry.get("version"), entry.get("license"), "dev" if entry.get("dev") else "runtime", "npm")
                        legacy(entry.get("dependencies", {}))
                legacy(data.get("dependencies", {}))
        elif name.startswith("composer"):
            if name.endswith(".lock"):
                for section, scope in (("packages", "runtime"), ("packages-dev", "dev")):
                    for entry in records(data.get(section, [])):
                        license_id = entry.get("license", [])
                        expression = " OR ".join(license_id) if isinstance(license_id, list) else license_id
                        add(entry.get("name"), entry.get("version"), expression, scope, "composer")
            else:
                license_id = data.get("license", [])
                add(data.get("name"), data.get("version"), " OR ".join(license_id) if isinstance(license_id, list) else license_id, "project", "composer")
                for section, scope in (("require", "runtime"), ("require-dev", "dev")):
                    for dep, spec in data.get(section, {}).items():
                        if "/" in dep:
                            add(dep, spec, scope=scope, ecosystem="composer")
        elif name == "packages.lock.json":
            for deps in data.get("dependencies", {}).values():
                for dep, entry in deps.items():
                    add(dep, entry.get("resolved"), scope="runtime", ecosystem="nuget")
        elif name == "project.assets.json":
            for key, entry in data.get("libraries", {}).items():
                if entry.get("type") == "package":
                    dep, _, version = key.partition("/")
                    add(dep, version, scope="runtime", ecosystem="nuget")
        elif name == "pipfile.lock":
            for key, scope in (("default", "runtime"), ("develop", "dev")):
                for dep, entry in data.get(key, {}).items():
                    add(dep, str(entry.get("version", "")).lstrip("="), scope=scope, ecosystem="pypi")
    return results, ""


def pkg_dependencies(data, section):
    merged = dict(data.get(section, {}))
    for platform in data.get("target", {}).values():
        for dep, spec in platform.get(section, {}).items():
            merged.setdefault(dep, spec)
    return merged


def requirement(spec, add, scope):
    match = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^]]+\])?\s*(.*)$", spec)
    if not match:
        return False
    name, constraint = match.groups()
    if constraint and not constraint.startswith((";", "=", "!", "~", "<", ">", "@")):
        return False
    exact = re.match(r"==([0-9A-Za-z][0-9A-Za-z._+-]*)(?=\s|;|$)", constraint)
    add(name, exact[1] if exact else constraint.split(";", 1)[0].strip(), scope=scope, ecosystem="pypi")
    return "@" not in constraint


def import_inventory(document, source):
    """Normalize external CycloneDX, SPDX 2.x and ScanCode JSON."""
    if not isinstance(document, dict):
        raise ValueError("导入文件必须是 JSON 对象")
    result = []
    if document.get("bomFormat") == "CycloneDX":
        def visit(entries):
            for item in records(entries):
                expressions = []
                for entry in records(item.get("licenses", [])):
                    license_id = entry.get("license", {})
                    expressions.append(value(entry, "expression") or value(license_id, "id") or value(license_id, "name"))
                ecosystem = ecosystem_of(value(item, "purl"))
                result.append(Component(value(item, "name"), value(item, "version"), combine(expressions),
                                        value(item, "scope") or "unknown", ecosystem, source))
                visit(item.get("components", []))
        visit(document.get("components", []))
        return result, [], "CycloneDX"
    if str(document.get("spdxVersion", "")).startswith("SPDX-2."):
        for item in records(document.get("packages", [])):
            purl = next((value(ext, "referenceLocator") for ext in records(item.get("externalRefs", []))
                         if value(ext, "referenceType") == "purl"), "")
            concluded = value(item, "licenseConcluded")
            declared = value(item, "licenseDeclared")
            valid = [expression for expression in dict.fromkeys((concluded, declared)) if expression not in {"", "NOASSERTION", "NONE"}]
            for expression in valid or [""]:
                result.append(Component(value(item, "name"), value(item, "versionInfo"), expression,
                                        "unknown", ecosystem_of(purl), source))
        file_expressions = [(value(entry, "fileName"), value(entry, "licenseConcluded"))
                            for entry in records(document.get("files", []))]
        return result, file_expressions, "SPDX 2.x"
    if "headers" in document and "files" in document:
        for item in records(document.get("packages", [])):
            result.append(Component(value(item, "name"), value(item, "version"), value(item, "declared_license_expression_spdx"),
                                    "unknown", ecosystem_of(value(item, "purl")), source))
        file_expressions = [(value(entry, "path"), value(entry, "detected_license_expression_spdx"))
                            for entry in records(document["files"])]
        return result, file_expressions, "ScanCode"
    raise ValueError("文件不是支持的 CycloneDX、SPDX 2.x 或 ScanCode JSON")


def ecosystem_of(purl):
    match = re.match(r"pkg:([a-z0-9.-]+)/", purl)
    return match[1] if match else ""
