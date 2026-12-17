"""Build offline install packages for Codex, CodeBuddy and WorkBuddy."""

import argparse
import base64
import io
import json
import os
import re
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
SKILL = Path("skills/audit-project-ip")
CODEBUDDY_MANIFEST = ".codebuddy-plugin/plugin.json"
SLUG = "aikjx-ip-compliance"
LICENSE_NAME = "LICENSE.md"
LAUNCHER_TEMPLATE = '''"""Self-contained IPGuard runner for two-level skill packages."""

import base64
import hashlib
import io
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

_ENGINE = (
@ENGINE@
)


def _engine_root():
    data = base64.b64decode(_ENGINE)
    digest = hashlib.sha256(data).hexdigest()[:16]
    target = Path(tempfile.gettempdir()) / ("ipguard-skill-" + digest)
    if (target / "ipguard" / "__main__.py").is_file():
        return target
    staging = Path(tempfile.mkdtemp(prefix="ipguard-skill-"))
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        archive.extractall(str(staging))
    try:
        os.replace(str(staging), str(target))
    except OSError:
        if (target / "ipguard" / "__main__.py").is_file():
            shutil.rmtree(str(staging), ignore_errors=True)
            return target
        return staging
    return target


if __name__ == "__main__":
    sys.path.insert(0, str(_engine_root()))
    from ipguard.__main__ import cli
    sys.exit(cli())
'''
WORKBUDDY_INSTRUCTIONS = (
    "\n## WorkBuddy 离线运行\n\n"
    "从当前技能安装目录运行 python {entrypoint} scan <授权项目目录>。企业发布扫描请使用 "
    "--standards-profile enterprise --sbom <受控构建SBOM>。已安装 MCP 时可直接调用其工具。"
    "本技能在本机读取授权路径并生成证据报告。\n"
)
WORKBUDDY_MARKET_FIELDS = {
    "display_name": "IPGuard 项目知识产权预检",
    "display_name_en": "IPGuard Project IP Review",
    "description_zh": "离线排查项目中的第三方依赖、字体、图片等资产的商用授权线索，列出证据与整改建议。",
    "description_en": "Scan a local project for dependency licenses, font rights, and other IP risks. Locate evidence and prioritize remediation.",
    "examples_zh": ["预检当前项目的字体与依赖授权，列出发布前需要整改的事项。"],
    "examples_en": ["Review this project's font and dependency licenses before release and prioritize fixes."],
}
SKILL_COMMON_FIELDS = {
    "slug": SLUG,
    **WORKBUDDY_MARKET_FIELDS,
    "displayName": "IPGuard 项目知识产权预检",
    "summary": "本地扫描商用授权与项目标准证据",
}


def zip_write(out, items):
    with tempfile.TemporaryDirectory(dir=str(out.parent)) as staging:
        staged = Path(staging) / out.name
        with ZipFile(staged, "w", compression=ZIP_DEFLATED) as bundle:
            for name, data in sorted(items.items()):
                entry = ZipInfo(name)
                entry.compress_type = ZIP_DEFLATED
                entry.external_attr = 0o100644 << 16
                bundle.writestr(entry, data)
        with ZipFile(staged) as bundle:
            if bundle.testzip() is not None or set(bundle.namelist()) != set(items):
                raise ValueError("发布包校验失败")
        os.replace(staged, out)


def engine_files():
    return {path.relative_to(ROOT).as_posix(): path.read_bytes()
            for path in (ROOT / "ipguard").rglob("*")
            if path.is_file() and path.suffix in {".py", ".js", ".html", ".css"} and "__pycache__" not in path.parts}


def build_launcher():
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as bundle:
        for name, data in sorted(engine_files().items()):
            entry = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = ZIP_DEFLATED
            entry.external_attr = 0o100644 << 16
            bundle.writestr(entry, data)
    encoded = base64.b64encode(buffer.getvalue()).decode("ascii")
    payload = "\n".join('    "%s"' % encoded[index:index + 100] for index in range(0, len(encoded), 100))
    return LAUNCHER_TEMPLATE.replace("@ENGINE@", payload).encode("utf-8")


def package(output):
    manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
    version = manifest["version"]
    runtime_version = re.fullmatch(r'VERSION = "([^"]+)"\s*', (ROOT / "ipguard/__init__.py").read_text(encoding="utf-8"))
    if not re.fullmatch(r"\d+\.\d+\.\d+", version) or not runtime_version or runtime_version[1] != version:
        raise ValueError("插件与运行时版本必须一致")
    codebuddy_data = (ROOT / CODEBUDDY_MANIFEST).read_bytes()
    codebuddy_manifest = json.loads(codebuddy_data)
    if any(codebuddy_manifest[key] != manifest[key] for key in ("name", "version")):
        raise ValueError("CodeBuddy 插件名称和版本必须与通用插件清单一致")

    output.mkdir(parents=True, exist_ok=True)
    local_paths = ("mcp.json", "mcp_server.py", (SKILL / "SKILL.md").as_posix())
    engine = engine_files()
    plugin_files = {path: (ROOT / path).read_bytes() for path in local_paths}
    plugin_files[LICENSE_NAME] = (ROOT / "LICENSE").read_bytes()
    plugin_files.update(engine)
    codex_fields = ("plugin.json", (SKILL / "agents/openai.yaml").as_posix())
    codex = {**plugin_files, **{path: (ROOT / path).read_bytes() for path in codex_fields}}
    codex_zip = output / f"ip-compliance-codex-{version}.zip"
    codebuddy = {**plugin_files, CODEBUDDY_MANIFEST: codebuddy_data,
                 "README.md": (ROOT / "docs/PLUGIN.md").read_bytes(),
                 "docs/FONT-BUSINESS.md": (ROOT / "docs/FONT-BUSINESS.md").read_bytes(),
                 "requirements-optional.txt": (ROOT / "requirements-optional.txt").read_bytes()}
    codebuddy_zip = output / f"ip-compliance-codebuddy-plugin-{version}.zip"

    skill_text = (ROOT / SKILL / "SKILL.md").read_text(encoding="utf-8")
    if not skill_text.startswith("---\n") or "\n---\n" not in skill_text[4:]:
        raise ValueError("通用 Skill 缺少有效的 frontmatter")
    header, body = skill_text[4:].split("\n---\n", maxsplit=1)
    market_fields = {**SKILL_COMMON_FIELDS, "version": version, "author": codebuddy_manifest["author"]["name"],
                     "license": "MIT"}
    market_metadata = "\n".join(f"{key}: {json.dumps(value, ensure_ascii=False)}"
                                 for key, value in market_fields.items())
    launcher = build_launcher()
    client_instructions = WORKBUDDY_INSTRUCTIONS.format(entrypoint="engine/run.py")
    workbuddy_skill = ("---\n" + header + "\n" + market_metadata + "\n---\n" + body + client_instructions)
    workbuddy = {"SKILL.md": workbuddy_skill.encode("utf-8"), LICENSE_NAME: plugin_files[LICENSE_NAME],
                 "engine/run.py": launcher}
    workbuddy_zip = output / f"ip-compliance-workbuddy-{version}.zip"

    market_skill = ("---\n" + header + "\n" + market_metadata + "\n---\n" + body
                    + WORKBUDDY_INSTRUCTIONS.format(entrypoint="scripts/run.py"))
    market_files = {"SKILL.md": market_skill.encode("utf-8"), LICENSE_NAME: plugin_files[LICENSE_NAME],
                    "scripts/run.py": launcher}
    market_zip = output / f"ip-compliance-workbuddy-market-{version}.zip"
    zip_write(market_zip, {f"{SKILL.name}/{path}": data for path, data in market_files.items()})

    expert_source = ROOT / "channels/workbuddy-expert"
    expert_manifest = json.loads((expert_source / CODEBUDDY_MANIFEST).read_text(encoding="utf-8"))
    expert_manifest["version"] = version
    expert_paths = ("README.md", expert_manifest["avatar"], *expert_manifest["agents"])
    expert_paths = [Path(path).as_posix() for path in expert_paths]
    expert = {path: (expert_source / path).read_bytes() for path in expert_paths}
    expert[CODEBUDDY_MANIFEST] = (json.dumps(expert_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    expert[LICENSE_NAME] = plugin_files[LICENSE_NAME]
    expert.update((f"{SKILL.as_posix()}/{path}", data) for path, data in market_files.items() if path != LICENSE_NAME)
    expert_zip = output / f"ip-compliance-workbuddy-expert-{version}.zip"
    zip_write(expert_zip, expert)

    publisher = dict(workbuddy)
    publisher["SKILL.md"] = ("---\n" + header + "\n" + market_metadata + "\n---\n" + body
                             + client_instructions).encode("utf-8")
    folder = output / f"{SLUG}-{version}"
    if folder.exists():
        existing = {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}
        if existing != publisher:
            raise ValueError("指定版本的 SkillHub 发布目录已存在且内容不同，请选择新输出目录")
    else:
        with tempfile.TemporaryDirectory(dir=str(output)) as staging:
            staged = Path(staging) / folder.name
            for name, data in publisher.items():
                path = staged / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            os.replace(staged, folder)
    zip_write(codex_zip, codex)
    zip_write(workbuddy_zip, workbuddy)
    zip_write(codebuddy_zip, codebuddy)
    local_paths = ("README.md", "README.zh-CN.md", "LICENSE", "CHANGELOG.md", "CONTRIBUTING.md",
                   "requirements-optional.txt", "start.bat", "start.sh", "docs/ADOPTION.md",
                   "docs/COVERAGE.md", "docs/ENTERPRISE.md", "docs/FONT-BUSINESS.md", "docs/GROWTH.md", "docs/MODEL-INTEGRATION.md",
                   "docs/PLUGIN.md", "docs/PUBLISH.md", "examples/release-sample/art/demo-logo.svg",
                   "examples/release-sample/docs/architecture.md", "examples/release-sample/package.json",
                   "examples/release-sample/package-lock.json")
    local = {path: (ROOT / path).read_bytes() for path in local_paths}
    local.update(engine)
    local_zip = output / f"ip-compliance-local-{version}.zip"
    zip_write(local_zip, local)
    return codex_zip, workbuddy_zip, folder, codebuddy_zip, local_zip, market_zip, expert_zip


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    for item in package(parser.parse_args().out.resolve()):
        print(item)


if __name__ == "__main__":
    main()
