"""Build offline install packages for Codex, CodeBuddy and WorkBuddy."""

import argparse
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
LAUNCHER = b"from ipguard.__main__ import cli\n\nif __name__ == '__main__':\n    raise SystemExit(cli())\n"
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
    local_paths = ("LICENSE", "mcp.json", "mcp_server.py", (SKILL / "SKILL.md").as_posix())
    engine = engine_files()
    plugin_files = {path: (ROOT / path).read_bytes() for path in local_paths}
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
<<<<<<< HEAD
    client_instructions = WORKBUDDY_INSTRUCTIONS.format(entrypoint="engine/run.py")
    workbuddy = {"SKILL.md": (skill_text + client_instructions).encode("utf-8"), "LICENSE": plugin_files["LICENSE"],
=======
    workbuddy = {"SKILL.md": (skill_text + WORKBUDDY_INSTRUCTIONS).encode("utf-8"), "LICENSE": plugin_files["LICENSE"],
>>>>>>> ebf567e3c272b5dee9bae3515cd22c00df62038c
                 "engine/run.py": LAUNCHER}
    workbuddy.update(("engine/" + path, data) for path, data in engine.items())
    workbuddy_zip = output / f"ip-compliance-workbuddy-{version}.zip"

    if not skill_text.startswith("---\n") or "\n---\n" not in skill_text[4:]:
        raise ValueError("通用 Skill 缺少有效的 frontmatter")
    header, body = skill_text[4:].split("\n---\n", maxsplit=1)
    market_fields = {**WORKBUDDY_MARKET_FIELDS, "version": version, "author": codebuddy_manifest["author"]["name"]}
    market_metadata = "\n".join(f"{key}: {json.dumps(value, ensure_ascii=False)}"
                                 for key, value in market_fields.items())
    market_skill = ("---\n" + header + "\n" + market_metadata + "\n---\n" + body
                    + WORKBUDDY_INSTRUCTIONS.format(entrypoint="scripts/run.py"))
    market_files = {"SKILL.md": market_skill.encode("utf-8"), "LICENSE": plugin_files["LICENSE"],
                    "scripts/run.py": LAUNCHER}
    market_files.update(("scripts/" + path, data) for path, data in engine.items())
    market_zip = output / f"ip-compliance-workbuddy-market-{version}.zip"
    zip_write(market_zip, {f"{SKILL.name}/{path}": data for path, data in market_files.items()})

    expert_source = ROOT / "channels/workbuddy-expert"
    expert_manifest = json.loads((expert_source / CODEBUDDY_MANIFEST).read_text(encoding="utf-8"))
    expert_manifest["version"] = version
    expert_paths = ("README.md", expert_manifest["avatar"], *expert_manifest["agents"])
    expert_paths = [Path(path).as_posix() for path in expert_paths]
    expert = {path: (expert_source / path).read_bytes() for path in expert_paths}
    expert[CODEBUDDY_MANIFEST] = (json.dumps(expert_manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    expert["LICENSE"] = plugin_files["LICENSE"]
    expert.update((f"{SKILL.as_posix()}/{path}", data) for path, data in market_files.items() if path != "LICENSE")
    expert_zip = output / f"ip-compliance-workbuddy-expert-{version}.zip"
    zip_write(expert_zip, expert)

    metadata = f"slug: {SLUG}\ndisplayName: 项目知识产权预检\nversion: {version}\nsummary: 本地扫描商用授权与项目标准证据\nlicense: MIT\n"
    publisher = dict(workbuddy)
    publisher["SKILL.md"] = ("---\n" + metadata + header + "\n---\n" + body + client_instructions).encode("utf-8")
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
                   "docs/PLUGIN.md", "examples/release-sample/art/demo-logo.svg",
                   "examples/release-sample/docs/architecture.md", "examples/release-sample/package.json",
                   "examples/release-sample/package-lock.json")
    local = {path: (ROOT / path).read_bytes() for path in local_paths}
    local.update(engine)
    local_zip = output / f"ip-compliance-local-{version}.zip"
    zip_write(local_zip, local)
<<<<<<< HEAD
    return codex_zip, workbuddy_zip, folder, codebuddy_zip, local_zip, market_zip, expert_zip
=======
    return codex_zip, workbuddy_zip, folder, codebuddy_zip, local_zip
>>>>>>> ebf567e3c272b5dee9bae3515cd22c00df62038c


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    for item in package(parser.parse_args().out.resolve()):
        print(item)


if __name__ == "__main__":
    main()
