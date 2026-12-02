"""Build offline install packages for Codex and WorkBuddy from the project tree."""

import argparse
import json
import os
import re
import tempfile
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
SKILL = Path("skills/audit-project-ip")
SLUG = "aikjx-ip-compliance"
LAUNCHER = b"from ipguard.__main__ import cli\n\nif __name__ == '__main__':\n    raise SystemExit(cli())\n"
WORKBUDDY_INSTRUCTIONS = (
    "\n## WorkBuddy 离线运行\n\n"
    "从当前技能安装目录运行 python engine/run.py scan <授权项目目录>。企业发布扫描请使用 "
    "--standards-profile enterprise --sbom <受控构建SBOM>。已安装 MCP 时可直接调用其工具。"
    "本技能在本机读取授权路径并生成证据报告。\n"
)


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
    output.mkdir(parents=True, exist_ok=True)
    local_paths = ("LICENSE", "plugin.json", "mcp.json", "mcp_server.py", (SKILL / "SKILL.md").as_posix(),
                   (SKILL / "agents/openai.yaml").as_posix())
    engine = engine_files()
    codex = {path: (ROOT / path).read_bytes() for path in local_paths}
    codex.update(engine)
    codex_zip = output / f"ip-compliance-codex-{version}.zip"

    skill_text = (ROOT / SKILL / "SKILL.md").read_text(encoding="utf-8")
    workbuddy = {"SKILL.md": (skill_text + WORKBUDDY_INSTRUCTIONS).encode("utf-8"), "LICENSE": codex["LICENSE"],
                 "engine/run.py": LAUNCHER}
    workbuddy.update(("engine/" + path, data) for path, data in engine.items())
    workbuddy_zip = output / f"ip-compliance-workbuddy-{version}.zip"

    if not skill_text.startswith("---\n") or "\n---\n" not in skill_text[4:]:
        raise ValueError("通用 Skill 缺少有效的 frontmatter")
    header, body = skill_text[4:].split("\n---\n", maxsplit=1)
    metadata = f"slug: {SLUG}\ndisplayName: 项目知识产权预检\nversion: {version}\nsummary: 本地扫描商用授权与项目标准证据\nlicense: MIT\n"
    publisher = dict(workbuddy)
    publisher["SKILL.md"] = ("---\n" + metadata + header + "\n---\n" + body + WORKBUDDY_INSTRUCTIONS).encode("utf-8")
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
    return codex_zip, workbuddy_zip, folder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    for item in package(parser.parse_args().out.resolve()):
        print(item)


if __name__ == "__main__":
    main()
