"""一键发布：版本校验、全量测试、各平台打包、完整性校验、Git 推送与 GitHub Releases 上传。

用法：
    python scripts/release_all.py            # 完整发布
    python scripts/release_all.py --skip-tests
    python scripts/release_all.py --dry-run  # 只本地测试、打包、校验

只依赖 Python 3.8+ 标准库与 git；GitHub 凭证从本机 git credential helper 读取，不落盘、不打印。
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from zipfile import BadZipFile, ZipFile

ROOT = Path(__file__).resolve().parents[1]
REPO = "aikjx/ip-compliance"
API = "https://api.github.com"
UPLOAD = "https://uploads.github.com"
PUBLIC_BUNDLES = ("ipguard-chatgpt-free-1.0.0.zip", "ipguard-report-shop-1.0.0.zip")
REPORT_PRICE_CENTS = 100
REPORT_CURRENCY = "usd"
CONFLICT_MARKERS = (b"<<<<<<< ", b"=======", b">>>>>>> ")
TEXT_SUFFIXES = {".py", ".md", ".json", ".js", ".html", ".css", ".yml", ".yaml", ".txt", ".bat", ".sh"}
IGNORED_PARTS = {".git", "dist", "reports", "__pycache__", ".venv", "venv"}
REQUIRED_MEMBERS = {
    "codex": ("plugin.json", "mcp.json", "mcp_server.py", "skills/audit-project-ip/SKILL.md",
              "ipguard/__main__.py", "ipguard/__init__.py"),
    "workbuddy": ("SKILL.md", "engine/run.py"),
    "codebuddy": (".codebuddy-plugin/plugin.json", "mcp.json", "skills/audit-project-ip/SKILL.md",
                  "ipguard/__main__.py"),
    "local": ("README.md", "README.zh-CN.md", "start.bat", "start.sh", "ipguard/__main__.py"),
    "market": ("audit-project-ip/SKILL.md", "audit-project-ip/scripts/run.py"),
    "expert": (".codebuddy-plugin/plugin.json", "agents/ipguard-release-review.md",
               "avatars/expert.png", "skills/audit-project-ip/SKILL.md"),
    "chatgpt": ("plugin.json", "skills/review-ipguard-report/SKILL.md", "assets/ipguard.png"),
    "shop": ("report_shop.py", "shop_web/index.html", "shop_web/shop.js", "shop_web/shop.css"),
}


def step(index, total, message):
    print(f"[{index}/{total}] {message}", flush=True)


def run(command, check=True, capture=False):
    env = {**os.environ, "PYTHONUTF8": "1", "GIT_TERMINAL_PROMPT": "0"}
    result = subprocess.run(command, cwd=str(ROOT), env=env, text=True, encoding="utf-8",
                            errors="replace", capture_output=capture)
    if check and result.returncode != 0:
        if capture:
            sys.stderr.write((result.stdout or "") + (result.stderr or ""))
        raise RuntimeError("命令失败（exit %s）：%s" % (result.returncode, " ".join(command)))
    return result


def read_versions():
    plugin = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))["version"]
    codebuddy = json.loads((ROOT / ".codebuddy-plugin/plugin.json").read_text(encoding="utf-8"))["version"]
    match = re.fullmatch(r'VERSION = "([^"]+)"\s*', (ROOT / "ipguard/__init__.py").read_text(encoding="utf-8"))
    runtime = match[1] if match else ""
    if not re.fullmatch(r"\d+\.\d+\.\d+", plugin) or not (plugin == codebuddy == runtime):
        raise RuntimeError("版本不一致：plugin.json=%s codebuddy=%s ipguard=%s" % (plugin, codebuddy, runtime))
    return plugin


def check_conflicts():
    problems = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        if any(part in IGNORED_PARTS for part in path.relative_to(ROOT).parts):
            continue
        data = path.read_bytes()
        if b"\x00" in data:
            continue
        for marker in CONFLICT_MARKERS:
            if any(line.startswith(marker) for line in data.splitlines()):
                problems.append("%s 包含冲突标记 %s" % (path.relative_to(ROOT).as_posix(), marker.decode()))
                break
    if problems:
        raise RuntimeError("；".join(problems))


def run_tests():
    result = run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], capture=True)
    summary = [line for line in (result.stderr or "").splitlines() if line.startswith("Ran ") or line.strip() == "OK"]
    print("    " + " / ".join(summary) if summary else "    测试通过")
    return result


def build_packages():
    run([sys.executable, str(ROOT / "scripts/package_channels.py"), "--out", str(ROOT / "dist")])
    run([sys.executable, str(ROOT / "scripts/package_public.py"), "--out", str(ROOT / "dist")])


def expected_artifacts(version):
    return [
        ("codex", "ip-compliance-codex-%s.zip" % version),
        ("workbuddy", "ip-compliance-workbuddy-%s.zip" % version),
        ("codebuddy", "ip-compliance-codebuddy-plugin-%s.zip" % version),
        ("local", "ip-compliance-local-%s.zip" % version),
        ("market", "ip-compliance-workbuddy-market-%s.zip" % version),
        ("expert", "ip-compliance-workbuddy-expert-%s.zip" % version),
        ("chatgpt", PUBLIC_BUNDLES[0]),
        ("shop", PUBLIC_BUNDLES[1]),
    ]


REQUIRED_SKILL_FIELDS = ("slug", "version", "displayName", "summary", "display_name", "display_name_en",
                         "description_zh", "description_en")
SKILL_MEMBERS = {"workbuddy": "SKILL.md", "market": "audit-project-ip/SKILL.md",
                 "expert": "skills/audit-project-ip/SKILL.md"}


def frontmatter_fields(text):
    if not text.startswith("---") or "\n---" not in text[3:]:
        return {}
    block = text[3:].split("\n---", 1)[0]
    fields = {}
    for line in block.splitlines():
        if ":" in line and not line.startswith((" ", "\t", "-")):
            key, value = line.split(":", 1)
            fields[key.strip()] = value.strip().strip('"').strip("'")
    return fields


def verify_skill_frontmatter(label, text):
    fields = frontmatter_fields(text)
    missing = [key for key in REQUIRED_SKILL_FIELDS if not fields.get(key)]
    if missing:
        raise RuntimeError("%s 缺少 frontmatter 字段：%s" % (label, ", ".join(missing)))


def verify_artifacts(version, artifacts):
    dist = ROOT / "dist"
    for kind, name in artifacts:
        path = dist / name
        if not path.is_file() or path.stat().st_size == 0:
            raise RuntimeError("缺少发布产物：%s" % path)
        try:
            with ZipFile(path) as archive:
                if archive.testzip() is not None:
                    raise RuntimeError("压缩包 CRC 校验失败：%s" % name)
                members = set(archive.namelist())
                if kind in SKILL_MEMBERS:
                    verify_skill_frontmatter(name, archive.read(SKILL_MEMBERS[kind]).decode("utf-8"))
        except BadZipFile:
            raise RuntimeError("不是有效 ZIP：%s" % name)
        missing = [item for item in REQUIRED_MEMBERS[kind] if item not in members]
        if missing:
            raise RuntimeError("%s 缺少文件：%s" % (name, ", ".join(missing)))
        if kind != "local" and any(Path(item).name == "LICENSE" for item in members):
            raise RuntimeError("%s 包含不允许的无扩展名 LICENSE 文件" % name)
        limit = {"workbuddy": 2, "market": 3}.get(kind)
        if limit and any(len(Path(item).parts) > limit for item in members):
            raise RuntimeError("%s 目录层级超限：Skill 包仅支持两级目录结构" % name)
        if kind == "expert":
            prefix = "skills/audit-project-ip/"
            for item in members:
                if item.startswith(prefix) and len(Path(item[len(prefix):]).parts) > 2:
                    raise RuntimeError("%s 技能目录层级超限：%s" % (name, item))
    folder = dist / ("aikjx-ip-compliance-%s" % version)
    if not (folder / "SKILL.md").is_file() or not (folder / "engine/run.py").is_file():
        raise RuntimeError("SkillHub 发布目录不完整：%s" % folder)
    verify_skill_frontmatter(str(folder), (folder / "SKILL.md").read_text(encoding="utf-8"))
    print("    已验证 %d 个 ZIP 与 SkillHub 目录" % len(artifacts))


def verify_sample_scan(version):
    with tempfile.TemporaryDirectory() as temp:
        result = run([sys.executable, "-m", "ipguard", "scan", "examples/release-sample", "--out", temp],
                     check=False, capture=True)
        if result.returncode != 1:
            raise RuntimeError("示例扫描退出码应为 1，实际 %s：%s" % (result.returncode, result.stderr))
        reports = list(Path(temp).rglob("report.json"))
        if not reports:
            raise RuntimeError("示例扫描未生成 report.json")
        report = json.loads(reports[0].read_text(encoding="utf-8"))
        if report.get("scanner_version") != version or not report.get("gate", {}).get("blocked"):
            raise RuntimeError("示例扫描报告内容异常")
    print("    示例扫描通过：版本 %s，gate.blocked=true" % version)


def verify_pricing():
    sys.path.insert(0, str(ROOT))
    try:
        import report_shop
    finally:
        sys.path.pop(0)
    if report_shop.AMOUNT != REPORT_PRICE_CENTS or report_shop.CURRENCY != REPORT_CURRENCY:
        raise RuntimeError("报告站计价异常：%s %s" % (report_shop.AMOUNT, report_shop.CURRENCY))
    page = (ROOT / "shop_web/index.html").read_text(encoding="utf-8")
    if "$1.00" not in page:
        raise RuntimeError("报告站页面未展示 $1.00 价格")
    print("    计价校验通过：%s %s（%d 美分）/ 份报告" % (report_shop.CURRENCY.upper(),
                                                   report_shop.AMOUNT / 100, report_shop.AMOUNT))


def write_checksums(artifacts):
    dist = ROOT / "dist"
    lines = []
    for _, name in sorted(artifacts, key=lambda item: item[1]):
        digest = hashlib.sha256((dist / name).read_bytes()).hexdigest()
        lines.append("%s  %s" % (digest, name))
    checksum = dist / "SHA256SUMS"
    checksum.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return checksum


def git_token():
    payload = "protocol=https\nhost=github.com\n\n"
    result = subprocess.run(["git", "credential", "fill"], input=payload, text=True, encoding="utf-8",
                            capture_output=True)
    if result.returncode != 0:
        raise RuntimeError("读取 git 凭证失败：%s" % result.stderr.strip())
    fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    token = fields.get("password") or ""
    if not token:
        raise RuntimeError("未找到 GitHub 凭证，请先执行 gh auth login 或 git credential 配置 token")
    return token


def api_request(method, url, token, data=None, content_type="application/json", raw=False):
    headers = {
        "Authorization": "Bearer %s" % token,
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ipguard-release",
    }
    if data is not None:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            payload = response.read()
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")
        raise RuntimeError("GitHub API %s %s -> HTTP %s：%s" % (method, url, error.code, detail[:500]))
    if raw:
        return payload
    return json.loads(payload.decode("utf-8")) if payload else {}


def commit_and_tag(version):
    status = run(["git", "status", "--porcelain"], capture=True).stdout.strip()
    if status:
        run(["git", "add", "-A"])
        run(["git", "commit", "-m", "chore(release): v%s" % version])
    branch = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], capture=True).stdout.strip()
    run(["git", "push", "origin", branch])
    tag = "v%s" % version
    head = run(["git", "rev-parse", "HEAD"], capture=True).stdout.strip()
    existing = run(["git", "tag", "--list", tag], capture=True).stdout.strip()
    if existing:
        tagged = run(["git", "rev-parse", "%s^{commit}" % tag], capture=True).stdout.strip()
        if tagged != head:
            raise RuntimeError("本地标签 %s 已指向其他提交 %s，请提升版本号" % (tag, tagged[:8]))
    else:
        run(["git", "tag", "-a", tag, "-m", "Release %s" % tag])
    run(["git", "push", "origin", "refs/tags/%s" % tag])
    remote = run(["git", "ls-remote", "--tags", "origin", "refs/tags/%s" % tag], capture=True).stdout
    peeled = [line.split()[0] for line in remote.splitlines() if line.endswith("^{}")]
    if peeled and peeled[0] != head:
        raise RuntimeError("远端标签 %s 指向 %s，与 HEAD %s 不一致" % (tag, peeled[0][:8], head[:8]))
    print("    已推送 %s 与标签 %s（%s）" % (branch, tag, head[:8]))
    return tag


def release_body(version, artifacts):
    names = "\n".join("- `%s`" % name for _, name in artifacts)
    return (
        "IPGuard v%s\n\n"
        "本地离线项目知识产权预检：依赖许可、字体与素材授权、品牌与专利线索、企业 SBOM 证据。\n\n"
        "## 发布产物\n%s\n- `SHA256SUMS`\n\n"
        "## 独立报告站计价\n"
        "独立站按每份报告 USD 1.00（100 美分）单次结算，支付后 7 天内可重复下载。\n" % (version, names)
    )


def upsert_asset(token, release, path):
    name = path.name
    for asset in release.get("assets", []):
        if asset.get("name") == name:
            api_request("DELETE", "%s/repos/%s/releases/assets/%s" % (API, REPO, asset["id"]), token)
    url = "%s/repos/%s/releases/%s/assets?name=%s" % (
        UPLOAD, REPO, release["id"], urllib.parse.quote(name))
    content_type = "application/zip" if path.suffix == ".zip" else "text/plain; charset=utf-8"
    api_request("POST", url, token, data=path.read_bytes(), content_type=content_type)
    print("    已上传 %s" % name)


def publish_release(version, artifacts, checksum):
    token = git_token()
    tag = "v%s" % version
    try:
        release = api_request("GET", "%s/repos/%s/releases/tags/%s" % (API, REPO, tag), token)
    except RuntimeError as error:
        if "HTTP 404" not in str(error):
            raise
        payload = json.dumps({
            "tag_name": tag,
            "target_commitish": "main",
            "name": "IPGuard %s" % tag,
            "body": release_body(version, artifacts),
            "draft": False,
            "prerelease": False,
        }).encode("utf-8")
        release = api_request("POST", "%s/repos/%s/releases" % (API, REPO), token, data=payload)
    dist = ROOT / "dist"
    for _, name in artifacts:
        upsert_asset(token, release, dist / name)
    upsert_asset(token, release, checksum)
    return release.get("html_url", "https://github.com/%s/releases/tag/%s" % (REPO, tag))


def checklist_text(version, artifacts):
    lines = [
        "# 投稿清单 · IPGuard v%s" % version,
        "",
        "完整平台说明见 `docs/PUBLISH.md`。",
        "",
        "## 已自动完成",
        "- GitHub Releases：全部 ZIP 与 `SHA256SUMS` 已上传到标签 `v%s`" % version,
        "- Codex 自定义目录：`codex plugin marketplace add aikjx/ip-compliance --ref v%s`，"
        "再执行 `codex plugin add ip-compliance@aikjx-tools`" % version,
        "- 独立报告站计价：USD 1.00 / 份报告（100 美分），支付后 7 天可重复下载",
        "",
        "## 需要网页后台人工提交（平台未提供上传 API）",
        "",
        "| 平台 | 上传文件 | 入口 | 字段/备注 |",
        "| --- | --- | --- | --- |",
        "| OpenAI ChatGPT 插件（免费报告复核） | `%s` | https://developers.openai.com/plugins/deploy/submission | 名称 IPGuard Project IP Review；起始问题：帮我整理这份 IPGuard 报告里阻挡发布的发现和复核动作 |" % PUBLIC_BUNDLES[0],
        "| OpenAI Codex 本地 MCP 插件 | `ip-compliance-codex-%s.zip` | https://developers.openai.com/plugins/deploy/submission | 需已验证开发者身份及本地 MCP 投稿批准；连接方式 stdio |" % version,
        "| WorkBuddy 开放平台技能投稿 | `ip-compliance-workbuddy-market-%s.zip` | https://open.workbuddy.cn/docs/skill | SKILL.md 已内嵌中英文展示字段与版本 |" % version,
        "| WorkBuddy「配置专家」 | `ip-compliance-workbuddy-expert-%s.zip` | https://open.workbuddy.cn/docs/expert | 根目录含 `.codebuddy-plugin/plugin.json`、Agent 与头像 |" % version,
        "| SkillHub 免费技能投稿 | 目录 `aikjx-ip-compliance-%s` | https://skillhub.cn/tutorials | 需支持 publish 的发行版 CLI 或网页后台；本机 CLI 可能仅支持本地安装 |" % version,
        "",
        "## 本地导入 / 独立部署",
        "",
        "- CodeBuddy 或 WorkBuddy 插件导入：`ip-compliance-codebuddy-plugin-%s.zip`" % version,
        "- WorkBuddy 独立技能上传：`ip-compliance-workbuddy-%s.zip`" % version,
        "- 独立本地工作台与 CLI：`ip-compliance-local-%s.zip`" % version,
        "- 独立报告站（USD 1.00/份）：解压 `%s` 后以生产 WSGI 加载 `report_shop:from_environment()`，"
        "配置 `IPGUARD_PUBLIC_ORIGIN`、`IPGUARD_SHOP_DB`、`STRIPE_SECRET_KEY`、`STRIPE_WEBHOOK_SECRET`，"
        "Webhook 订阅 `checkout.session.completed` 与 `checkout.session.async_payment_succeeded`。" % PUBLIC_BUNDLES[1],
        "",
        "## 产物校验",
        "",
        "以下文件均已列入 `SHA256SUMS`：",
        "",
        *["- `%s`" % name for _, name in sorted(artifacts, key=lambda item: item[1])],
        "",
    ]
    return "\n".join(lines)


def write_checklist(version, artifacts):
    path = ROOT / "dist/SUBMISSION-CHECKLIST.md"
    path.write_text(checklist_text(version, artifacts), encoding="utf-8")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="只做本地测试、打包、校验，不提交不推送")
    parser.add_argument("--skip-tests", action="store_true", help="跳过单元测试")
    args = parser.parse_args()
    total = 7 if args.dry_run else 8
    index = 0

    index += 1
    step(index, total, "版本与冲突标记检查")
    version = read_versions()
    check_conflicts()
    print("    版本 %s，无冲突标记" % version)

    if not args.skip_tests:
        index += 1
        step(index, total, "运行全量单元测试")
        run_tests()
    else:
        total -= 1

    index += 1
    step(index, total, "构建各平台发布包")
    build_packages()

    index += 1
    step(index, total, "校验发布包、示例扫描与 USD 1.00 计价")
    artifacts = expected_artifacts(version)
    verify_artifacts(version, artifacts)
    verify_sample_scan(version)
    verify_pricing()
    checksum = write_checksums(artifacts)
    checklist = write_checklist(version, artifacts)

    index += 1
    step(index, total, "生成校验清单")
    print("    %s" % checksum.relative_to(ROOT).as_posix())
    print("    %s" % checklist.relative_to(ROOT).as_posix())

    if args.dry_run:
        print("\n试运行完成（未提交、未推送、未上传）。")
        return 0

    index += 1
    step(index, total, "提交并推送 Git 分支与标签")
    tag = commit_and_tag(version)

    index += 1
    step(index, total, "上传 GitHub Releases 资产")
    url = publish_release(version, artifacts, checksum)
    print("    %s" % url)

    index += 1
    step(index, total, "输出各 AI 插件平台投稿清单")
    print("\n已发布 v%s（标签 %s）。" % (version, tag))
    print("投稿清单：%s" % checklist)
    print("独立报告站：USD 1.00 / 份（100 美分），支付后 7 天可重复下载。")
    print("OpenAI / WorkBuddy / SkillHub 无公开上传 API，请按清单逐项在后台提交。")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as error:
        sys.stderr.write("发布失败：%s\n" % error)
        raise SystemExit(1)
