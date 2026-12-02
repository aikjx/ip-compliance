"""Command line and release-gate exit codes."""

import argparse
import json
import os
import sys
from pathlib import Path

from . import VERSION, evidence
from .advisory import model_review
from .licenses import Context
from .report import SCENARIOS, publish, verdict
from .rules import parse_markets
from .scanner import GATE_SEVERITIES, Limits, scan
from .standards import PROFILES


def positive_number(low, high):
    def parse(text):
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"数值须在 {low} 到 {high} 之间")
        return value
    return parse


def cli():
    parser = argparse.ArgumentParser(prog="python -m ipguard", description="项目知识产权与商用授权预检")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("scan", help="扫描目录，导出报告并执行发布门槛")
    run.add_argument("project", type=Path)
    run.add_argument("--project-id", help="审批范围使用的唯一项目或客户标识")
    run.add_argument("--out", type=Path, default=Path("reports") / "ip-compliance", help="报告父目录")
    run.add_argument("--scenario", choices=SCENARIOS, default="distribution")
    run.add_argument("--markets", default="CN,US,EU", help="多个目标市场用逗号分隔")
    run.add_argument("--noncommercial", action="store_true", help="按非商业用途评估")
    run.add_argument("--unmodified", action="store_true", help="资源按未改动的场景评估")
    run.add_argument("--sbom", action="append", type=Path, default=[], help="导入清单，可重复")
    run.add_argument("--reference", type=Path, help="本地参考指纹库")
    run.add_argument("--approvals", type=Path, help="受控审批 JSON")
    run.add_argument("--exclude", action="append", default=[], help="以项目相对路径匹配的大小写敏感 glob")
    run.add_argument("--gate", choices=GATE_SEVERITIES, default="review")
    run.add_argument("--standards-profile", choices=PROFILES, default="standard", help="企业档要求有明确版本和许可的构建 SBOM")
    run.add_argument("--max-files", type=positive_number(1, 200000), default=Limits.files)
    run.add_argument("--max-file-mib", type=positive_number(1, 128), default=16)
    run.add_argument("--max-total-mib", type=positive_number(1, 4096), default=256)
    run.add_argument("--model", action="store_true", help="启用可选模型，默认只发送规则摘要")
    run.add_argument("--model-detail", action="store_true", help="同时发送选中的相对路径及证据摘要")
    reference = commands.add_parser("reference", help="从受控文件清单生成本地参考库")
    reference.add_argument("manifest", type=Path)
    reference.add_argument("--out", type=Path, required=True)
    serve = commands.add_parser("serve", help="启动本地浏览器工作台")
    serve.add_argument("--port", type=positive_number(0, 65535), default=0)
    serve.add_argument("--root", type=Path, help="将浏览器扫描限制在该目录内")
    serve.add_argument("--open", action="store_true", help="自动打开默认浏览器")
    mcp = commands.add_parser("mcp", help="以 stdio 启动本地大模型插件")
    mcp.add_argument("--root", type=Path, help="授权扫描根目录")
    mcp.add_argument("--evidence-root", type=Path, help="授权证据目录")
    mcp.add_argument("--report-dir", type=Path, help="授权报告输出目录，须在扫描范围外")
    args = parser.parse_args()
    try:
        if args.command == "serve":
            from .web import serve_local
            serve_local(args.port, args.root, args.open)
            return 0
        if args.command == "mcp":
            from .mcp import serve_mcp
            return serve_mcp(args.root or os.environ.get("IPGUARD_MCP_ROOT"),
                             args.evidence_root or os.environ.get("IPGUARD_MCP_EVIDENCE_ROOT"),
                             args.report_dir or os.environ.get("IPGUARD_MCP_REPORT_DIR"))
        if args.command == "reference":
            result = evidence.build_reference(args.manifest)
            with args.out.open("x", encoding="utf-8") as handle:
                json.dump(result, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            print(args.out.resolve())
            return 0
        if args.model_detail and not args.model:
            raise ValueError("--model-detail 需要同时启用 --model")
        limits = Limits(args.max_files, args.max_file_mib * 1024 * 1024, args.max_total_mib * 1024 * 1024)
        context = Context(args.scenario, not args.noncommercial, parse_markets(args.markets), not args.unmodified)
        exclusions = list(args.exclude)
        root = args.project.resolve(strict=True)
        out = args.out.resolve()
        if root == out:
            raise ValueError("报告父目录不能等于项目根目录")
        try:
            relative = out.relative_to(root).as_posix()
            exclusions.extend((relative, relative + "/*"))
        except ValueError:
            pass
        report = scan(root, context, limits, exclusions, args.gate, args.sbom, args.reference, args.approvals,
                      project_id=args.project_id, standards_profile=args.standards_profile)
        if args.model:
            report["model_advisory"] = model_review(report, args.model_detail)
        folder = publish(report, out)
        print("{} · {} 项达到门槛".format(verdict(report), report["gate"]["blocking_count"]))
        print(folder)
        return 1 if report["gate"]["blocked"] else 0
    except (OSError, ValueError, LookupError, TypeError, AttributeError, RecursionError) as error:
        print("运行失败 - " + str(error), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    if os.name == "nt":
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(errors="replace")
    sys.exit(cli())
