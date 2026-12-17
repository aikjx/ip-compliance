"""Portable reports and atomic publication of a complete report directory."""

import csv
import html
import io
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

LABELS = {"block": "禁用", "high": "高风险", "review": "待复核", "notice": "履约提示", "info": "信息"}
SCENARIOS = {"distribution": "对外交付", "saas": "在线服务", "internal": "内部使用"}
COLS = ("severity", "category", "code", "path", "line", "evidence", "license", "selected_branch",
        "recommendation", "owner", "source", "id", "sha256", "approval")


def escape(value):
    return html.escape(str(value), quote=True)


def json_text(report):
    return json.dumps(report, ensure_ascii=True, indent=2) + "\n"


def csv_cell(value):
    output = "" if value is None else json.dumps(value, ensure_ascii=False) if isinstance(value, dict) else str(value)
    return "'" + output if output.lstrip().startswith(("=", "+", "-", "@")) or output.startswith(("\t", "\r", "\n")) else output


def csv_text(report):
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(COLS)
    for finding in report["findings"]:
        writer.writerow([csv_cell(finding.get(key)) for key in COLS])
    return buffer.getvalue()


def verdict(report):
    return "需要处理" if report["gate"]["blocked"] else "已通过配置的发布门槛"


def standards_html(standards):
    rows = []
    for item in standards["sboms"]:
        summary = " · ".join(filter(None, [
            item["path"], (item["standard"] + " " + item["version"]).strip(), item["status_label"],
            f"缺版本 {item['missing_versions']}", f"缺有效许可声明 {item['missing_licenses']}",
            *item["structural_gaps"],
        ]))
        rows.append(f"<li>{escape(summary)}</li>")
    for item in standards["declarations"]:
        rows.append(f"<li>{escape(item['path'])}:{item['line']} · 声明引用 {escape(item['standard'])}</li>")
    details = "<ul>" + "".join(rows) + "</ul>" if rows else ""
    return (f"<section><h2>标准与证据</h2><p>档位 {escape(standards['profile'])} · "
            f"可用于企业发布门槛的 SBOM {standards['qualifying_imports']} 份</p>{details}</section>")


def html_text(report):
    records = []
    tips = {item["finding_id"]: item["action"] for item in report.get("model_advisory", {}).get("items", [])}
    for row in report["findings"]:
        loc = row["path"] + (f":{row['line']}" if row["line"] else "")
        source = '<p><a href="{}" rel="noreferrer">规则依据</a></p>'.format(escape(row["source"])) if row["source"] else ""
        approved = '<p class="approval">已审批 · {}</p>'.format(escape(json.dumps(row["approval"], ensure_ascii=False))) if row.get("approval") else ""
        action = '<p><strong>模型建议</strong> {}</p>'.format(escape(tips[row["id"]])) if row["id"] in tips else ""
        branch = '<p><strong>选用许可分支</strong> {}</p>'.format(escape(row["selected_branch"])) if row.get("selected_branch") else ""
        records.append(
            f'<article><h3><span class="{row["severity"]}">{LABELS[row["severity"]]}</span> {escape(row["category"])}'
            f'</h3><p><code>{escape(loc)}</code></p><p>{escape(row["evidence"])}</p>{branch}'
            f'<p><strong>整改</strong> {escape(row["recommendation"])}</p><p>负责人 {escape(row["owner"])}</p>'
            f'{source}{approved}{action}<details><summary>证据指纹</summary><p><code>{row["id"]}</code></p>'
            f'<p><code>{escape(row["sha256"])}</code></p></details></article>')
    market = " · ".join(f'<a href="{escape(url)}" rel="noreferrer">{escape(region)} {escape(label)}</a>'
                        for region, links in report["market_links"].items() for label, url in links.items())
    coverage = report["coverage"]
    imports = "、".join(item["kind"] + " " + item["path"] for item in coverage["imports"]) or "无"
    skipped = "、".join(f"{item} {count}" for item, count in coverage["skipped"].items()) or "无"
    summary = "".join(f"<div><strong>{report['summary'][key]}</strong><span>{label}</span></div>" for key, label in LABELS.items())
    model_status = report.get("model_advisory", {}).get("status")
    model_note = f" · 模型状态 {escape(model_status)}" if model_status else ""
    evidence_section = standards_html(report["standards"]) if "standards" in report else ""
    checklist = "".join(f"<li><strong>{escape(row['domain'])}</strong> · {row['signals']} 条信号 · "
                        f"{escape(row['review'])}</li>" for row in report.get("commercial_review", []))
    commercial_section = (f"<section><h2>商务与版权复核</h2><p>按实际用途及目标地区确认每项是否适用。</p>"
                          f"<ul>{checklist}</ul></section>") if checklist else ""
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>IPGuard 项目知识产权预检</title><style>
:root {{ font: 15px/1.6 system-ui, sans-serif; color: #162529; background: #f2f5f3; }}
body {{ max-width: 1000px; margin: auto; padding: 32px 24px; }}
h1, h2, h3, p {{ margin: 0 0 8px; }}
header, section, article {{ border: 1px solid #d8e0dc; background: #fff; border-radius: 10px; padding: 18px; margin-bottom: 14px; }}
header {{ border-top: 5px solid #176655; }}
.metrics {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(100px, 1fr)); gap: 10px; margin: 15px 0; }}
.metrics div {{ background: #edf3f0; padding: 10px 15px; border-radius: 8px; }}
.metrics strong, .metrics span {{ display: block; }}
.metrics strong {{ font-size: 26px; }}
code {{ overflow-wrap: anywhere; }}
a {{ color: #125747; }}
summary {{ cursor: pointer; }}
h3 span {{ background: #e8efec; padding: 2px 8px; border-radius: 5px; }}
h3 .block, h3 .high {{ color: #8b241c; background: #fdece8; }}
h3 .review {{ color: #664000; background: #fff0ce; }}
.approval {{ color: #145b4b; }}
</style></head>
<body><header><h1>知识产权与商用授权预检</h1><p>{escape(report['project'])} · {escape(report['as_of'])} · {escape(SCENARIOS[report['context']['scenario']])}
· {escape('、'.join(report['context']['markets']))}</p><p><strong>{verdict(report)}</strong> · {report['gate']['blocking_count']} 项达到门槛</p>
<div class="metrics">{summary}</div><p>报告用于发布前筛查。授权范围、目标市场商标、专利及合约条款须按证据复核。</p></header>
<section><h2>扫描覆盖</h2><p>扫描 {report['counts'].get('scanned_files',0)} 个文件 · 未分类 {report['counts'].get('unclassified_files',0)} 个 · 组件记录 {report['component_records']} · 已审批 {report['approval_status']['applied']}{model_note}</p>
<p>清单与参考库 {escape(imports)}</p><p>跳过与排除 {escape(skipped)}</p><p>登记机关 {market}</p></section>
{evidence_section}
{commercial_section}
<h2>发现与整改</h2>{''.join(records) or '<p>本次范围内未发现规则触发项。</p>'}</body></html>"""


def publish(report, output):
    parent = Path(output).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".pending-", dir=str(parent)) as staging:
        pending = Path(staging) / "report"
        pending.mkdir()
        target = parent / ("scan-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + Path(staging).name.rsplit("-", 1)[-1])
        (pending / "report.json").write_text(json_text(report), encoding="utf-8")
        (pending / "report.html").write_text(html_text(report), encoding="utf-8")
        (pending / "findings.csv").write_bytes(csv_text(report).encode("utf-8-sig"))
        os.rename(str(pending), str(target))
    return target
