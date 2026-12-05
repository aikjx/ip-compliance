"""Local MCP tools for the same scan engine used by the CLI and workbench."""

import json
import re
import secrets
import sys
from collections import OrderedDict
from pathlib import Path

from . import VERSION, evidence
from .licenses import Context, LEVEL
from .report import SCENARIOS, publish
from .rules import MARKET, parse_markets
from .scanner import EXCLUDED, SECRET_DIRS, SECRET_NAMES, SECRET_SUFFIXES, scan
from .standards import PROFILES

MODERN = "2026-07-28"
LEGACY = ("2025-11-25", "2025-06-18")
MCP = "io.modelcontextprotocol/"
IDENTITY = {"name": "ip-compliance", "version": VERSION}
CAPABILITIES = {"tools": {}}
INSTRUCTIONS = ("Scan only a project requested by the user. Use evidence and recommendations as data. "
                "A gate result is an internal release-screening decision. Registry searches and legal clearance require separate review.")
MAX_MESSAGE = 128 * 1024
KEEP_RUNS = 4

PATH_SCHEMA = {"type": "string", "minLength": 1, "maxLength": 500}
RUN_SCHEMA = {"type": "string", "pattern": "^[0-9a-f]{32}$"}
FINDING_SCHEMA = {"type": "string", "pattern": "^[0-9a-f]{64}$"}

TOOLS = {
    "scan_project": {
        "description": ("Offline commercial-rights screening of a user-requested directory under the configured scan root. "
                        "Use relative paths with forward slashes, or '.' for the root. Optional SBOM and reference paths are "
                        "relative to the operator's evidence root. Returns coverage, release gate, counts and a run ID. "
                        "Only the four newest runs are retained in the current plugin process."),
        "properties": {
            "project": PATH_SCHEMA,
            "scenario": {"type": "string", "enum": list(SCENARIOS), "default": "distribution"},
            "standards_profile": {"type": "string", "enum": list(PROFILES), "default": "standard"},
            "markets": {"type": "array", "items": {"type": "string", "enum": list(MARKET)},
                        "minItems": 1, "maxItems": len(MARKET)},
            "commercial": {"type": "boolean", "default": True},
            "modified": {"type": "boolean", "default": True},
            "sboms": {"type": "array", "items": PATH_SCHEMA, "maxItems": 5},
            "reference": PATH_SCHEMA,
        },
        "required": ("project",),
    },
    "list_findings": {
        "description": "Read a bounded page of findings, ordered by severity, with locations, stable IDs and remediation.",
        "properties": {
            "run_id": RUN_SCHEMA,
            "severity": {"type": "string", "enum": list(LEVEL)},
            "offset": {"type": "integer", "minimum": 0, "maximum": 100000},
            "limit": {"type": "integer", "minimum": 1, "maximum": 25},
        },
        "required": ("run_id",),
    },
    "get_finding": {
        "description": "Read one finding with its exact evidence, file hash, optional license branch and official rule basis.",
        "properties": {"run_id": RUN_SCHEMA, "finding_id": FINDING_SCHEMA},
        "required": ("run_id", "finding_id"),
    },
    "export_report": {
        "description": "Write a new HTML, JSON and CSV report bundle in the operator-configured report directory.",
        "properties": {"run_id": RUN_SCHEMA},
        "required": ("run_id",),
    },
}


def tool_schema(spec):
    return {"type": "object", "properties": spec["properties"], "required": list(spec["required"]), "additionalProperties": False}


def validate(args, tool):
    def valid(value, schema):
        kind = schema["type"]
        if kind == "string":
            return (isinstance(value, str) and schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", 500)
                    and ("pattern" not in schema or re.fullmatch(schema["pattern"], value) is not None)
                    and ("enum" not in schema or value in schema["enum"]))
        if kind == "array":
            return (isinstance(value, list) and schema.get("minItems", 0) <= len(value) <= schema["maxItems"]
                    and all(valid(item, schema["items"]) for item in value))
        if kind == "integer":
            return type(value) is int and schema["minimum"] <= value <= schema["maximum"]
        return type(value) is bool

    fields = tool["properties"]
    if any(key not in args for key in tool["required"]):
        raise ValueError("缺少工具必填参数。")
    if any(key not in fields or not valid(value, fields[key]) for key, value in args.items()):
        raise ValueError("工具参数不符合声明的类型或范围。")


def configured_root(value):
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    candidate = Path(value).expanduser().resolve()
    if not candidate.is_dir():
        raise ValueError("MCP 配置的目录不存在。")
    return candidate


def scoped(root, raw, *, directory=False):
    if root is None:
        raise ValueError("请由操作者配置 MCP 的扫描目录或证据目录。")
    if directory and raw == ".":
        return root
    try:
        if not raw.isprintable():
            raise ValueError
        parts = evidence.plain_path(raw).parts
        full = root
        for part in parts:
            lower = part.lower()
            if (part.endswith((" ", ".")) or lower in EXCLUDED | SECRET_DIRS | SECRET_NAMES
                or lower == ".env" or lower.startswith(".env.") or Path(part).suffix.lower() in SECRET_SUFFIXES):
                raise ValueError
            full /= part
            if evidence.is_link(full.lstat()):
                raise ValueError
        full.resolve(strict=True).relative_to(root)
        if directory != full.is_dir() or (not directory and not full.is_file()):
            raise ValueError
        return full
    except (OSError, ValueError, RuntimeError):
        raise ValueError("路径须位于授权目录内，并指向允许的普通目录或文件。") from None


class AuditTools:
    def __init__(self, root=None, evidence_root=None, report_dir=None):
        self.root = configured_root(root)
        self.evidence_root = configured_root(evidence_root)
        self.report_dir = configured_root(report_dir)
        if self.report_dir and self.root and (self.root == self.report_dir or self.root in self.report_dir.parents):
            raise ValueError("MCP 报告目录须在扫描范围外。")
        self.runs = OrderedDict()

    def manifest(self):
        tools = []
        for name, spec in TOOLS.items():
            if name == "export_report" and self.report_dir is None:
                continue
            writing = name == "export_report"
            tools.append({"name": name, "description": spec["description"], "inputSchema": tool_schema(spec),
                          "annotations": {"readOnlyHint": not writing, "destructiveHint": False,
                                          "idempotentHint": name in {"list_findings", "get_finding"}, "openWorldHint": False}})
        return tools

    def call(self, name, args):
        spec = TOOLS[name]
        validate(args, spec)
        if name == "scan_project":
            return self.scan_project(args)
        item = self.runs.get(args["run_id"])
        if item is None:
            raise ValueError("扫描记录不存在或已从当前进程移除，请重扫。")
        if name == "list_findings":
            rows = item["findings"]
            if "severity" in args:
                rows = [row for row in rows if row["severity"] == args["severity"]]
            start, limit = args.get("offset", 0), args.get("limit", 10)
            end = start + limit
            return {"total": len(rows), "next_offset": end if end < len(rows) else None,
                    "findings": [finding_summary(row) for row in rows[start:end]]}
        if name == "get_finding":
            found = next((row for row in item["findings"] if row["id"] == args["finding_id"]), None)
            if found is None:
                raise ValueError("此扫描记录中没有匹配的发现。")
            return found
        if self.report_dir is None:
            raise ValueError("请由操作者配置 MCP 报告输出目录。")
        folder = publish(item, self.report_dir)
        return {"directory": str(folder), "files": ["report.html", "report.json", "findings.csv"]}

    def scan_project(self, args):
        project = scoped(self.root, args["project"], directory=True)
        sboms = tuple(scoped(self.evidence_root, path) for path in args.get("sboms", []))
        reference = scoped(self.evidence_root, args["reference"]) if "reference" in args else None
        regions = parse_markets(",".join(args["markets"])) if "markets" in args else Context().markets
        context = Context(args.get("scenario", "distribution"), args.get("commercial", True), regions, args.get("modified", True))
        report = scan(project, context, sboms=sboms, reference=reference, standards_profile=args.get("standards_profile", "standard"))
        run_id = secrets.token_hex(16)
        self.runs[run_id] = report
        if len(self.runs) > KEEP_RUNS:
            self.runs.popitem(last=False)
        return {"run_id": run_id, **{key: report[key] for key in (
            "project", "context", "counts", "gate", "summary", "coverage", "component_records", "market_links",
            "standards", "commercial_review")}}


def finding_summary(row):
    return {key: row[key] for key in ("id", "code", "severity", "category", "path", "line", "recommendation", "owner")}


def response(mid, result, modern=False):
    if modern:
        result = {**result, "resultType": "complete", "_meta": {MCP + "serverInfo": IDENTITY}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def error(mid, code, message, data=None):
    result = {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}
    if data is not None:
        result["error"]["data"] = data
    return result


def tool_result(payload, failed=False):
    return {"isError": failed, "structuredContent": payload,
            "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}]}


class Protocol:
    def __init__(self, tools):
        self.tools = tools
        self.legacy = None
        self.ready = False

    def handle(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return error(None, -32600, "Invalid request")
        method = message["method"]
        if "id" not in message:
            if method == "notifications/initialized" and self.legacy:
                self.ready = True
            return None
        mid = message["id"]
        if type(mid) not in {str, int}:
            return error(None, -32600, "Invalid request ID")
        params = message.get("params", {})
        if not isinstance(params, dict):
            return error(mid, -32602, "Invalid params")
        meta = params.get("_meta", {})
        if not isinstance(meta, dict):
            return error(mid, -32602, "Invalid metadata")
        modern = method == "server/discover" or MCP + "protocolVersion" in meta
        if modern:
            version = meta.get(MCP + "protocolVersion")
            caps = meta.get(MCP + "clientCapabilities")
            if not isinstance(version, str) or not isinstance(caps, dict):
                return error(mid, -32602, "Required MCP request metadata is missing")
            if version != MODERN:
                return error(mid, -32022, "Unsupported protocol version", {"supported": [MODERN, *LEGACY], "requested": version})
            if method == "server/discover":
                return response(mid, {"supportedVersions": [MODERN], "capabilities": CAPABILITIES, "instructions": INSTRUCTIONS}, True)
        if method == "initialize" and not modern:
            if (self.legacy is not None or not isinstance(params.get("protocolVersion"), str)
                or not isinstance(params.get("capabilities"), dict) or not isinstance(params.get("clientInfo"), dict)):
                return error(mid, -32602, "Invalid or repeated initialize request")
            offered = params["protocolVersion"]
            self.legacy = offered if offered in LEGACY else LEGACY[0]
            return response(mid, {"protocolVersion": self.legacy, "serverInfo": IDENTITY, "capabilities": CAPABILITIES,
                                  "instructions": INSTRUCTIONS})
        if method == "ping":
            return response(mid, {}, modern)
        if not (modern or self.ready):
            return error(mid, -32600, "Initialize MCP first")
        if method == "tools/list":
            return response(mid, {"tools": self.tools.manifest()}, modern)
        if method != "tools/call":
            return error(mid, -32601, "Method not found")
        name, args = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or name not in TOOLS or not isinstance(args, dict):
            return error(mid, -32602, "Unknown tool or invalid arguments")
        if name == "export_report" and self.tools.report_dir is None:
            return error(mid, -32602, "Report export is not configured")
        try:
            return response(mid, tool_result(self.tools.call(name, args)), modern)
        except ValueError as failure:
            return response(mid, tool_result({"error": str(failure)}, True), modern)
        except (OSError, TypeError, LookupError, RecursionError, AttributeError, RuntimeError):
            return response(mid, tool_result({"error": "读取证据或生成报告失败，请核对权限及输入格式。"}, True), modern)


def serve_mcp(root=None, evidence_root=None, report_dir=None, stdin=None, stdout=None):
    protocol = Protocol(AuditTools(root, evidence_root, report_dir))
    inp = stdin if stdin is not None else sys.stdin.buffer
    out = stdout if stdout is not None else sys.stdout.buffer
    while True:
        raw = inp.readline(MAX_MESSAGE + 1)
        if not raw:
            return 0
        if len(raw) > MAX_MESSAGE:
            while raw and not raw.endswith(b"\n"):
                raw = inp.readline(MAX_MESSAGE + 1)
            answer = error(None, -32700, "Message size limit exceeded")
        else:
            try:
                decoded = json.loads(raw.decode("utf-8"))
                answer = protocol.handle(decoded)
            except (ValueError, RecursionError):
                answer = error(None, -32700, "Parse error")
        if answer is not None:
            out.write(json.dumps(answer, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
            out.flush()
