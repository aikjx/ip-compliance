import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from ipguard.mcp import LEGACY, MCP, MODERN, MAX_MESSAGE
from ipguard.scanner import scan

ROOT = Path(__file__).resolve().parents[1]


class McpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.area = Path(self.tmp.name)
        self.project = self.area / "projects" / "delivery"
        self.project.mkdir(parents=True)
        (self.project / "logo.svg").write_text("<!-- SPDX-License-Identifier: CC-BY-NC-4.0 -->\n<svg/>")
        (self.project / "main.py").write_text("# SPDX-License-Identifier: MIT\n")
        self.artifacts = self.area / "reports"
        self.artifacts.mkdir()
        self.evidence = self.area / "evidence"
        self.evidence.mkdir()

    def client(self, *flags, from_manifest=False, clear_env=True):
        clean = {key: value for key, value in os.environ.items() if not (clear_env and key.startswith("IPGUARD_MCP_"))}
        if from_manifest:
            entry = json.loads((ROOT / "mcp.json").read_text())["mcpServers"]["ip-compliance"]
            command = [sys.executable, *(part.replace("$" + "{PLUGIN_ROOT}", str(ROOT)) for part in entry["args"])]
        else:
            command = [sys.executable, str(ROOT / "mcp_server.py")]
        process = subprocess.Popen([*command, *flags], cwd=self.area, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, env=clean)
        self.addCleanup(self.close_client, process)
        return process

    def close_client(self, process):
        _, errors = process.communicate(timeout=15)
        self.assertEqual(process.returncode, 0, errors.decode(errors="replace"))
        self.assertFalse(errors, errors.decode(errors="replace"))

    def send(self, process, method, params=None, mid=1):
        request = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            request["params"] = params
        if mid is not None:
            request["id"] = mid
        process.stdin.write(json.dumps(request).encode("ascii") + b"\n")
        process.stdin.flush()
        if mid is None:
            return None
        reply = json.loads(process.stdout.readline())
        self.assertEqual(reply["id"], mid)
        return reply

    def legacy(self, process, version=LEGACY[0]):
        info = self.send(process, "initialize", {"protocolVersion": version, "capabilities": {},
                         "clientInfo": {"name": "test", "version": "1"}})
        self.assertEqual(info["result"]["protocolVersion"], version)
        self.send(process, "notifications/initialized", mid=None)

    def call(self, process, name, args, meta=None):
        params = {"name": name, "arguments": args}
        if meta is not None:
            params["_meta"] = meta
        return self.send(process, "tools/call", params)

    def data(self, response):
        result = response["result"]
        parsed = result["structuredContent"]
        self.assertEqual(parsed, json.loads(result["content"][0]["text"]))
        return result["isError"], parsed

    def test_manifest_launches_and_full_scan_matches_core(self):
        process = self.client("--root", str(self.project.parent), "--report-dir", str(self.artifacts), from_manifest=True)
        self.legacy(process, LEGACY[1])
        listed = self.send(process, "tools/list")["result"]["tools"]
        self.assertEqual({item["name"] for item in listed}, {"scan_project", "list_findings", "get_finding", "export_report"})
        failure, result = self.data(self.call(process, "scan_project", {"project": "delivery"}))
        self.assertFalse(failure)
        official = scan(self.project)
        self.assertEqual(result["gate"], official["gate"])
        self.assertEqual(result["summary"], official["summary"])
        key = {"run_id": result["run_id"]}
        _, first = self.data(self.call(process, "list_findings", {**key, "limit": 1}))
        self.assertEqual(first["next_offset"], 1)
        _, second = self.data(self.call(process, "list_findings", {**key, "limit": 1, "offset": 1}))
        self.assertNotEqual(first["findings"][0]["id"], second["findings"][0]["id"])
        _, found = self.data(self.call(process, "get_finding", {**key, "finding_id": first["findings"][0]["id"]}))
        self.assertEqual(found["code"], "NONCOMMERCIAL")
        self.assertIn("creativecommons.org", found["source"])
        _, exported = self.data(self.call(process, "export_report", key))
        self.assertEqual({f.name for f in Path(exported["directory"]).iterdir()}, {"report.html", "report.json", "findings.csv"})

    def test_modern_discovery_runs_without_legacy_handshake(self):
        process = self.client("--root", str(self.project.parent))
        meta = {MCP + "protocolVersion": MODERN, MCP + "clientCapabilities": {}}
        discover = self.send(process, "server/discover", {"_meta": meta})["result"]
        self.assertEqual(discover["resultType"], "complete")
        self.assertIn(MODERN, discover["supportedVersions"])
        listed = self.send(process, "tools/list", {"_meta": meta})["result"]["tools"]
        self.assertNotIn("export_report", {tool["name"] for tool in listed})
        response = self.call(process, "scan_project", {"project": "delivery", "markets": ["CN"]}, meta)
        self.assertTrue(response["result"]["structuredContent"]["gate"]["blocked"])
        bad = self.send(process, "tools/list", {"_meta": {**meta, MCP + "protocolVersion": "1999-01-01"}})
        self.assertEqual(bad["error"]["code"], -32022)
        self.assertEqual(self.send(process, "server/discover")["error"]["code"], -32602)

    def test_scan_scope_rejects_paths_outside_and_holdbacks(self):
        folder = self.project.parent
        (folder / ".git").mkdir()
        process = self.client("--root", str(folder), "--evidence-root", str(self.evidence))
        self.legacy(process)
        for request in ({"project": "../evidence"}, {"project": str(self.project)}, {"project": ".git"},
                        {"project": "delivery", "sboms": ["../projects/a.json"]},
                        {"project": "delivery", "threshold": "high"},
                        {"project": "delivery", "commercial": 1}):
            with self.subTest(project=request):
                self.assertTrue(self.data(self.call(process, "scan_project", request))[0])
        try:
            (folder / "junction").symlink_to(self.evidence, target_is_directory=True)
        except OSError:
            pass
        else:
            self.assertTrue(self.data(self.call(process, "scan_project", {"project": "junction"}))[0])
        another = self.client()
        self.legacy(another)
        self.assertTrue(self.data(self.call(another, "scan_project", {"project": "."}))[0])

    def test_no_reuse_of_evicted_run(self):
        process = self.client("--root", str(self.project.parent))
        self.legacy(process)
        runs = [self.data(self.call(process, "scan_project", {"project": "delivery"}))[1]["run_id"] for _ in range(5)]
        self.assertTrue(self.data(self.call(process, "list_findings", {"run_id": runs[0]}))[0])
        self.assertFalse(self.data(self.call(process, "list_findings", {"run_id": runs[-1]}))[0])

    def test_malformed_and_oversized_frame_recover(self):
        process = self.client("--root", str(self.project.parent))
        for frame in (b"{bad json}\n", b" " * (MAX_MESSAGE + 100) + b"\n"):
            process.stdin.write(frame)
            process.stdin.flush()
            self.assertEqual(json.loads(process.stdout.readline())["error"]["code"], -32700)
        self.legacy(process)
        self.assertEqual(self.send(process, "ping")["result"], {})

    def test_evidence_import(self):
        (self.project / "requirements.txt").write_text("example==1.0.0")
        (self.evidence / "delivery.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{
            "name": "example", "version": "1.0.0", "purl": "pkg:pypi/example@1.0.0", "licenses": [{"license": {"id": "MIT"}}]
        }]}))
        process = self.client("--root", str(self.project.parent), "--evidence-root", str(self.evidence))
        self.legacy(process)
        args = {"project": "delivery", "sboms": ["delivery.cdx.json"]}
        _, results = self.data(self.call(process, "scan_project", args))
        self.assertEqual(results["coverage"]["imports"][0]["kind"], "CycloneDX")
        _, items = self.data(self.call(process, "list_findings", {"run_id": results["run_id"]}))
        self.assertFalse(any(row["code"] == "MISSING_LICENSE" for row in items["findings"]))
