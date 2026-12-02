import io
import json
import tempfile
import unittest
from http.client import HTTPResponse
from pathlib import Path
from unittest.mock import patch

from ipguard.advisory import model_review
from ipguard.scanner import scan
from ipguard.web import Handler, LocalServer

PROJECT = Path(__file__).resolve().parents[1] / "examples" / "release-sample"


class MemorySocket:
    def __init__(self, raw):
        self.raw = raw
        self.output = io.BytesIO()

    def settimeout(self, _):
        pass

    def makefile(self, *_):
        return io.BytesIO(self.raw)

    def sendall(self, body):
        self.output.write(body)


def http(server, method, path, headers=None, body=None):
    body = body.encode() if isinstance(body, str) else body or b""
    headers = {"Host": server.host, "Content-Length": str(len(body)), **(headers or {})}
    message = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{key}: {value}\r\n" for key, value in headers.items()) + "\r\n"
    socket = MemorySocket(message.encode("ascii") + body)
    Handler(socket, ("127.0.0.1", 49152), server)
    response = HTTPResponse(MemorySocket(socket.output.getvalue()))
    response.begin()
    try:
        return response.status, dict(response.getheaders()), response.read()
    finally:
        response.close()


class WorkbenchTests(unittest.TestCase):
    def test_scan_privacy_and_downloads(self):
        with LocalServer(allowed_root=PROJECT.parent) as server:
            status, headers, page = http(server, "GET", "/")
            self.assertEqual(status, 200)
            self.assertIn(server.token.encode(), page)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(http(server, "GET", "/", headers={"Host": "invalid.test"})[0], 403)
            arguments = {"project": str(PROJECT), "scenario": "distribution", "markets": "CN,US", "commercial": True, "modified": False}
            body = json.dumps(arguments).encode()
            basic = {"Content-Type": "application/json", "Origin": server.url}
            self.assertEqual(http(server, "POST", "/api/scan", basic, body)[0], 403)
            authorized = {**basic, "X-IPGuard-Token": server.token}
            self.assertEqual(http(server, "POST", "/api/scan", {**authorized, "Origin": "https://invalid.test"}, body)[0], 403)
            self.assertEqual(http(server, "POST", "/api/scan", authorized, json.dumps({**arguments, "project": str(PROJECT.parent.parent)}))[0], 400)
            status, _, data = http(server, "POST", "/api/scan", authorized, body)
            self.assertEqual(status, 200)
            payload = json.loads(data)
            self.assertTrue(payload["report"]["gate"]["blocked"])
            self.assertEqual(http(server, "GET", "/api/report.json", authorized)[0], 409)
            for filename in ("report.html", "report.json", "findings.csv"):
                status, headers, data = http(server, "GET", "/api/" + filename, {**authorized, "X-IPGuard-Run": payload["run"]})
                self.assertEqual(status, 200)
                self.assertIn(filename, headers["Content-Disposition"])
                self.assertTrue(data)

    def test_import_prefers_approved_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "app"
            project.mkdir()
            (project / "requirements.txt").write_text("example==1.0.0")
            sbom = root / "sbom.json"
            sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "example", "version": "1.0.0", "purl": "pkg:pypi/example@1.0.0", "licenses": [{"license": {"id": "MIT"}}]}
            ]}))
            with LocalServer(allowed_root=root) as server:
                args = {"project": str(project), "markets": "CN", "commercial": True, "modified": True, "sbom": [str(sbom)]}
                status, _, data = http(server, "POST", "/api/scan", {"Origin": server.url,
                  "Content-Type": "application/json", "X-IPGuard-Token": server.token}, json.dumps(args))
                self.assertEqual(status, 200)
                self.assertFalse(json.loads(data)["report"]["gate"]["blocked"])


class StubModel:
    item = 1

    def open(self, request, timeout):
        self.received = json.loads(request.data)
        self.url = request.full_url
        self.timeout = timeout
        action = {"items": [{"item": self.item, "action": "与采购核对书面合同和交付范围。"}]}
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(action)}}]}).encode())


class ModelAdapterTests(unittest.TestCase):
    def test_default_metadata_and_strict_model_reply(self):
        report = scan(PROJECT)
        transport = StubModel()
        url = "http://127.0.0.1:14444/v1/chat/completions"
        with patch.dict("os.environ", {"IPGUARD_MODEL_URL": url, "IPGUARD_MODEL": "test", "IPGUARD_MODEL_API_KEY": ""}):
            with patch("ipguard.advisory.urllib.request.build_opener", return_value=transport):
                result = model_review(report)
                self.assertEqual(result["status"], "ok")
                self.assertEqual(transport.url, url)
                sent = json.loads(transport.received["messages"][1]["content"])["findings"][0]
                self.assertNotIn("path", sent)
                self.assertNotIn("evidence", sent)
                self.assertEqual(model_review(report, True)["status"], "ok")
                self.assertIn("path", json.loads(transport.received["messages"][1]["content"])["findings"][0])
                transport.item = 100
                self.assertEqual(model_review(report)["status"], "failed")
                self.assertTrue(report["gate"]["blocked"])

    def test_no_insecure_remote_endpoint(self):
        with patch.dict("os.environ", {"IPGUARD_MODEL_URL": "http://example.test/v1/chat/completions",
                                       "IPGUARD_MODEL": "test", "IPGUARD_MODEL_API_KEY": "test"}):
            self.assertEqual(model_review(scan(PROJECT))["status"], "configuration_error")
