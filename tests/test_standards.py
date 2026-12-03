import json
import tempfile
import unittest
from pathlib import Path

from ipguard.report import html_text
from ipguard.scanner import scan
from ipguard.standards import inspect_bom


def cyclonedx():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [
            {"type": "library", "name": "requests", "version": "2.32.5",
             "purl": "pkg:pypi/requests@2.32.5", "licenses": [{"expression": "Apache-2.0"}]},
        ],
    }


class StandardsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def save(self, name, content):
        path = self.root / name
        path.write_text(json.dumps(content), encoding="utf-8")
        return path

    def test_discovery_preserves_evidence_and_explicit_import_enriches(self):
        (self.root / "README.md").write_text("# project\nUses ISO/IEC 5230:2020.", encoding="utf-8")
        (self.root / "requirements.txt").write_text("requests==2.32.5\n", encoding="utf-8")
        path = self.save("bom.json", cyclonedx())
        discovered = scan(self.root, standards_profile="enterprise", threshold="block")
        self.assertTrue(discovered["gate"]["blocked"])
        self.assertEqual(discovered["standards"]["sboms"][0]["origin"], "discovered")
        self.assertEqual(discovered["standards"]["declarations"][0]["line"], 2)
        self.assertIn("ISO/IEC 5230", html_text(discovered))
        imported = scan(self.root, sboms=[path], standards_profile="enterprise")
        self.assertFalse(imported["gate"]["blocked"])
        self.assertEqual(imported["standards"]["qualifying_imports"], 1)
        self.assertEqual(discovered["standards"]["sboms"][0]["sha256"], imported["standards"]["sboms"][0]["sha256"])

    def test_bad_component_evidence_cannot_qualify_or_be_waived(self):
        document = cyclonedx()
        document["components"][0]["version"] = "latest"
        document["components"][0]["licenses"] = [{"expression": "MIT AND"}]
        path = self.save("project.cdx.json", document)
        report = scan(self.root, sboms=[path], standards_profile="enterprise", threshold="block")
        item = report["standards"]["sboms"][0]
        self.assertEqual((item["missing_versions"], item["missing_licenses"]), (1, 1))
        self.assertFalse(item["qualifies"])
        self.assertTrue(report["gate"]["blocked"])
        finding = next(row for row in report["findings"] if row["code"] == "STANDARD_SBOM_REQUIRED")
        approval = self.save("approvals.json", {"schema_version": 1, "approvals": [{
            "id": finding["id"], "expires": "2099-01-01", "reviewer": "release owner",
            "evidence": "issue-1", "reason": "attempt to bypass required evidence",
        }]})
        result = scan(self.root, sboms=[path], approvals=approval, standards_profile="enterprise", threshold="block")
        self.assertEqual(result["approval_status"]["ineligible"], 1)
        self.assertTrue(result["gate"]["blocked"])

    def test_spdx_requires_document_and_package_structure(self):
        doc = {
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "Test",
            "dataLicense": "CC0-1.0", "documentNamespace": "https://example.org/spdx/example",
            "creationInfo": {"created": "2026-12-03T08:00:00Z", "creators": ["Tool: fixture"]},
            "packages": [{"SPDXID": "SPDXRef-Package", "name": "fixture", "versionInfo": "2026.12",
                          "downloadLocation": "NOASSERTION", "licenseDeclared": "MIT"}],
        }
        inspected = inspect_bom(doc, "bom", "hash", True)
        self.assertTrue(inspected["qualifies"])
        doc["packages"][0]["externalRefs"] = ["malformed"]
        self.assertEqual(inspect_bom(doc, "bom", "hash", True)["structural_gaps"], ["packages[].externalRefs"])
        del doc["packages"][0]["externalRefs"]
        doc["packages"].append(dict(doc["packages"][0]))
        self.assertEqual(inspect_bom(doc, "bom", "hash", True)["structural_gaps"], ["packages[]"])
        doc["creationInfo"]["created"] = "2026-12-99"
        self.assertIn("creationInfo.created", inspect_bom(doc, "bom", "hash", True)["structural_gaps"])

    def test_invalid_nested_license_blocks_and_still_produces_report(self):
        document = cyclonedx()
        document["components"][0]["licenses"].append({"license": ["MIT"]})
        path = self.save("bom.json", document)
        report = scan(self.root, sboms=[path], standards_profile="enterprise")
        item = report["standards"]["sboms"][0]
        self.assertEqual(item["structural_gaps"], ["components[].licenses"])
        self.assertFalse(item["qualifies"])
        self.assertTrue(report["gate"]["blocked"])

    def test_unknown_spdx_exception_does_not_supply_enterprise_license_evidence(self):
        document = cyclonedx()
        document["components"][0]["licenses"] = [{"expression": "MIT WITH Unlisted-exception"}]
        path = self.save("bom.json", document)
        report = scan(self.root, sboms=[path], standards_profile="enterprise")
        self.assertEqual(report["standards"]["sboms"][0]["missing_licenses"], 1)
        self.assertEqual(report["standards"]["qualifying_imports"], 0)
        self.assertTrue(report["gate"]["blocked"])

    def test_spdx3_is_recognized_but_never_counts_as_checked(self):
        path = self.save("project.spdx.jsonld", {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []})
        report = scan(self.root, sboms=[path], standards_profile="enterprise")
        item = report["standards"]["sboms"][0]
        self.assertEqual((item["standard"], item["version"], item["status"]), ("SPDX", "3.0.1", "unsupported"))
        self.assertTrue(report["gate"]["blocked"])

    def test_legacy_standard_import_remains_usable(self):
        document = cyclonedx()
        del document["specVersion"]
        path = self.save("bom.json", document)
        report = scan(self.root, sboms=[path])
        self.assertEqual(report["standards"]["sboms"][0]["status"], "incomplete")
        self.assertEqual(report["coverage"]["imports"][0]["components"], 1)
