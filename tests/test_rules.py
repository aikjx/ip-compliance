import unittest

from ipguard.inventory import components, import_inventory
from ipguard.licenses import Context, evaluate
from ipguard.spdx_catalog import EXCEPTION_IDS, LICENSE_IDS


class LicenseTests(unittest.TestCase):
    def test_dual_license_and_precedence(self):
        self.assertEqual(evaluate("MIT OR GPL-3.0-only AND CC-BY-NC-4.0", Context())[1], "MIT")
        decision, branch = evaluate("(MIT OR GPL-3.0-only) AND CC-BY-NC-4.0", Context())
        self.assertEqual(decision.severity, "block")
        self.assertEqual(branch, "(MIT AND CC-BY-NC-4.0)")
        self.assertIn("NOTICE", decision.advice)

    def test_invalid_expressions(self):
        for expression in ("", "MIT || GPL-3.0-only", "MIT AND", "(MIT OR Apache-2.0", "MIT WITH", "MIT Apache-2.0"):
            with self.subTest(expression=expression):
                self.assertEqual(evaluate(expression, Context())[0].code, "LICENSE_INVALID")

    def test_exception_retains_review(self):
        decision, branch = evaluate("GPL-2.0-only WITH Classpath-exception-2.0", Context())
        self.assertEqual(decision.severity, "high")
        self.assertIn("例外", decision.advice)
        self.assertIn("Classpath-exception-2.0", branch)

    def test_nc_and_nd(self):
        self.assertEqual(evaluate("CC-BY-NC-ND-4.0", Context())[0].code, "NONCOMMERCIAL")
        self.assertEqual(evaluate("CC-BY-NC-ND-4.0", Context(commercial=False))[0].code, "NO_DERIVATIVES")
        self.assertEqual(evaluate("CC-BY-ND-4.0", Context(modified=False))[0].severity, "notice")

    def test_open_source_and_saas_use(self):
        self.assertEqual(evaluate("AGPL-3.0-only", Context("saas"))[0].severity, "high")
        self.assertEqual(evaluate("AGPL-3.0-only", Context("saas", modified=False))[0].severity, "review")
        self.assertEqual(evaluate("GPL-3.0-only", Context("saas"))[0].severity, "review")
        self.assertEqual(evaluate("GPL-3.0-only", Context("internal"))[0].severity, "review")
        self.assertEqual(evaluate("OFL-1.1", Context())[0].severity, "notice")

    def test_unknown_is_never_implicitly_allowed(self):
        for expression in ("Not-A-Real-License", "LicenseRef-Custom", "NOASSERTION", "NONE"):
            self.assertEqual(evaluate(expression, Context())[0].severity, "review")

    def test_spdx_catalog_canonicalizes_without_granting_permission(self):
        self.assertEqual((len(LICENSE_IDS), len(EXCEPTION_IDS)), (721, 72))
        decision, branch = evaluate("3d-slicer-1.0", Context())
        self.assertEqual((decision.code, decision.severity, branch), ("LICENSE_LISTED_REVIEW", "review", "3D-Slicer-1.0"))
        self.assertTrue(decision.source.endswith("/3D-Slicer-1.0.html"))
        self.assertEqual(evaluate("gpl-3.0-only", Context())[0].code, "COPYLEFT")
        self.assertEqual(evaluate("CC-BY-ND-ND-4.0", Context())[0].code, "LICENSE_UNKNOWN")

    def test_unknown_exception_preserves_risk_and_reports_missing_evidence(self):
        decision, branch = evaluate("gpl-2.0-only WITH classpath-exception-2.0", Context())
        self.assertEqual(decision.severity, "high")
        self.assertEqual(branch, "GPL-2.0-only WITH Classpath-exception-2.0")
        decision, _ = evaluate("GPL-2.0-only WITH Unlisted-exception", Context())
        self.assertEqual((decision.code, decision.severity), ("LICENSE_EXCEPTION_UNKNOWN", "high"))


class InventoryTests(unittest.TestCase):
    def test_lock_scopes(self):
        data = '{"packages":{"":{"name":"root"},"node_modules/a":{"version":"1.1.0","license":"MIT"},"node_modules/@x/y":{"version":"2.2.0","license":"GPL-3.0-only","dev":true}}}'
        rows, gap = components("package-lock.json", data)
        self.assertFalse(gap)
        self.assertEqual([(row.name, row.scope) for row in rows], [("a", "runtime"), ("@x/y", "dev")])

    def test_cyclonedx_nested_and_license_group(self):
        rows, _, name = import_inventory({"bomFormat": "CycloneDX", "components": [
            {"name": "parent", "purl": "pkg:npm/parent@1.0.0", "licenses": [{"expression": "MIT OR Apache-2.0"},
             {"license": {"id": "CC-BY-NC-4.0"}}], "components": [{"name": "child"}]}]}, "test")
        self.assertEqual(name, "CycloneDX")
        self.assertEqual(rows[0].ecosystem, "npm")
        self.assertEqual(evaluate(rows[0].license, Context())[0].severity, "block")
        self.assertEqual(rows[1].name, "child")

    def test_spdx_and_scancode_file_records(self):
        rows, files, kind = import_inventory({"spdxVersion": "SPDX-2.3", "packages": [
            {"name": "sample", "licenseConcluded": "NOASSERTION", "licenseDeclared": "MIT"}],
            "files": [{"fileName": "./main.py", "licenseConcluded": "OFL-1.1"}]}, "test")
        self.assertEqual((kind, rows[0].license, files[0]), ("SPDX 2.x", "MIT", ("./main.py", "OFL-1.1")))
        rows, files, kind = import_inventory({"headers": [], "files": [
            {"path": "upstream/main.py", "detected_license_expression_spdx": "GPL-3.0-only"}]}, "test")
        self.assertEqual((kind, files[0][1]), ("ScanCode", "GPL-3.0-only"))

    def test_go_replace_and_requirement_include(self):
        rows, gap = components("go.mod", "module org/repo\nrequire org/module v1.2.0 // indirect\nreplace org/module => ./sub")
        self.assertEqual((rows[0].name, rows[0].version), ("org/module", "v1.2.0"))
        self.assertIn("replace", gap)
        rows, gap = components("requirements.txt", "pillow==10.4.0 ; python_version < '3.9'\n-r base.txt")
        self.assertEqual(rows[0].version, "10.4.0")
        self.assertTrue(gap)

    def test_maven_namespace_and_xml_rejection(self):
        rows, _ = components("pom.xml", '<project xmlns="urn:maven"><artifactId>app</artifactId>'
                             '<dependencies><dependency><groupId>org.example</groupId><artifactId>kit</artifactId>'
                             '<version>1.2</version></dependency></dependencies></project>')
        self.assertEqual(rows[1].name, "org.example:kit")
        with self.assertRaises(ValueError):
            components("pom.xml", '<!DOCTYPE project><project/>')
