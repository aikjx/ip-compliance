import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

from ipguard import assets, evidence
from ipguard.licenses import Context
from ipguard.report import csv_cell, html_text, publish
from ipguard.scanner import Limits, scan

MIT = "Permission is hereby granted, free of charge, to any person obtaining a copy"


class ProjectFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace = Path(self.temp.name)
        self.root = self.workspace / "project"
        self.root.mkdir()
        self.file("LICENSE", MIT)

    def file(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return path

    def emit(self, name, value):
        path = self.workspace / name
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        return path

    def test_cross_domain_remediation_has_evidence(self):
        self.file("main.py", "# SPDX-License-Identifier: MIT\n")
        self.file("vendor/partner.py", "# Copyright 2024 Fiction Labs. All Rights Reserved.\n# Copied from external source\n")
        self.file("docs/architecture/diagram.md", "Patent No. CN123456789A\nFictionMark®")
        self.file("brand/logo.svg", '<svg xmlns="http://www.w3.org/2000/svg"/>')
        self.file("assets/cover.svg", "<svg/>")
        self.file("assets/sound.wav", b"RIFF synthetic")
        self.file("assets/font.ttf", b"unknown font")
        self.file("assets/example.gguf", b"GGUF")
        self.file("assets/training.csv", "a,b")
        self.file("release/application.exe", b"MZ")
        self.file("release/dependencies.zip", b"PK")
        self.file("style.css", "@font-face { src: url(https://example.test/font.woff2?token=PRIVATE) }\n")
        self.file("Dockerfile", "FROM vendor/release:1 AS stage\nFROM stage\nFROM scratch\n")
        self.file(".gitmodules", '[submodule "example"]\npath = third_party/example\n')
        result = scan(self.root)
        codes = {row["code"] for row in result["findings"]}
        self.assertTrue({"NO_GRANT_NOTICE", "EXTERNAL_CODE", "VENDORED_CODE", "ARCHITECTURE_REVIEW", "PATENT_REVIEW",
                         "TRADEMARK_REVIEW", "PICTURE_PROVENANCE", "MEDIA_PROVENANCE", "FONT_PROVENANCE", "FONT_METADATA",
                         "DATA_PROVENANCE", "MODEL_PROVENANCE", "BINARY_PROVENANCE", "ARCHIVE_COVERAGE", "FONT_REFERENCE"} <= codes)
        patent = next(row for row in result["findings"] if row.get("query"))
        self.assertEqual((patent["query"], patent["line"]), ("CN123456789A", 1))
        self.assertEqual(len(patent["sha256"]), 64)
        self.assertTrue(patent["recommendation"])
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertEqual(sum(row["path"] == "Dockerfile" for row in result["findings"]), 1)
        self.assertTrue(result["gate"]["blocked"])

    def test_bom_exact_version_enrichment_and_conflict(self):
        self.file("requirements.txt", "Sample_Pkg==1.3.0\nsecond==9.0\n")
        bom = self.emit("bom.json", {"bomFormat": "CycloneDX", "components": [
            {"name": "sample-pkg", "version": "1.3.0", "purl": "pkg:pypi/sample-pkg@1.3.0", "licenses": [{"license": {"id": "MIT"}}]},
            {"name": "second", "version": "1.0", "purl": "pkg:pypi/second@1.0", "licenses": [{"license": {"id": "Apache-2.0"}}]}
        ]})
        result = scan(self.root, sboms=[bom])
        missing = [row["evidence"] for row in result["findings"] if row["code"] == "MISSING_LICENSE"]
        self.assertEqual(len(missing), 1)
        self.assertIn("second 9.0", missing[0])
        uncertain = self.emit("other.json", {"bomFormat": "CycloneDX", "components": [
            {"name": "sample-pkg", "version": "1.3.0", "purl": "pkg:pypi/sample-pkg@1.3.0",
             "licenses": [{"expression": "GPL-3.0-only"}]}
        ]})
        result = scan(self.root, sboms=[bom, uncertain])
        self.assertTrue(any(row["code"] == "LICENSE_CONFLICT" for row in result["findings"]))

    def test_approval_expires_and_changes_reopen_finding(self):
        self.file("app.py", "# SPDX-License-Identifier: GPL-3.0-only\n")
        initial = scan(self.root)
        found = next(row for row in initial["findings"] if row["code"] == "COPYLEFT")
        approval = self.emit("approved.json", {"schema_version": 1, "approvals": [{
            "id": found["id"], "reviewer": "release legal", "reason": "separate license",
            "evidence": "PROCUREMENT-42", "expires": "2026-12-02"
        }]})
        on_time = scan(self.root, approvals=approval, as_of=date(2026, 12, 2))
        self.assertEqual(on_time["approval_status"]["applied"], 1)
        self.assertFalse(on_time["gate"]["blocked"])
        self.assertEqual(scan(self.root, approvals=approval, as_of=date(2026, 12, 3))["approval_status"]["expired"], 1)
        changed_scope = scan(self.root, Context("saas"), approvals=approval, as_of=date(2026, 12, 2))
        self.assertTrue(changed_scope["gate"]["blocked"])
        other_customer = scan(self.root, approvals=approval, as_of=date(2026, 12, 2), project_id="customer-b")
        self.assertEqual(other_customer["approval_status"]["unmatched"], 1)
        self.file("app.py", "# SPDX-License-Identifier: GPL-3.0-only\nprint('changed')\n")
        changed = scan(self.root, approvals=approval, as_of=date(2026, 12, 2))
        self.assertEqual(changed["approval_status"]["unmatched"], 1)

    def test_scan_gap_cannot_be_waived(self):
        self.file("package-lock.json", "{")
        result = scan(self.root)
        gap = next(row for row in result["findings"] if row["code"] == "SCAN_GAP")
        approval = self.emit("approved.json", {"schema_version": 1, "approvals": [{
            "id": gap["id"], "reviewer": "release", "reason": "incomplete", "evidence": "CASE-1", "expires": "2099-01-01"
        }]})
        checked = scan(self.root, approvals=approval)
        self.assertEqual(checked["approval_status"]["ineligible"], 1)
        self.assertTrue(checked["gate"]["blocked"])

    def test_encoding_budget_and_invalid_manifest_fail_visibly(self):
        self.file("a/invalid.json", b"\xff\x00random")
        self.file("b/package.json", "{")
        self.file("c/huge.png", b"0" * 200)
        result = scan(self.root, limits=Limits(50, 120, 400))
        self.assertEqual(result["coverage"]["skipped"]["per_file_limit"], 1)
        self.assertEqual(result["coverage"]["skipped"]["encoding"], 1)
        self.assertTrue(any(row["path"] == "b/package.json" for row in result["findings"]))
        self.assertTrue(result["gate"]["blocked"])

    def test_secret_exclusions_and_links(self):
        self.file(".env.dev", "PRIVATE-KEY")
        self.file("node_modules/a/index.js", "// SPDX-License-Identifier: AGPL-3.0-only")
        self.file("keys/site.pem", "PRIVATE-KEY2")
        outside = self.workspace / "foreign.py"
        outside.write_text("# SPDX-License-Identifier: CC-BY-NC-4.0")
        try:
            (self.root / "link.py").symlink_to(outside)
        except OSError:
            pass
        result = scan(self.root)
        self.assertEqual(result["coverage"]["skipped"]["excluded"], 3)
        self.assertFalse(any(row["code"] == "NONCOMMERCIAL" for row in result["findings"]))
        if (self.root / "link.py").is_symlink():
            self.assertEqual(result["coverage"]["skipped"]["link"], 1)

    def test_local_reference_exact_and_near(self):
        reference_text = "\n".join(f"value_{i} = calculate(argument_{i}, {i})" for i in range(80))
        (self.workspace / "reference.py").write_text(reference_text, encoding="utf-8")
        manifest = self.emit("refs.json", {"schema_version": 1, "entries": [
            {"path": "reference.py", "name": "Synthetic upstream", "evidence": "EXAMPLE-42"}]})
        output = self.emit("fingerprints.json", evidence.build_reference(manifest))
        self.file("exact.py", (self.workspace / "reference.py").read_bytes())
        self.file("near.py", reference_text + "\nextra = 987")
        result = scan(self.root, reference=output)
        hits = {(row["path"], row["code"]) for row in result["findings"]}
        self.assertIn(("exact.py", "REFERENCE_EXACT"), hits)
        self.assertIn(("near.py", "REFERENCE_TEXT"), hits)

    @unittest.skipUnless(assets.Image, "Pillow is required for visual comparison")
    def test_reencoded_image_reference(self):
        image = assets.Image.new("L", (120, 80))
        image.putdata([(x * 11 + y * 3) % 256 for y in range(80) for x in range(120)])
        image.save(self.workspace / "image.png")
        image.save(self.root / "logo.png", compress_level=1)
        manifest = self.emit("visual.json", {"schema_version": 1, "entries": [
            {"path": "image.png", "name": "Synthetic mark", "evidence": "EXAMPLE-91"}]})
        output = self.emit("visual-db.json", evidence.build_reference(manifest))
        result = scan(self.root, reference=output)
        self.assertTrue(any(row["code"] == "REFERENCE_IMAGE" for row in result["findings"]))

    @unittest.skipUnless(assets.TTFont, "fontTools is required for font metadata")
    def test_real_font_binary_with_restricted_embedding(self):
        from fontTools.fontBuilder import FontBuilder
        from fontTools.pens.ttGlyphPen import TTGlyphPen

        builder = FontBuilder(1000, isTTF=True)
        builder.setupGlyphOrder([".notdef", "A"])
        builder.setupCharacterMap({65: "A"})
        builder.setupGlyf({name: TTGlyphPen(None).glyph() for name in [".notdef", "A"]})
        builder.setupHorizontalMetrics({".notdef": (500, 0), "A": (500, 0)})
        builder.setupHorizontalHeader(ascent=750, descent=-250)
        builder.setupNameTable({"familyName": "Fixture", "styleName": "Regular", "licenseDescription": "Personal use only"})
        builder.setupOS2(sTypoAscender=750, sTypoDescender=-250, usWinAscent=750, usWinDescent=250, fsType=2)
        builder.setupPost()
        builder.save(str(self.root / "fixture.ttf"))
        result = scan(self.root)
        self.assertTrue(any("fsType=0x0002" in row["evidence"] and row["code"] == "FONT_RESTRICTED"
                            for row in result["findings"]))

    def test_html_and_csv_safety_and_exports(self):
        self.file("website.svg", '<svg><script>PRIVATE_X</script></svg>')
        bom = self.emit("inventory.json", {"spdxVersion": "SPDX-2.3", "files": [
            {"fileName": "<script>alert(1)</script>", "licenseConcluded": "MIT"}]})
        result = scan(self.root, sboms=[bom])
        rendered = html_text(result)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertEqual(csv_cell("  =HYPERLINK()"), "'  =HYPERLINK()")
        folder = publish(result, self.workspace / "reports")
        with (folder / "findings.csv").open(encoding="utf-8-sig", newline="") as csv_file:
            self.assertEqual(len(list(csv.DictReader(csv_file))), len(result["findings"]))
        self.assertEqual({item.name for item in folder.iterdir()}, {"report.json", "report.html", "findings.csv"})

    def test_cli_pass_block_and_failure(self):
        command = [sys.executable, "-m", "ipguard", "scan", str(self.root), "--out", str(self.workspace / "reports")]
        passed = subprocess.run(command, capture_output=True)
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.file("logo.svg", "<svg/>")
        blocked = subprocess.run(command, capture_output=True)
        self.assertEqual(blocked.returncode, 1, blocked.stderr)
        failure = subprocess.run([*command, "--markets", "INVALID"], capture_output=True)
        self.assertEqual(failure.returncode, 2, failure.stderr)
