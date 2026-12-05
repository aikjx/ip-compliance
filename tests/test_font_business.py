import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from ipguard.licenses import Context
from ipguard.report import html_text
from ipguard.scanner import scan


class FontBusinessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_extensionless_sfnt_fallback_detects_embedding_without_fonttools(self):
        header = struct.pack(">4sHHHH", b"\0\1\0\0", 1, 16, 0, 0)
        directory = struct.pack(">4sIII", b"OS/2", 0, 28, 10)
        metrics = struct.pack(">HHHHH", 4, 0, 400, 5, 0x0302)
        (self.root / "payload").write_bytes(header + directory + metrics)
        with patch("ipguard.assets.TTFont", None):
            result = scan(self.root)
        self.assertEqual(result["counts"]["font_faces_parsed"], 1)
        rows = {row["code"]: row for row in result["findings"] if row["path"] == "payload"}
        self.assertIn("FONT_PROVENANCE", rows)
        self.assertIn("FONT_METADATA", rows)
        self.assertIn("fsType=0x0302", rows["FONT_RESTRICTED"]["evidence"])
        self.assertIn("禁止子集化", rows["FONT_EMBEDDING_FLAGS"]["evidence"])
        self.assertIn("仅允许嵌入位图", rows["FONT_EMBEDDING_FLAGS"]["evidence"])

    def test_web_fonts_distinguish_named_system_and_remote_sources(self):
        (self.root / "web.css").write_text(
            '.note { font-family: "微软雅黑", "Unknown Face", sans-serif; }\n'
            '@font-face { font-family: "Unknown Face"; src: local("Microsoft YaHei"),'
            'url(//use.typekit.net/example.woff2?token=PRIVATE); }\n', encoding="utf-8")
        rows = [row for row in scan(self.root)["findings"] if row["path"] == "web.css"]
        system = [row for row in rows if row["code"] == "FONT_SYSTEM_REFERENCE"]
        self.assertEqual(len(system), 1)
        self.assertEqual((system[0]["severity"], system[0]["line"]), ("notice", 1))
        self.assertIn("Microsoft YaHei", system[0]["evidence"])
        self.assertEqual(sum(row["code"] == "FONT_NAMED_REFERENCE" for row in rows), 1)
        self.assertIn("ADOBE_FONT_HOST", {row["code"] for row in rows})
        self.assertNotIn("PRIVATE", json.dumps(rows))

    def test_document_fonts_report_container_clues_without_extracting(self):
        with ZipFile(self.root / "delivery.docx", "w") as document:
            document.writestr("word/fonts/font1.odttf", b"fixture")
            document.writestr("word/document.xml", "<document/>")
        (self.root / "export.pdf").write_bytes(b"%PDF-1.7\n2 0 obj <</FontFile2 3 0 R>> endobj")
        (self.root / "broken.pptx").write_bytes(b"invalid container")
        result = scan(self.root)
        self.assertEqual(result["counts"]["font_documents_examined"], 3)
        self.assertEqual({row["path"] for row in result["findings"] if row["code"] == "DOCUMENT_FONT_EMBEDDING"},
                         {"delivery.docx", "export.pdf"})
        self.assertTrue(any(row["path"] == "broken.pptx" and row["code"] == "FONT_METADATA" for row in result["findings"]))

    def test_commercial_signals_include_evidence_remediation_and_checklist(self):
        (self.root / "EULA.txt").write_text(
            "Personal use only. No redistribution. PRIVATE_MARKER\n委托创作须保留权利证明。\n", encoding="utf-8")
        (self.root / "pricing.md").write_text("自动续费\nSponsored endorsement\n符合 WCAG 2.2 AA\n", encoding="utf-8")
        (self.root / "privacy.md").write_text("Cross-border data transfer\nECCN 5D002\n", encoding="utf-8")
        (self.root / "service.py").write_text('API = "https://api.openai.com/v1/models?key=PRIVATE"\n', encoding="utf-8")
        result = scan(self.root)
        rows = {row["code"]: row for row in result["findings"]}
        codes = {"COMMERCIAL_RESTRICTION", "CONTRACT_SCOPE_REVIEW", "RIGHTS_CHAIN_REVIEW", "PRIVACY_REVIEW",
                 "SERVICE_TERMS_REVIEW", "BILLING_REVIEW", "ADVERTISING_REVIEW", "TRADE_CONTROL_REVIEW",
                 "ACCESSIBILITY_REVIEW"}
        self.assertTrue(codes <= rows.keys())
        self.assertEqual(rows["COMMERCIAL_RESTRICTION"]["severity"], "high")
        for code in codes:
            self.assertTrue(all(rows[code][key] for key in ("path", "line", "sha256", "recommendation", "owner")))
        self.assertFalse(any("PRIVATE" in rows[code]["evidence"] for code in codes))
        self.assertEqual(len(result["commercial_review"]), 8)
        self.assertIn("商务与版权复核", html_text(result))
        internal = scan(self.root, context=Context(scenario="internal", commercial=False))
        self.assertEqual(next(row["severity"] for row in internal["findings"] if row["code"] == "COMMERCIAL_RESTRICTION"),
                         "review")
