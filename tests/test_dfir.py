import tempfile
import unittest
import zipfile
from pathlib import Path
from dfir import digest, import_case, summarize, verify

class ReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.archive = self.root / "sample.zip"
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("results/Synthetic.json", '{"Name":"<b>test</b>"}' + "\n" + '{"Name":"second"}')
            z.writestr("results/Synthetic.csv", "Name\nsecond\n")
            z.writestr("../../unexpected.txt", "not extracted")
    def tearDown(self):
        self.temp.cleanup()
    def test_import_and_verify(self):
        ident = import_case(self.root, self.archive, "<case>", digest(self.archive))
        self.assertTrue(verify(self.root, ident))
        report = (self.root / "reports" / ident / "index.html").read_text()
        self.assertIn("&lt;b&gt;test&lt;/b&gt;", report)
        self.assertNotIn("<b>test</b>", report)
        self.assertIn("2 registos processados", report)
        self.assertIn("&lt;case&gt;", report)
        self.assertFalse((self.root / "unexpected.txt").exists())
        (self.root / "evidence" / ident / "collection.zip").write_bytes(b"modified")
        self.assertFalse(verify(self.root, ident))
    def test_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            import_case(self.root, self.archive, "test", "0"*64)
        self.assertEqual(list((self.root / "evidence").iterdir()), [])
    def test_bad_json_warns(self):
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("results/bad.json", "bad")
        tables, warnings = summarize(self.archive)
        self.assertEqual(tables, [])
        self.assertTrue(warnings)
    def test_invalid_case_id(self):
        with self.assertRaises(ValueError):
            verify(self.root, "../outside")

class FinalReportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.archive = self.root / "sample.zip"
        with zipfile.ZipFile(self.archive, "w") as archive:
            archive.writestr("results/Demo.json", '{"message":"Synthetic test"}')
        self.ident = import_case(self.root, self.archive, "CASE-TEST")
        self.public = self.root / "reports" / self.ident
    def tearDown(self):
        self.temp.cleanup()
    def test_html_and_pdf_generated(self):
        self.assertTrue((self.public / "report.pdf").read_bytes().startswith(b"%PDF-"))
        html = (self.public / "index.html").read_text(encoding="utf-8")
        self.assertIn("Prosegur Cybersecurity", html)
        self.assertIn("RASCUNHO", html)
        self.assertIn("Por determinar", html)
        self.assertTrue((self.root / "reports" / "assessment.html").exists())
    def test_approval_and_revision(self):
        import json
        import case_report
        from dfir import generate_report
        assessment = case_report.template()
        assessment["status"] = "approved"
        path = self.root / "assessment.json"
        path.write_text(json.dumps(assessment))
        with self.assertRaises(ValueError):
            generate_report(self.root, self.ident, path)
        for k in case_report.REQUIRED:
            assessment[k] = "Synthetic analyst input"
        assessment["executive_summary"] = "<em>Validated synthetic input</em>"
        path.write_text(json.dumps(assessment))
        generate_report(self.root, self.ident, path)
        html = (self.public / "index.html").read_text(encoding="utf-8")
        self.assertIn("APROVADO", html)
        self.assertIn("&lt;em&gt;Validated synthetic input&lt;/em&gt;", html)
        revision = json.loads((self.root / "evidence" / self.ident / "report_revision.json").read_text())
        self.assertEqual(revision["revision"], 2)
        self.assertEqual(revision["pdf_sha256"], digest(self.public / "report.pdf"))
    def test_refuse_tampered_archive(self):
        from dfir import generate_report
        (self.root / "evidence" / self.ident / "collection.zip").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            generate_report(self.root, self.ident)
