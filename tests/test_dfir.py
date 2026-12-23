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
        self.assertIn("2 parsed rows", report)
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
