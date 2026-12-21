import json
import tempfile
import unittest
from pathlib import Path

from winlog_hunter.engine import run_scan
from winlog_hunter.report import build_payload, render_html, write_html, write_json
from winlog_hunter.rules import load_rules
from winlog_hunter.sources import load_events

ROOT = Path(__file__).resolve().parent.parent


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run_scan(load_events([str(ROOT / "samples")]), load_rules(str(ROOT / "rules")))
        cls.meta = {"rules_path": "rules", "min_severity": "info", "duration_ms": 42}

    def test_payload_summary(self):
        payload = build_payload(self.result, self.meta)
        self.assertEqual(payload["tool"]["name"], "winlog-hunter")
        self.assertEqual(payload["summary"]["alerts"], len(self.result.alerts))
        self.assertEqual(sum(payload["summary"]["by_severity"].values()), len(self.result.alerts))
        self.assertEqual(payload["scan"]["events_scanned"], 38)
        self.assertTrue(payload["alerts"][0]["events"])

    def test_payload_is_json_serialisable(self):
        payload = build_payload(self.result, self.meta)
        self.assertIsInstance(json.loads(json.dumps(payload)), dict)

    def test_html_contains_every_alert(self):
        page = render_html(self.result, self.meta)
        for alert in self.result.alerts:
            self.assertIn(alert.rule.name, page)
        self.assertIn("ATT&amp;CK coverage", page)
        self.assertIn("https://attack.mitre.org/techniques/T1003/001/", page)

    def test_html_escapes_event_content(self):
        page = render_html(self.result, self.meta)
        self.assertNotIn("<script>alert(1)</script>", page)
        self.assertIn("&lt;Task&gt;", page)  # task XML from the 4698 sample is escaped

    def test_html_renders_an_empty_scan(self):
        empty = run_scan([], load_rules(str(ROOT / "rules")))
        page = render_html(empty, self.meta)
        self.assertIn("No rule matched", page)

    def test_files_are_written(self):
        payload = build_payload(self.result, self.meta)
        with tempfile.TemporaryDirectory() as directory:
            html_path = Path(directory) / "report.html"
            json_path = Path(directory) / "report.json"
            write_html(html_path, render_html(self.result, self.meta))
            write_json(json_path, payload)
            self.assertGreater(html_path.stat().st_size, 10_000)
            self.assertEqual(json.loads(json_path.read_text())["summary"]["alerts"], len(self.result.alerts))


if __name__ == "__main__":
    unittest.main()
