import tempfile
import unittest
from pathlib import Path

from winlog_hunter.engine import condition_fields, match_group, parse_duration, run_scan
from winlog_hunter.normalize import normalize_record
from winlog_hunter.rules import RuleError, load_rules
from winlog_hunter.sources import load_events

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
SAMPLES = ROOT / "samples"


def event(**fields):
    return normalize_record(fields)


def rule_document(**overrides):
    document = {
        "id": "TEST-1",
        "name": "test rule",
        "description": "a rule used by the tests",
        "severity": "high",
        "technique": {"id": "T1059.001", "name": "PowerShell"},
        "match": {"all": [{"field": "EventID", "equals": 1}]},
    }
    document.update(overrides)
    return document


def write_rules(directory, documents):
    path = Path(directory) / "rules.yml"
    import yaml
    path.write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    return path


class RuleLoadingTests(unittest.TestCase):
    def test_bundled_rules_load(self):
        rules = load_rules(str(RULES))
        self.assertEqual(len(rules), 15)
        self.assertEqual(len({rule.id for rule in rules}), 15)
        self.assertTrue(all(rule.technique_id.startswith("T") for rule in rules))

    def test_bad_severity_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuleError):
                load_rules(str(write_rules(directory, [rule_document(severity="urgent")])))

    def test_unknown_operator_is_rejected(self):
        bad = rule_document(match={"all": [{"field": "Image", "wildcard": "*"}]})
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuleError):
                load_rules(str(write_rules(directory, [bad])))

    def test_duplicate_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_rules(directory, [rule_document(), rule_document()])
            with self.assertRaises(RuleError):
                load_rules(str(path))

    def test_file_can_hold_a_list_of_rules(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_rules(directory, [rule_document(id="A-1"), rule_document(id="A-2")])
            self.assertEqual(len(load_rules(str(path))), 2)

    def test_technique_url_and_aggregation(self):
        with tempfile.TemporaryDirectory() as directory:
            document = rule_document(aggregation={"count": "5", "window": "10m", "group_by": "TargetUserName"})
            rule = load_rules(str(write_rules(directory, [document])))[0]
        self.assertEqual(rule.technique_url, "https://attack.mitre.org/techniques/T1059/001/")
        self.assertEqual(rule.aggregation["count"], 5)
        self.assertEqual(rule.aggregation["group_by"], ["TargetUserName"])


class MatchingTests(unittest.TestCase):
    def test_equals_ignores_case(self):
        self.assertTrue(match_group(event(Image=r"C:\Windows\SYSTEM32\CMD.EXE"),
                                    {"all": [{"field": "Image", "equals": r"c:\windows\system32\cmd.exe"}]}))

    def test_endswith_accepts_a_list(self):
        group = {"all": [{"field": "Image", "endswith": [r"\powershell.exe", r"\pwsh.exe"]}]}
        self.assertTrue(match_group(event(Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"), group))
        self.assertFalse(match_group(event(Image=r"C:\Windows\System32\cmd.exe"), group))

    def test_none_group_excludes(self):
        group = {"all": [{"field": "EventID", "equals": 7045}],
                 "none": [{"field": "ImagePath", "contains": r"\Windows\System32"}]}
        self.assertTrue(match_group(event(EventID=7045, ImagePath=r"C:\ProgramData\x\svc.exe"), group))
        self.assertFalse(match_group(event(EventID=7045, ImagePath=r"C:\Windows\System32\spoolsv.exe"), group))

    def test_nested_regex(self):
        group = {"any": [{"all": [{"field": "EventID", "equals": 1},
                                  {"field": "CommandLine", "regex": r"(?i)-enc\s+[A-Za-z0-9+/=]{20,}"}]}]}
        self.assertTrue(match_group(event(EventID=1, CommandLine="powershell -enc SQBFAFgAIAAoAE4AZQB3"), group))
        self.assertFalse(match_group(event(EventID=1, CommandLine="powershell -File clean.ps1"), group))

    def test_numeric_comparison(self):
        self.assertTrue(match_group(event(Count="12"), {"all": [{"field": "Count", "gte": 10}]}))
        self.assertFalse(match_group(event(Count="9"), {"all": [{"field": "Count", "gte": 10}]}))

    def test_exists(self):
        self.assertTrue(match_group(event(TargetUserName="x"), {"all": [{"field": "TargetUserName", "exists": True}]}))
        self.assertFalse(match_group(event(EventID=1), {"all": [{"field": "TargetUserName", "exists": True}]}))

    def test_condition_fields_are_collected(self):
        group = {"any": [{"field": "Image", "equals": "x"},
                         {"all": [{"field": "EventID", "equals": 1}, {"field": "CommandLine", "regex": "y"}]}]}
        self.assertEqual(condition_fields(group), ["Image", "EventID", "CommandLine"])

    def test_duration_parsing(self):
        self.assertEqual(parse_duration("10m").total_seconds(), 600)
        self.assertEqual(parse_duration("1h").total_seconds(), 3600)


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = load_events([str(SAMPLES)])
        cls.rules = load_rules(str(RULES))
        cls.result = run_scan(cls.events, cls.rules)

    def test_every_rule_fires_on_the_samples(self):
        fired = {alert.rule.id for alert in self.result.alerts}
        self.assertEqual(fired, {rule.id for rule in self.rules})

    def test_threshold_groups_six_failures_once(self):
        alerts = [alert for alert in self.result.alerts if alert.rule.id == "WH-015"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(alerts[0].events), 6)
        self.assertEqual(alerts[0].group, {"TargetUserName": "administrator"})

    def test_benign_lsass_handle_is_not_flagged(self):
        lsass = [alert for alert in self.result.alerts if alert.rule.id == "WH-004"]
        self.assertEqual(len(lsass), 1)
        self.assertIn("procdump", lsass[0].events[0].get("SourceImage").lower())

    def test_system_noise_is_excluded(self):
        fired_events = [event for alert in self.result.alerts for event in alert.events]
        names = [str(event.get("TaskName", "")) for event in fired_events]
        self.assertNotIn(r"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask", names)
        accounts = [str(event.get("TargetUserName", "")) for event in fired_events]
        self.assertNotIn("SRV-APP-02$", accounts)

    def test_min_severity_filters(self):
        result = run_scan(self.events, self.rules, min_severity="high")
        self.assertTrue(all(alert.rule.severity in ("critical", "high") for alert in result.alerts))
        self.assertLess(len(result.alerts), len(self.result.alerts))

    def test_alerts_are_ordered_by_severity(self):
        ranks = [alert.rule.severity_rank for alert in self.result.alerts]
        self.assertEqual(ranks, sorted(ranks, reverse=True))


if __name__ == "__main__":
    unittest.main()
