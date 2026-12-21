import datetime as dt
import unittest

from winlog_hunter.normalize import Event, normalize_record, normalize_xml, parse_timestamp


class TimestampTests(unittest.TestCase):
    def test_sysmon_fractional_seconds(self):
        stamp = parse_timestamp("2026-12-19T09:14:22.4081234Z")
        self.assertEqual(stamp, dt.datetime(2026, 12, 19, 9, 14, 22, 408123, tzinfo=dt.timezone.utc))

    def test_powershell_date_string(self):
        stamp = parse_timestamp("/Date(1797670462000)/")
        self.assertEqual(stamp.year, 2026)
        self.assertEqual(stamp.tzinfo, dt.timezone.utc)

    def test_offset_is_preserved(self):
        stamp = parse_timestamp("2026-12-19T11:14:22+02:00")
        self.assertEqual(stamp.astimezone(dt.timezone.utc).hour, 9)

    def test_garbage_returns_none(self):
        self.assertIsNone(parse_timestamp("yesterday"))
        self.assertIsNone(parse_timestamp(None))


class RecordTests(unittest.TestCase):
    def test_flat_record(self):
        event = normalize_record({"EventID": "4688", "Image": r"C:\x\cmd.exe", "CommandLine": "cmd.exe /c whoami"})
        self.assertEqual(event.event_id, 4688)
        self.assertEqual(event.get("image"), r"C:\x\cmd.exe")
        self.assertEqual(event.get("CommandLine"), "cmd.exe /c whoami")

    def test_nested_sysmon_record(self):
        record = {"Event": {
            "System": {"EventID": 1, "Computer": "WS-01", "Channel": "Microsoft-Windows-Sysmon/Operational",
                       "Provider": {"@Name": "Microsoft-Windows-Sysmon"},
                       "TimeCreated": {"@SystemTime": "2026-12-19T09:14:22.4081234Z"}},
            "EventData": {"Data": [{"@Name": "Image", "#text": r"C:\Windows\System32\cmd.exe"},
                                   {"@Name": "ParentImage", "#text": r"C:\Windows\explorer.exe"}]},
        }}
        event = normalize_record(record)
        self.assertEqual(event.event_id, 1)
        self.assertEqual(event.host, "WS-01")
        self.assertEqual(event.get("ParentImage"), r"C:\Windows\explorer.exe")
        self.assertEqual(event.timestamp.hour, 9)

    def test_positional_event_data(self):
        record = {"Event": {"System": {"EventID": 4625},
                            "EventData": {"Data": ["first", "second"]}}}
        event = normalize_record(record)
        self.assertEqual(event.get("Data1"), "first")
        self.assertEqual(event.get("Data2"), "second")

    def test_acting_subject_wins_for_user(self):
        event = normalize_record({"EventID": 4728, "SubjectUserName": "a.hassan", "TargetUserName": "Administrators"})
        self.assertEqual(event.user, "a.hassan")

    def test_dash_subject_falls_through(self):
        event = normalize_record({"EventID": 4625, "SubjectUserName": "-", "TargetUserName": "administrator"})
        self.assertEqual(event.user, "administrator")

    def test_xml_record(self):
        xml = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            "<System><Provider Name=\"Microsoft-Windows-Sysmon\"/>"
            "<EventID>10</EventID><Computer>WS-01</Computer>"
            '<TimeCreated SystemTime="2026-12-19T09:31:07.774Z"/></System>'
            "<EventData><Data Name=\"TargetImage\">C:\\Windows\\System32\\lsass.exe</Data>"
            "<Data Name=\"GrantedAccess\">0x1fffff</Data></EventData></Event>"
        )
        event = normalize_xml(xml)
        self.assertEqual(event.event_id, 10)
        self.assertEqual(event.get("TargetImage"), r"C:\Windows\System32\lsass.exe")
        self.assertEqual(event.get("GrantedAccess"), "0x1fffff")


if __name__ == "__main__":
    unittest.main()
