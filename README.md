# winlog-hunter

Offline detection and triage for Windows event logs and Sysmon telemetry. Point it at an exported log, it applies YAML detection rules mapped to MITRE ATT&CK and writes a report you can read in the browser.

![winlog-hunter HTML report](docs/report-overview.png)

**Demo:** [the sample scan report on GitHub Pages](https://ahmed-diaa1.github.io/winlog-hunter/) - the HTML report built from the four sample logs in `samples/`, no install needed.

## What it does

A Windows host writes down almost everything an attacker does, but the answer is buried in tens of thousands of events. winlog-hunter reads that log, flattens the different event shapes into one field map, runs 15 detection rules over it, and produces two files:

- **HTML report** - summary tiles, alerts sorted by severity, and for every alert the rule, the ATT&CK technique, the fields that matched and the original events behind it.
- **JSON report** - the same data for a pipeline, a SIEM import or a test.

The rules are written in YAML, so adding detection for a new technique does not mean touching Python.

```
$ python3 -m winlog_hunter scan -i samples -o reports
winlog-hunter 1.0.0
  events   38 from 4 file(s)
  rules    15
  alerts   23  (critical 4, high 16, medium 3)
  HTML report reports/report.html
  JSON report reports/report.json
```

An alert card carries the fields the rule matched on, plus the untouched record behind it:

![alert detail](docs/report-detail.png)

## Install

```bash
git clone https://github.com/ahmed-diaa1/winlog-hunter.git
cd winlog-hunter
python3 -m pip install -r requirements.txt
```

Python 3.9 or newer. The only required dependency is PyYAML; `python-evtx` is needed only if you feed it `.evtx` files.

## Run it

```bash
# scan the bundled sample logs
python3 -m winlog_hunter scan -i samples -o reports

# a real log, with a severity floor and a failing exit code for CI
python3 -m winlog_hunter scan -i C:/logs/sysmon.evtx C:/logs/security.evtx \
    --min-severity medium --fail-on high -o reports
```

`scan` exits 0 on a clean run, 1 on a bad rule or unreadable log, and 2 when `--fail-on` is set and an alert at or above that severity fires.

## Getting logs into it

Three input shapes are understood, and a directory is expanded recursively.

**EVTX** - the original file, nothing lost:

```powershell
wevtutil epl Microsoft-Windows-Sysmon/Operational C:\logs\sysmon.evtx
wevtutil epl Security C:\logs\security.evtx
```

**Nested JSON** - the record XML converted to JSON, which keeps the field names:

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 5000 |
  ForEach-Object { [xml]$_.ToXml() } |
  ConvertTo-Json -Depth 10
```

```json
{"Event": {"System": {"EventID": 1, "Computer": "WS-01",
                      "TimeCreated": {"@SystemTime": "2026-12-19T09:14:22.408Z"}},
           "EventData": {"Data": [{"@Name": "Image", "#text": "C:\\Windows\\System32\\cmd.exe"}]}}}
```

**Flat JSON** - one object per event, which is what the samples and the tests use:

```json
{"EventID": 1, "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd.exe /c whoami"}
```

Field names are case-insensitive, so `image`, `Image` and `IMAGE` are the same field. Events without a timestamp are still scanned; they are just left out of the threshold rules.

## Detection rules

| Rule | Detects | Severity | ATT&CK | Log source |
| --- | --- | --- | --- | --- |
| WH-001 | PowerShell started with an encoded command block | high | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Sysmon 1, 4688 |
| WH-002 | PowerShell download cradle (IEX + DownloadString, WebClient) | high | [T1105](https://attack.mitre.org/techniques/T1105/) | Sysmon 1, 4688 |
| WH-003 | Signed binary proxy execution (mshta, regsvr32, rundll32, certutil) | high | [T1218](https://attack.mitre.org/techniques/T1218/) | Sysmon 1, 4688 |
| WH-004 | Handle opened to lsass.exe with dumper access rights | critical | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Sysmon 10 |
| WH-005 | Credential dumping tool on the command line (mimikatz, procdump, comsvcs MiniDump) | critical | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Sysmon 1, 4688 |
| WH-006 | SAM/SECURITY/SYSTEM saved, or ntds.dit copied | high | [T1003.002](https://attack.mitre.org/techniques/T1003/002/) | Sysmon 1, 4688 |
| WH-007 | Scheduled task registered outside `\Microsoft\Windows` | medium | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | 4698 |
| WH-008 | Service installed with its binary outside System32, SysWOW64 and Program Files | high | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | 7045 |
| WH-009 | WMI event filter, consumer or binding created | high | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | Sysmon 19, 20, 21 |
| WH-010 | Run / RunOnce key modified | medium | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Sysmon 13 |
| WH-011 | Defender real-time protection disabled, or an exclusion added | high | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | 5001, Sysmon 1, 13 |
| WH-012 | Security or Sysmon event log cleared | critical | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | 104, 1102 |
| WH-013 | Local user account created (machine accounts excluded) | high | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | 4720 |
| WH-014 | Account added to Administrators, Domain Admins, RDP or Backup Operators | high | [T1098](https://attack.mitre.org/techniques/T1098/) | 4728, 4732, 4756 |
| WH-015 | Five or more failed logons for one account inside ten minutes | medium | [T1110](https://attack.mitre.org/techniques/T1110/) | 4625 |

Each rule lives in `rules/`, grouped by tactic. The exclusions matter as much as the matches: WH-007 ignores the tasks Windows registers itself, WH-008 ignores services under the system directories, WH-013 ignores machine accounts, and WH-004 only fires on the access masks dumpers use, so the Defender process reading LSASS with `0x1000` stays quiet.

## Writing a rule

A rule is a condition group plus metadata. Fields are matched case-insensitively; a list means "any of these".

```yaml
- id: WH-016
  name: PowerShell started from a temporary directory
  description: >-
    The interpreter ran a script that lives in a user-writable directory,
    which is where a dropped payload usually sits.
  severity: medium
  technique:
    id: T1059.001
    name: "Command and Scripting Interpreter: PowerShell"
  tags: [execution]
  logsource:
    event_ids: [1, 4688]
  match:
    all:
      - field: Image
        endswith: [\powershell.exe, \pwsh.exe]
      - field: CommandLine
        regex: '(?i)-File\s+.*\\(AppData|Temp|ProgramData)\\'
  references:
    - https://attack.mitre.org/techniques/T1059/001/
```

Operators: `equals`, `contains`, `startswith`, `endswith`, `regex`, `gt`, `gte`, `lt`, `lte`, `exists`. Groups: `all`, `any`, `none`, and they nest. For behaviour that only matters in volume, add a threshold instead of a condition:

```yaml
  aggregation:
    count: 5
    window: 10m
    group_by: [TargetUserName]
```

Check the file before you scan with it:

```
$ python3 -m winlog_hunter rules validate
ok: 16 rules valid
$ python3 -m winlog_hunter rules list
WH-001  high      T1059.001    Encoded PowerShell command line
...
```

## How it works

```
sources.py    .evtx (python-evtx) or .json / .jsonl  ->  records
normalize.py  nested Event/System/EventData, flat maps, XML  ->  Event (case-insensitive fields, UTC timestamp)
rules.py      YAML  ->  Rule (validated: severity, technique, operators, regex, threshold)
engine.py     prefilter on event id, evaluate the condition group, apply thresholds
report.py     HTML (self-contained, no JavaScript) and JSON
```

`python3 -m winlog_hunter scan` is the only entry point that writes anything; the rest of the package is importable if you want to reuse the engine in another tool.

## Tests

```bash
python3 -m unittest discover -s tests -t . -v
```

36 tests cover timestamp parsing across the shapes Windows emits, the three input formats, rule validation and its error messages, every matching operator including nested groups, the threshold logic, the full sample scan (all 15 rules fire, the decoy events do not), severity filtering, and both report formats.

The bundled samples are synthetic: 38 events across four files, written for this repo. Nothing in them comes from a real machine.

## Limitations

- **Offline by design.** It reads files, it does not collect from a host or talk to a SIEM. Pair it with `wevtutil` or a forwarder.
- **EVTX reading depends on python-evtx**, and I have only run it against a handful of real logs. I checked the parser against two files from the public [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) corpus: 57 events parsed, the Run key rule fired on the sample that plants one.
- **Thresholds do not persist between runs.** A brute force spread over hours, or scanned in two passes, will not trip WH-015. There is no state and no database.
- **WH-015 groups by account only.** A password spray with one attempt per account needs a second rule grouped by `IpAddress`.
- **The rules are heuristics.** Backup software reading SAM, EDR products touching LSASS, and administrators legitimately disabling Defender will all produce alerts. Tune the rule, do not trust the count.
- **No correlation between alerts**, no case management, no suppression, and no MITRE coverage beyond the 15 rules above.
- **The HTML report is static.** No filtering or sorting in the page; the JSON is there if you want to build that.

## License

MIT, see [LICENSE](LICENSE).
