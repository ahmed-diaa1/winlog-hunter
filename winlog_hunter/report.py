"""Report generation: a machine-readable JSON file and a self-contained HTML page."""

from __future__ import annotations

import datetime as dt
import html
import json
from pathlib import Path
from typing import Any

from . import __version__
from .engine import Alert, ScanResult, condition_fields
from .rules import SEVERITIES

SEVERITY_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}

CSS = """
:root {
  --bg: #f6f7f9;
  --panel: #ffffff;
  --line: #e4e7ec;
  --text: #101828;
  --muted: #667085;
  --critical: #b42318;
  --critical-bg: #fee4e2;
  --high: #c2410c;
  --high-bg: #ffedd5;
  --medium: #a16207;
  --medium-bg: #fef9c3;
  --low: #1d4ed8;
  --low-bg: #dbeafe;
  --info: #475569;
  --info-bg: #e2e8f0;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  -webkit-font-smoothing: antialiased;
}
code, pre, .mono, table.data td { font-family: "SF Mono", ui-monospace, "Cascadia Mono", Menlo, Consolas, monospace; }
.topbar {
  background: #0f172a;
  color: #f8fafc;
  padding: 26px 40px 22px;
  border-bottom: 3px solid #334155;
}
.topbar .brand { display: flex; align-items: baseline; gap: 14px; }
.topbar h1 { margin: 0; font-size: 21px; letter-spacing: -0.2px; font-weight: 650; }
.topbar .tag { font-size: 12px; color: #94a3b8; letter-spacing: 0.06em; text-transform: uppercase; }
.topbar .meta { margin-top: 10px; font-size: 13px; color: #cbd5e1; }
.topbar .meta span + span::before { content: "·"; margin: 0 8px; color: #64748b; }
main { max-width: 1180px; margin: 0 auto; padding: 28px 24px 64px; }
h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); margin: 34px 0 12px; font-weight: 600; }
.tiles { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }
.tile { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px; }
.tile .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
.tile .value { font-size: 28px; font-weight: 650; margin-top: 6px; letter-spacing: -0.5px; }
.tile .note { font-size: 12px; color: var(--muted); margin-top: 2px; }
.panel { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; overflow: hidden; }
.bar { display: flex; height: 12px; background: #eef0f3; }
.bar div { height: 100%; }
.legend { display: flex; flex-wrap: wrap; gap: 16px; padding: 12px 16px; font-size: 13px; color: var(--muted); }
.legend .dot { display: inline-block; width: 9px; height: 9px; border-radius: 2px; margin-right: 6px; }
table { width: 100%; border-collapse: collapse; }
table.data th {
  text-align: left; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em;
  color: var(--muted); font-weight: 600; padding: 10px 14px; border-bottom: 1px solid var(--line);
  background: #fbfcfd; white-space: nowrap;
}
table.data td { padding: 11px 14px; border-bottom: 1px solid #f0f2f5; font-size: 13px; vertical-align: top; }
table.data tr:last-child td { border-bottom: 0; }
table.data tbody tr:hover { background: #fafbfc; }
.nowrap { white-space: nowrap; }
.chip { display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 11px; font-weight: 700;
        letter-spacing: 0.04em; text-transform: uppercase; white-space: nowrap; }
.chip.critical { color: var(--critical); background: var(--critical-bg); }
.chip.high { color: var(--high); background: var(--high-bg); }
.chip.medium { color: var(--medium); background: var(--medium-bg); }
.chip.low { color: var(--low); background: var(--low-bg); }
.chip.info { color: var(--info); background: var(--info-bg); }
a { color: #1d4ed8; text-decoration: none; }
a:hover { text-decoration: underline; }
.muted { color: var(--muted); }
.alert { background: var(--panel); border: 1px solid var(--line); border-left: 4px solid var(--line);
         border-radius: 10px; padding: 18px 20px; margin-bottom: 14px; }
.alert.critical { border-left-color: var(--critical); }
.alert.high { border-left-color: var(--high); }
.alert.medium { border-left-color: var(--medium); }
.alert.low { border-left-color: var(--low); }
.alert.info { border-left-color: var(--info); }
.alert .head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.alert .head .rule-id { font-family: "SF Mono", ui-monospace, Menlo, monospace; font-size: 12px; color: var(--muted); }
.alert .head h3 { margin: 0; font-size: 16px; font-weight: 640; }
.alert .grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px 18px; margin: 14px 0 4px; }
.alert .grid .k { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
.alert .grid .v { font-size: 13px; word-break: break-word; }
.alert p.desc { margin: 12px 0 0; font-size: 14px; color: #344054; }
.alert .refs { margin: 10px 0 0; padding-left: 18px; font-size: 13px; }
details { margin-top: 12px; }
details summary { cursor: pointer; font-size: 13px; color: #1d4ed8; }
details pre { background: #0f172a; color: #e2e8f0; padding: 14px 16px; border-radius: 8px;
              overflow-x: auto; font-size: 12px; line-height: 1.45; margin: 10px 0 0; }
.event-table { margin-top: 14px; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
.event-table th { font-size: 11px; }
.event-table td { font-size: 12px; }
.empty { padding: 26px; text-align: center; color: var(--muted); }
footer { max-width: 1180px; margin: 0 auto; padding: 0 24px 40px; font-size: 12px; color: var(--muted); }
@media print { body { background: #fff; } .topbar { background: #0f172a !important; -webkit-print-color-adjust: exact; } }
"""


def _escape(value: Any) -> str:
    return html.escape("" if value is None else str(value))


def _stamp(moment: dt.datetime | None) -> str:
    if moment is None:
        return "no timestamp"
    return moment.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _severity_chip(severity: str) -> str:
    return f'<span class="chip {severity}">{SEVERITY_LABEL.get(severity, severity)}</span>'


def _technique_link(alert: Alert) -> str:
    rule = alert.rule
    if not rule.technique_id:
        return "-"
    label = f"{rule.technique_id} {rule.technique_name}".strip()
    return f'<a href="{_escape(rule.technique_url)}">{_escape(label)}</a>'


def _truncate(value: Any, limit: int = 150) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _event_table(alert: Alert) -> str:
    columns = ["EventID"]
    for name in condition_fields(alert.rule.match):
        if name.lower() != "eventid" and name not in columns:
            columns.append(name)
    columns = columns[:6]
    head = "".join(f"<th>{_escape(name)}</th>" for name in ["Time"] + columns)
    rows = []
    for event in alert.events[:25]:
        cells = "".join(f"<td>{_escape(_truncate(event.get(name, '')))}</td>" for name in columns)
        rows.append(f"<tr><td class=\"mono\">{_escape(_stamp(event.timestamp))}</td>{cells}</tr>")
    extra = ""
    if len(alert.events) > 25:
        extra = f'<tr><td colspan="{len(columns) + 1}" class="muted">+{len(alert.events) - 25} more events</td></tr>'
    return (
        '<div class="event-table"><table class="data"><thead><tr>'
        f"{head}</tr></thead><tbody>{''.join(rows)}{extra}</tbody></table></div>"
    )


def _alert_card(number: int, alert: Alert) -> str:
    rule = alert.rule
    group = ""
    if alert.group:
        group = " / ".join(f"{key}={value}" for key, value in alert.group.items())
    references = ""
    if rule.references:
        items = "".join(f'<li><a href="{_escape(url)}">{_escape(url)}</a></li>' for url in rule.references)
        references = f'<ul class="refs">{items}</ul>'
    raw = json.dumps([event.raw for event in alert.events[:5]], indent=2, ensure_ascii=False, default=str)
    return f"""
<article class="alert {rule.severity}">
  <div class="head">
    {_severity_chip(rule.severity)}
    <span class="rule-id">ALT-{number:04d} · {_escape(rule.id)}</span>
    <h3>{_escape(rule.name)}</h3>
  </div>
  <div class="grid">
    <div><div class="k">First event</div><div class="v mono nowrap">{_escape(_stamp(alert.timestamp))}</div></div>
    <div><div class="k">Host</div><div class="v mono">{_escape(alert.host)}</div></div>
    <div><div class="k">User</div><div class="v mono">{_escape(alert.user)}</div></div>
    <div><div class="k">Technique</div><div class="v">{_technique_link(alert)}</div></div>
  </div>
  <p class="desc">{_escape(rule.description)}</p>
  {f'<p class="desc muted">Group: <span class="mono">{_escape(group)}</span> · {len(alert.events)} events in the window</p>' if group else ''}
  {references}
  {_event_table(alert)}
  <details><summary>Raw event data ({len(alert.events)} event{'s' if len(alert.events) != 1 else ''})</summary><pre>{_escape(raw)}</pre></details>
</article>"""


def _summary_tiles(result: ScanResult) -> str:
    counts = result.by_severity
    urgent = counts["critical"] + counts["high"]
    tiles = [
        ("Alerts", str(len(result.alerts)), f"{len(result.by_rule)} rules fired"),
        ("Critical + high", str(urgent), "triage these first"),
        ("Events scanned", f"{result.events_scanned:,}", f"{len(result.files)} log file(s)"),
        ("ATT&CK techniques", str(len(result.techniques)), f"{result.rules_evaluated} rules evaluated"),
    ]
    return "".join(
        f'<div class="tile"><div class="label">{_escape(label)}</div>'
        f'<div class="value">{_escape(value)}</div><div class="note">{_escape(note)}</div></div>'
        for label, value, note in tiles
    )


def _severity_bar(result: ScanResult) -> str:
    counts = result.by_severity
    total = sum(counts.values())
    segments = []
    legend = []
    for severity in SEVERITIES:
        count = counts[severity]
        share = (count / total * 100) if total else 0
        if share:
            segments.append(f'<div class="{severity}" style="width:{share:.2f}%;background:var(--{severity})"></div>')
        legend.append(
            f'<span><span class="dot" style="background:var(--{severity})"></span>'
            f"{SEVERITY_LABEL[severity]} {count}</span>"
        )
    return f'<div class="panel"><div class="bar">{"".join(segments)}</div>' \
           f'<div class="legend">{"".join(legend)}</div></div>'


def _alert_rows(result: ScanResult) -> str:
    if not result.alerts:
        return '<tr><td colspan="7" class="empty">No rule matched the events in this scan.</td></tr>'
    rows = []
    for number, alert in enumerate(result.alerts, 1):
        rows.append(
            "<tr>"
            f'<td class="mono muted nowrap">ALT-{number:04d}</td>'
            f"<td>{_severity_chip(alert.rule.severity)}</td>"
            f'<td class="mono nowrap">{_escape(_stamp(alert.timestamp))}</td>'
            f"<td>{_escape(alert.rule.name)}<div class=\"muted mono\" style=\"font-size:11px\">{_escape(alert.rule.id)}</div></td>"
            f"<td>{_technique_link(alert)}</td>"
            f'<td class="mono nowrap">{_escape(alert.host)}</td>'
            f'<td class="mono nowrap">{_escape(alert.user)}</td>'
            f'<td class="mono">{len(alert.events)}</td>'
            "</tr>"
        )
    return "".join(rows)


def _coverage_rows(result: ScanResult) -> str:
    if not result.techniques:
        return '<tr><td colspan="3" class="empty">No techniques observed.</td></tr>'
    rows = []
    for entry in result.techniques:
        url = f"https://attack.mitre.org/techniques/{entry['id'].replace('.', '/')}/"
        rows.append(
            "<tr>"
            f'<td class="mono"><a href="{_escape(url)}">{_escape(entry["id"])}</a></td>'
            f"<td>{_escape(entry['name'])}</td>"
            f'<td class="mono">{_escape(", ".join(entry["rules"]))}</td>'
            f'<td class="mono">{entry["alerts"]}</td>'
            "</tr>"
        )
    return "".join(rows)


def render_html(result: ScanResult, meta: dict[str, Any]) -> str:
    """Render the full HTML report as a single self-contained page."""
    files = ", ".join(Path(name).name for name in result.files) or "-"
    cards = "".join(_alert_card(number, alert) for number, alert in enumerate(result.alerts, 1))
    if not cards:
        cards = '<div class="panel empty">Nothing matched. Either the log is clean or the rules need tuning.</div>'
    generated = meta.get("generated_at") or dt.datetime.now(dt.timezone.utc)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>winlog-hunter report · {_escape(_stamp(generated))}</title>
<style>{CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="brand"><h1>winlog-hunter</h1><span class="tag">detection report</span></div>
  <div class="meta">
    <span>Scan {_escape(_stamp(generated))}</span>
    <span>{result.events_scanned:,} events from {_escape(files)}</span>
    <span>{result.rules_evaluated} rules</span>
    <span>{meta.get('duration_ms', 0)} ms</span>
  </div>
</header>
<main>
  <div class="tiles">{_summary_tiles(result)}</div>

  <h2>Severity breakdown</h2>
  {_severity_bar(result)}

  <h2 id="alerts">Alerts</h2>
  <div class="panel">
    <table class="data">
      <thead><tr>
        <th>ID</th><th>Severity</th><th>Time (UTC)</th><th>Rule</th>
        <th>ATT&amp;CK technique</th><th>Host</th><th>User</th><th>Events</th>
      </tr></thead>
      <tbody>{_alert_rows(result)}</tbody>
    </table>
  </div>

  <h2 id="detail">Alert detail</h2>
  {cards}

  <h2 id="coverage">ATT&amp;CK coverage</h2>
  <div class="panel">
    <table class="data">
      <thead><tr><th>Technique</th><th>Name</th><th>Rules</th><th>Alerts</th></tr></thead>
      <tbody>{_coverage_rows(result)}</tbody>
    </table>
  </div>
</main>
<footer>
  Generated by winlog-hunter {_escape(__version__)} · rules: {_escape(meta.get('rules_path', ''))}
  · min severity: {_escape(meta.get('min_severity', 'info'))}
</footer>
</body>
</html>
"""


def build_payload(result: ScanResult, meta: dict[str, Any]) -> dict[str, Any]:
    """The JSON report document."""
    generated = meta.get("generated_at") or dt.datetime.now(dt.timezone.utc)
    return {
        "tool": {"name": "winlog-hunter", "version": __version__},
        "scan": {
            "generated_at": generated.isoformat().replace("+00:00", "Z"),
            "duration_ms": meta.get("duration_ms", 0),
            "rules_path": meta.get("rules_path", ""),
            "min_severity": meta.get("min_severity", "info"),
            "files": result.files,
            "events_scanned": result.events_scanned,
            "rules_evaluated": result.rules_evaluated,
            "events_skipped_no_timestamp": result.skipped_untimed,
        },
        "summary": {
            "alerts": len(result.alerts),
            "by_severity": result.by_severity,
            "by_rule": result.by_rule,
            "techniques": result.techniques,
        },
        "alerts": [alert.to_dict() for alert in result.alerts],
    }


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def write_html(path: Path, document: str) -> None:
    path.write_text(document, encoding="utf-8")
