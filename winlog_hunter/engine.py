"""Rule evaluation: field conditions, thresholds and the scan result."""

from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .normalize import Event
from .rules import GROUP_KEYS, Rule, SEVERITY_RANK, SEVERITIES

_DURATION = re.compile(r"^(\d+)\s*([smhd])$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(text: Any) -> dt.timedelta:
    """Parse ``30s``, ``10m``, ``2h`` or ``1d`` into a timedelta."""
    match = _DURATION.match(str(text).strip().lower())
    if not match:
        raise ValueError(f"bad duration '{text}', use a value like 30s, 10m, 2h or 1d")
    return dt.timedelta(seconds=int(match.group(1)) * _UNIT_SECONDS[match.group(2)])


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _match_leaf(event: Event, condition: dict[str, Any]) -> bool:
    name = condition["field"]
    operator = next(key for key in condition if key != "field")
    expected = condition[operator]
    actual = event.get(name)

    if operator == "exists":
        return (actual is not None) == bool(expected)
    if actual is None:
        return False

    if operator == "equals":
        return any(str(actual).strip().lower() == str(candidate).strip().lower()
                   for candidate in _as_list(expected))
    if operator == "regex":
        return re.search(str(expected), str(actual), re.IGNORECASE) is not None
    if operator in ("gt", "gte", "lt", "lte"):
        try:
            left, right = float(actual), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gt": left > right, "gte": left >= right,
                "lt": left < right, "lte": left <= right}[operator]

    text = str(actual).lower()
    for candidate in _as_list(expected):
        needle = str(candidate).lower()
        if operator == "contains" and needle in text:
            return True
        if operator == "startswith" and text.startswith(needle):
            return True
        if operator == "endswith" and text.endswith(needle):
            return True
    return False


def match_group(event: Event, group: dict[str, Any]) -> bool:
    """Evaluate a condition group (``all`` / ``any`` / ``none``) against an event."""
    result = True
    for key in GROUP_KEYS:
        if key not in group:
            continue
        children = group[key]
        verdicts = [match_group(event, child) if any(k in child for k in GROUP_KEYS)
                    else _match_leaf(event, child) for child in children]
        if key == "all":
            result = result and all(verdicts)
        elif key == "any":
            result = result and any(verdicts)
        else:
            result = result and not any(verdicts)
    return result


def condition_fields(group: dict[str, Any]) -> list[str]:
    """The event fields a rule looks at, in the order they appear."""
    names: list[str] = []
    for key in GROUP_KEYS:
        for child in group.get(key, []):
            if any(k in child for k in GROUP_KEYS):
                for name in condition_fields(child):
                    if name not in names:
                        names.append(name)
            elif child["field"] not in names:
                names.append(child["field"])
    return names


@dataclass
class Alert:
    rule: Rule
    events: list[Event]
    group: dict[str, str] = field(default_factory=dict)

    @property
    def timestamp(self) -> dt.datetime | None:
        stamps = [event.timestamp for event in self.events if event.timestamp]
        return min(stamps) if stamps else None

    @property
    def host(self) -> str:
        hosts = {event.host for event in self.events if event.host}
        return ", ".join(sorted(hosts)) or "-"

    @property
    def user(self) -> str:
        users = {event.user for event in self.events if event.user}
        return ", ".join(sorted(users)) or "-"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule.id,
            "rule_name": self.rule.name,
            "severity": self.rule.severity,
            "timestamp": self.timestamp.isoformat().replace("+00:00", "Z") if self.timestamp else None,
            "host": self.host,
            "user": self.user,
            "technique": {"id": self.rule.technique_id, "name": self.rule.technique_name},
            "description": self.rule.description,
            "references": self.rule.references,
            "group": self.group,
            "event_count": len(self.events),
            "events": [
                {
                    "timestamp": event.timestamp.isoformat().replace("+00:00", "Z") if event.timestamp else None,
                    "event_id": event.event_id,
                    "channel": event.get("Channel", ""),
                    "computer": event.host,
                    "source": event.source,
                    "fields": {k: v for k, v in event.fields.items() if not isinstance(v, (dict, list))},
                }
                for event in self.events
            ],
        }


@dataclass
class ScanResult:
    alerts: list[Alert]
    events_scanned: int
    rules_evaluated: int
    files: list[str]
    skipped_untimed: int = 0

    @property
    def by_severity(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITIES}
        for alert in self.alerts:
            counts[alert.rule.severity] += 1
        return counts

    @property
    def by_rule(self) -> list[dict[str, Any]]:
        counts: dict[str, int] = defaultdict(int)
        for alert in self.alerts:
            counts[alert.rule.id] += 1
        rows = []
        for alert in self.alerts:
            if alert.rule.id in counts:
                rows.append({"rule_id": alert.rule.id, "rule_name": alert.rule.name,
                             "severity": alert.rule.severity, "count": counts.pop(alert.rule.id)})
        rows.sort(key=lambda row: (-SEVERITY_RANK[row["severity"]], -row["count"]))
        return rows

    @property
    def techniques(self) -> list[dict[str, Any]]:
        seen: dict[str, dict[str, Any]] = {}
        for alert in self.alerts:
            entry = seen.setdefault(alert.rule.technique_id, {
                "id": alert.rule.technique_id,
                "name": alert.rule.technique_name,
                "rules": [],
                "alerts": 0,
            })
            if alert.rule.id not in entry["rules"]:
                entry["rules"].append(alert.rule.id)
            entry["alerts"] += 1
        return sorted(seen.values(), key=lambda item: (-item["alerts"], item["id"]))


def _threshold_alerts(rule: Rule, events: list[Event]) -> list[Alert]:
    window = parse_duration(rule.aggregation.get("window", "10m"))
    threshold = rule.aggregation["count"]
    group_by = rule.aggregation.get("group_by", [])

    buckets: dict[tuple[str, ...], list[Event]] = defaultdict(list)
    for event in events:
        if event.timestamp is None:
            continue
        buckets[tuple(str(event.get(name, "")) for name in group_by)].append(event)

    alerts: list[Alert] = []
    for key, bucket in buckets.items():
        bucket.sort(key=lambda item: item.timestamp)
        index = 0
        while index < len(bucket):
            end = bucket[index].timestamp + window
            members = [event for event in bucket[index:] if event.timestamp <= end]
            if len(members) >= threshold:
                alerts.append(Alert(rule, members, dict(zip(group_by, key))))
                index += len(members)
            else:
                index += 1
    return alerts


def run_scan(events: list[Event], rules: list[Rule], min_severity: str = "info") -> ScanResult:
    """Evaluate every rule against every event."""
    ordered = sorted(events, key=lambda item: item.timestamp or dt.datetime.min.replace(tzinfo=dt.timezone.utc))
    floor = SEVERITY_RANK[min_severity]
    alerts: list[Alert] = []
    skipped = 0

    for rule in rules:
        if rule.severity_rank < floor:
            continue
        candidates = [event for event in ordered
                      if not rule.event_ids or event.event_id in rule.event_ids]
        matched = [event for event in candidates if match_group(event, rule.match)]
        if not matched:
            continue
        if rule.aggregation:
            skipped += sum(1 for event in matched if event.timestamp is None)
            alerts.extend(_threshold_alerts(rule, matched))
        else:
            alerts.extend(Alert(rule, [event]) for event in matched)

    alerts.sort(key=lambda alert: (-alert.rule.severity_rank,
                                   -(alert.timestamp.timestamp() if alert.timestamp else 0)))

    files = sorted({event.source for event in events if event.source})
    return ScanResult(alerts, len(events), len(rules), files, skipped)
