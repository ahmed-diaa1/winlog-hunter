"""Turn the different Windows event encodings into one flat event object.

Three shapes are accepted:

* flat JSON records, ``{"EventID": 1, "Image": "...", "CommandLine": "..."}``
* the nested object ``Get-WinEvent | ConvertTo-Json`` produces,
  ``{"Event": {"System": {...}, "EventData": {"Data": [...]}}}``
* the same structure parsed from XML, which is what an EVTX record holds

Every record becomes an :class:`Event`: a case-insensitive field map plus a
timestamp and the untouched source record.
"""

from __future__ import annotations

import datetime as dt
import re
import xml.etree.ElementTree as ET
from typing import Any

_DATE_MS = re.compile(r"^/Date\((-?\d+)([+-]\d{4})?\)/$")
_FRACTION = re.compile(r"(\.\d{6})\d+")
_TZ_SUFFIX = re.compile(r"([+-]\d{2}):?(\d{2})$")

_FALLBACK_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
)


def parse_timestamp(value: Any) -> dt.datetime | None:
    """Parse the timestamp shapes Windows puts in logs, always in UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, dt.datetime):
        return value if value.tzinfo else value.replace(tzinfo=dt.timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    match = _DATE_MS.match(text)
    if match:
        return dt.datetime.fromtimestamp(int(match.group(1)) / 1000, tz=dt.timezone.utc)
    text = text.replace("Z", "+00:00")
    text = _FRACTION.sub(r"\1", text)
    text = _TZ_SUFFIX.sub(r"\1:\2", text)
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        parsed = None
        for fmt in _FALLBACK_FORMATS:
            try:
                parsed = dt.datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        if parsed is None:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


def _text(value: Any) -> Any:
    """Unwrap the ``{"#text": ...}`` wrapper XML-to-dict converters leave behind."""
    if isinstance(value, dict):
        for key in ("#text", "@Name", "value"):
            if key in value:
                return value[key]
        return ""
    return value


def _event_data(event_data: Any) -> dict[str, Any]:
    """Flatten ``EventData``, whose ``Data`` list is either named or positional."""
    flat: dict[str, Any] = {}
    if not isinstance(event_data, dict):
        return flat
    data = event_data.get("Data")
    if isinstance(data, list):
        named = any(isinstance(item, dict) and "@Name" in item for item in data)
        for position, item in enumerate(data, 1):
            if isinstance(item, dict) and "@Name" in item:
                flat[item["@Name"]] = _text(item.get("#text", ""))
            elif named:
                continue
            else:
                flat[f"Data{position}"] = _text(item)
    elif isinstance(data, dict) and "@Name" in data:
        flat[data["@Name"]] = _text(data.get("#text", ""))
    for key, value in event_data.items():
        if key == "Data":
            continue
        if isinstance(value, dict) and "#text" in value:
            flat[key] = value["#text"]
        elif not isinstance(value, (dict, list)):
            flat[key] = value
    return flat


def _event_id(value: Any) -> Any:
    value = _text(value)
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return value


class Event:
    """One normalized log record.

    ``fields`` keeps the original spelling; ``get`` looks names up without
    caring about case, the way Windows treats them.
    """

    __slots__ = ("fields", "_index", "timestamp", "raw", "source", "record")

    def __init__(self, fields: dict[str, Any], timestamp: dt.datetime | None,
                 raw: dict[str, Any], source: str = "", record: int | None = None):
        self.fields = fields
        self._index = {str(k).lower(): v for k, v in fields.items()}
        self.timestamp = timestamp
        self.raw = raw
        self.source = source
        self.record = record

    def get(self, name: str, default: Any = None) -> Any:
        value = self._index.get(name.lower())
        return default if value is None else value

    @property
    def event_id(self) -> Any:
        return self.get("EventID")

    @property
    def host(self) -> str:
        return str(self.get("Computer") or self.get("Hostname") or "")

    @property
    def user(self) -> str:
        for name in ("SubjectUserName", "TargetUserName", "User"):
            value = self.get(name)
            if value and str(value) not in ("-", "N/A"):
                return str(value)
        return ""

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<Event id={self.event_id} ts={self.timestamp} host={self.host}>"


def normalize_record(record: dict[str, Any], source: str = "",
                     record_number: int | None = None) -> Event:
    """Normalize one decoded record (nested, flat, or XML-derived dict)."""
    if not isinstance(record, dict):
        raise ValueError(f"event record must be an object, got {type(record).__name__}")

    root = record.get("Event") if isinstance(record.get("Event"), dict) else record
    system = root.get("System") if isinstance(root.get("System"), dict) else {}
    fields: dict[str, Any] = {}

    if system:
        provider = system.get("Provider")
        if isinstance(provider, dict):
            fields["Provider"] = provider.get("@Name", "")
        elif provider:
            fields["Provider"] = provider
        fields["EventID"] = _event_id(system.get("EventID"))
        for key in ("Channel", "Computer", "EventRecordID", "Level", "Task", "Opcode"):
            if system.get(key) is not None:
                fields[key] = _text(system[key])
        security = system.get("Security")
        if isinstance(security, dict) and security.get("@UserID"):
            fields["UserID"] = security["@UserID"]
        created = system.get("TimeCreated")
        if isinstance(created, dict):
            fields["TimeCreated"] = created.get("@SystemTime", "")
        elif created:
            fields["TimeCreated"] = created
        fields.update(_event_data(root.get("EventData")))
        if isinstance(root.get("UserData"), dict):
            fields.update(_event_data(root["UserData"]))
    else:
        for key, value in root.items():
            if isinstance(value, (dict, list)):
                continue
            fields[key] = value

    if fields.get("EventID") not in (None, ""):
        fields["EventID"] = _event_id(fields["EventID"])

    if "EventID" not in fields or fields.get("EventID") in ("", None):
        for candidate in ("EventID", "event_id", "Id", "ID"):
            if candidate in record and not isinstance(record[candidate], (dict, list)):
                fields["EventID"] = _event_id(record[candidate])
                break

    timestamp = None
    for candidate in ("UtcTime", "TimeCreated", "timestamp", "Timestamp", "TimeGenerated"):
        timestamp = parse_timestamp(fields.get(candidate))
        if timestamp:
            break

    return Event(fields, timestamp, record, source, record_number)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml_to_dict(element: ET.Element) -> Any:
    children = list(element)
    if not children:
        return element.text or ""
    result: dict[str, Any] = {}
    for child in children:
        name = _local(child.tag)
        value = _xml_to_dict(child)
        if name == "Data":
            result.setdefault("Data", []).append({"@Name": child.get("Name", ""), "#text": value})
        elif name == "EventID":
            result[name] = value
        elif name in ("Provider", "TimeCreated", "Security", "Execution"):
            attrs = {f"@{_local(k)}": v for k, v in child.attrib.items()}
            if value != "":
                attrs["#text"] = value
            result[name] = attrs
        else:
            result[name] = value
    return result


def normalize_xml(xml_text: str, source: str = "", record_number: int | None = None) -> Event:
    """Normalize one XML ``<Event>`` document, as an EVTX record exposes it."""
    root = ET.fromstring(xml_text)
    if _local(root.tag) != "Event":
        raise ValueError("XML record is not an <Event> element")
    return normalize_record({_local(root.tag): _xml_to_dict(root)}, source, record_number)
