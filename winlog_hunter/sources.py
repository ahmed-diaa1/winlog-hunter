"""Reading events out of JSON exports and EVTX files."""

from __future__ import annotations

import json
from pathlib import Path

from .normalize import Event, normalize_record, normalize_xml

JSON_SUFFIXES = {".json", ".jsonl", ".ndjson"}
SUFFIXES = JSON_SUFFIXES | {".evtx"}


class SourceError(RuntimeError):
    """A file could not be read as a log source."""


def discover(paths: list[str]) -> list[Path]:
    """Expand files and directories into a sorted list of log files."""
    found: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            found.extend(sorted(p for p in path.rglob("*") if p.suffix.lower() in SUFFIXES))
        elif path.is_file():
            found.append(path)
        else:
            raise SourceError(f"no such file or directory: {path}")
    if not found:
        raise SourceError("no .json, .jsonl or .evtx files found in the given paths")
    return found


def _records_from_json(text: str, path: Path) -> list[dict]:
    text = text.strip()
    if not text:
        return []
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        # JSON Lines: one record per line
        records = []
        for number, line in enumerate(text.splitlines(), 1):
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise SourceError(f"{path}: line {number} is not valid JSON ({error.msg})") from error
        return records
    if isinstance(document, dict):
        for key in ("Events", "events", "Records", "records"):
            if isinstance(document.get(key), list):
                return document[key]
        return [document]
    if isinstance(document, list):
        return document
    raise SourceError(f"{path}: expected an object or a list of objects")


def _events_from_json(path: Path) -> list[Event]:
    records = _records_from_json(path.read_text(encoding="utf-8", errors="replace"), path)
    return [normalize_record(record, str(path), i) for i, record in enumerate(records, 1)]


def _events_from_evtx(path: Path) -> list[Event]:
    try:
        from Evtx.Evtx import Evtx
    except ImportError as error:  # pragma: no cover - depends on the environment
        raise SourceError(
            "reading .evtx files needs python-evtx (pip install python-evtx); "
            "export the log to JSON instead"
        ) from error
    events: list[Event] = []
    try:
        with Evtx(str(path)) as log:
            for number, record in enumerate(log.records(), 1):
                events.append(normalize_xml(record.xml(), str(path), number))
    except Exception as error:  # python-evtx raises its own parse errors
        raise SourceError(f"{path}: could not parse EVTX data ({error})") from error
    return events


def load_events(paths: list[str]) -> list[Event]:
    """Load every event from the given files and directories."""
    events: list[Event] = []
    for path in discover(paths):
        if path.suffix.lower() == ".evtx":
            events.extend(_events_from_evtx(path))
        else:
            events.extend(_events_from_json(path))
    return events
