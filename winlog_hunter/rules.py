"""Detection rules: the YAML schema, its validation, and loading."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {name: index for index, name in enumerate(reversed(SEVERITIES))}

GROUP_KEYS = ("all", "any", "none")
OPERATORS = ("equals", "contains", "startswith", "endswith", "regex",
             "gt", "gte", "lt", "lte", "exists")


class RuleError(ValueError):
    """A rule file is malformed."""


@dataclass
class Rule:
    id: str
    name: str
    description: str
    severity: str
    technique_id: str
    technique_name: str
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    event_ids: list[int] = field(default_factory=list)
    match: dict[str, Any] = field(default_factory=dict)
    aggregation: dict[str, Any] | None = None
    path: str = ""

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    @property
    def technique_url(self) -> str:
        if not self.technique_id:
            return ""
        base = self.technique_id.replace(".", "/")
        return f"https://attack.mitre.org/techniques/{base}/"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "severity": self.severity,
            "technique": {"id": self.technique_id, "name": self.technique_name},
            "tags": self.tags,
        }


def _check_group(group: Any, where: str) -> None:
    if not isinstance(group, dict) or not any(key in group for key in GROUP_KEYS):
        raise RuleError(f"{where}: a condition group needs one of {', '.join(GROUP_KEYS)}")
    for key in GROUP_KEYS:
        if key not in group:
            continue
        children = group[key]
        if not isinstance(children, list) or not children:
            raise RuleError(f"{where}: '{key}' needs a non-empty list")
        for child in children:
            if isinstance(child, dict) and any(k in child for k in GROUP_KEYS):
                _check_group(child, where)
                continue
            if not isinstance(child, dict) or "field" not in child:
                raise RuleError(f"{where}: a condition needs a 'field'")
            operators = [k for k in child if k != "field"]
            if len(operators) != 1:
                raise RuleError(
                    f"{where}: condition on '{child['field']}' needs exactly one operator "
                    f"from {', '.join(OPERATORS)}"
                )
            if operators[0] not in OPERATORS:
                raise RuleError(f"{where}: unknown operator '{operators[0]}'")
            if operators[0] == "regex":
                try:
                    re.compile(str(child["regex"]))
                except re.error as error:
                    raise RuleError(f"{where}: bad regex ({error})") from error


def parse_rule(document: dict[str, Any], path: str = "") -> Rule:
    """Validate one decoded rule document and return a :class:`Rule`."""
    if not isinstance(document, dict):
        raise RuleError(f"{path}: a rule must be a mapping")
    for key in ("id", "name", "description", "severity", "technique", "match"):
        if key not in document:
            raise RuleError(f"{path}: rule is missing '{key}'")
    severity = str(document["severity"]).lower()
    if severity not in SEVERITIES:
        raise RuleError(f"{path}: severity must be one of {', '.join(SEVERITIES)}")
    technique = document["technique"] or {}
    if not isinstance(technique, dict) or not technique.get("id"):
        raise RuleError(f"{path}: 'technique' needs an ATT&CK 'id'")
    _check_group(document["match"], f"{path}: {document['id']}")

    logsource = document.get("logsource") or {}
    event_ids = logsource.get("event_ids") or []
    if isinstance(event_ids, (int, str)):
        event_ids = [event_ids]
    event_ids = [int(value) for value in event_ids]

    aggregation = document.get("aggregation")
    if aggregation is not None:
        if not isinstance(aggregation, dict) or "count" not in aggregation:
            raise RuleError(f"{path}: 'aggregation' needs at least a 'count'")
        if int(aggregation["count"]) < 1:
            raise RuleError(f"{path}: 'aggregation.count' must be positive")
        group_by = aggregation.get("group_by", [])
        if isinstance(group_by, str):
            group_by = [group_by]
        aggregation = dict(aggregation, group_by=list(group_by), count=int(aggregation["count"]))

    references = document.get("references") or []
    if isinstance(references, str):
        references = [references]
    tags = document.get("tags") or []
    if isinstance(tags, str):
        tags = [tags]

    return Rule(
        id=str(document["id"]),
        name=str(document["name"]),
        description=" ".join(str(document["description"]).split()),
        severity=severity,
        technique_id=str(technique.get("id", "")),
        technique_name=str(technique.get("name", "")),
        references=[str(item) for item in references],
        tags=[str(item) for item in tags],
        event_ids=event_ids,
        match=document["match"],
        aggregation=aggregation,
        path=path,
    )


def load_rules(target: str) -> list[Rule]:
    """Load every rule in a YAML file or a directory of YAML files."""
    root = Path(target)
    if root.is_dir():
        files = sorted(p for p in root.rglob("*.yml")) + sorted(p for p in root.rglob("*.yaml"))
    elif root.is_file():
        files = [root]
    else:
        raise RuleError(f"no such rule file or directory: {target}")
    if not files:
        raise RuleError(f"no rule files in {target}")

    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path in files:
        try:
            documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        except yaml.YAMLError as error:
            raise RuleError(f"{path}: invalid YAML ({error})") from error
        for document in documents:
            if document is None:
                continue
            # a file may hold one rule or a list of them
            for item in (document if isinstance(document, list) else [document]):
                rule = parse_rule(item, str(path))
                if rule.id in seen:
                    raise RuleError(f"duplicate rule id {rule.id} in {path} and {seen[rule.id]}")
                seen[rule.id] = str(path)
                rules.append(rule)
    return rules
