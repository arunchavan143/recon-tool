from __future__ import annotations
import re
from collections import Counter
from dataclasses import dataclass, field
from math import log2
from pathlib import Path
import yaml


@dataclass
class Rule:
    id: str
    category: str
    weight: int
    regex: str
    vuln_hints: list[str] = field(default_factory=list)
    why: str = ""
    exclude_regex: str | None = None
    entropy_threshold: float | None = None
    match_field: str | None = None

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        return cls(
            id=d["id"],
            category=d["category"],
            weight=int(d.get("weight", 50)),
            regex=d["regex"],
            vuln_hints=list(d.get("vuln_hints", [])),
            why=d.get("why", ""),
            exclude_regex=d.get("exclude_regex"),
            entropy_threshold=d.get("entropy_threshold"),
            match_field=d.get("match_field"),
        )


@dataclass
class RuleMatch:
    rule: Rule
    matched_text: str
    confidence: str  # "exact" | "partial"


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * log2(c / n) for c in counts.values())


class RulePack:
    def __init__(self, name: str, rules: list[Rule]):
        self.name = name
        self.rules = rules
        self._compiled = {r.id: re.compile(r.regex) for r in rules}
        self._exclude = {
            r.id: re.compile(r.exclude_regex)
            for r in rules if r.exclude_regex
        }

    def match(self, value: str) -> list[RuleMatch]:
        out: list[RuleMatch] = []
        for r in self.rules:
            m = self._compiled[r.id].search(value)
            if not m:
                continue
            if r.id in self._exclude and self._exclude[r.id].search(value):
                continue
            matched = m.group(0)
            if r.entropy_threshold is not None:
                if _shannon_entropy(matched) < r.entropy_threshold:
                    continue
            out.append(RuleMatch(rule=r, matched_text=matched, confidence="exact"))
        return out


def load_rule_packs(rules_dir: Path) -> dict[str, RulePack]:
    packs: dict[str, RulePack] = {}
    for f in sorted(rules_dir.glob("*.yaml")):
        with open(f) as fh:
            data = yaml.safe_load(fh) or {}
        rules = [Rule.from_dict(r) for r in data.get("rules", [])]
        packs[f.stem] = RulePack(f.stem, rules)
    return packs
