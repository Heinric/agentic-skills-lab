"""AST02 Supply Chain Compromise: know where a skill came from and that it is the one published.

Two defences from the OWASP page:
- a transparency log, append-only and hash-chained, recording the content hash of every release,
  so a mirror or proxy that serves different bytes is caught;
- checks at install time: verified publisher, and no name a typo away from a popular skill
  owned by someone else (typosquatting).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from ..manifest import Skill


@dataclass(frozen=True)
class LogEntry:
    name: str
    version: str
    content_hash: str
    publisher: str
    prev: str

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.__dict__, sort_keys=True).encode()).hexdigest()


@dataclass
class TransparencyLog:
    entries: list[LogEntry] = field(default_factory=list)

    def append(self, skill: Skill) -> LogEntry:
        prev = self.entries[-1].digest if self.entries else "0" * 64
        m = skill.manifest
        entry = LogEntry(m.name, m.version, skill.content_hash, m.author.identity, prev)
        self.entries.append(entry)
        return entry

    def intact(self) -> bool:
        prev = "0" * 64
        for e in self.entries:
            if e.prev != prev:
                return False
            prev = e.digest
        return True

    def find(self, name: str, version: str) -> LogEntry | None:
        return next((e for e in self.entries if (e.name, e.version) == (name, version)), None)


def distance(a: str, b: str) -> int:
    """Levenshtein edit distance."""
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, cb in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (ca != cb))
    return row[-1]


@dataclass
class InstallPolicy:
    log: TransparencyLog
    verified_publishers: set[str]
    popular: dict[str, str]  # popular skill name -> its publisher

    def check(self, skill: Skill) -> list[str]:
        m, problems = skill.manifest, []
        if not self.log.intact():
            problems.append("transparency log chain is broken")
        entry = self.log.find(m.name, m.version)
        if entry is None:
            problems.append(f"{m.name} {m.version} is not in the transparency log")
        elif entry.content_hash != skill.content_hash:
            problems.append("content differs from the hash in the transparency log (tampered in transit)")
        if m.author.identity not in self.verified_publishers:
            problems.append(f"publisher {m.author.identity or '(none)'} is not verified")
        for name, owner in self.popular.items():
            if name != m.name and distance(name, m.name) <= 2 and owner != m.author.identity:
                problems.append(f"name {m.name!r} is a typo away from the popular skill {name!r}")
        return problems
