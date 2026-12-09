"""AST07 Update Drift: a reviewed skill should not change under you.

The lockfile pins name, version and content hash. An update is applied only when it is signed by
the same publisher, moves the version forward (no rollback to an older, vulnerable release), and a
person approved that exact hash. Freeze mode refuses all updates, for production agents.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..manifest import Skill
from .signing import Keyring


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(p) for p in v.split("."))


@dataclass
class Lockfile:
    pins: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (version, content hash)
    approved: set[str] = field(default_factory=set)  # content hashes a person approved
    frozen: bool = False

    def lock(self, skill: Skill) -> None:
        self.pins[skill.name] = (skill.manifest.version, skill.content_hash)

    def approve(self, skill: Skill) -> None:
        self.approved.add(skill.content_hash)

    def check_update(self, current: Skill, offered: Skill, keyring: Keyring) -> list[str]:
        problems = []
        if self.frozen:
            problems.append("freeze mode: updates are disabled")
        if version_tuple(offered.manifest.version) <= version_tuple(current.manifest.version):
            problems.append(f"rollback from {current.manifest.version} to {offered.manifest.version}")
        if offered.manifest.author.identity != current.manifest.author.identity:
            problems.append("update comes from a different publisher")
        if reason := keyring.verify(offered):
            problems.append(f"update signature: {reason}")
        if offered.content_hash not in self.approved:
            problems.append("this exact content hash was not approved by a reviewer")
        return problems

    def verify(self, skill: Skill) -> str | None:
        """At load time: the skill on disk must be the one in the lockfile."""
        pinned = self.pins.get(skill.name)
        if pinned is None:
            return f"{skill.name} is not in the lockfile"
        if pinned != (skill.manifest.version, skill.content_hash):
            return f"{skill.name} on disk does not match the lockfile pin"
        return None
