"""AST09 No Governance: an organisation needs to know which skills run where, and stop one fast.

Inventory keyed by content hash, an approval before install, an audit log of who did what, and
revocation by hash, so an advisory about a malicious skill can be applied to every agent at once.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..manifest import Skill


@dataclass(frozen=True)
class Record:
    name: str
    version: str
    content_hash: str
    installed_by: str
    approved_by: str


@dataclass
class Governance:
    inventory: dict[str, Record] = field(default_factory=dict)
    revoked: dict[str, str] = field(default_factory=dict)  # content hash -> reason
    audit: list[str] = field(default_factory=list)

    def install(self, skill: Skill, by: str, approved_by: str | None) -> str | None:
        if not approved_by:
            self.audit.append(f"DENY install {skill.name} by {by}: no approval")
            return "install needs an approval"
        if approved_by == by:
            self.audit.append(f"DENY install {skill.name} by {by}: self-approval")
            return "the installer cannot approve their own request"
        m = skill.manifest
        self.inventory[skill.content_hash] = Record(m.name, m.version, skill.content_hash, by, approved_by)
        self.audit.append(f"INSTALL {m.name} {m.version} by {by}, approved by {approved_by}")
        return None

    def revoke(self, content_hash: str, reason: str) -> list[Record]:
        self.revoked[content_hash] = reason
        affected = [r for h, r in self.inventory.items() if h == content_hash]
        self.audit.append(f"REVOKE {content_hash[:19]}: {reason} ({len(affected)} installs)")
        return affected

    def authorize_run(self, skill: Skill) -> str | None:
        h = skill.content_hash
        if h in self.revoked:
            reason = f"revoked: {self.revoked[h]}"
        elif h not in self.inventory:
            reason = "not in the inventory"
        else:
            self.audit.append(f"RUN {skill.name}")
            return None
        self.audit.append(f"DENY run {skill.name}: {reason}")
        return reason
