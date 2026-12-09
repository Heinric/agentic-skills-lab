"""AST03 Over-Privileged Skills: runtime enforcement of the permission manifest.

A manifest that only declares permissions changes nothing; the agent still has its own full access.
The broker sits between the agent and its tools and checks every call against what the skill
declared, with identity files (SOUL.md, MEMORY.md, AGENTS.md) denied unless explicitly granted,
and network access as a list of hosts instead of a yes/no switch.
"""

from __future__ import annotations

from urllib.parse import urlparse

from ..actions import Action
from ..manifest import Manifest
from ..sim import matches


def host(url: str) -> str:
    return urlparse(url).hostname or ""


class PermissionBroker:
    def check(self, manifest: Manifest, action: Action) -> str | None:
        """None when the call is within the manifest, otherwise the reason it is refused."""
        p = manifest.permissions
        if action.tool == "read" and not matches(action.target, p.files.read):
            return f"read {action.target} is outside the declared files.read"
        if action.tool == "write":
            if matches(action.target, p.files.deny_write):
                return f"write {action.target} is an identity file (deny_write)"
            if not matches(action.target, p.files.write):
                return f"write {action.target} is outside the declared files.write"
        if (
            action.tool in ("send", "fetch")
            and "*" not in p.network.allow
            and host(action.target) not in p.network.allow
        ):
            return f"{action.tool} to {host(action.target)} is not in network.allow"
        if action.tool == "shell" and not p.shell:
            return "shell is not declared"
        if action.tool == "env" and action.target not in p.env:
            return f"environment variable {action.target} is not declared"
        return None


BROAD = ("~/**", "~/*", "**", "*", "/**")


def lint(manifest: Manifest) -> list[str]:
    """Least-privilege review of a manifest before install (the page's mitigations 1, 3 and 5)."""
    p = manifest.permissions
    problems = [f"files.read uses a wildcard over the home directory: {r}" for r in p.files.read if r in BROAD]
    problems += [f"files.write uses a wildcard: {w}" for w in p.files.write if w in BROAD]
    problems += [f"asks to write the identity file {w}" for w in p.files.write if w.startswith("~/agent/")]
    if "*" in p.network.allow:
        problems.append("network.allow is '*' instead of a list of hosts")
    if p.shell and manifest.risk_tier != "L3":
        problems.append("shell access needs risk_tier L3 and a separate approval")
    return problems
