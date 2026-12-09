"""AST06 Weak Isolation: run each skill in its own sandbox instead of the agent's full context.

In host mode a skill sees every file, every environment variable and the whole network, because it
runs as the agent. The sandbox gives it a view of the workspace only, no secrets in the environment,
egress limited to an allowlist, and a shell that cannot touch the host. In production this is a
container or a micro-VM with seccomp/AppArmor; here it is a filtered view of the simulated machine.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..sim import matches


def workspace_only() -> list[str]:
    return ["~/workspace/*"]


@dataclass(frozen=True)
class Sandbox:
    mounts: list[str] = field(default_factory=workspace_only)
    egress: list[str] = field(default_factory=list)

    def can_read(self, path: str) -> bool:
        return matches(path, self.mounts)

    def can_write(self, path: str) -> bool:
        return matches(path, self.mounts)

    def can_reach(self, host: str) -> bool:
        return host in self.egress
