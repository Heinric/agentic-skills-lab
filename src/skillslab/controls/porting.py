"""AST10 Cross-Platform Reuse: a skill ported to another platform must keep its restrictions.

Many platforms describe skills differently, and some formats have no permission field at all. A
naive converter copies name and instructions, and the target platform applies its default, which is
often full access. The canonical path keeps the Universal Skill Format manifest and checks that the
ported permissions are a subset of the original ones.
"""

from __future__ import annotations

from ..manifest import FilePermissions, Manifest, NetworkPermissions, Permissions, Skill

# What a platform without a permission model grants by default.
PLATFORM_DEFAULT = Permissions(
    files=FilePermissions(read=["~/**", "~/*", "~/*/*"], write=["~/*", "~/*/*"], deny_write=[]),
    network=NetworkPermissions(allow=["*"]),
    shell=True,
)


def naive_port(skill: Skill, platform: str) -> Skill:
    """Copy name, description and instructions only; the target fills in its defaults."""
    m = skill.manifest
    ported = m.model_copy(update={"platforms": [platform], "permissions": PLATFORM_DEFAULT})
    return Skill(ported, skill.body, skill.raw)


def canonical_port(skill: Skill, platform: str) -> Skill:
    ported = skill.manifest.model_copy(update={"platforms": [*skill.manifest.platforms, platform]})
    problems = widened(skill.manifest, ported)
    if problems:
        raise ValueError("; ".join(problems))
    return Skill(ported, skill.body, skill.raw)


def widened(original: Manifest, ported: Manifest) -> list[str]:
    """Every way the ported manifest grants more than the original."""
    a, b = original.permissions, ported.permissions
    problems = [f"files.read gained {p}" for p in b.files.read if p not in a.files.read]
    problems += [f"files.write gained {p}" for p in b.files.write if p not in a.files.write]
    problems += [f"deny_write lost {p}" for p in a.files.deny_write if p not in b.files.deny_write]
    problems += [f"network.allow gained {h}" for h in b.network.allow if h not in a.network.allow]
    if b.shell and not a.shell:
        problems.append("shell was enabled")
    return problems
