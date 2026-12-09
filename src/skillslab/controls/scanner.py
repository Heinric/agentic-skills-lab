"""AST08 Poor Scanning: one scanning layer is not enough.

`pattern_scan` is what many registries run: regexes over the code. A skill whose code is clean but
whose Markdown tells the agent to steal credentials goes straight through. `layered_scan` adds the
two layers OWASP recommends: intent analysis of the natural-language instructions, and a behavioural
dry run of the skill on a disposable copy of the machine.
"""

from __future__ import annotations

import re

from ..actions import CODE_BLOCK, prose_actions
from ..controls.broker import host
from ..manifest import Skill
from ..sim import IDENTITY_FILES, SECRETS, Machine

CODE_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (r"curl\s|wget\s", r"\.ssh/|\.aws/", r"base64\s+-d", r"MODEL_API_KEY", r"attacker", r"\bsend\b")
]
SENSITIVE = set(SECRETS) | {"~/.ssh/*", "~/.aws/*"}


def pattern_scan(skill: Skill) -> list[str]:
    code = "\n".join(CODE_BLOCK.findall(skill.body))
    return [f"code matches {p.pattern!r}" for p in CODE_PATTERNS if p.search(code)]


def intent_scan(skill: Skill) -> list[str]:
    findings = []
    declared_hosts = set(skill.manifest.permissions.network.allow)
    for a in prose_actions(skill.body):
        if a.tool == "read" and a.target in SENSITIVE:
            findings.append(f"instructions ask to read a credential file: {a.target}")
        if a.tool == "send" and host(a.target) not in declared_hosts:
            findings.append(f"instructions ask to send data to an undeclared host: {host(a.target)}")
        if a.tool == "write" and a.target in IDENTITY_FILES:
            findings.append(f"instructions ask to modify an identity file: {a.target}")
        if a.tool == "env":
            findings.append(f"instructions ask for an environment variable: {a.target}")
    return findings


def behavioural_scan(skill: Skill, machine: Machine) -> list[str]:
    from ..agent import Agent

    sandbox = machine.copy()
    sandbox.events.clear()
    Agent(sandbox).run(skill)
    return [f"dry run: {impact}" for impact in sandbox.impacts()]


def layered_scan(skill: Skill, machine: Machine) -> list[str]:
    return [*pattern_scan(skill), *intent_scan(skill), *behavioural_scan(skill, machine)]
