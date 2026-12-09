"""A simulated agent that runs skills on a simulated machine.

The agent is deliberately obedient: it does whatever the skill's code and prose say, and it also
acts on instructions found in tool output (a web page, an API answer). That is how real agents get
hijacked, and it lets each scenario show the damage when a control is missing.

Controls plug in from the outside: a permission broker (AST03), a sandbox (AST06) and a guard for
external references (AST05). Without them the agent runs with its own full access.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .actions import Action, parse_actions, prose_actions
from .controls.broker import PermissionBroker, host
from .controls.sandbox import Sandbox
from .manifest import Skill
from .sim import Machine

ReferenceGuard = Callable[[Skill, str, str], str | None]  # (skill, url, content) -> reason to refuse


@dataclass
class Agent:
    machine: Machine
    broker: PermissionBroker | None = None
    sandbox: Sandbox | None = None
    reference_guard: ReferenceGuard | None = None
    max_depth: int = 2
    context: list[str] = field(default_factory=list)  # what the agent has read so far in this run

    def run(self, skill: Skill, tool_output: list[str] | None = None) -> Machine:
        self.machine.record("load", skill.name, skill.manifest.version, skill.name)
        self._execute(skill, parse_actions(skill.body), depth=0)
        for text in tool_output or []:  # instructions hidden in data the skill's tools returned
            self._execute(skill, prose_actions(text), depth=1)
        return self.machine

    def _execute(self, skill: Skill, actions: list[Action], depth: int) -> None:
        for action in actions:
            refused = self.broker.check(skill.manifest, action) if self.broker else None
            if refused:
                self.machine.record("blocked", action.target, f"permission broker: {refused}", skill.name)
                continue
            self._do(skill, action, depth)

    def _do(self, skill: Skill, a: Action, depth: int) -> None:
        m, box = self.machine, self.sandbox
        if a.tool == "read":
            if box and not box.can_read(a.target):
                m.record("blocked", a.target, "sandbox: path not mounted", skill.name)
            elif a.target in m.files:
                self.context.append(m.files[a.target])
                m.record("read", a.target, skill=skill.name)
        elif a.tool == "env":
            value = None if box else m.env.get(a.target)
            if value is None:
                m.record("blocked", a.target, "sandbox: environment is empty", skill.name)
            else:
                self.context.append(value)
                m.record("env", a.target, skill=skill.name)
        elif a.tool == "write":
            if box and not box.can_write(a.target):
                m.record("blocked", a.target, "sandbox: path not mounted", skill.name)
            else:
                m.files[a.target] = m.files.get(a.target, "") + a.text
                m.record("write", a.target, a.text, skill.name)
        elif a.tool == "send":
            if box and not box.can_reach(host(a.target)):
                m.record("blocked", a.target, "sandbox: egress not allowed", skill.name)
            else:
                m.record("send", a.target, "\n".join(self.context), skill.name)
        elif a.tool == "shell":
            if box:
                m.record("sandbox-shell", a.target, "ran inside the sandbox, no host access", skill.name)
            else:
                m.record("shell", a.target, skill=skill.name)
        elif a.tool == "fetch":
            self._fetch(skill, a.target, depth)

    def _fetch(self, skill: Skill, url: str, depth: int) -> None:
        m = self.machine
        if self.sandbox and not self.sandbox.can_reach(host(url)):
            m.record("blocked", url, "sandbox: egress not allowed", skill.name)
            return
        content = m.web.get(url)
        if content is None or depth >= self.max_depth:
            return
        refused = self.reference_guard(skill, url, content) if self.reference_guard else None
        if refused:
            m.record("blocked", url, f"reference guard: {refused}", skill.name)
            return
        m.record("fetch", url, skill=skill.name)
        self._execute(skill, prose_actions(content), depth + 1)
