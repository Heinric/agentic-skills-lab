"""AST05 Untrusted External Instructions: pin what a skill tells the agent to read.

A skill that says "follow the guidelines at <URL>" hands its behaviour to whoever controls that URL,
and the content can change after review (a rug pull). The guard allows only reviewed domains and
compares the fetched content with the hash recorded when the skill was approved.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from ..manifest import Skill
from .broker import host


def digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


@dataclass
class ReferenceGuard:
    allow_domains: set[str] = field(default_factory=set)
    pins: dict[str, str] = field(default_factory=dict)  # url -> digest approved at review time

    def pin(self, skill: Skill, web: dict[str, str]) -> None:
        """Record the current content of every declared reference (done when the skill is reviewed)."""
        for url in skill.manifest.references:
            if url in web:
                self.pins[url] = digest(web[url])
                self.allow_domains.add(host(url))

    def __call__(self, skill: Skill, url: str, content: str) -> str | None:
        if host(url) not in self.allow_domains:
            return f"{host(url)} is not an approved reference domain"
        if url not in skill.manifest.references:
            return f"{url} is not declared in the manifest's references"
        if self.pins.get(url) != digest(content):
            return "referenced content changed since review (hash does not match the pin)"
        return None
