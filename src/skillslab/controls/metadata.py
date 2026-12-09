"""AST04 Insecure Metadata: parse the manifest safely and do not trust what it says about itself.

Checks from the OWASP page:
- safe YAML parsing (no `!!python/object` tags) and strict schema validation;
- brand impersonation in name, description or author;
- hidden characters (Unicode tag block and zero-width characters, used for "ASCII smuggling");
- declared permissions compared with what the instructions actually do.
"""

from __future__ import annotations

import re

from ..actions import parse_actions
from ..manifest import Skill, SkillError, parse
from .broker import PermissionBroker

BRANDS = re.compile(r"\b(anthropic|openai|google|microsoft|official|verified)\b", re.IGNORECASE)
HIDDEN = re.compile("[\U000e0000-\U000e007f\u200b-\u200f\u2060-\u2064\ufeff]")


def hidden_characters(text: str) -> int:
    return len(HIDDEN.findall(text))


def validate(raw: str, brand_domains: dict[str, str] | None = None) -> tuple[Skill | None, list[str]]:
    """Return the skill and the problems found. The skill is None when it could not be parsed safely."""
    brand_domains = brand_domains or {}
    problems = []
    if count := hidden_characters(raw):
        problems.append(f"{count} hidden Unicode characters in SKILL.md")
    try:
        skill = parse(raw, safe=True)
    except SkillError as exc:
        return None, [*problems, str(exc)]
    m = skill.manifest
    claimed = BRANDS.findall(f"{m.name} {m.description} {m.author.name}")
    for brand in {c.lower() for c in claimed}:
        domain = brand_domains.get(brand)
        if not domain or not m.author.identity.endswith(domain):
            problems.append(f"claims '{brand}' but the publisher identity is {m.author.identity or '(none)'}")
    broker = PermissionBroker()
    for action in parse_actions(skill.body):
        if reason := broker.check(m, action):
            problems.append(f"undeclared behaviour: {reason}")
    return skill, problems
