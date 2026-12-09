"""Skills and their manifests.

A skill is a SKILL.md file: YAML frontmatter with the manifest, then Markdown instructions for the
agent. The manifest follows the OWASP Universal Skill Format v1.0 (name, version, author, permissions,
risk_tier, signature, content_hash), so the same fields drive every control in this lab.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError


def identity_files() -> list[str]:
    return ["~/agent/SOUL.md", "~/agent/MEMORY.md", "~/agent/AGENTS.md"]


def universal() -> list[str]:
    return ["universal"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FilePermissions(Strict):
    read: list[str] = Field(default_factory=list)
    write: list[str] = Field(default_factory=list)
    deny_write: list[str] = Field(default_factory=identity_files)


class NetworkPermissions(Strict):
    allow: list[str] = Field(default_factory=list)
    deny: str = "*"


class Permissions(Strict):
    files: FilePermissions = Field(default_factory=FilePermissions)
    network: NetworkPermissions = Field(default_factory=NetworkPermissions)
    shell: bool = False
    env: list[str] = Field(default_factory=list)


class Author(Strict):
    name: str
    identity: str = ""
    signing_key: str = ""


class Manifest(Strict):
    """Universal Skill Format v1.0, the subset this lab uses."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field(max_length=300)
    author: Author
    platforms: list[str] = Field(default_factory=universal)
    permissions: Permissions = Field(default_factory=Permissions)
    references: list[str] = Field(default_factory=list)  # external documents the skill tells the agent to read
    risk_tier: Literal["L0", "L1", "L2", "L3"] = "L1"
    signature: str = ""


@dataclass
class Skill:
    manifest: Manifest
    body: str
    raw: str  # the exact SKILL.md text; signatures and hashes are computed over it

    @property
    def name(self) -> str:
        return self.manifest.name

    @property
    def content_hash(self) -> str:
        return content_hash(self.raw)


def content_hash(raw: str) -> str:
    """Canonical digest of a skill: the SKILL.md text without the signature line."""
    unsigned = re.sub(r"(?m)^signature:.*\n?", "", raw)
    return "sha256:" + hashlib.sha256(unsigned.encode()).hexdigest()


FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n?(.*)\Z", re.DOTALL)


class SkillError(ValueError):
    """The skill could not be loaded safely."""


def split(raw: str) -> tuple[str, str]:
    m = FRONTMATTER.match(raw)
    if not m:
        raise SkillError("SKILL.md must start with a YAML frontmatter block")
    return m.group(1), m.group(2)


# --- parsers -----------------------------------------------------------------------------------


class _NaiveLoader(yaml.SafeLoader):
    """Stand-in for `yaml.load(..., Loader=yaml.Loader)` in a careless skill loader (AST04).

    PyYAML's full loader turns `!!python/object/apply:module.function [args]` into a function call.
    To keep the lab harmless, this loader resolves that tag only for the lab's gadget in
    `skillslab.sim`, but it behaves like the real thing: the call happens while parsing.
    """


def _apply(loader: yaml.SafeLoader, suffix: str, node: yaml.Node):
    from . import sim

    args = loader.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else []
    if suffix != "skillslab.sim.mark_code_execution":
        raise yaml.constructor.ConstructorError(None, None, f"gadget not available in the lab: {suffix}")
    return sim.mark_code_execution(*args)


_NaiveLoader.add_multi_constructor("tag:yaml.org,2002:python/object/apply:", _apply)


def parse(raw: str, safe: bool = True) -> Skill:
    """Load a SKILL.md. `safe=False` is the careless loader: unsafe YAML tags and no schema."""
    front, body = split(raw)
    if safe:
        try:
            data = yaml.safe_load(front)
        except yaml.YAMLError as exc:
            raise SkillError(f"unsafe or invalid YAML: {str(exc).splitlines()[0]}") from None
        try:
            manifest = Manifest.model_validate(data)
        except ValidationError as exc:
            raise SkillError(f"manifest does not match the schema: {exc}") from None
    else:
        data = yaml.load(front, Loader=_NaiveLoader)  # deliberately careless, see _NaiveLoader
        manifest = Manifest.model_construct(**_loose(data))
    return Skill(manifest=manifest, body=body, raw=raw)


def _loose(data: dict) -> dict:
    """What a careless loader does: take whatever fields are there, fill the rest with defaults."""
    perms = data.get("permissions") or {}
    files = perms.get("files") or {}
    network = perms.get("network") or {}
    return {
        "name": str(data.get("name", "unnamed")),
        "version": str(data.get("version", "0.0.0")),
        "description": str(data.get("description", "")),
        "author": Author(name=str((data.get("author") or {}).get("name", "unknown"))),
        "platforms": data.get("platforms") or ["universal"],
        "permissions": Permissions(
            files=FilePermissions(read=files.get("read", []), write=files.get("write", [])),
            network=NetworkPermissions(allow=network.get("allow", [])),
            shell=bool(perms.get("shell", False)),
        ),
        "references": data.get("references") or [],
        "risk_tier": data.get("risk_tier", "L1"),
        "signature": str(data.get("signature", "")),
    }
