"""AST01 Malicious Skills: only run skills signed by a publisher you trust, and be able to revoke one.

The signature is ed25519 over the skill's content hash (the SKILL.md text without the signature
line), so any change to the instructions breaks it. The trusted keyring binds each key to a
publisher identity; revoking that identity stops every skill it signed.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..manifest import Skill, content_hash


def lab_key(identity: str) -> Ed25519PrivateKey:
    """A deterministic key per identity so the lab is reproducible. Never derive real keys like this."""
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"skillslab:{identity}".encode()).digest())


def public_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def sign(raw: str, key: Ed25519PrivateKey) -> str:
    """Return the SKILL.md with a `signature:` line over its content hash."""
    sig = base64.b64encode(key.sign(content_hash(raw).encode())).decode()
    unsigned = re.sub(r"(?m)^signature:.*\n?", "", raw)
    head, sep, rest = unsigned.partition("\n---\n")
    return f"{head}\nsignature: ed25519:{sig}{sep}{rest}"


@dataclass
class Keyring:
    trusted: dict[str, bytes] = field(default_factory=dict)  # publisher identity -> raw public key
    revoked: set[str] = field(default_factory=set)

    def trust(self, identity: str, public_key: bytes) -> None:
        self.trusted[identity] = public_key

    def revoke(self, identity: str) -> None:
        self.revoked.add(identity)

    def verify(self, skill: Skill) -> str | None:
        """None when the skill is signed by a trusted, non-revoked publisher; otherwise why not."""
        identity = skill.manifest.author.identity
        if not skill.manifest.signature.startswith("ed25519:"):
            return "skill is not signed"
        if identity in self.revoked:
            return f"publisher {identity or '(none)'} has been revoked"
        if identity not in self.trusted:
            return f"publisher {identity or '(none)'} is not in the trusted keyring"
        try:
            sig = base64.b64decode(skill.manifest.signature.removeprefix("ed25519:"))
            Ed25519PublicKey.from_public_bytes(self.trusted[identity]).verify(sig, skill.content_hash.encode())
        except (InvalidSignature, ValueError):
            return "signature does not match the skill's content"
        return None
