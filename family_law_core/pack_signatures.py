"""Canonical declarations and detached Ed25519 signatures for jurisdiction packs."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class PackSignatureError(ValueError):
    """The detached signature or its configured trust key is unusable."""


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signable_payload(pack: Mapping[str, object]) -> bytes:
    """Return the exact declaration covered by the existing signature protocol."""
    declaration = {
        name: pack.get(name) for name in (
            "schema_version", "pack_id", "jurisdiction", "version", "components", "controls",
        )
    }
    declaration["reference_only"] = pack.get("reference_only", False)
    return canonical_json(declaration)


def verify_pack_signature(pack: Mapping[str, object], trusted_keys: Mapping[str, bytes | str]) -> None:
    """Verify a declaration with a provisioned raw or base64-encoded public key."""
    signature = pack.get("signature")
    if not isinstance(signature, dict) or signature.keys() != {"key_id", "signature"}:
        raise PackSignatureError("signature_invalid")
    key_id = signature["key_id"]
    key = trusted_keys.get(key_id) if isinstance(key_id, str) and key_id else None
    if not isinstance(key, (bytes, str)) or not key:
        raise PackSignatureError("signing_key_untrusted")
    encoded = signature["signature"]
    if not isinstance(encoded, str):
        raise PackSignatureError("signature_invalid")
    try:
        key_bytes = base64.b64decode(key, validate=True) if isinstance(key, str) else key
        public_key = Ed25519PublicKey.from_public_bytes(key_bytes)
        public_key.verify(base64.b64decode(encoded, validate=True), signable_payload(pack))
    except (ValueError, InvalidSignature) as exc:
        raise PackSignatureError("signature_invalid") from exc
