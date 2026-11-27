"""Bind existing signed jurisdiction-pack declarations to exact component bytes."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from family_law_core.security.strict_json import StrictJSONError, strict_json_loads

COMPONENTS = frozenset({
    "authority_manifest_sha256", "citation_profile_sha256", "forms_catalog_sha256",
    "procedure_profile_sha256", "terminology_profile_sha256", "safety_policy_sha256",
    "index_snapshot_sha256",
})
CONTROLS = frozenset({
    "local_only", "review_required", "safety_policy_required", "jurisdiction_decision_prohibited",
})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,79}")
_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]{1,48})?")
_JURISDICTION = re.compile(r"[A-Z]{2}(?:-[A-Z0-9]{2,12})+")
_HASH = re.compile(r"[0-9a-f]{64}")


class PackBindingError(ValueError):
    """A pack or matter selection could not be bound to its claimed content."""


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _decode_manifest(raw: bytes) -> dict:
    if not isinstance(raw, bytes):
        raise PackBindingError("pack_manifest_type_invalid")
    try:
        return strict_json_loads(raw, max_bytes=512 * 1024, require_object=True)
    except StrictJSONError as exc:
        raise PackBindingError("pack_manifest_invalid") from exc


@dataclass(frozen=True, slots=True)
class BoundJurisdiction:
    jurisdiction: str
    pack_id: str
    version: str
    component_manifest_hash: str
    components: Mapping[str, bytes]

    def review_receipt(self) -> dict:
        return {
            "jurisdiction": self.jurisdiction,
            "pack_id": self.pack_id,
            "version": self.version,
            "component_manifest_hash": self.component_manifest_hash,
            "review_required": True,
            "filing_ready": False,
            "authority_review_verified": False,
        }


def bind_jurisdiction(
    *,
    expected_jurisdiction: str,
    trusted_keys: Mapping[str, bytes],
    signed_manifest: bytes,
    selection: Mapping[str, object],
    components: Mapping[str, bytes],
) -> BoundJurisdiction:
    """Use caller-provisioned trust and an already authenticated matter selection.

    The application must verify tenant and matter access and obtain the
    selection from its existing encrypted store. This function performs no
    implicit selection, filesystem access, or legal/proposition review.
    """
    pack = _decode_manifest(signed_manifest)
    if not _JURISDICTION.fullmatch(expected_jurisdiction):
        raise PackBindingError("expected_jurisdiction_invalid")
    if pack.get("jurisdiction") != expected_jurisdiction:
        raise PackBindingError("pack_jurisdiction_mismatch")
    if pack.get("schema_version") != "jurisdiction_pack_v1":
        raise PackBindingError("pack_schema_unsupported")
    if pack.get("reference_only", False) is not False:
        raise PackBindingError("pack_reference_only")
    pack_id, version = pack.get("pack_id"), pack.get("version")
    if (
        not isinstance(pack_id, str) or not _ID.fullmatch(pack_id)
        or not isinstance(version, str) or not _VERSION.fullmatch(version)
    ):
        raise PackBindingError("pack_identity_invalid")
    controls = pack.get("controls")
    if (
        not isinstance(controls, dict) or controls.keys() != CONTROLS
        or any(value is not True for value in controls.values())
    ):
        raise PackBindingError("pack_controls_invalid")
    hashes = pack.get("components")
    if (
        not isinstance(hashes, dict) or hashes.keys() != COMPONENTS
        or any(not isinstance(digest, str) or not _HASH.fullmatch(digest)
               for digest in hashes.values())
    ):
        raise PackBindingError("pack_component_hashes_invalid")

    signature = pack.get("signature")
    if not isinstance(signature, dict) or set(signature) != {"key_id", "signature"}:
        raise PackBindingError("pack_signature_invalid")
    key_id = signature["key_id"]
    if not isinstance(key_id, str) or key_id not in trusted_keys:
        raise PackBindingError("pack_signer_untrusted")
    declaration = {
        name: pack[name] for name in (
            "schema_version", "pack_id", "jurisdiction", "version", "components", "controls",
        )
    }
    declaration["reference_only"] = False
    try:
        pubkey = Ed25519PublicKey.from_public_bytes(trusted_keys[key_id])
        pubkey.verify(base64.b64decode(signature["signature"], validate=True), _canonical(declaration))
    except (TypeError, ValueError, InvalidSignature) as exc:
        raise PackBindingError("pack_signature_invalid") from exc

    manifest_hash = hashlib.sha256(_canonical(hashes)).hexdigest()
    if (
        selection.get("pack_id") != pack_id or selection.get("version") != version
        or selection.get("jurisdiction") != expected_jurisdiction
        or selection.get("component_manifest_hash") != manifest_hash
        or selection.get("review_required") is not True
        or selection.get("jurisdiction_decision_prohibited") is not True
    ):
        raise PackBindingError("pack_matter_selection_mismatch")

    snapshot = dict(components)
    if snapshot.keys() != COMPONENTS:
        raise PackBindingError("pack_components_incomplete")
    for name, content in snapshot.items():
        if not isinstance(content, bytes) or hashlib.sha256(content).hexdigest() != hashes[name]:
            raise PackBindingError(f"pack_component_mismatch:{name}")
    return BoundJurisdiction(
        expected_jurisdiction, pack_id, version, manifest_hash, MappingProxyType(snapshot),
    )
