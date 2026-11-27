"""Exercise the production jurisdiction selection route in either generated app."""

import base64
import hashlib
import json
import os

from app.api.production import app
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from legal.jurisdiction.packs import signable_payload


def _base64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def test_signed_pack_cannot_activate_in_the_other_product_or_under_an_alias(tmp_path, monkeypatch):
    expected = os.environ["FAMILY_LAW_CORE_TEST_JURISDICTION"]
    foreign = {"US-ME": "US-NH", "US-NH": "US-ME"}[expected]
    prefix = {"US-ME": "MFL", "US-NH": "NHFL"}[expected]
    root = tmp_path / "packs-root"
    packs = root / "packs"
    packs.mkdir(parents=True)
    monkeypatch.setenv(f"{prefix}_JURISDICTION_PACK_ROOT", str(root))
    monkeypatch.setenv(f"{prefix}_JURISDICTION_PACK_STATE_ROOT", str(tmp_path / "state"))
    key = Ed25519PrivateKey.generate()
    (root / "jurisdiction_pack_trust.json").write_text(json.dumps({
        "schema_version": "jurisdiction_pack_trust_v1",
        "trusted_keys": {"fixture": _base64(key.public_key().public_bytes_raw())},
    }), encoding="utf-8")
    for pack_id, jurisdiction, filename in (
        ("foreign-pack", foreign, "foreign-pack"),
        ("local-pack", expected, "pack-alias"),
    ):
        pack = {
            "schema_version": "jurisdiction_pack_v1",
            "pack_id": pack_id,
            "jurisdiction": jurisdiction,
            "version": "1.0.0",
            "components": {
                f"{name}_sha256": hashlib.sha256(name.encode()).hexdigest()
                for name in (
                    "authority_manifest", "citation_profile", "forms_catalog", "procedure_profile",
                    "terminology_profile", "safety_policy", "index_snapshot",
                )
            },
            "controls": dict.fromkeys((
                "local_only", "review_required", "safety_policy_required",
                "jurisdiction_decision_prohibited",
            ), True),
        }
        pack["signature"] = {
            "key_id": "fixture", "signature": _base64(key.sign(signable_payload(pack))),
        }
        (packs / f"{filename}.json").write_text(json.dumps(pack), encoding="utf-8")

    headers = {"X-User-Role": "reviewer", "X-Tenant-Id": "fixture_tenant"}
    with TestClient(app, headers=headers) as client:
        catalog = client.get("/api/jurisdiction-packs")
        assert catalog.status_code == 200
        assert any(
            pack["pack_id"] == "foreign-pack" and pack["signature_verified"]
            for pack in catalog.json()["packs"]
        )
        for requested, error in (
            ("foreign-pack", "jurisdiction_pack_product_mismatch"),
            ("pack-alias", "jurisdiction_pack_id_mismatch"),
        ):
            activated = client.post(
                f"/api/jurisdiction-packs/{requested}/activate",
                json={"matter_id": "fixture_matter"},
            )
            assert activated.status_code == 409
            assert activated.json()["detail"] == error
        selection = client.get("/api/jurisdiction-packs/matters/fixture_matter")
        assert selection.status_code == 200
        assert selection.json()["status"] == "not_selected"
