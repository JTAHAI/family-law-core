import base64
import hashlib
import json
from datetime import date

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from family_law_core.jurisdiction import COMPONENTS
from family_law_core.pack_signatures import canonical_json, signable_payload
from family_law_core.pack_workspace import new_state


def put(root, data):
    digest = hashlib.sha256(data).hexdigest()
    (root / "objects" / digest).write_bytes(data)
    return digest


def pack_fixture(root, state, *, row_extra=None, profile_extra=None, foreign_index=False):
    manifest = new_state(state, root)
    pack = json.loads(manifest.read_bytes())
    assert set(pack["components"]) == COMPONENTS
    assert pack.pop("reference_only") is True
    key = Ed25519PrivateKey.generate()
    trust = {"schema_version": "jurisdiction_pack_trust_v1",
             "trusted_keys": {"fixture": base64.b64encode(key.public_key().public_bytes_raw()).decode()}}
    (root / "jurisdiction_pack_trust.json").write_bytes(canonical_json(trust))
    term = state + " Fictional § 7"
    today = date.today().isoformat()
    row = {"sha256": put(root, b"fictional local snapshot"), "current_through": today,
           "checked_on": today, "effective_on": today, "ends_before": None,
           "source_url": "https://fictional.invalid/example"} | (row_extra or {})
    for name, schema, fields in (
        ("citation_profile", "literal-citations", {"citations": [term, term + "(a)"]} | (profile_extra or {})),
        ("authority_manifest", "sources", {"sources": {"fictional": row}}),
        ("forms_catalog", "forms", {"forms": {"FICTIONAL-1": "fictional"}}),
        ("index_snapshot", "citation-index", {"citations": {term: "fictional", term + "(a)": "fictional"}}),
    ):
        data = {"schema_version": f"family-law-core.{schema}.v1",
                "jurisdiction": "US-VT" if foreign_index and name == "index_snapshot" else state, **fields}
        pack["components"][name + "_sha256"] = put(root, canonical_json(data))
    pack["signature"] = {"key_id": "fixture", "signature": base64.b64encode(key.sign(signable_payload(pack))).decode()}
    manifest.write_bytes(canonical_json(pack))
    selection = {k: pack[k] for k in ("jurisdiction", "version", "pack_id")}
    selection.update(component_manifest_hash=hashlib.sha256(canonical_json(pack["components"])).hexdigest(),
                     review_required=True, jurisdiction_decision_prohibited=True)
    return selection, term, row
