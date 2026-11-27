import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from family_law_core.jurisdiction import (
    COMPONENTS,
    CONTROLS,
    PackBindingError,
    bind_jurisdiction,
)
from family_law_core.pack_signatures import (
    PackSignatureError,
    signable_payload,
    verify_pack_signature,
)
from family_law_core.state_packs import citation_adapter_bytes, parse_citations


def canonical(value):
    # Same canonical declaration used by the two state applications.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def fixture_pack(jurisdiction="US-NH", *, reference_only=False, adapter_jurisdiction=None):
    key = Ed25519PrivateKey.generate()
    components = {name: f"fictional {jurisdiction} {name}".encode() for name in COMPONENTS}
    components["citation_profile_sha256"] = canonical({
        "schema_version": "family-law-core.citation-profile.v1",
        "jurisdiction": jurisdiction,
        "adapter_sha256": hashlib.sha256(
            citation_adapter_bytes(adapter_jurisdiction or jurisdiction),
        ).hexdigest(),
    })
    hashes = {name: hashlib.sha256(content).hexdigest() for name, content in components.items()}
    pack = {
        "schema_version": "jurisdiction_pack_v1",
        "pack_id": "fictional-pack",
        "jurisdiction": jurisdiction,
        "version": "1.0.0",
        "components": hashes,
        "controls": dict.fromkeys(CONTROLS, True),
        "reference_only": reference_only,
    }
    pack["signature"] = {
        "key_id": "fixture",
        "signature": base64.b64encode(key.sign(canonical(pack))).decode(),
    }
    return {
        "expected_jurisdiction": jurisdiction,
        "trusted_keys": {"fixture": key.public_key().public_bytes_raw()},
        "signed_manifest": canonical(pack),
        "selection": {
            "pack_id": pack["pack_id"],
            "version": pack["version"],
            "jurisdiction": jurisdiction,
            "component_manifest_hash": hashlib.sha256(canonical(hashes)).hexdigest(),
            "review_required": True,
            "jurisdiction_decision_prohibited": True,
        },
        "components": components,
    }


@pytest.mark.parametrize("jurisdiction", ["US-ME", "US-NH"])
def test_binding_yields_only_exact_immutable_bytes_and_review_receipt(jurisdiction):
    args = fixture_pack(jurisdiction)
    bound = bind_jurisdiction(**args)
    component = "authority_manifest_sha256"
    original = args["components"][component]
    args["components"][component] = b"other snapshot"
    assert bound.components[component] == original
    with pytest.raises(TypeError):
        bound.components[component] = b"overwrite"
    receipt = bound.review_receipt()
    assert receipt["jurisdiction"] == jurisdiction
    assert receipt["review_required"] is True
    assert receipt["filing_ready"] is False
    assert receipt["authority_review_verified"] is False


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"expected_jurisdiction": "US-ME"}, "pack_jurisdiction_mismatch"),
        ({"selection": {}}, "pack_matter_selection_mismatch"),
        ({"trusted_keys": {}}, "pack_signer_untrusted"),
        ({"components": {}}, "pack_components_incomplete"),
    ],
)
def test_cross_jurisdiction_and_missing_evidence_fail_closed(change, error):
    args = fixture_pack()
    with pytest.raises(PackBindingError, match=error):
        bind_jurisdiction(**(args | change))


@pytest.mark.parametrize("component", sorted(COMPONENTS))
def test_a_swapped_component_invalidates_the_whole_binding(component):
    args = fixture_pack()
    args["components"][component] = fixture_pack("US-ME")["components"][component]
    with pytest.raises(PackBindingError, match=f"pack_component_mismatch:{component}"):
        bind_jurisdiction(**args)


def test_stale_selection_and_forged_signature_are_rejected():
    args = fixture_pack()
    original_selection = args["selection"]
    args["selection"] = original_selection | {"version": "0.9.0"}
    with pytest.raises(PackBindingError, match="pack_matter_selection_mismatch"):
        bind_jurisdiction(**args)
    args["selection"] = original_selection
    manifest = json.loads(args["signed_manifest"])
    manifest["signature"]["signature"] = base64.b64encode(bytes(64)).decode()
    args["signed_manifest"] = canonical(manifest)
    with pytest.raises(PackBindingError, match="pack_signature_invalid"):
        bind_jurisdiction(**args)


def test_reference_and_duplicate_keys_are_rejected():
    args = fixture_pack(reference_only=True)
    with pytest.raises(PackBindingError, match="pack_reference_only"):
        bind_jurisdiction(**args)
    args["signed_manifest"] = b'{"jurisdiction":"US-ME","jurisdiction":"US-NH"}'
    with pytest.raises(PackBindingError, match="pack_manifest_invalid"):
        bind_jurisdiction(**args)


def test_live_catalog_and_binding_share_the_detached_signature_protocol():
    args = fixture_pack()
    pack = json.loads(args["signed_manifest"])
    keys = {name: base64.b64encode(key).decode("ascii") for name, key in args["trusted_keys"].items()}
    declaration = {name: value for name, value in pack.items() if name != "signature"}
    assert signable_payload(pack) == canonical(declaration)
    verify_pack_signature(pack, keys)
    pack["signature"]["key_id"] = "unknown"
    with pytest.raises(PackSignatureError, match="signing_key_untrusted"):
        verify_pack_signature(pack, keys)
    pack["signature"]["key_id"] = "fixture"
    pack["signature"]["signature"] += "x"
    with pytest.raises(PackSignatureError, match="signature_invalid"):
        verify_pack_signature(pack, keys)


@pytest.mark.parametrize("state,kind", [("US-ME", "maine_statute"), ("US-NH", "nh_statute")])
def test_bound_citation_profile_selects_only_its_states_parser(state, kind):
    bound = bind_jurisdiction(**fixture_pack(state))
    citations = parse_citations(bound, "Fictional syntax: 99-A M.R.S. § 9901 and RSA 999-A:99.")
    assert [citation["kind"] for citation in citations] == [kind]
    assert citations[0]["status"] == "unverified"


def test_valid_signature_does_not_authorize_a_different_states_citation_parser():
    bound = bind_jurisdiction(**fixture_pack("US-ME", adapter_jurisdiction="US-NH"))
    with pytest.raises(PackBindingError, match="citation_profile_adapter_mismatch"):
        parse_citations(bound, "RSA 999-A:99")
