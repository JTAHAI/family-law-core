import json
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

from family_law_core.jurisdiction import PackBindingError
from family_law_core.pack_workspace import (
    load_selection,
    local_catalog_path,
    main,
    new_state,
)
from family_law_core.source_lookup import lookup_form, lookup_sources
from family_law_core.states import STATES
from scripts.checks.pack_fixture import pack_fixture

EXPECTED = "AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split()


@pytest.mark.parametrize("code", EXPECTED)
def test_all_states_use_the_same_signed_local_lookup(tmp_path, code):
    state = "US-" + code
    assert set(STATES) == {"US-" + c for c in EXPECTED}
    root = tmp_path / state
    selection, term, row = pack_fixture(root, state)
    binding = load_selection(root, state, selection)
    result = lookup_sources(binding, f"{term}(a); {term}(b); {term}9; {term}.13; {term}.", root)
    assert [c["citation"] for c in result["citations"]] == [term + "(a)", term]
    assert result["citations"][0]["sha256"] == row["sha256"]
    assert result["review_required"] and not result["filing_ready"] and not result["authority_review_verified"]
    assert lookup_sources(binding, "Another State § 7", root)["source_card_count"] == 0
    form = lookup_form(binding, "FICTIONAL-1", root)
    assert form["form"]["sha256"] == row["sha256"] and not form["filing_ready"]


@pytest.mark.parametrize("change,code", [
    ({"checked_on": (date.today() + timedelta(days=1)).isoformat()}, "outside_current_window"),
    ({"current_through": (date.today() - timedelta(days=1)).isoformat()}, "outside_current_window"),
    ({"effective_on": (date.today() + timedelta(days=1)).isoformat()}, "outside_current_window"),
    ({"ends_before": date.today().isoformat()}, "outside_current_window"),
    ({"ends_before": ""}, "date_invalid"),
    ({"effective_on": "2026-02-31"}, "date_invalid"),
    ({"source_url": "file:///private"}, "url_invalid"),
    ({"source_url": "https://not-official@example.invalid"}, "url_invalid"),
    ({"sha256": "../fake"}, "digest_invalid"),
])
def test_broken_provenance_aborts_lookup(tmp_path, change, code):
    root = tmp_path / "catalog"
    selection, term, _ = pack_fixture(root, "US-VT", row_extra=change)
    with pytest.raises(PackBindingError, match=code):
        lookup_sources(load_selection(root, "US-VT", selection), term, root)
    with pytest.raises(PackBindingError, match=code):
        lookup_form(load_selection(root, "US-VT", selection), "FICTIONAL-1", root)


def test_source_substitution_foreign_index_and_signer_revocation(tmp_path):
    root = tmp_path / "catalog"
    selection, term, row = pack_fixture(root, "US-OR")
    (root / "objects" / row["sha256"]).write_bytes(b"substituted")
    with pytest.raises(PackBindingError, match="digest_mismatch"):
        lookup_sources(load_selection(root, "US-OR", selection), term, root)
    with pytest.raises(PackBindingError, match="jurisdiction_mismatch"):
        load_selection(root, "US-VT", selection)
    (root / "jurisdiction_pack_trust.json").unlink()
    with pytest.raises(PackBindingError, match="file_unavailable"):
        load_selection(root, "US-OR", selection)
    other = tmp_path / "other"
    selection, term, _ = pack_fixture(other, "US-OR", foreign_index=True)
    with pytest.raises(PackBindingError, match="table_invalid"):
        lookup_sources(load_selection(other, "US-OR", selection), term, other)


def test_workspace_is_repeatable_unsigned_and_preserves_existing_files(tmp_path):
    first, second = tmp_path / "first", tmp_path / "second"
    a, b = new_state("US-VT", first), new_state("US-VT", second)
    assert a.read_bytes() == b.read_bytes()
    pack = json.loads(a.read_bytes())
    assert pack["reference_only"] and "signature" not in pack
    with pytest.raises(FileExistsError):
        new_state("US-AK", first)
    assert a.read_bytes() == b.read_bytes()
    with pytest.raises(ValueError, match="unknown_us_state"):
        new_state("US-XX", tmp_path / "invalid")
    assert not (tmp_path / "invalid").exists()


@pytest.mark.parametrize("fields", [{"citations": [["bad"]]}, {"citations": ["X", "X"]},
                                    {"jurisdiction": "US-TX"}, {"execute": "arbitrary"}])
def test_malformed_or_foreign_literal_profiles_are_rejected(tmp_path, fields):
    root = tmp_path / "catalog"
    selection, term, _ = pack_fixture(root, "US-ID", profile_extra=fields)
    with pytest.raises(PackBindingError, match="citation_profile_invalid"):
        lookup_sources(load_selection(root, "US-ID", selection), term, root)


@pytest.mark.parametrize("path", [r"\\server\share\pack", "//server/share/pack", "../outside", "D:relative"])
def test_network_and_ambiguous_catalog_paths_are_rejected_before_io(path):
    with pytest.raises(PackBindingError, match="pack_local_directory_required"):
        local_catalog_path(Path(path))


def test_cli_requires_the_pinned_component_set(tmp_path, monkeypatch, capsys):
    root = tmp_path / "public"
    selection, term, _ = pack_fixture(root, "US-WI")
    args = ["family-law-packs", "lookup", "--catalog", str(root), "--jurisdiction", "US-WI",
            "--pack-id", selection["pack_id"], "--pack-version", selection["version"],
            "--citation", term, "--component-manifest-hash", selection["component_manifest_hash"]]
    monkeypatch.setattr(sys, "argv", args)
    main()
    output = json.loads(capsys.readouterr().out)
    assert output["source_card_count"] == 1 and not output["filing_ready"]
    args[3] = "D:relative"
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1
    assert "pack_local_directory_required" in capsys.readouterr().err
    args[3] = str(root)
    args[-1] = "0" * 64
    with pytest.raises(SystemExit) as exc:
        main()
    assert exc.value.code == 1
    assert "pack_matter_selection_mismatch" in capsys.readouterr().err
