from importlib.resources import files
from zipfile import ZipFile, ZipInfo

import pytest

from family_law_core.materialize import (
    SHARED_MODULES,
    _extract_source,
    _git_blob_id,
    materialize,
)


def test_initial_modules_match_both_pinned_donor_blobs():
    for relative, expected in SHARED_MODULES.items():
        assert _git_blob_id(files("family_law_core").joinpath(*relative.split("/")).read_bytes()) == (
            expected
        )


@pytest.mark.parametrize("name", ["../outside.txt", ".git/config", "a\\b.txt", "NUL"])
def test_suspicious_archive_paths_are_rejected(name, tmp_path):
    target = tmp_path / "archive.zip"
    with ZipFile(target, "w") as archive:
        entry = ZipInfo("placeholder")
        entry.filename = name  # Write the literal hostile name on Windows too.
        archive.writestr(entry, b"synthetic file")
    with ZipFile(target) as archive, pytest.raises(ValueError, match="Unexpected"):
        _extract_source(archive, tmp_path / "source")


def test_materializer_never_clobbers_output(tmp_path):
    donor = tmp_path / "donor"
    donor.mkdir()
    output = tmp_path / "dist" / "output"
    output.mkdir(parents=True)
    marker = output / "keep.txt"
    marker.write_text("synthetic marker", encoding="utf-8")
    with pytest.raises(ValueError, match="fresh"):
        materialize("US-NH", donor, output)
    assert marker.read_text(encoding="utf-8") == "synthetic marker"


@pytest.mark.parametrize("corruption", ["modified", "missing", "extra"])
def test_materialization_rejects_modified_or_omitted_git_blobs(tmp_path, corruption):
    target = tmp_path / "archive.zip"
    with ZipFile(target, "w") as archive:
        if corruption == "modified":
            archive.writestr("expected.txt", b"other bytes")
        elif corruption == "extra":
            archive.writestr("other.txt", b"synthetic extra member")
    expected = {"expected.txt": (0o644, _git_blob_id(b"fictional upstream bytes"))}
    with ZipFile(target) as archive, pytest.raises(ValueError, match="pinned Git tree|Git blob"):
        _extract_source(archive, tmp_path / "source", expected=expected)
