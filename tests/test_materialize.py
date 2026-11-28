from hashlib import sha256
from importlib.resources import files
from zipfile import ZipFile, ZipInfo

import pytest

from family_law_core.materialize import (
    SHARED_MODULES,
    _extract_source,
    _git_blob_id,
    install_native_wack_verifier,
    materialize,
)


def test_initial_modules_match_both_pinned_donor_blobs():
    for relative, expected in SHARED_MODULES.items():
        assert _git_blob_id(files("family_law_core").joinpath(*relative.split("/")).read_bytes()) == (
            expected
        )


def test_archived_nh_wack_harness_updates_only_the_parser(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    harness = scripts / "test-store-qa-wack.ps1"
    harness.write_bytes(b"& python (Join-Path $PSScriptRoot 'parse-wack-report.py')\r\n")

    digests = install_native_wack_verifier(tmp_path, "US-NH")

    parser = scripts / "verify-native-wack.py"
    assert parser.read_bytes() == files("family_law_core").joinpath("native_wack.py").read_bytes()
    assert harness.read_bytes() == b"& python (Join-Path $PSScriptRoot 'verify-native-wack.py')\r\n"
    assert digests == {
        path.relative_to(tmp_path).as_posix(): sha256(path.read_bytes()).hexdigest()
        for path in (harness, parser)
    }


def test_archived_nh_wack_harness_requires_the_known_integration_point(tmp_path):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "test-store-qa-wack.ps1").write_bytes(b"& python verification.py")

    with pytest.raises(ValueError, match="integration point changed"):
        install_native_wack_verifier(tmp_path, "US-NH")

    assert not (scripts / "verify-native-wack.py").exists()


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
