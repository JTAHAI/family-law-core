from pathlib import PurePosixPath, PureWindowsPath

import pytest

from family_law_core.managed_paths import protected_directory_segment

PROTECTED = {"private", "eval_data", "programdata", "windows"}


@pytest.mark.parametrize(
    "path",
    [PurePosixPath("/mnt/d/build/data/external"), PureWindowsPath("D:/build/data/external")],
)
def test_allowed_ancestors_are_not_rejected_as_substrings(path):
    assert protected_directory_segment(path, PROTECTED) == ""


@pytest.mark.parametrize(
    "path",
    [
        PurePosixPath("/mnt/d/build/02_PRIVATE/records"),
        PureWindowsPath("D:/build/private_matter_store/records"),
    ],
)
def test_markers_inside_protected_directory_names_are_rejected(path):
    assert protected_directory_segment(path, PROTECTED) == "private"
