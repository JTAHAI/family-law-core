"""Shared protected-directory name checks for external stores."""

from collections.abc import Iterable
from pathlib import PurePath


def protected_directory_segment(path: PurePath, protected: Iterable[str]) -> str:
    """Flag protected names appearing in a component, ignoring letter case."""
    parts = tuple(part.casefold() for part in path.parts)
    for candidate in sorted(set(protected)):
        folded = candidate.casefold()
        if folded and any(folded in part for part in parts):
            return candidate
    return ""
