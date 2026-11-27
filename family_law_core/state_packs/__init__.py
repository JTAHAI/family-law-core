"""Pack-owned citation rules. Every parser selection requires a jurisdiction."""

from __future__ import annotations

import hashlib
from importlib import import_module
from importlib.resources import files

from family_law_core.jurisdiction import BoundJurisdiction, PackBindingError
from family_law_core.security.strict_json import StrictJSONError, strict_json_loads

ADAPTERS = {
    "US-ME": ("maine", "10eb8d8293bd2af3679d76c74a7fe429642ff462"),
    "US-NH": ("new_hampshire", "d9f170ab932d196c468fb6102ffa3c205fea9d37"),
}


def citation_adapter_bytes(jurisdiction: str) -> bytes:
    name, _ = ADAPTERS[jurisdiction]
    return files(__package__).joinpath(name, "citation_parser.py").read_bytes()


def parse_citations(binding: BoundJurisdiction, text: str) -> list[dict]:
    """Use the parser pinned in the authenticated pack's citation profile."""
    adapter = ADAPTERS.get(binding.jurisdiction)
    if adapter is None:
        raise PackBindingError("citation_adapter_unavailable")
    try:
        profile = strict_json_loads(
            binding.components["citation_profile_sha256"], max_bytes=64 * 1024,
            require_object=True,
        )
    except StrictJSONError as exc:
        raise PackBindingError("citation_profile_invalid") from exc
    expected = {
        "schema_version": "family-law-core.citation-profile.v1",
        "jurisdiction": binding.jurisdiction,
        "adapter_sha256": hashlib.sha256(citation_adapter_bytes(binding.jurisdiction)).hexdigest(),
    }
    if profile != expected:
        raise PackBindingError("citation_profile_adapter_mismatch")
    parser = import_module(f".{adapter[0]}.citation_parser", package=__package__)
    return [citation.to_dict() for citation in parser.extract_citations(text)]
