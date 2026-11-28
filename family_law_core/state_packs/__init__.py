"""Pack-owned citation rules. Every parser selection requires a jurisdiction."""

from __future__ import annotations

import hashlib
import re
from importlib import import_module
from importlib.resources import files

from family_law_core.jurisdiction import BoundJurisdiction, PackBindingError
from family_law_core.security.strict_json import StrictJSONError, strict_json_loads
from family_law_core.states import STATES

ADAPTERS = {
    "US-ME": ("maine", "10eb8d8293bd2af3679d76c74a7fe429642ff462"),
    "US-NH": ("new_hampshire", "d9f170ab932d196c468fb6102ffa3c205fea9d37"),
}


def citation_adapter_bytes(jurisdiction: str) -> bytes:
    name, _ = ADAPTERS[jurisdiction]
    return files(__package__).joinpath(name, "citation_parser.py").read_bytes()


def parse_citations(binding: BoundJurisdiction, text: str) -> list[dict]:
    """Use the parser pinned in the authenticated pack's citation profile."""
    if not isinstance(text, str) or len(text) > 32_000:
        raise PackBindingError("citation_input_invalid")
    try:
        profile = strict_json_loads(
            binding.components["citation_profile_sha256"], max_bytes=64 * 1024,
            require_object=True,
        )
    except StrictJSONError as exc:
        raise PackBindingError("citation_profile_invalid") from exc
    if profile.get("schema_version") == "family-law-core.literal-citations.v1":
        return _literal_citations(binding.jurisdiction, profile, text)
    adapter = ADAPTERS.get(binding.jurisdiction)
    if adapter is None:
        raise PackBindingError("citation_adapter_unavailable")
    expected = {
        "schema_version": "family-law-core.citation-profile.v1",
        "jurisdiction": binding.jurisdiction,
        "adapter_sha256": hashlib.sha256(citation_adapter_bytes(binding.jurisdiction)).hexdigest(),
    }
    if profile != expected:
        raise PackBindingError("citation_profile_adapter_mismatch")
    parser = import_module(f".{adapter[0]}.citation_parser", package=__package__)
    return [citation.to_dict() for citation in parser.extract_citations(text)]


def _literal_citations(jurisdiction: str, profile: dict, text: str) -> list[dict]:
    literals = profile.get("citations")
    if (
        jurisdiction not in STATES or profile.get("jurisdiction") != jurisdiction
        or profile.keys() != {"schema_version", "jurisdiction", "citations"}
        or not isinstance(literals, list) or len(literals) > 256
        or any(not isinstance(term, str) or not 1 <= len(term) <= 160
               or term.strip() != term or not term.isprintable() for term in literals)
        or len(set(literals)) != len(literals)
    ):
        raise PackBindingError("citation_profile_invalid")
    if not literals:
        return []
    # Prefer a complete subdivision when both a section and a subdivision
    # are registered. Never recognize an unknown suffix as the parent section.
    alternatives = "|".join(re.escape(term) for term in sorted(literals, key=len, reverse=True))
    pattern = re.compile(r"(?<![\w§:-])(?:" + alternatives + r")(?![\w(:-]|\.\w)")
    return [
        {"raw": match[0], "normalized": match[0], "kind": "state_pack_citation",
         "start": match.start(), "end": match.end(), "status": "unverified"}
        for match in pattern.finditer(text)
    ]
