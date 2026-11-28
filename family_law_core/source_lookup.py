"""Resolve citation leads against a selected pack's local source snapshots."""

import re
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from family_law_core.jurisdiction import BoundJurisdiction, PackBindingError
from family_law_core.pack_workspace import read_object
from family_law_core.security.strict_json import StrictJSONError, strict_json_loads
from family_law_core.state_packs import parse_citations


def _table(binding: BoundJurisdiction, component: str, schema: str, field: str) -> dict:
    try:
        data = strict_json_loads(binding.components[component], require_object=True)
    except StrictJSONError as exc:
        raise PackBindingError("pack_lookup_table_invalid") from exc
    if (data.get("schema_version") != schema or data.get("jurisdiction") != binding.jurisdiction
            or not isinstance(data.get(field), dict)):
        raise PackBindingError("pack_lookup_table_invalid")
    return data[field]


def _date(row: dict, key: str) -> date:
    value = row.get(key)
    if isinstance(value, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        try:
            return date.fromisoformat(value)
        except ValueError:
            pass
    raise PackBindingError("pack_source_date_invalid")


def _verified_cards(binding: BoundJurisdiction, requested: dict, root: Path, today: date) -> list[dict]:
    sources = _table(binding, "authority_manifest_sha256", "family-law-core.sources.v1", "sources")
    if len(requested) > 32:
        raise PackBindingError("pack_lookup_limit")
    cards = []
    checked = set()
    remaining_bytes = 64 * 1024 * 1024
    for term, source_id in requested.items():
        row = sources.get(source_id) if isinstance(source_id, str) else None
        if not isinstance(row, dict):
            raise PackBindingError("pack_citation_unindexed")
        if not (_date(row, "checked_on") <= today <= _date(row, "current_through")
                and _date(row, "effective_on") <= today):
            raise PackBindingError("pack_source_outside_current_window")
        if "ends_before" not in row:
            raise PackBindingError("pack_source_date_invalid")
        if row["ends_before"] is not None and today >= _date(row, "ends_before"):
            raise PackBindingError("pack_source_outside_current_window")
        url = row.get("source_url")
        try:
            link = urlsplit(url) if isinstance(url, str) else None
            if (link is None or link.scheme != "https" or not link.hostname or link.username
                    or link.password or not url.isascii() or not url.isprintable() or " " in url
                    or "\\" in url):
                raise ValueError
        except ValueError as exc:
            raise PackBindingError("pack_source_url_invalid") from exc
        digest = row.get("sha256")
        if not isinstance(digest, str) or digest not in checked:
            size = len(read_object(root, digest, min(remaining_bytes, 32 * 1024 * 1024)))
            if not size:
                raise PackBindingError("pack_source_empty")
            remaining_bytes -= size
            checked.add(digest)
        cards.append({
            "citation": term, "source_id": source_id, "source_url": url,
            "sha256": digest, "current_through": row["current_through"],
            "checked_on": row["checked_on"], "effective_on": row["effective_on"],
            "ends_before": row["ends_before"], "review_required": True,
        })
    return cards


def lookup_sources(binding: BoundJurisdiction, text: str, root: Path) -> dict:
    """Return provenance for matching original bytes. All results require human review."""
    index = _table(binding, "index_snapshot_sha256", "family-law-core.citation-index.v1", "citations")
    terms = dict.fromkeys(cite["normalized"] for cite in parse_citations(binding, text))
    today = date.today()
    cards = _verified_cards(binding, {term: index.get(term) for term in terms}, root, today)
    return {
        **binding.review_receipt(), "lookup_date": today.isoformat(),
        "response_kind": "selected_pack_source_lookup",
        "answer": ("Located local source snapshots for review.\n" + "\n".join(terms)
                   if cards else "No citation in the question matched this selected pack."),
        "grounded": False, "citations": cards, "source_card_count": len(cards),
    }


def lookup_form(binding: BoundJurisdiction, form_id: str, root: Path) -> dict:
    """Locate the exact signed edition of a blank form for human inspection."""
    forms = _table(binding, "forms_catalog_sha256", "family-law-core.forms.v1", "forms")
    if not isinstance(form_id, str) or not 1 <= len(form_id) <= 160 or form_id not in forms:
        raise PackBindingError("pack_form_unavailable")
    today = date.today()
    card, = _verified_cards(binding, {form_id: forms[form_id]}, root, today)
    card["form_id"] = card.pop("citation")
    return {**binding.review_receipt(), "lookup_date": today.isoformat(),
            "response_kind": "selected_pack_form_lookup", "form": card}
