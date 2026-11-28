"""Check explicit pack scope before either desktop service can dispatch a request."""

import json

LOOKUP_PATHS = frozenset(("/ask", "/api/ask", "/api/chat", "/ask/stream"))


def _unique_scope(pairs: list) -> dict:
    result = {}
    for name, value in pairs:
        if name == "pack_matter_id" and name in result:
            raise _AmbiguousScope()
        result[name] = value
    return result


class _AmbiguousScope(ValueError):
    pass


def scope_error(path: str, body: bytes | bytearray) -> str | None:
    # The gateway has already bounded the body. Parse encodings supported by
    # its downstream JSON reader, including escaped property names.
    try:
        payload = json.loads(body, object_pairs_hook=_unique_scope)
    except _AmbiguousScope:
        return "selected_pack_scope_ambiguous"
    except (ValueError, RecursionError):
        return None
    if not isinstance(payload, dict) or "pack_matter_id" not in payload:
        return None
    if path not in LOOKUP_PATHS:
        return "selected_pack_operation_unavailable"
    if not isinstance(payload["pack_matter_id"], str) or not payload["pack_matter_id"].strip():
        return "pack_selection_required"
    return None
