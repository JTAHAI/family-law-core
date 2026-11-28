import json

import pytest

from family_law_core.pack_scope import scope_error


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-32"])
def test_scope_is_enforced_for_every_json_encoding(encoding):
    body = b'{"pack_matter_id":"fictional"}'.decode().encode(encoding)
    assert scope_error("/draft", body) == "selected_pack_operation_unavailable"
    assert scope_error("/api/chat", body) is None


def test_request_cannot_discard_explicit_selection():
    assert scope_error("/api/chat", br'{"pack_matter_id":"x","pack\u005fmatter_id":null}') == "selected_pack_scope_ambiguous"
    assert scope_error("/ask/stream", b'{"pack_matter_id":null}') == "pack_selection_required"
    assert scope_error("/api/ask", b'{"pack_matter_id":3}') == "pack_selection_required"
    assert scope_error("/draft", json.dumps({"request": "explain pack_matter_id"}).encode()) is None
