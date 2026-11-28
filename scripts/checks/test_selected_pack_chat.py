"""Exercise the desktop HTTP and SSE entry points with a synthetic matter."""

import json
import os

from app.api.production import app as production_app
from fastapi.testclient import TestClient
from family_law_core.state_packs import ADAPTERS
from family_law_core.states import STATES
from pack_fixture import pack_fixture


def test_selected_pack_chat_rebinds_every_request(tmp_path, monkeypatch):
    state = os.environ["FAMILY_LAW_CORE_TEST_JURISDICTION"]
    assert set(STATES) == set(ADAPTERS) == {state}
    prefix = "NHFL" if state == "US-NH" else "MFL"
    root = tmp_path / "catalog"
    selection, term, row = pack_fixture(root, state)
    project = tmp_path / "fictional-project"
    project.mkdir()
    monkeypatch.setenv(prefix + "_PROJECT_ROOT", str(project))
    monkeypatch.setenv(prefix + "_JURISDICTION_PACK_ROOT", str(root))
    monkeypatch.setenv(prefix + "_JURISDICTION_PACK_STATE_ROOT", str(tmp_path / "selections"))
    session_header = "X-NHFL-Client-Session" if state == "US-NH" else "X-MFLL-Client-Session"
    headers = {"X-User-Role": "reviewer", "X-Tenant-Id": "fictional_tenant",
               session_header: "a" * 32}
    matter = "synthetic_matter"
    activation = "/api/jurisdiction-packs/" + selection["pack_id"] + "/activate"
    with TestClient(production_app, headers=headers) as client:
        response = client.post(activation, json={"matter_id": matter})
        assert response.status_code == 200, response.text
    payload = {"pack_matter_id": matter, "question": term}
    with TestClient(production_app) as client:
        assert client.post("/api/chat", json=payload).status_code == 403
        for endpoint in ("/ask", "/api/ask", "/api/chat", "/ask/stream"):
            result = client.post(endpoint, headers=headers, json=payload)
            assert result.status_code == 200, result.text
            if endpoint.endswith("/stream"):
                data = next(frame for frame in result.text.split("\n\n") if frame.startswith("event: result\n"))
                report = json.loads(data.split("data: ", 1)[1])["payload"]
            else:
                report = result.json()
            assert report["jurisdiction"] == state
            assert report["source_card_count"] == 1
            assert report["citations"][0]["sha256"] == row["sha256"]
            assert report["review_required"] and not report["filing_ready"]
            assert str(root) not in result.text
        other = headers | {"X-Tenant-Id": "other_tenant"}
        assert client.post("/api/chat", headers=other, json=payload).status_code == 409
        result = client.post("/draft", headers=headers, json={"request": "example", "pack_matter_id": matter})
        assert result.status_code == 409
        assert result.json()["detail"] == "selected_pack_operation_unavailable"
        (root / "objects" / row["sha256"]).write_bytes(b"changed")
        for endpoint in ("/api/chat", "/ask/stream"):
            result = client.post(endpoint, headers=headers, json=payload)
            assert result.status_code == 409
            assert result.json()["detail"] == "pack_object_digest_mismatch"
