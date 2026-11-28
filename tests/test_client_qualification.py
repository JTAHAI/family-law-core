import base64
import hashlib
import json
from zipfile import ZipFile

import pytest

from family_law_core.products import PRODUCTS
from scripts.checks.verify_client_qualification import verify


@pytest.mark.parametrize("changed_payload", [None, "new_block_map", "original_block_map", "manifest"])
def test_client_native_result_requires_candidate_payload_equivalence(tmp_path, changed_payload):
    product = PRODUCTS["US-NH"]
    state = "US-NH"
    qa_name = product.package_identity + ".Q"
    candidate = tmp_path / "original.msix"
    qa = tmp_path / "qa.msix"
    for is_qa, package in ((False, candidate), (True, qa)):
        name = qa_name if is_qa else product.package_identity
        publisher = "CN=FamilyLawCore.DisposableQA." + "a" * 32 if is_qa else "CN=fixture"
        manifest = (f'<Package><Identity Name="{name}" Version="{product.package_version}" '
                    f'ProcessorArchitecture="x64" Publisher="{publisher}" /></Package>').encode()
        with ZipFile(package, "w") as z:
            if is_qa and changed_payload == "manifest":
                manifest = manifest.replace(b"</Package>", b"<ExtraCapability/></Package>")
            data = b"changed" if is_qa and changed_payload in ("new_block_map", "original_block_map") else b"fixture"
            entries = []
            for member, contents in (("AppxManifest.xml", manifest), ("fixture.txt", data)):
                z.writestr(member, contents)
                declared = (b"fixture" if is_qa and changed_payload == "original_block_map"
                            and member == "fixture.txt" else contents)
                block = base64.b64encode(hashlib.sha256(declared).digest()).decode()
                entries.append(f'<File Name="{member}" Size="{len(contents)}"><Block Hash="{block}"/></File>')
            z.writestr("AppxBlockMap.xml", '<BlockMap HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">' +
                       "".join(entries) + "</BlockMap>")
            if is_qa:
                z.writestr("AppxSignature.p7x", b"synthetic fixture")
                z.writestr("AppxMetadata/CodeIntegrity.cat", b"synthetic signing catalog")
    receipt = {"candidate_sha256": hashlib.sha256(candidate.read_bytes()).hexdigest(),
               "qa_sha256": hashlib.sha256(qa.read_bytes()).hexdigest(), "qa_identity": qa_name,
               "jurisdiction": state, "wack_execution": "completed", "session_id": 1,
               "cleanup": True, "lifecycle": "pass", "verified_payload_files": 1}
    (tmp_path / "client.json").write_text(json.dumps(receipt))
    (tmp_path / "native-report.xml").write_text(
        f'<REPORT PARTIAL_RUN="FALSE" APP_NAME="{qa_name}" APP_VERSION="{product.package_version}" '
        'OVERALL_RESULT="PASS"><REQUIREMENTS><REQUIREMENT><TEST OPTIONAL="TRUE"><RESULT>FAIL</RESULT>'
        '</TEST></REQUIREMENT></REQUIREMENTS></REPORT>')
    if changed_payload:
        with pytest.raises(ValueError, match="payload mismatch|manifest change"):
            verify(state, candidate, qa, tmp_path)
    else:
        result = verify(state, candidate, qa, tmp_path)
        assert result["installed_lifecycle_passed"] and result["payload_members_matched"] == 1
        assert result["status"] == "blocked" and not result["microsoft_certified"]
        receipt["offline_engines_requested"] = True
        (tmp_path / "client.json").write_text(json.dumps(receipt))
        result = verify(state, candidate, qa, tmp_path)
        assert result["offline_engines_passed"] is False
        assert result["installed_lifecycle_passed"] is False
