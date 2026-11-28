import base64
import hashlib
import json
from zipfile import ZipFile

import pytest

from family_law_core.products import PRODUCTS
from family_law_core.native_wack import _DESKTOP_BRIDGE_TEST_IDS
from scripts.checks.verify_client_qualification import verify


@pytest.mark.parametrize("changed_payload", [None, "new_block_map", "original_block_map", "manifest"])
def test_client_native_result_requires_candidate_payload_equivalence(tmp_path, changed_payload):
    product = PRODUCTS["US-NH"]
    state = "US-NH"
    qa_name = product.package_identity + ".Q"
    candidate = tmp_path / "original.msix"
    qa = tmp_path / "qa.msix"
    engine_files = {"ocr": ("store/tesseract/tesseract.exe", b"fictional ocr binary"),
                    "transcription": ("store/whisper/whisper-cli.exe", b"fictional speech binary")}
    for is_qa, package in ((False, candidate), (True, qa)):
        name = qa_name if is_qa else product.package_identity
        publisher = "CN=FamilyLawCore.DisposableQA." + "a" * 32 if is_qa else "CN=fixture"
        manifest = (f'<Package><Identity Name="{name}" Version="{product.package_version}" '
                    f'ProcessorArchitecture="x64" Publisher="{publisher}" />'
                    '<Applications><Application Executable="fixture.exe"/></Applications></Package>').encode()
        with ZipFile(package, "w") as z:
            if is_qa and changed_payload == "manifest":
                manifest = manifest.replace(b"</Package>", b"<ExtraCapability/></Package>")
            data = b"changed" if is_qa and changed_payload in ("new_block_map", "original_block_map") else b"fixture"
            entries = []
            for member, contents in (("AppxManifest.xml", manifest), ("fixture.exe", data), *engine_files.values()):
                z.writestr(member, contents)
                declared = (b"fixture" if is_qa and changed_payload == "original_block_map"
                            and member == "fixture.exe" else contents)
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
               "cleanup": True, "lifecycle": "pass", "verified_payload_files": 3}
    (tmp_path / "client.json").write_text(json.dumps(receipt))
    report_path = tmp_path / "native-report.xml"
    digest = hashlib.sha256(b"fixture").hexdigest()
    other_tests = "".join(
        f'<TEST INDEX="{index}"><RESULT>PASS</RESULT></TEST>'
        for index in sorted(_DESKTOP_BRIDGE_TEST_IDS - {"88"})
    )
    engine_inventory = "".join(
        f'<File LowerCaseLongPath="c:/qa/fixture/{member}" Sha256="{hashlib.sha256(data).hexdigest()}"/>'
        for member, data in engine_files.values()
    )
    report_path.write_text(
        f'<REPORT APP_TYPE="Centennial" PARTIAL_RUN="FALSE" APP_NAME="{qa_name}" '
        f'APP_VERSION="{product.package_version}" OVERALL_RESULT="PASS"><REQUIREMENTS><REQUIREMENT>'
        f'{other_tests}<TEST INDEX="88" NAME="Blocked executables" OPTIONAL="TRUE"><RESULT>FAIL</RESULT>'
        '</TEST></REQUIREMENT></REQUIREMENTS>'
        '<APPLICATIONS><Installed_Programs><Program RootDirPath="C:/qa/fixture">'
        '<Indicators><WindowsStoreAppManifestIndicators><PackageManifest><Package>'
        f'<Identity Name="{qa_name}" Publisher="{publisher}" Version="{product.package_version}" '
        'ProcessorArchitecture="x64"/>'
        '</Package></PackageManifest></WindowsStoreAppManifestIndicators></Indicators>'
        f'<StaticProperties><Files><File LowerCaseLongPath="c:/qa/fixture/fixture.exe" Sha256="{digest}"/>'
        f'{engine_inventory}'
        '</Files></StaticProperties></Program></Installed_Programs></APPLICATIONS></REPORT>')
    if changed_payload:
        with pytest.raises(ValueError, match="payload mismatch|manifest change"):
            verify(state, candidate, qa, tmp_path)
    else:
        result = verify(state, candidate, qa, tmp_path)
        assert result["installed_lifecycle_passed"] and result["payload_members_matched"] == 3
        assert result["status"] == "blocked" and not result["microsoft_certified"]
        assert result["native_wack"]["blockers"] == ["wack_failures_present"]
        report_path.write_text(report_path.read_text().replace("<RESULT>FAIL</RESULT>", "<RESULT>PASS</RESULT>"))
        for recorded_digest, passed in (
            (None, False), ("0" * 64, False), (hashlib.sha256(report_path.read_bytes()).hexdigest(), True),
        ):
            receipt["wack_report_sha256"] = recorded_digest
            (tmp_path / "client.json").write_text(json.dumps(receipt))
            result = verify(state, candidate, qa, tmp_path)
            assert result["native_wack"]["status"] == "pass"
            assert result["native_report_bound"] is passed
            assert result["status"] == "blocked"
            assert result["offline_engines_passed"] is None
        receipt["offline_engines_requested"] = True
        (tmp_path / "client.json").write_text(json.dumps(receipt))
        result = verify(state, candidate, qa, tmp_path)
        assert result["offline_engines_passed"] is False
        assert result["installed_lifecycle_passed"] is True
        assert result["status"] == "blocked"
        receipt["offline_engines"] = {
            "status": "pass",
            **{engine: {"status": "pass", "sha256": hashlib.sha256(data).hexdigest()}
               for engine, (_, data) in engine_files.items()},
        }
        (tmp_path / "client.json").write_text(json.dumps(receipt))
        result = verify(state, candidate, qa, tmp_path)
        assert result["offline_engines_passed"] is True
        assert result["status"] == "pass"
