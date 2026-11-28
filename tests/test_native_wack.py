import hashlib
from zipfile import ZipFile

import pytest

from family_law_core.native_wack import parse_wack_report


def native(tmp_path, *, overall="PASS", partial="FALSE", name="Fixture.Product", version="1.0.0.0",
           test_result="PASS", extra="", execution_status="completed"):
    package = tmp_path / "fixture.msix"
    with ZipFile(package, "w") as z:
        z.writestr("AppxManifest.xml", '<Package><Identity Name="Fixture.Product" Version="1.0.0.0"/></Package>')
    report = tmp_path / "native-report.xml"
    report.write_bytes((f'<REPORT APP_NAME="{name}" APP_VERSION="{version}" PARTIAL_RUN="{partial}" '
                        f'OVERALL_RESULT="{overall}"><REQUIREMENTS><REQUIREMENT>'
                        '<TEST INDEX="1" NAME="Blocked executables" OPTIONAL="TRUE">'
                        f'<RESULT>{test_result}</RESULT>{extra}</TEST>'
                        '</REQUIREMENT></REQUIREMENTS></REPORT>').encode("utf-16"))
    return parse_wack_report(package=package, output_root=tmp_path, execution_status=execution_status)


def test_sdk_attribute_report_pass_binds_the_tested_identity_and_both_digests(tmp_path):
    result = native(tmp_path, extra='<MESSAGES><MESSAGE TEXT="Checks for error handling"/></MESSAGES>')
    assert result["status"] == "pass" and result["report"]["passed_test_count"] == 1
    assert not result["microsoft_certified"]
    assert result["report"]["sha256"] == hashlib.sha256((tmp_path / "native-report.xml").read_bytes()).hexdigest()
    assert result["package"]["sha256"] == hashlib.sha256((tmp_path / "fixture.msix").read_bytes()).hexdigest()


@pytest.mark.parametrize("change", [
    {"test_result": "FAIL"}, {"partial": "TRUE"}, {"overall": "FAIL"},
    {"name": "Fixture.Other"}, {"version": "1.0.1.0"}, {"execution_status": "not_run"},
    {"extra": "<RESULT>PASS</RESULT>"}, {"extra": "<TESTCASE><RESULT>SKIP</RESULT></TESTCASE>"},
    {"extra": "<ERROR/>"}, {"test_result": "WARNING"}, {"test_result": ""},
])
def test_incomplete_contradictory_or_foreign_native_evidence_blocks(tmp_path, change):
    result = native(tmp_path, **change)
    assert result["status"] == "blocked" and result["blockers"]
    assert not result["microsoft_certified"]


def test_multiple_native_reports_are_not_reused(tmp_path):
    (tmp_path / "old.xml").write_text("<REPORT/>", encoding="utf-8")
    assert native(tmp_path)["status"] == "blocked"


def test_optional_findings_retain_bounded_diagnostics(tmp_path):
    messages = '<MESSAGE TEXT="Fixture payload reference"/>' * 15
    result = native(tmp_path, test_result="FAIL", extra=f"<MESSAGES>{messages}</MESSAGES>")
    assert result["status"] == "blocked"
    finding, = result["report"]["failures"]
    assert finding["optional"] and finding["native_result"] == "FAIL"
    assert finding["message_count"] == 15
    assert finding["messages"] == ["Fixture payload reference"] * 12
