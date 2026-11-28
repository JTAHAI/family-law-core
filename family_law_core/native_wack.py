"""Evaluate a native Windows SDK report against the package actually tested."""

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from xml.etree import ElementTree as ET
from zipfile import BadZipFile, ZipFile


def _xml(raw: bytes):
    lexical = raw.replace(b"\0", b"").upper()
    if b"<!DOCTYPE" in lexical or b"<!ENTITY" in lexical:
        raise ValueError("xml_declarations_rejected")
    return ET.fromstring(raw)


def _classify(root, identity: dict) -> tuple[list[str], list[dict], int]:
    blockers = []
    if root.tag != "REPORT" or root.get("PARTIAL_RUN") != "FALSE":
        blockers.append("native_full_report_required")
    if (root.get("APP_NAME") != identity.get("Name")
            or root.get("APP_VERSION") != identity.get("Version")):
        blockers.append("native_report_package_mismatch")
    overall = [root.attrib["OVERALL_RESULT"]] if "OVERALL_RESULT" in root.attrib else []
    overall.extend(child.text for child in root.findall("OVERALL_RESULT"))
    if not overall or any(status != "PASS" for status in overall) or len(root.findall("OVERALL_RESULT")) > 1:
        blockers.append("native_overall_result_not_pass")
    failures = []
    passed = 0
    tests = root.findall("./REQUIREMENTS/REQUIREMENT/TEST")
    if not tests:
        blockers.append("wack_explicit_passed_tests_missing")
    covered = set(tests)
    for test in tests:
        covered.update(test.iter("TESTCASE"))
    if any(node.tag in {"TEST", "TESTCASE", "TESTRESULT"} and node not in covered for node in root.iter()):
        blockers.append("unrecognized_native_test_structure")
    if any(node.tag in {"ERROR", "FAILURE"} for node in root.iter()):
        blockers.append("native_report_contains_error")
    for test in tests:
        for node in (test, *test.iter("TESTCASE")):
            outcomes = [child.text for child in node.findall("RESULT")]
            outcomes.extend(node.attrib[key] for key in ("STATUS", "RESULT") if key in node.attrib)
            if (len(node.findall("RESULT")) != 1 or any(value != "PASS" for value in outcomes)
                    or node.find(".//FAILURE") is not None or node.find(".//ERROR") is not None):
                messages = node.findall("./MESSAGES/MESSAGE")
                failures.append({"node": node.tag, "id": node.get("INDEX", ""),
                                 "name": node.get("NAME", "")[:160],
                                 "native_result": (node.findtext("RESULT") or "")[:64],
                                 "optional": test.get("OPTIONAL") == "TRUE",
                                 "message_count": len(messages),
                                 "messages": [m.get("TEXT", "")[:512] for m in messages[:12]]})
            elif node is test:
                passed += 1
    if failures:
        blockers.append("wack_failures_present")
    return blockers, failures, passed


def parse_wack_report(*, package, output_root, execution_status, reason="") -> dict:
    candidate, folder = Path(package), Path(output_root)
    report = folder / "native-report.xml"
    blockers = [] if execution_status == "completed" else ["wack_execution_not_completed"]
    digest = report_hash = ""
    passed, failures = 0, []
    try:
        if report.is_symlink() or list(folder.rglob("*.xml")) != [report]:
            raise ValueError("unique_native_report_required")
        with report.open("rb") as stream:
            raw = stream.read(32 * 1024 * 1024 + 1)
        if len(raw) > 32 * 1024 * 1024:
            raise ValueError("native_report_oversized")
        report_hash = hashlib.sha256(raw).hexdigest()
        with candidate.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            with ZipFile(stream) as archive:
                manifests = [item for item in archive.infolist() if item.filename == "AppxManifest.xml"]
                if len(manifests) != 1 or manifests[0].file_size > 1024 * 1024:
                    raise ValueError("msix_manifest_invalid")
                identity, = _xml(archive.read(manifests[0])).findall("{*}Identity")
        if not identity.get("Name") or not identity.get("Version"):
            raise ValueError("msix_identity_required")
        findings, failures, passed = _classify(_xml(raw), identity.attrib)
        blockers.extend(findings)
    except (OSError, ValueError, BadZipFile, ET.ParseError, RuntimeError) as exc:
        blockers.append("native_evidence_invalid:" + type(exc).__name__)
    return {
        "schema_version": "wack_qualification_v1", "generated_at": datetime.now(UTC).isoformat(),
        "status": "blocked" if blockers else "pass", "execution_status": execution_status,
        "reason": reason[:500], "blockers": blockers, "review_required": True,
        "store_release_blocked": bool(blockers), "microsoft_certified": False,
        "package": {"file_name": candidate.name, "sha256": digest},
        "report": {"file_name": report.name, "sha256": report_hash, "passed_test_count": passed,
                   "failure_count": len(failures), "failures": failures[:100]},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", required=True)
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--execution-status", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reason", default="")
    args = parser.parse_args()
    report = parse_wack_report(package=args.package, output_root=args.output_root,
                               execution_status=args.execution_status, reason=args.reason)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
