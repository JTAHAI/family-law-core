"""Evaluate a native Windows SDK report against the package actually tested."""

import argparse
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from urllib.parse import unquote
from xml.etree import ElementTree as ET
from zipfile import BadZipFile, ZipFile


# Required Desktop Bridge coverage from the Windows 11 SDK report. Additional
# tests are allowed and must also pass.
_DESKTOP_BRIDGE_TEST_IDS = {"2", "11", "31", "45", "46", "52", "53", "54", "55", "56",
                            "57", "58", "61", "62", "63", "70", "77", "86", "87", "88",
                            "89", "90", "91", "92"}


def _xml(raw: bytes):
    lexical = raw.replace(b"\0", b"").upper()
    if b"<!DOCTYPE" in lexical or b"<!ENTITY" in lexical:
        raise ValueError("xml_declarations_rejected")
    return ET.fromstring(raw)


def _classify(root, identity: dict) -> tuple[list[str], list[dict], int]:
    blockers = []
    if (root.tag != "REPORT" or root.get("APP_TYPE") != "Centennial"
            or root.get("PARTIAL_RUN") != "FALSE"):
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
    ids = {test.get("INDEX") for test in tests}
    if len(ids) != len(tests) or None in ids or not _DESKTOP_BRIDGE_TEST_IDS.issubset(ids):
        blockers.append("native_desktop_bridge_test_coverage_incomplete")
    if not any(test.get("INDEX") == "88" and test.get("NAME") == "Blocked executables" for test in tests):
        blockers.append("native_blocked_executables_test_missing")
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


def _native_payload_matches(root, identity, archive: ZipFile, entrypoints: set[str]) -> bool:
    """Check the SDK's own package inventory, including hashes captured by WACK."""
    programs = root.findall("./APPLICATIONS/Installed_Programs/Program")
    matches = []
    for program in programs:
        observed = program.findall(
            "./Indicators/WindowsStoreAppManifestIndicators/PackageManifest/Package/Identity"
        )
        if len(observed) == 1 and all(
            observed[0].get(key, "") == identity.get(key, "")
            for key in ("Name", "Version", "Publisher", "ProcessorArchitecture", "ResourceId")
        ):
            matches.append(program)
    if len(matches) != 1:
        return False
    program, = matches
    directory = PureWindowsPath(program.get("RootDirPath", ""))
    if not directory.is_absolute():
        return False
    members = {unquote(item.filename, errors="strict").casefold(): item for item in archive.infolist()}
    if len(members) != len(archive.infolist()):
        raise ValueError("msix_member_ambiguous")
    expected = {name.casefold() for name in entrypoints}
    expected.update(name for name in ("store/tesseract/tesseract.exe", "store/whisper/whisper-cli.exe")
                    if name in members)
    observed = set()
    total_bytes = 0
    for file in program.findall("./StaticProperties/Files/File"):
        path = PureWindowsPath(file.get("LowerCaseLongPath", ""))
        if not path.is_relative_to(directory):
            continue
        relative = path.relative_to(directory).as_posix().casefold()
        item = members.get(relative)
        if item is None or item.is_dir() or relative in observed or item.file_size > 128 * 1024 * 1024:
            return False
        total_bytes += item.file_size
        if total_bytes > 1024 * 1024 * 1024:
            return False
        with archive.open(item) as payload:
            digest = hashlib.file_digest(payload, "sha256").hexdigest()
        if digest != file.get("Sha256", "").casefold():
            return False
        observed.add(relative)
    return expected.issubset(observed)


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
        root = _xml(raw)
        with candidate.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
            stream.seek(0)
            with ZipFile(stream) as archive:
                manifests = [item for item in archive.infolist() if item.filename == "AppxManifest.xml"]
                if len(manifests) != 1 or manifests[0].file_size > 1024 * 1024:
                    raise ValueError("msix_manifest_invalid")
                manifest = _xml(archive.read(manifests[0]))
                identity, = manifest.findall("{*}Identity")
                if any(not identity.get(key) for key in ("Name", "Version", "Publisher", "ProcessorArchitecture")):
                    raise ValueError("msix_identity_required")
                entrypoints = {
                    app.get("Executable", "").replace("\\", "/")
                    for app in manifest.findall("./{*}Applications/{*}Application")
                }
                if not entrypoints or "" in entrypoints:
                    raise ValueError("msix_entrypoint_missing")
                findings, failures, passed = _classify(root, identity.attrib)
                blockers.extend(findings)
                if not _native_payload_matches(root, identity.attrib, archive, entrypoints):
                    blockers.append("native_package_inventory_mismatch")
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
