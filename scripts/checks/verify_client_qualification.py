"""Bind a clean client lifecycle and native WACK report to the two actual MSIX files."""

import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import unquote
from xml.etree import ElementTree as ET
from zipfile import ZipFile

from family_law_core.native_wack import parse_wack_report
from family_law_core.products import PRODUCTS


def _package(path: Path):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        with ZipFile(stream) as archive:
            if archive.getinfo("AppxManifest.xml").file_size > 1024**2 or archive.getinfo("AppxBlockMap.xml").file_size > 24 * 1024**2:
                raise ValueError("Oversized MSIX metadata")
            manifest = ET.fromstring(archive.read("AppxManifest.xml"))
            blockmap = ET.fromstring(archive.read("AppxBlockMap.xml"))
            if blockmap.get("HashMethod") != "http://www.w3.org/2001/04/xmlenc#sha256":
                raise ValueError("Expected SHA-256 block map")
            payload = {}
            for entry in blockmap.findall("{*}File"):
                name = entry.attrib["Name"].replace("\\", "/")
                if name in payload:
                    raise ValueError("Duplicate block map member")
                payload[name] = (entry.attrib["Size"], tuple(b.attrib["Hash"] for b in entry.findall("{*}Block")))
            del payload["AppxManifest.xml"]
            actual = {}
            seen = set()
            members = archive.infolist()
            signed = "AppxSignature.p7x" in archive.namelist()
            if len(members) > 20_000 or sum(m.file_size for m in members) > 2 * 1024**3:
                raise ValueError("Unexpected MSIX size")
            for member in members:
                name = unquote(member.filename, errors="strict")
                if name.casefold() in seen:
                    raise ValueError("Ambiguous MSIX inventory")
                seen.add(name.casefold())
                if name in {"AppxManifest.xml", "AppxBlockMap.xml", "AppxSignature.p7x", "[Content_Types].xml"}:
                    continue
                # SignTool can append this catalog outside the block map.
                if signed and name == "AppxMetadata/CodeIntegrity.cat" and name not in payload:
                    continue
                if name in actual or name not in payload or int(payload[name][0]) != member.file_size:
                    raise ValueError("MSIX inventory differs from block map")
                with archive.open(member) as data:
                    actual[name] = hashlib.file_digest(data, "sha256").hexdigest()
            if actual.keys() != payload.keys():
                raise ValueError("MSIX payload member missing")
            return digest, manifest, (payload, actual), signed


def verify(state: str, candidate: Path, qa: Path, evidence: Path, *, diagnostic_package: bool = False) -> dict:
    report = json.loads((evidence / "client.json").read_text(encoding="utf-8-sig"))
    product = PRODUCTS[state]
    original_hash, original_manifest, payload, original_signed = _package(candidate)
    qa_hash, qa_manifest, installed_payload, signed = _package(qa)
    original_node, = original_manifest.findall("{*}Identity")
    qa_node, = qa_manifest.findall("{*}Identity")
    original, identity = original_node.attrib, qa_node.attrib
    input_name = product.package_identity
    if diagnostic_package:
        input_name = {"US-ME": "MaineFamilyLawLLM.LocalQA", "US-NH": "NHFamilyLawLLM.LocalQA"}[state]
    if (report.get("diagnostic_package", False) is not diagnostic_package
            or report.get("input_identity", None if diagnostic_package else input_name) != input_name):
        raise ValueError("Client receipt does not match the requested qualification mode")
    blocks, actual = payload
    if (original_signed or not signed or not blocks or payload != installed_payload
            or original["Name"] != input_name or original["Version"] != product.package_version
            or identity["Name"] != product.package_identity + ".Q" or identity["Version"] != original["Version"]
            or identity["ProcessorArchitecture"] != original["ProcessorArchitecture"]
            or not re.fullmatch(r"CN=FamilyLawCore\.DisposableQA\.[0-9a-f]{32}", identity["Publisher"])
            or report["candidate_sha256"] != original_hash or report["qa_sha256"] != qa_hash
            or report["qa_identity"] != identity["Name"] or report["jurisdiction"] != state):
        raise ValueError("Client receipt, package identity or payload mismatch")
    protocol_name = "flqa-" + identity["Publisher"].split(".")[-1]
    for old, new in zip(original_manifest.findall(".//{*}Protocol"), qa_manifest.findall(".//{*}Protocol"), strict=True):
        if new.get("Name") != protocol_name:
            raise ValueError("Unexpected QA protocol")
        new.set("Name", old.attrib["Name"])
    for key in ("Name", "Publisher"):
        qa_node.set(key, original[key])
    def normalized(root):
        return ET.canonicalize(ET.tostring(root, encoding="unicode"), strip_text=True)
    if normalized(original_manifest) != normalized(qa_manifest):
        raise ValueError("Unexpected QA manifest change")
    native = parse_wack_report(package=qa, output_root=evidence, execution_status=report["wack_execution"])
    report_hash = native["report"]["sha256"]
    native_report_bound = bool(report_hash and report_hash == report.get("wack_report_sha256"))
    engines = report.get("offline_engines", {})
    offline_engines_passed = None
    if report.get("offline_engines_requested") is True:
        offline_engines_passed = engines.get("status") == "pass" and all(
            member in actual and engines.get(engine, {}).get("status") == "pass"
            and engines[engine].get("sha256") == actual[member]
            for engine, member in (
                ("ocr", "store/tesseract/tesseract.exe"),
                ("transcription", "store/whisper/whisper-cli.exe"),
            )
        )
    lifecycle = (report.get("lifecycle") == "pass" and report.get("cleanup") is True
                 and report.get("verified_payload_files") == len(actual) and report["session_id"] > 0)
    passed = (lifecycle and offline_engines_passed is True and native_report_bound
              and native["status"] == "pass")
    status = "blocked"
    if passed:
        status = "diagnostic_pass" if diagnostic_package else "pass"
    return {"status": status,
            "candidate_sha256": original_hash, "qa_sha256": qa_hash, "jurisdiction": state,
            "diagnostic_package": diagnostic_package,
            "payload_members_matched": len(actual), "installed_lifecycle_passed": lifecycle,
            "offline_engines_passed": offline_engines_passed,
            "native_report_bound": native_report_bound,
            "native_wack": native, "microsoft_certified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jurisdiction", choices=PRODUCTS, required=True)
    parser.add_argument("--diagnostic-package", action="store_true",
                        help="Verify local QA evidence. A passing diagnostic cannot certify a Store candidate.")
    for name in ("candidate", "qa", "evidence", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.jurisdiction, args.candidate, args.qa, args.evidence,
                    diagnostic_package=args.diagnostic_package)
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    raise SystemExit(0 if result["status"] in {"pass", "diagnostic_pass"} else 1)
