"""Unpack an exact Windows MSIX and exercise a fictional matter through its EXE."""

import argparse
import hashlib
import http.client
import json
import os
import socket
import subprocess
import time
import uuid
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile

from family_law_core.products import PRODUCTS
from scripts.checks.pack_fixture import pack_fixture


def check_launcher_manifest(executable: Path, mt: Path, output: Path) -> None:
    subprocess.run([str(mt), "-nologo", f"-inputresource:{executable};#1", f"-out:{output}"],
                   check=True, timeout=30)
    settings = ElementTree.parse(output).find(".//{urn:schemas-microsoft-com:asm.v3}windowsSettings")
    ns = "{http://schemas.microsoft.com/SMI/2016/WindowsSettings}"
    if settings is None or settings.findtext(ns + "dpiAwareness") != "PerMonitorV2":
        raise ValueError("The sealed launcher lacks PerMonitorV2 DPI awareness")


def qualify(state: str, package: Path, makeappx: Path, work: Path, playwright: Path | None = None) -> dict:
    work.mkdir()
    product = PRODUCTS[state]
    with ZipFile(package) as archive:
        manifest = ElementTree.fromstring(archive.read("AppxManifest.xml"))
        identity = manifest.find("{*}Identity").attrib
        if identity["Name"] != product.package_identity or identity["Version"] != product.package_version:
            raise ValueError("Package identity or version differs from product")
        launcher, = manifest.findall(".//{*}Application")
        filename = launcher.attrib["Executable"]
        if Path(filename).name != filename or not filename.endswith(".exe"):
            raise ValueError("Unexpected desktop launcher path")
    target = work / "unpacked"
    with (work / "unpack.log").open("wb") as log:
        subprocess.run([str(makeappx), "unpack", "/p", str(package), "/d", str(target)],
                       stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
    check_launcher_manifest(target / filename, makeappx.with_name("mt.exe"), work / "launcher-manifest.xml")
    prefix = "NHFL" if state == "US-NH" else "MFL"
    profile = work / "profile"
    profile.mkdir()
    root = work / "signed-catalog"
    selection, term, row = pack_fixture(root, state)
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATH", "PATHEXT", "SYSTEMDRIVE",
                             "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "PROGRAMFILES", "PROGRAMFILES(X86)"}}
    instance = uuid.uuid4().hex * 2
    env.update(dict.fromkeys(("LOCALAPPDATA", "APPDATA", "USERPROFILE", "HOME", "TEMP", "TMP"), str(profile)))
    env.update({
        prefix + "_JURISDICTION_PACK_ROOT": str(root),
        prefix + "_JURISDICTION_PACK_STATE_ROOT": str(profile / "selections"),
        prefix + "_VAULT_KEY_ROOT": str(profile / "vault"),
        prefix + "_LOCAL_API_INSTANCE_ID": instance,
        prefix + "_PROJECT_ROOT": str(target),
        "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1",
        "HTTP_PROXY": "http://127.0.0.1:9", "HTTPS_PROXY": "http://127.0.0.1:9",
        "NO_PROXY": "localhost,127.0.0.1", "TLD_EXTRACT_NO_FETCH": "1",
    })
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    session_header = "X-NHFL-Client-Session" if state == "US-NH" else "X-MFLL-Client-Session"
    headers = {"Content-Type": "application/json", "X-User-Role": "reviewer",
               "X-Tenant-Id": "synthetic_tenant", session_header: "a" * 32}

    def request(path, payload=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            connection.request("POST" if payload is not None else "GET", path,
                               json.dumps(payload) if payload is not None else None, headers)
            response = connection.getresponse()
            return response.status, response.getheader(f"X-{prefix}-Service-Instance"), response.read()
        finally:
            connection.close()

    exe = target / filename
    with (work / "service.log").open("wb") as log:
        process = subprocess.Popen([str(exe), "--serve-local-api", "--port", str(port)],
                                   cwd=target, env=env, stdout=log, stderr=subprocess.STDOUT,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("Runtime exited during startup")
                try:
                    status, running_instance, _ = request("/api/health")
                    if status == 200 and running_instance == instance:
                        break
                except OSError:
                    pass
                time.sleep(0.3)
            else:
                raise RuntimeError("Owned frozen service did not become ready")
            matter = "synthetic_matter"
            status, _, raw = request(f"/api/jurisdiction-packs/{selection['pack_id']}/activate", {"matter_id": matter})
            if status != 200 or json.loads(raw).get("status") != "selected_review_required":
                raise RuntimeError(f"Activation failed ({status})")
            payload = {"pack_matter_id": matter, "question": term}
            status, _, raw = request("/api/chat", payload)
            result = json.loads(raw)
            if (status != 200 or result.get("jurisdiction") != state or not result.get("review_required")
                    or result.get("filing_ready") is not False
                    or [c["sha256"] for c in result.get("citations", [])] != [row["sha256"]]):
                raise RuntimeError(f"Pack lookup failed ({status}, {result.get('detail')})")
            if playwright:
                # Edge needs the OS shell-folder and installation environment.
                # Playwright creates a fresh browser profile under this TEMP.
                browser_env = dict(env)
                for key in ("ProgramData", "ALLUSERSPROFILE", "PUBLIC", "USERPROFILE",
                            "APPDATA", "LOCALAPPDATA", "USERDOMAIN", "USERNAME",
                            "HOMEDRIVE", "HOMEPATH", "ProgramW6432", "CommonProgramFiles",
                            "CommonProgramFiles(x86)", "CommonProgramW6432"):
                    if key in os.environ:
                        browser_env[key] = os.environ[key]
                subprocess.run([
                    "node", str(Path(__file__).with_name("pack_lookup_browser.cjs")),
                    str(playwright.resolve(strict=True)), f"http://127.0.0.1:{port}", str(work),
                    selection["pack_id"], term,
                ], env=browser_env, check=True, timeout=120)
            (root / "objects" / row["sha256"]).write_bytes(b"altered synthetic source")
            status, _, raw = request("/ask/stream", payload)
            if status != 409 or json.loads(raw).get("detail") != "pack_object_digest_mismatch":
                raise RuntimeError("Changed source was not blocked")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
    with package.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"jurisdiction": state, "package_sha256": digest, "identity": identity["Name"], "dpi_awareness": "PerMonitorV2",
            "scope": "unpacked_msix_loopback_lookup", "result": "pass",
            "installed_app_tested": False, "wack_tested": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jurisdiction", choices=PRODUCTS, required=True)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--makeappx", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--playwright", type=Path, help="Optional Playwright installation for the Edge keyboard and chat check")
    args = parser.parse_args()
    result = qualify(args.jurisdiction, args.package.resolve(strict=True), args.makeappx.resolve(strict=True),
                     args.output.absolute(), args.playwright)
    (args.output / "qualification.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
