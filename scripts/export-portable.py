"""Create the portable app from an already sealed, unsigned MSIX payload."""

from __future__ import annotations

import argparse
import hashlib
import json
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath
from xml.etree import ElementTree
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PACKAGING_METADATA = {
    "[content_types].xml", "appxblockmap.xml", "appxmanifest.xml", "resources.pri",
}


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _runtime_entries(archive: ZipFile, *, launcher: str) -> list[ZipInfo]:
    entries = archive.infolist()
    if len(entries) > 20_000 or sum(info.file_size for info in entries) > 2 * 1024**3:
        raise ValueError("Package exceeds the supported portable size")
    seen = set()
    selected = []
    for info in entries:
        if info.is_dir():
            continue
        path = PurePosixPath(info.filename)
        folded = info.filename.casefold()
        if (
            info.orig_filename != info.filename or path.is_absolute() or not path.parts
            or any(
                part == ".." or part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
                or any(char in part for char in '\\:<>|"*?')
                for part in path.parts
            )
            or path.as_posix() != info.filename or folded in seen
            or stat.S_IFMT(info.external_attr >> 16) not in {0, stat.S_IFREG}
        ):
            raise ValueError("Package contains an unsafe or ambiguous member")
        if folded == "appxsignature.p7x":
            raise ValueError("The portable export expects an unsigned candidate")
        seen.add(folded)
        if folded not in PACKAGING_METADATA:
            selected.append(info)
    if launcher.casefold() not in seen or not any(
        item.filename.startswith("_internal/") for item in selected
    ):
        raise ValueError("The package has no complete Windows launcher payload")
    return sorted(selected, key=lambda item: item.filename)


def export(package: Path, materialization: Path, output: Path) -> dict:
    package = package.resolve(strict=True)
    materialization = materialization.resolve(strict=True)
    generated = materialization.parent
    if not generated.is_relative_to(ROOT / "dist") or not package.is_relative_to(generated):
        raise ValueError("Candidate and receipt must belong to the generated build workspace")
    if output.parent.resolve(strict=True) != generated or output.suffix.lower() != ".zip":
        raise ValueError("Portable output must be placed beside its materialization receipt")
    receipt = json.loads(materialization.read_bytes())
    if receipt.get("schema_version") != "family-law-core.materialization.v1":
        raise ValueError("Unexpected materialization receipt")
    evidence = package.parent.parent / "evidence" / "test-summary.txt"
    summary = evidence.read_text(encoding="utf-8-sig").splitlines()
    package_hash = _digest(package)
    required = {
        "MSIX build: PASS", f"Package SHA-256: {package_hash}",
        "Private-data audit: pass", "Sealed payload audit: pass",
    }
    if not required.issubset(summary):
        raise ValueError("No passing sealed-payload receipt for this exact MSIX")
    inventory_path = output.with_suffix(".json")
    if output.exists() or inventory_path.exists():
        raise ValueError("Portable output and inventory must be new files")

    files = {}
    with ZipFile(package) as source:
        with source.open("AppxManifest.xml") as reader:
            raw_manifest = reader.read(512 * 1024 + 1)
        lexical = raw_manifest.replace(b"\x00", b"").upper()
        if len(raw_manifest) > 512 * 1024 or b"<!DOCTYPE" in lexical or b"<!ENTITY" in lexical:
            raise ValueError("Invalid sealed package manifest")
        manifest = ElementTree.fromstring(raw_manifest)
        identity = manifest.find("./{*}Identity")
        application = manifest.find("./{*}Applications/{*}Application")
        if (
            identity is None or application is None
            or identity.get("Name") != receipt["package_identity"]
            or identity.get("Version") != receipt["package_version"]
            or identity.get("ProcessorArchitecture") != "x64"
        ):
            raise ValueError("Sealed candidate differs from the materialized product identity")
        launcher = application.get("Executable", "")
        entries = _runtime_entries(source, launcher=launcher)
        with ZipFile(output, mode="x", compression=ZIP_DEFLATED, compresslevel=6) as target:
            for item in entries:
                name = item.filename
                digest = hashlib.sha256()
                with source.open(item) as reader, target.open(name, "w") as writer:
                    for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                        writer.write(chunk)
                        digest.update(chunk)
                files[name] = digest.hexdigest()
    with ZipFile(output) as portable:
        if portable.namelist() != list(files):
            raise ValueError("Portable archive integrity verification failed")
        for name, expected in files.items():
            with portable.open(name) as reader:
                if hashlib.file_digest(reader, "sha256").hexdigest() != expected:
                    raise ValueError("Portable member differs from the sealed payload")
    if _digest(package) != package_hash:
        raise ValueError("Sealed package changed while exporting")
    result = {
        "schema_version": "family-law-core.portable.v1",
        "jurisdiction": receipt["jurisdiction"],
        "materialization_sha256": _digest(materialization),
        "msix_sha256": package_hash,
        "portable_sha256": _digest(output),
        "launcher": launcher,
        "files": files,
    }
    with inventory_path.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--materialization", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = export(args.package, args.materialization, args.output)
    print(json.dumps({key: value for key, value in result.items() if key != "files"}, indent=2))


if __name__ == "__main__":
    main()
