"""Create the portable app from an already sealed, unsigned MSIX payload."""

from __future__ import annotations

import argparse
import hashlib
import json
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import unquote
from xml.etree import ElementTree
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PACKAGING_METADATA = {
    "[content_types].xml", "appxblockmap.xml", "appxmanifest.xml", "resources.pri",
}


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _read_xml(archive: ZipFile, name: str, *, max_bytes: int) -> ElementTree.Element:
    with archive.open(name) as reader:
        data = reader.read(max_bytes + 1)
    lexical = data.replace(b"\x00", b"").upper()
    if len(data) > max_bytes or b"<!DOCTYPE" in lexical or b"<!ENTITY" in lexical:
        raise ValueError(f"Invalid sealed package XML: {name}")
    return ElementTree.fromstring(data)


def _safe_path(name: str) -> bool:
    path = PurePosixPath(name)
    return (
        bool(path.parts) and not path.is_absolute() and path.as_posix() == name
        and not any(
            part == ".." or part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
            or any(char in '\\:<>|"*?' or ord(char) < 32 for char in part)
            for part in path.parts
        )
    )


def _block_map_files(archive: ZipFile) -> dict[str, int]:
    block_map = _read_xml(archive, "AppxBlockMap.xml", max_bytes=24 * 1024**2)
    namespace = "{http://schemas.microsoft.com/appx/2010/blockmap}"
    if block_map.tag != namespace + "BlockMap":
        raise ValueError("Invalid MSIX block map")
    files = {}
    for entry in block_map.findall(namespace + "File"):
        path = entry.get("Name", "").replace("\\", "/")
        if not _safe_path(path) or path in files:
            raise ValueError("Unsafe or duplicate path in MSIX block map")
        files[path] = int(entry.get("Size", "-1"))
    return files


def _runtime_entries(archive: ZipFile, *, launcher: str) -> list[tuple[str, ZipInfo]]:
    entries = archive.infolist()
    if len(entries) > 20_000 or sum(info.file_size for info in entries) > 2 * 1024**3:
        raise ValueError("Package exceeds the supported portable size")
    block_map = _block_map_files(archive)
    seen = set()
    selected = []
    for info in entries:
        if info.is_dir():
            continue
        name = unquote(info.filename, encoding="utf-8", errors="strict")
        folded = name.casefold()
        if (
            info.orig_filename != info.filename or not _safe_path(info.filename) or not _safe_path(name)
            or info.filename.count("/") != name.count("/") or folded in seen
            or stat.S_IFMT(info.external_attr >> 16) not in {0, stat.S_IFREG}
        ):
            raise ValueError("Package contains an unsafe or ambiguous member")
        if folded == "appxsignature.p7x":
            raise ValueError("The portable export expects an unsigned candidate")
        seen.add(folded)
        if folded not in PACKAGING_METADATA:
            if block_map.pop(name, None) != info.file_size:
                raise ValueError("Runtime member differs from the MSIX block map")
            selected.append((name, info))
    if any(name.casefold() not in PACKAGING_METADATA for name in block_map):
        raise ValueError("An MSIX block-map runtime file is missing")
    names = {name for name, _ in selected}
    if launcher not in names or not any(name.startswith("_internal/") for name in names):
        raise ValueError("The package has no complete Windows launcher payload")
    if any(parent.as_posix().casefold() in seen for name in names for parent in PurePosixPath(name).parents):
        raise ValueError("An MSIX member is also used as a directory")
    return sorted(selected, key=lambda item: item[0])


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
        manifest = _read_xml(source, "AppxManifest.xml", max_bytes=512 * 1024)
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
            for name, item in entries:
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
