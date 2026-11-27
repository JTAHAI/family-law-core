"""Prepare a disposable state application using pinned sources and the shared core."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import stat
import subprocess
import tempfile
from importlib.resources import files
from pathlib import Path, PurePosixPath, PureWindowsPath
from zipfile import ZipFile

from family_law_core import __version__
from family_law_core.products import PRODUCTS
from family_law_core.state_packs import ADAPTERS, citation_adapter_bytes

# Guard every replacement against unreviewed changes in either donor.
SHARED_MODULES = {
    "security/authz.py": "ea306b6591d1cdd36e6762a650e70682de33a328",
    "security/tenant_isolation.py": "83044d928bb63674004a625a853ca87ce97dc454",
    "security/local_api_abuse_guard.py": "5f55912cb847ceb49cfc46ec84bab4c230520050",
    "security/audit_log.py": "29a8215b8e277788ba34a177b5935870cfc9f1b5",
    "evidence/timeline_builder.py": "1faa1e39c35193a444a925878a377cf293d5981e",
    "evidence/fact_to_evidence_mapper.py": "4eb7a11f7dbf5c475b19db6dbd6e649d02de8c8b",
    "document_intelligence/contracts.py": "d1e2c51b07565f26a8c21f3e0a8660378018c7e8",
    "security/local_request_firewall.py": "c22f24daae3120229cb939d2fd1fc444dbd380e9",
    "security/prompt_injection.py": "95d591fc0cba3b6985317459cbbd35ef5b6b9a00",
    "security/injection_defense.py": "fe1f18fae5270e21364fcb3dd15b4adb3ab0f58e",
    "security/protected_spans.py": "b29e7ca584f734ab493882a4c1f91165afe8f05a",
    "retrieval/authority_graph.py": "b3d45038601b8fa0bd602f2332bd0a4a2c3a7077",
}
STRICT_JSON_BLOB = "53f32736992434b7d104f8f88433fec765d771fb"
DURABLE_IO_BLOBS = {
    "US-ME": "506a888349a3a9e4eac65472892bb206082ad4a4",
    "US-NH": "f8687afc7f4b8d57aee040c12b606d85ecdb359d",
}
RESERVE_ENV = {
    "US-ME": "MFL_MINIMUM_WRITE_RESERVE_BYTES",
    "US-NH": "NHFL_MINIMUM_WRITE_RESERVE_BYTES",
}


def _git_blob_id(payload: bytes) -> str:
    header = f"blob {len(payload)}\0".encode("ascii")
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def _extract_source(archive: ZipFile, destination: Path) -> None:
    entries = archive.infolist()
    if len(entries) > 10_000 or sum(item.file_size for item in entries) > 512 * 1024**2:
        raise ValueError("Pinned source exceeds the allowed materialization size")
    opened = set()
    for item in entries:
        if item.is_dir():
            continue
        path = PurePosixPath(item.filename)
        if (
            not path.parts
            or path.is_absolute()
            or item.orig_filename != item.filename
            or path.as_posix() != item.filename
            or any(
                part == ".." or part.casefold() in {".git", "dist"}
                or part.endswith((".", " ")) or PureWindowsPath(part).is_reserved()
                or any(char in part for char in '\\:<>|"*?')
                for part in path.parts
            )
            or stat.S_IFMT(item.external_attr >> 16) not in {0, stat.S_IFREG}
        ):
            raise ValueError("Unexpected pinned source member")
        key = item.filename.casefold()
        if key in opened:
            raise ValueError("Duplicate pinned source path")
        opened.add(key)
        target = destination.joinpath(*path.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(item) as reader, target.open("xb") as writer:
            shutil.copyfileobj(reader, writer)
        mode = (item.external_attr >> 16) & 0o777
        if mode:
            target.chmod(mode)


def materialize(jurisdiction: str, source_repo: Path, output: Path) -> dict:
    product = PRODUCTS[jurisdiction]
    source_repo = source_repo.resolve(strict=True)
    output = output.absolute()
    parent = output.parent.resolve(strict=True)
    if parent != output.parent or parent.is_relative_to(source_repo):
        raise ValueError("Build output must be outside the donor and have a direct parent")
    # Require a caller-provisioned dist workspace and a fresh target.
    if "dist" not in parent.parts or not output.name or output.exists() or output.is_symlink():
        raise ValueError("Use a fresh output directory under the build dist workspace")
    git = ["git", "--no-replace-objects", "-C", str(source_repo)]
    tree = subprocess.check_output(
        [*git, "rev-parse", f"{product.commit}^{{tree}}"], text=True, timeout=20,
    ).strip()
    if tree != product.tree:
        raise ValueError("Pinned source tree mismatch")

    # An incomplete output has no materialization receipt and cannot be
    # confused with a successful output or reused by a later invocation.
    output.mkdir()
    app = output / "app"
    app.mkdir()
    with tempfile.TemporaryDirectory(prefix="source-", dir=output) as stage:
        source_archive = Path(stage) / "source.zip"
        subprocess.run(
            [*git, "archive", "--format=zip", f"--output={source_archive}", product.commit],
            check=True, timeout=120,
        )
        with ZipFile(source_archive) as archive:
            _extract_source(archive, app)

    identity = json.loads((app / "store/msix/identity.example.json").read_bytes())
    if (
        identity["identity_name"] != product.package_identity
        or identity["package_version"] != product.package_version
    ):
        raise ValueError("Pinned app identity differs from its product declaration")

    # Compile the canonical sources at the original module paths. Existing
    # callers, pickled names, and PyInstaller hooks keep their import contract.
    modules = {}
    replacements = {
        **SHARED_MODULES,
        "security/strict_json.py": STRICT_JSON_BLOB,
        "security/durable_io.py": DURABLE_IO_BLOBS[jurisdiction],
        "verifiers/citation_parser.py": ADAPTERS[jurisdiction][1],
    }
    for relative, expected in replacements.items():
        target = app / "legal" / relative
        if _git_blob_id(target.read_bytes()) != expected:
            raise ValueError(f"Unapproved donor change at legal/{relative}")
        if relative == "verifiers/citation_parser.py":
            content = citation_adapter_bytes(jurisdiction)
        else:
            content = files("family_law_core").joinpath(*relative.split("/")).read_bytes()
        if relative == "security/durable_io.py":
            placeholder = b"_RESERVE_ENV: str | None = None"
            if content.count(placeholder) != 1:
                raise ValueError("Shared storage reserve configuration is ambiguous")
            setting = f"_RESERVE_ENV: str | None = {RESERVE_ENV[jurisdiction]!r}"
            content = content.replace(placeholder, setting.encode("ascii"))
        target.write_bytes(content)
        modules[f"legal/{relative}"] = hashlib.sha256(content).hexdigest()
    receipt = {
        "schema_version": "family-law-core.materialization.v1",
        "jurisdiction": jurisdiction,
        "upstream_commit": product.commit,
        "upstream_tree": product.tree,
        "core_version": __version__,
        "package_identity": product.package_identity,
        "package_version": product.package_version,
        "module_sha256": modules,
    }
    with (output / "materialization.json").open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, sort_keys=True, indent=2)
        stream.write("\n")
    return receipt


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jurisdiction", choices=PRODUCTS, required=True)
    parser.add_argument("--source-repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(materialize(args.jurisdiction, args.source_repo, args.output), indent=2))


if __name__ == "__main__":
    main()
