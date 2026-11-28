"""Provision unsigned reference packs and load selected packs from a local catalog."""

import argparse
import hashlib
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath

from family_law_core.jurisdiction import (
    COMPONENTS,
    CONTROLS,
    BoundJurisdiction,
    PackBindingError,
    bind_jurisdiction,
)
from family_law_core.pack_signatures import canonical_json
from family_law_core.security.durable_io import (
    DurableIOError,
    read_bounded_regular_file,
)
from family_law_core.security.strict_json import StrictJSONError, strict_json_loads
from family_law_core.states import STATES


def local_catalog_path(path: Path) -> Path:
    """Reject network/device namespaces and linked paths before accessing a catalog."""
    # On Python 3.11 a PosixPath is copied component by component and its
    # double-slash anchor can be lost when converting between path flavours.
    windows = PureWindowsPath(os.fspath(path))
    if windows.drive.startswith("\\\\") or (windows.drive and not windows.root) or ".." in windows.parts:
        raise PackBindingError("pack_local_directory_required")
    absolute = path.absolute()
    if os.name == "nt":
        import ctypes

        # DRIVE_REMOTE can be presented as an ordinary drive letter.
        if ctypes.windll.kernel32.GetDriveTypeW(str(absolute.anchor)) == 4:
            raise PackBindingError("pack_local_directory_required")
    for directory in (*reversed(absolute.parents), absolute):
        try:
            meta = directory.lstat()
        except FileNotFoundError:
            break
        except OSError as exc:
            raise PackBindingError("pack_directory_invalid") from exc
        if stat.S_ISLNK(meta.st_mode) or getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PackBindingError("pack_directory_invalid")
    return absolute


def new_state(jurisdiction: str, output: Path) -> Path:
    """Create a fresh, review-required workspace. Never provision signing trust."""
    if jurisdiction not in STATES:
        raise ValueError("unknown_us_state")
    output = local_catalog_path(output)
    output.mkdir()
    packs = output / "packs"
    objects = output / "objects"
    packs.mkdir()
    objects.mkdir()
    schemas = {
        "citation_profile": ("family-law-core.literal-citations.v1", {"citations": []}),
        "authority_manifest": ("family-law-core.sources.v1", {"sources": {}}),
        "forms_catalog": ("family-law-core.forms.v1", {"forms": {}}),
        "index_snapshot": ("family-law-core.citation-index.v1", {"citations": {}}),
    }
    hashes = {}
    for component in sorted(COMPONENTS):
        name = component.removesuffix("_sha256")
        schema, fields = schemas.get(name, (f"family-law-core.{name}.draft.v1", {}))
        content = canonical_json({"schema_version": schema, "jurisdiction": jurisdiction, **fields})
        digest = hashlib.sha256(content).hexdigest()
        (objects / digest).write_bytes(content)
        hashes[component] = digest
    pack_id = jurisdiction.lower() + "-family-law"
    manifest = packs / (pack_id + ".json")
    manifest.write_bytes(canonical_json({
        "schema_version": "jurisdiction_pack_v1", "jurisdiction": jurisdiction,
        "pack_id": pack_id, "version": "0.1.0", "reference_only": True,
        "components": hashes, "controls": dict.fromkeys(sorted(CONTROLS), True),
    }))
    return manifest


def _read(root: Path, folder: str, filename: str, limit: int) -> bytes:
    directory = local_catalog_path(root / folder)
    try:
        # Use only direct, physical catalog directories. This also rejects
        # Windows junctions and absolute links resolving back into the catalog.
        if directory.resolve(strict=True) != directory or directory.is_symlink():
            raise PackBindingError("pack_directory_invalid")
        entry = directory / filename
        attrs = getattr(entry.lstat(), "st_file_attributes", 0)
        if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PackBindingError("pack_file_unavailable")
        return read_bounded_regular_file(entry, max_bytes=limit)
    except (DurableIOError, OSError, RuntimeError) as exc:
        raise PackBindingError("pack_file_unavailable") from exc


def read_object(root: Path, digest: str, limit: int) -> bytes:
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise PackBindingError("pack_object_digest_invalid")
    data = _read(root, "objects", digest, limit)
    if hashlib.sha256(data).hexdigest() != digest:
        raise PackBindingError("pack_object_digest_mismatch")
    return data


def load_selection(root: Path, jurisdiction: str, selection: Mapping) -> BoundJurisdiction:
    """Read the already authenticated matter selection under a provisioned root."""
    if jurisdiction not in STATES or not isinstance(selection, Mapping):
        raise PackBindingError("pack_selection_required")
    root = local_catalog_path(root)
    pack_id = selection.get("pack_id")
    if not isinstance(pack_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{2,79}", pack_id):
        raise PackBindingError("pack_id_invalid")
    raw = _read(root, "packs", pack_id + ".json", 512 * 1024)
    try:
        manifest = strict_json_loads(raw, require_object=True)
        trust = strict_json_loads(_read(root, "", "jurisdiction_pack_trust.json", 256 * 1024),
                                  require_object=True)
    except StrictJSONError as exc:
        raise PackBindingError("pack_catalog_invalid") from exc
    keys = trust.get("trusted_keys")
    if trust.get("schema_version") != "jurisdiction_pack_trust_v1" or not isinstance(keys, dict):
        raise PackBindingError("pack_trust_invalid")
    return bind_jurisdiction(
        expected_jurisdiction=jurisdiction, trusted_keys=keys, selection=selection,
        signed_manifest=raw, components=lambda: {
            name: read_object(root, manifest["components"][name], 8 * 1024 * 1024)
            for name in COMPONENTS
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list-states", help="List state identifiers available for pack development")
    create = commands.add_parser("new-state", help="Create an unsigned reference workspace")
    create.add_argument("--jurisdiction", choices=sorted(STATES), required=True)
    create.add_argument("--output", type=Path, required=True)
    lookup = commands.add_parser("lookup", help="Inspect a public citation in an explicitly pinned local pack")
    lookup.add_argument("--jurisdiction", choices=sorted(STATES), required=True)
    lookup.add_argument("--catalog", type=Path, required=True)
    lookup.add_argument("--pack-id", required=True)
    lookup.add_argument("--pack-version", required=True)
    lookup.add_argument("--component-manifest-hash", required=True)
    target = lookup.add_mutually_exclusive_group(required=True)
    target.add_argument("--citation")
    target.add_argument("--form")
    args = parser.parse_args()
    if args.command == "list-states":
        print(json.dumps(dict(sorted(STATES.items())), indent=2))
    elif args.command == "new-state":
        try:
            print(new_state(args.jurisdiction, args.output))
        except (PackBindingError, OSError) as exc:
            parser.exit(1, f"Could not create a fresh state workspace: {exc}\n")
    else:
        from family_law_core.source_lookup import lookup_form, lookup_sources

        selection = {
            "pack_id": args.pack_id, "version": args.pack_version, "jurisdiction": args.jurisdiction,
            "component_manifest_hash": args.component_manifest_hash, "review_required": True,
            "jurisdiction_decision_prohibited": True,
        }
        try:
            root = local_catalog_path(args.catalog)
            bound = load_selection(root, args.jurisdiction, selection)
            result = (lookup_form(bound, args.form, root) if args.form is not None
                      else lookup_sources(bound, args.citation, root))
            print(json.dumps(result, indent=2))
        except PackBindingError as exc:
            parser.exit(1, json.dumps({"status": "blocked", "reason": str(exc)}) + "\n")


if __name__ == "__main__":
    main()
