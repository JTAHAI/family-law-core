"""Shared privacy-safe health checks for source and bundled desktop apps."""

from __future__ import annotations

import json
import tomllib
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Protocol

_UI_FILES = ("workbench.html", "workbench_components.js", "workbench.js", "workbench.css")


class Source(Protocol):
    @property
    def id(self) -> str: ...


def runtime_health(
    *,
    root: Path,
    frozen: bool,
    version: str,
    package_version: str,
    ui_asset_root: Callable[[], Path],
    load_seed_manifest: Callable[[Path], Iterable[Source]],
    audit_printables: Callable[[], Mapping],
    toolkit_component: str,
) -> dict:
    checks = []
    version_values = [package_version]
    if not frozen:
        try:
            pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
            version_values.append(f"{pyproject['project']['version']}.0")
        except (OSError, ValueError, KeyError, TypeError):
            version_values.append("unreadable")
        identity_root = root / "store/msix"
        for name in ("identity.example.json", "identity.local.json"):
            path = identity_root / name
            if name == "identity.local.json" and not path.is_file():
                continue
            try:
                version_values.append(json.loads(path.read_bytes())["package_version"])
            except (OSError, ValueError, KeyError, TypeError):
                version_values.append("unreadable")
    version_ok = all(value == package_version for value in version_values)
    checks.append({
        "component": "version_alignment",
        "status": "pass" if version_ok else "fail",
        "details": {
            "product_version": version,
            "package_version": package_version,
            "all_package_versions_match": version_ok,
            "validation_scope": "embedded_runtime" if frozen else "source_release_metadata",
        },
    })

    available = 0
    try:
        ui = ui_asset_root().resolve()
        if ui.is_relative_to(root.resolve()):
            for name in _UI_FILES:
                path = (ui / name).resolve()
                if path.is_relative_to(ui) and path.is_file() and path.stat().st_size > 0:
                    available += 1
    except (OSError, RuntimeError):
        pass
    checks.append({
        "component": "local_ui_assets",
        "status": "pass" if available == len(_UI_FILES) else "fail",
        "details": {"required_asset_count": len(_UI_FILES), "available_asset_count": available},
    })

    ids = []
    try:
        manifest = (root / "data/sources/manifest.seed.json").resolve()
        if manifest.is_relative_to(root.resolve()):
            ids = [str(entry.id) for entry in load_seed_manifest(manifest)]
    except (OSError, RuntimeError, ValueError, TypeError, AttributeError):
        # Bundled source validation reports a content-free status to the UI.
        ids = []
    unique = len(set(ids))
    checks.append({
        "component": "bundled_source_registry",
        "status": "pass" if ids and len(ids) == unique else "fail",
        "details": {
            "source_count": len(ids), "unique_source_ids": unique,
            "live_currentness_certified": False,
        },
    })

    toolkit_ok = False
    details = dict.fromkeys(("expected", "resolved", "missing_count", "hash_mismatch_count"), 0)
    try:
        toolkit = audit_printables()
        details = {
            "expected": int(toolkit.get("expected") or 0),
            "resolved": int(toolkit.get("resolved") or 0),
            "missing_count": len(toolkit.get("missing") or []),
            "hash_mismatch_count": len(toolkit.get("hash_mismatches") or []),
        }
        toolkit_ok = toolkit.get("status") == "pass"
    except (OSError, RuntimeError, ValueError, TypeError, AttributeError):
        toolkit_ok = False
    checks.append({
        "component": toolkit_component,
        "status": "pass" if toolkit_ok else "fail",
        "details": details,
    })
    blockers = [check["component"] for check in checks if check["status"] != "pass"]
    return {
        "schema_version": "runtime_health_v2",
        "status": "degraded" if blockers else "ok",
        "mode": "local-workbench",
        "version": version,
        "package_version": package_version,
        "checks": checks,
        "blockers": blockers,
        "private_paths_included": False,
        "private_matter_state_included": False,
        "network_used": False,
        "legal_currentness_certified": False,
        "review_required": True,
    }
