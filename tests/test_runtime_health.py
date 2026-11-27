from types import SimpleNamespace

from family_law_core.runtime_health import runtime_health


def test_bundled_health_uses_shipped_resources_and_never_certifies_authority(tmp_path):
    bundle = tmp_path / "frozen/_internal"
    ui = bundle / "product/ui"
    ui.mkdir(parents=True)
    for name in ("workbench.html", "workbench_components.js", "workbench.js", "workbench.css"):
        (ui / name).write_text("synthetic", encoding="utf-8")
    manifest = bundle / "data/sources/manifest.seed.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text("fictional source", encoding="utf-8")

    def load_seed(path):
        assert path == manifest
        assert path.read_text(encoding="utf-8") == "fictional source"
        return [SimpleNamespace(id="source-1")]

    options = {
        "root": bundle,
        "frozen": True,
        "version": "1.0.0",
        "package_version": "1.0.0.0",
        "ui_asset_root": lambda: ui,
        "load_seed_manifest": load_seed,
        "audit_printables": lambda: {"status": "pass", "expected": 1, "resolved": 1},
        "toolkit_component": "bundled_printables",
    }
    report = runtime_health(**options)
    assert report["status"] == "ok"
    assert report["legal_currentness_certified"] is False
    assert report["review_required"] is True

    (ui / "workbench.js").unlink()
    report = runtime_health(**options)
    assert report["status"] == "degraded"
    assert report["blockers"] == ["local_ui_assets"]


def test_source_health_requires_local_metadata_versions(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nversion = "0.9.0"\n', encoding="utf-8",
    )
    (tmp_path / "store/msix").mkdir(parents=True)
    (tmp_path / "store/msix/identity.example.json").write_text(
        '{"package_version":"1.0.0.0"}', encoding="utf-8",
    )
    report = runtime_health(
        root=tmp_path, frozen=False, version="1.0.0", package_version="1.0.0.0",
        ui_asset_root=lambda: tmp_path / "missing",
        load_seed_manifest=lambda _: [], audit_printables=lambda: {"status": "fail"},
        toolkit_component="bundled_printables",
    )
    assert report["status"] == "degraded"
    assert "version_alignment" in report["blockers"]
