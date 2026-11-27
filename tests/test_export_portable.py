import importlib.util
import json
from pathlib import Path
from xml.etree import ElementTree
from zipfile import ZipFile

import pytest

SPEC = importlib.util.spec_from_file_location(
    "export_portable", Path(__file__).resolve().parents[1] / "scripts/export-portable.py"
)
assert SPEC and SPEC.loader
exporter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(exporter)


def synthetic_candidate(tmp_path, monkeypatch, *, evidence_matches=True, extra=()):
    monkeypatch.setattr(exporter, "ROOT", tmp_path)
    generated = tmp_path / "dist/state"
    build = generated / "app/dist/build"
    (build / "msix").mkdir(parents=True)
    (build / "evidence").mkdir()
    receipt = generated / "materialization.json"
    receipt.write_text(json.dumps({
        "schema_version": "family-law-core.materialization.v1",
        "jurisdiction": "XX-FICTIONAL",
        "package_identity": "Fictional.App",
        "package_version": "1.2.3.0",
    }), encoding="utf-8")
    package = build / "msix/synthetic.msix"
    with ZipFile(package, "w") as archive:
        archive.writestr("AppxManifest.xml", (
            '<Package xmlns="urn:synthetic">'
            '<Identity Name="Fictional.App" Version="1.2.3.0" ProcessorArchitecture="x64"/>'
            '<Applications><Application Executable="Example.exe"/></Applications>'
            '</Package>'
        ))
        block_map = ElementTree.Element("BlockMap", xmlns="http://schemas.microsoft.com/appx/2010/blockmap")
        for zip_name, installed_name, data in (
            ("Example.exe", "Example.exe", b"fictional launcher"),
            ("_internal/runtime.bin", "_internal/runtime.bin", b"fictional companion"),
            *extra,
        ):
            archive.writestr(zip_name, data)
            ElementTree.SubElement(
                block_map, "File", Name=installed_name.replace("/", "\\"), Size=str(len(data)),
            )
        archive.writestr("AppxBlockMap.xml", ElementTree.tostring(block_map))
    digest = exporter._digest(package) if evidence_matches else "a" * 64
    (build / "evidence/test-summary.txt").write_text(
        f"MSIX build: PASS\nPackage SHA-256: {digest}\n"
        "Private-data audit: pass\nSealed payload audit: pass\n",
        encoding="utf-8",
    )
    return package, receipt, generated / "portable.zip"


def test_export_binds_the_same_payload_and_preserves_an_existing_archive(tmp_path, monkeypatch):
    package, receipt, output = synthetic_candidate(tmp_path, monkeypatch)
    inventory = exporter.export(package, receipt, output)
    with ZipFile(output) as archive:
        assert archive.namelist() == ["Example.exe", "_internal/runtime.bin"]
        assert archive.read("Example.exe") == b"fictional launcher"
    assert inventory["portable_sha256"] == exporter._digest(output)
    assert inventory["msix_sha256"] == exporter._digest(package)
    with pytest.raises(ValueError, match="new files"):
        exporter.export(package, receipt, output)
    assert inventory["portable_sha256"] == exporter._digest(output)


def test_export_refuses_a_build_receipt_for_different_package(tmp_path, monkeypatch):
    args = synthetic_candidate(tmp_path, monkeypatch, evidence_matches=False)
    with pytest.raises(ValueError, match="exact MSIX"):
        exporter.export(*args)
    assert not args[-1].exists()


def test_export_uses_windows_block_map_names(tmp_path, monkeypatch):
    runtime = ("store/ocr/libstdc%2B%2B-6.dll", "store/ocr/libstdc++-6.dll", b"fictional engine library")
    package, receipt, output = synthetic_candidate(tmp_path, monkeypatch, extra=(runtime,))
    inventory = exporter.export(package, receipt, output)
    with ZipFile(output) as archive:
        assert archive.read(runtime[1]) == runtime[2]
        assert runtime[0] not in archive.namelist()
    assert runtime[1] in inventory["files"]


@pytest.mark.parametrize(
    "extra, error",
    [
        ((("store/%2e%2e/unexpected.bin", "unexpected.bin", b"fixture"),), "unsafe"),
        ((("store%2funexpected.bin", "store/unexpected.bin", b"fixture"),), "unsafe"),
        ((("%65xample.exe", "example.exe", b"fixture"),), "unsafe"),
        ((("engine%2B.dll", "other.dll", b"fixture"),), "differs"),
    ],
)
def test_export_refuses_ambiguous_or_unmapped_decoded_paths(tmp_path, monkeypatch, extra, error):
    args = synthetic_candidate(tmp_path, monkeypatch, extra=extra)
    with pytest.raises(ValueError, match=error):
        exporter.export(*args)
    assert not args[-1].exists()
