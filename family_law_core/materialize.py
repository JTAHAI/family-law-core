"""Prepare a disposable state application using pinned sources and the shared core."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import textwrap
from importlib.resources import files
from pathlib import Path, PurePosixPath, PureWindowsPath
from zipfile import ZipFile

from family_law_core import __version__
from family_law_core.products import PRODUCTS
from family_law_core.product_pack_runtime import install_pack_runtime
from family_law_core.state_packs import ADAPTERS, citation_adapter_bytes

# Guard every replacement against unreviewed changes in either donor.
SHARED_MODULES = {
    "answering/review_scope.py": "50c7837a357de91bb19531804c03f848d862b600",
    "security/authz.py": "ea306b6591d1cdd36e6762a650e70682de33a328",
    "security/tenant_isolation.py": "83044d928bb63674004a625a853ca87ce97dc454",
    "security/local_api_abuse_guard.py": "5f55912cb847ceb49cfc46ec84bab4c230520050",
    "security/audit_log.py": "29a8215b8e277788ba34a177b5935870cfc9f1b5",
    "evidence/timeline_builder.py": "1faa1e39c35193a444a925878a377cf293d5981e",
    "evidence/fact_to_evidence_mapper.py": "4eb7a11f7dbf5c475b19db6dbd6e649d02de8c8b",
    "document_intelligence/contracts.py": "d1e2c51b07565f26a8c21f3e0a8660378018c7e8",
    "document_intelligence/baseline.py": "746f49443bf9275c7c4a13dc7aab0d4f308b2fdf",
    "drafting/provenance.py": "392041f779298a645b7d103626edb3e1ace15229",
    "drafting/templates.py": "91ade6aa44b3ab6afa3b3ff7e0e98d78c6afc916",
    "runtime/crash_recovery.py": "9597cf2b30ad09564d73dd05451bbf27509ee5ab",
    "security/clipboard_controls.py": "9014daf79f40481111a2bd77228265fa36c53aa7",
    "security/local_request_firewall.py": "c22f24daae3120229cb939d2fd1fc444dbd380e9",
    "security/prompt_injection.py": "95d591fc0cba3b6985317459cbbd35ef5b6b9a00",
    "security/injection_defense.py": "fe1f18fae5270e21364fcb3dd15b4adb3ab0f58e",
    "security/protected_spans.py": "b29e7ca584f734ab493882a4c1f91165afe8f05a",
    "retrieval/authority_graph.py": "b3d45038601b8fa0bd602f2332bd0a4a2c3a7077",
}
STRICT_JSON_BLOB = "53f32736992434b7d104f8f88433fec765d771fb"
PARSER_SANDBOX_BLOB = "1547fc6869f3929ef7c86c9215908857ed92ba01"
DURABLE_IO_BLOBS = {
    "US-ME": "506a888349a3a9e4eac65472892bb206082ad4a4",
    "US-NH": "f8687afc7f4b8d57aee040c12b606d85ecdb359d",
}
RESERVE_ENV = {
    "US-ME": "MFL_MINIMUM_WRITE_RESERVE_BYTES",
    "US-NH": "NHFL_MINIMUM_WRITE_RESERVE_BYTES",
}
HEALTH_ADAPTERS = {
    "US-ME": (
        "maine_family_law_llm", "focaf_library", "bundled_focaf_assets",
        "fa6643284fccf75300b2aa7b367e382295bbb694",
    ),
    "US-NH": (
        "nh_family_law_llm", "family_toolkit", "bundled_nh_family_toolkit_assets",
        "8d1986fd2f334d25167817e715fd29b91448ddca",
    ),
}
EVAL_ROOT_BLOBS = {
    "US-ME": "9ecbcf4419c9297d80153ae04119b72e3b7db23b",
    "US-NH": "9e85eebf2057bc936c606a919584e79cd6a3c8a3",
}
MODEL_ROOT_BLOBS = {
    "US-ME": "219ce68771bec559d99a087efa23586e7a218e55",
    "US-NH": "d36b3350f2e2281ddc577b8eabfc99c71ba17137",
}
MAINE_PATCH_OUTPUTS = {
    "app/api/routes/models.py": "831e90094b23b20b3af59b51b433028846fd9b98",
    "app/store_entrypoint.py": "e20136569a3722af3eccf3d1edb3bd673a209039",
    "legal/model_orchestration/store.py": MODEL_ROOT_BLOBS["US-ME"],
    "legal/productivity/workbench.py": "132e3dc894ceda4aef1c07aee1b7ae4de54a64a8",
    "scripts/build-msix.ps1": "d63830ea2f241d37f2957bc33cbc5caa13a26f72",
    "scripts/build-store-runtime.ps1": "4bcf05c7ffdab588bb77e96537de092b329082c2",
    "scripts/store-build-workspace.ps1": "da9ba8337790a9e0b1f8e46dce340ef480aa58f4",
    "scripts/test-store-runtime.ps1": "f1e3960d7bec9dfd9ee096a6dc3cf52e77be3300",
    "store/pyinstaller/maine_family_law_llm.spec": "d1f92782206c6bf2743148a4322da7ad3dc3e374",
    "store/pyinstaller/requirements-store-build.txt": "cdbd84a90de5ee0be16290966b8d93bf39a540e1",
    "store/pyinstaller/requirements-store-essential.txt": "f7ac334281b769b8c52bdf244fd673864adc800f",
    "tests/test_pass151_incremental_encrypted_backups_acceptance.py": "31dabcfdac7916c1eb5fb64407866bb8b87581a3",
    "tests/test_production_api_gateway.py": "949c3b5f787c806c457b7f19b3ce6459fc210af9",
    "tests/test_release_unattended_build.py": "483c40f5499ccd606831b0e05869ada79f4d315f",
    "tests/test_store_packaging.py": "b01c695c5f713838b6653131652161e3eb1d9f91",
    "tests/test_v540_local_agent_api_ui.py": "f410fe07059c3435fd4a7e0c9722573b91e5fa66",
    "tests/test_v650_local_intelligence_control_center.py": "fdb0bed10a0bca65d50f016b1ab0cbd33a70e559",
}
PACK_CATALOG_BLOBS = {
    "US-ME": "4b69801a8713656bf10bb194cbd79c418bf62f1d",
    "US-NH": "e5d97f7b0b37bca5ed401c1be629af19a4a29c09",
}


def _git_blob_id(payload: bytes) -> str:
    header = f"blob {len(payload)}\0".encode("ascii")
    return hashlib.sha1(header + payload, usedforsecurity=False).hexdigest()


def _extract_source(
    archive: ZipFile, destination: Path, *, expected: dict[str, tuple[int, str]] | None = None,
) -> None:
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
        if expected is not None and item.filename not in expected:
            raise ValueError("Source archive contains a path outside the pinned Git tree")
        opened.add(key)
        target = destination.joinpath(*path.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        header = f"blob {item.file_size}\0".encode("ascii")
        blob = hashlib.sha1(header, usedforsecurity=False)
        with archive.open(item) as reader, target.open("xb") as writer:
            for chunk in iter(lambda: reader.read(1024 * 1024), b""):
                writer.write(chunk)
                blob.update(chunk)
        mode = (item.external_attr >> 16) & 0o777
        if expected is not None:
            mode, git_hash = expected[item.filename]
            if blob.hexdigest() != git_hash:
                raise ValueError(f"Materialized source differs from its Git blob: {item.filename}")
        if mode:
            target.chmod(mode)
    if expected is not None and len(opened) != len(expected):
        raise ValueError("Source archive omitted files from the pinned Git tree")


def _pinned_files(git: list[str], commit: str) -> dict[str, tuple[int, str]]:
    raw = subprocess.check_output([*git, "ls-tree", "-rz", commit], timeout=30)
    expected = {}
    for entry in filter(None, raw.split(b"\0")):
        info, path = entry.split(b"\t", 1)
        mode, kind, digest = info.split()
        if kind != b"blob" or mode not in {b"100644", b"100755"}:
            raise ValueError("Materialization expects a Git tree of regular files")
        expected[path.decode("utf-8")] = (int(mode, 8) & 0o777, digest.decode("ascii"))
    return expected


def _materialize_health(app: Path, jurisdiction: str) -> dict[str, str]:
    package, toolkit_module, component, upstream_blob = HEALTH_ADAPTERS[jurisdiction]
    relative = Path("src") / package
    adapter = app / relative / "runtime_resilience.py"
    if _git_blob_id(adapter.read_bytes()) != upstream_blob:
        raise ValueError("Unapproved donor change in runtime health implementation")
    entrypoint = textwrap.dedent(f'''\
        """Product adapter for the shared runtime health checks."""

        import sys
        from functools import lru_cache
        from pathlib import Path

        from ._core_runtime_health import runtime_health
        from .{toolkit_module} import audit_packaged_printables
        from .local_workbench_ui import ui_asset_root
        from .sources import load_seed_manifest
        from .version import PACKAGE_VERSION, VERSION


        @lru_cache(maxsize=1)
        def runtime_health_snapshot() -> dict:
            frozen = bool(getattr(sys, "frozen", False))
            if frozen:
                bundle = getattr(sys, "_MEIPASS", Path(sys.executable).parent / "_internal")
                root = Path(bundle).resolve()
            else:
                root = Path(__file__).resolve().parents[2]
            return runtime_health(
                root=root,
                frozen=frozen,
                version=VERSION,
                package_version=PACKAGE_VERSION,
                ui_asset_root=ui_asset_root,
                load_seed_manifest=load_seed_manifest,
                audit_printables=lambda: audit_packaged_printables(verify_hashes=True),
                toolkit_component={component!r},
            )


        def clear_runtime_health_cache() -> None:
            runtime_health_snapshot.cache_clear()
        ''').encode("utf-8")
    shared = files("family_law_core").joinpath("runtime_health.py").read_bytes()
    (app / relative / "_core_runtime_health.py").write_bytes(shared)
    adapter.write_bytes(entrypoint)
    return {
        (relative / file).as_posix(): hashlib.sha256(content).hexdigest()
        for file, content in (
            ("_core_runtime_health.py", shared), ("runtime_resilience.py", entrypoint),
        )
    }


def _materialize_external_root_checks(app: Path, jurisdiction: str) -> dict[str, str]:
    shared_path = "legal/evals/_core_paths.py"
    shared = files("family_law_core").joinpath("managed_paths.py").read_bytes()
    (app / shared_path).write_bytes(shared)
    digests = {shared_path: hashlib.sha256(shared).hexdigest()}
    for relative, upstream_blobs in (
        ("legal/evals/external_eval_root.py", EVAL_ROOT_BLOBS),
        ("legal/model_orchestration/store.py", MODEL_ROOT_BLOBS),
    ):
        entrypoint = app / relative
        original = entrypoint.read_bytes()
        if _git_blob_id(original) != upstream_blobs[jurisdiction]:
            raise ValueError(f"Unapproved donor change in external root checks: {relative}")
        source = original.decode("utf-8")
        start = source.index("def _casefold_parts(")
        end = source.index("def _looks_like_traversal", start)
        source = (source[:start] + source[end:]).replace(
            "from typing import Iterable",
            "from legal.evals._core_paths import protected_directory_segment as _contains_forbidden_segment",
        )
        rendered = source.encode("utf-8")
        entrypoint.write_bytes(rendered)
        digests[relative] = hashlib.sha256(rendered).hexdigest()
    return digests


def _apply_maine_release_patch(app: Path) -> dict[str, str]:
    # The source tree has already been checked byte-for-byte against its pin.
    # Stop Git discovery at the generated directory to keep the patch out of
    # any containing checkout.
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env["GIT_CEILING_DIRECTORIES"] = str(app.parent)
    patch = files("family_law_core").joinpath("maine-release-hardening.patch").read_bytes()
    subprocess.run(
        ["git", "-c", "core.autocrlf=false", "apply", "--whitespace=error", "-"],
        input=patch, cwd=app, env=env, check=True, timeout=30,
    )
    digests = {}
    for relative, expected in MAINE_PATCH_OUTPUTS.items():
        content = (app / relative).read_bytes()
        if _git_blob_id(content) != expected:
            raise ValueError(f"Maine release hardening patch differs at {relative}")
        digests[relative] = hashlib.sha256(content).hexdigest()
    return digests


def _materialize_pack_signatures(app: Path, jurisdiction: str) -> dict[str, str]:
    relative = Path("legal/jurisdiction")
    catalog = app / relative / "packs.py"
    original = catalog.read_bytes()
    if _git_blob_id(original) != PACK_CATALOG_BLOBS[jurisdiction]:
        raise ValueError("Unapproved donor change in jurisdiction pack catalog")
    source = original.decode("utf-8")
    for old in (
        "import json\n",
        "from cryptography.exceptions import InvalidSignature\n",
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey\n",
    ):
        source = source.replace(old, "")
    source = source.replace(
        "from legal.security.strict_json import strict_json_load_path\n",
        "from legal.security.strict_json import strict_json_load_path\n"
        "\nfrom ._core_pack_signatures import PackSignatureError, signable_payload, verify_pack_signature\n"
        "from ._core_pack_signatures import canonical_json as _canonical\n",
    )
    source = source.replace(
        "_MAX_PACKS = 100\n",
        f"_MAX_PACKS = 100\n_PRODUCT_JURISDICTION = {jurisdiction!r}\n",
    )
    for start_marker, end_marker in (
        ("def _canonical(", "def _digest("),
        ("def signable_payload(", "class JurisdictionPackError("),
    ):
        start = source.index(start_marker)
        end = source.index(end_marker, start)
        source = source[:start] + source[end:]
    start = source.index('        signature = pack.get("signature")')
    end = source.index("        return not blockers, blockers", start)
    source = source[:start] + (
        "        try:\n"
        "            verify_pack_signature(pack, keys)\n"
        "        except PackSignatureError as exc:\n"
        '            blockers.append(f"jurisdiction_pack_{exc}")\n'
    ) + source[end:]
    source = source.replace(
        '        if payload is None:\n            raise JurisdictionPackError("jurisdiction_pack_not_found")\n',
        '        if payload is None:\n            raise JurisdictionPackError("jurisdiction_pack_not_found")\n'
        '        if payload.get("pack_id") != safe_id:\n'
        '            raise JurisdictionPackError("jurisdiction_pack_id_mismatch")\n',
    )
    source = source.replace(
        '        state = self._load(tenant, matter)\n        receipt = {',
        '        if pack.jurisdiction != _PRODUCT_JURISDICTION:\n'
        '            raise JurisdictionPackError("jurisdiction_pack_product_mismatch")\n'
        '        state = self._load(tenant, matter)\n        receipt = {',
    )
    rendered = source.encode("utf-8")
    shared = files("family_law_core").joinpath("pack_signatures.py").read_bytes()
    catalog.write_bytes(rendered)
    (app / relative / "_core_pack_signatures.py").write_bytes(shared)
    return {
        (relative / "packs.py").as_posix(): hashlib.sha256(rendered).hexdigest(),
        (relative / "_core_pack_signatures.py").as_posix(): hashlib.sha256(shared).hexdigest(),
    }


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
    git = [
        "git", "--no-replace-objects", "-C", str(source_repo),
        "-c", "core.autocrlf=false", "-c", "core.eol=lf",
    ]
    tree = subprocess.check_output(
        [*git, "rev-parse", f"{product.commit}^{{tree}}"], text=True, timeout=20,
    ).strip()
    if tree != product.tree:
        raise ValueError("Pinned source tree mismatch")
    expected_files = _pinned_files(git, product.commit)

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
            _extract_source(archive, app, expected=expected_files)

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
        "security/parser_sandbox.py": PARSER_SANDBOX_BLOB,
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
    modules.update(_materialize_health(app, jurisdiction))
    if jurisdiction == "US-ME":
        modules.update(_apply_maine_release_patch(app))
    modules.update(_materialize_external_root_checks(app, jurisdiction))
    modules.update(_materialize_pack_signatures(app, jurisdiction))
    # This smoke checks worker dispatch and refusal. Host startup time is
    # independent of the production parser resource limit.
    relative = "tests/test_pass135_parser_sandbox_acceptance.py"
    worker_fixture = app / relative
    original = worker_fixture.read_bytes()
    if _git_blob_id(original) != "150981bd5a1c6ff5d91111142c61862bd9d9888d":
        raise ValueError("Parser sandbox acceptance fixture changed")
    fixture = original.replace(b"import sys\n", b"import json\nimport sys\n")
    fixture = fixture.replace(b"ParserSandbox(5)", b"ParserSandbox(20)")
    fixture = fixture.replace(
        b"    assert result.returncode in {0, 1, 2}\n",
        b'    assert result.returncode == 2\n'
        b'    assert json.loads(result.stdout) == {"status": "blocked", "error": "input_not_regular_file"}\n',
    )
    worker_fixture.write_bytes(fixture)
    modules[relative] = hashlib.sha256(fixture).hexdigest()
    native_parser = files("family_law_core").joinpath("native_wack.py").read_bytes()
    native_path = "scripts/verify-native-wack.py"
    (app / native_path).write_bytes(native_parser)
    modules[native_path] = hashlib.sha256(native_parser).hexdigest()
    if jurisdiction == "US-NH":
        harness_path = "scripts/test-store-qa-wack.ps1"
        harness = (app / harness_path).read_bytes()
        if harness.count(b"'parse-wack-report.py'") != 1:
            raise ValueError("Native WACK tool integration point changed")
        harness = harness.replace(b"'parse-wack-report.py'", b"'verify-native-wack.py'")
        (app / harness_path).write_bytes(harness)
        modules[harness_path] = hashlib.sha256(harness).hexdigest()
    modules.update(install_pack_runtime(app, HEALTH_ADAPTERS[jurisdiction][0], jurisdiction, ADAPTERS[jurisdiction][0]))
    if jurisdiction == "US-ME":
        metadata = app / "pyproject.toml"
        original = metadata.read_bytes()
        if _git_blob_id(original) != "76d9ee94dd72c2b27daa4691abbc45f0b37f9417":
            raise ValueError("Maine dependency metadata changed")
        # FastAPI validates file upload routes when importing the gateway.
        api = b"\napi = [\n"
        content = original.replace(api, api + b'  "python-multipart>=0.0.20,<1",\n')
        metadata.write_bytes(content)
        modules["pyproject.toml"] = hashlib.sha256(content).hexdigest()
        # Two filing-positive controls share this synthetic payload. The gate
        # requires a completed privacy report in addition to the boolean.
        relative = "tests/test_pass37_pass38_drafting_filing_gate.py"
        fixture = app / relative
        content = fixture.read_bytes()
        anchor = b'        "privacy_review_complete": True,\n        "authority_matrix":'
        if content.count(anchor) != 1:
            raise ValueError("Maine filing fixture changed")
        content = content.replace(anchor, b'        "privacy_report": {"status": "checked", "blockers": []},\n' + anchor)
        fixture.write_bytes(content)
        modules[relative] = hashlib.sha256(content).hexdigest()
    receipt = {
        "schema_version": "family-law-core.materialization.v1",
        "jurisdiction": jurisdiction,
        "upstream_commit": product.commit,
        "upstream_tree": product.tree,
        "upstream_verified_file_count": len(expected_files),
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
