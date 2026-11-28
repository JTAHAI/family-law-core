"""Exercise the state applications using the files recorded at materialization."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMON_TESTS = [
    "test_matter_ingestion_pass9.py",
    "test_v510_dependency_security.py",
    "test_public_supply_chain_hardening.py",
    "test_pass138_local_api_abuse_resistance_acceptance.py",
    "test_pass191_jurisdiction_pack_interface_acceptance.py",
    "test_pass192_fictional_second_state_reference_acceptance.py",
    "test_security_privacy_fortress.py",
    "test_security_governance_pass12.py",
    "test_pdf_raster_preview.py",
    "test_v520_local_request_hardening.py",
    "test_specialist_protected_spans.py",
    "test_chunking_citations_v1.py",
    "test_v590_document_intelligence.py",
    "test_pass110_crash_recovery_acceptance.py",
    "test_v540_draft_provenance.py",
    "test_pass133_sensitive_clipboard_controls_acceptance.py",
    "test_pass135_parser_sandbox_acceptance.py",
    "test_draft_blockers.py",
    "test_governance_policy_center.py",
    "test_production_api_gateway.py",
    "test_pass151_incremental_encrypted_backups_acceptance.py",
]


def run(generated: Path, *, full: bool) -> int:
    generated = generated.resolve(strict=True)
    if not generated.is_relative_to(ROOT / "dist"):
        raise ValueError("Compatibility input must be under this checkout's dist")
    app = (generated / "app").resolve(strict=True)
    if app.parent != generated:
        raise ValueError("Materialized application must be a direct child")
    raw = (generated / "materialization.json").read_bytes()
    receipt = json.loads(raw)
    if receipt.get("schema_version") != "family-law-core.materialization.v1":
        raise ValueError("Unrecognized materialization receipt")
    modules = receipt["module_sha256"]
    if not modules:
        raise ValueError("Materialization receipt contains no module hashes")
    for relative, digest in modules.items():
        path = (app / relative).resolve(strict=True)
        if not path.is_relative_to(app) or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"Materialized module digest mismatch: {relative}")

    work = generated / ("qualification-full" if full else "qualification-focused")
    work.mkdir()
    temp = work / "temp"
    temp.mkdir()
    profile = work / "profile"
    profile.mkdir()
    # Pin the test environment so neither app discovers a real profile, key,
    # provider credential, selected matter, or authority store.
    allowed_env = {
        "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "SYSTEMDRIVE",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "DISPLAY", "XAUTHORITY",
        "LANG", "LC_ALL",
    }
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed_env}
    env.update({
        "PYTHONPATH": str(app),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PIP_CACHE_DIR": str(work / "pip-cache"),
        "PIP_DISABLE_PIP_VERSION_CHECK": "1",
        "PIP_NO_INDEX": "1",
        "HOME": str(profile),
        "USERPROFILE": str(profile),
        "APPDATA": str(profile),
        "LOCALAPPDATA": str(profile),
        "XDG_STATE_HOME": str(profile),
        "TEMP": str(temp),
        "TMP": str(temp),
        "TMPDIR": str(temp),
        "MFL_VAULT_KEY_ROOT": str(profile / "mfl-vault"),
        "NHFL_VAULT_KEY_ROOT": str(profile / "nhfl-vault"),
        "HF_HUB_OFFLINE": "1",
        "TRANSFORMERS_OFFLINE": "1",
        "FAMILY_LAW_CORE_TEST_JURISDICTION": receipt["jurisdiction"],
    })
    targets = ["tests"] if full else [f"tests/{name}" for name in COMMON_TESTS]
    if not full:
        if receipt["jurisdiction"] == "US-NH":
            targets.extend(["tests/test_pass02_nh_authority_elimination.py",
                            "tests/test_official_ingest_pipeline.py"])
        else:
            targets.extend(["tests/test_compound_claim_filing_boundary.py",
                            "tests/test_local_operator_scripts.py",
                            "tests/test_public_source_pre_push_gate_v191.py",
                            "tests/test_pass37_pass38_drafting_filing_gate.py",
                            "tests/test_filing_ready_gate.py",
                            "tests/test_release_unattended_build.py",
                            "tests/test_store_packaging.py",
                            "tests/test_v540_local_agent_api_ui.py",
                            "tests/test_v650_local_intelligence_control_center.py"])
    targets.append(str(ROOT / "scripts/checks/test_pack_activation.py"))
    targets.append(str(ROOT / "scripts/checks/test_selected_pack_chat.py"))
    pytest = [sys.executable, "-B", "-m", "pytest", "-ra", "--tb=short", "-c", str(app / "pyproject.toml")]
    primary = [*pytest, *targets, f"--basetemp={work / 'fixtures'}", f"--junitxml={work / 'results.xml'}"]
    commands = [primary]
    if full and receipt["jurisdiction"] == "US-ME":
        # This suite requires in-repository fixtures. The main suite also
        # exercises external-root requirements, so run both partitions.
        sandbox = app / "dist" / "core-qualification"
        if sandbox.resolve() != sandbox:
            raise ValueError("Repository-dist test fixtures must use a direct directory")
        sandbox.mkdir(parents=True)
        compact = [
            "tests/test_compact_bert_overlay.py",
            "tests/test_compact_startup_diagnostic.py",
            "tests/test_compact_tokenizers_notice.py",
            "tests/test_ranker_abstention_experiment.py",
        ]
        primary.extend(f"--ignore={target}" for target in compact)
        commands.insert(0, [
            *pytest, *compact, f"--basetemp={sandbox / 'fixtures'}",
            f"--junitxml={work / 'results-compact-overlay.xml'}",
        ])
    if os.name == "nt":
        # Give the native PowerShell workspace and identity tests a fresh
        # process before the full app suite exercises model and UI workers.
        windows_boundaries = [
            "tests/test_store_build_workspace.py",
            "tests/test_ga_release_pipeline_safety.py",
            "tests/test_installed_offline_qualification_slice.py",
        ]
        if full:
            primary.extend(f"--ignore={target}" for target in windows_boundaries)
        commands.insert(0, [
            *pytest, *windows_boundaries, f"--basetemp={work / 'windows-boundaries-fixtures'}",
            f"--junitxml={work / 'results-windows-boundaries.xml'}",
        ])
    with (work / "dependencies.json").open("wb") as stream:
        subprocess.run(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            check=True, stdout=stream, cwd=app, env=env,
        )
    exit_codes = [subprocess.run(command, cwd=app, env=env, check=False).returncode for command in commands]
    exit_code = next((code for code in exit_codes if code), 0)
    summary = {
        "scope": "full-regression" if full else "focused-compatibility",
        "materialization_sha256": hashlib.sha256(raw).hexdigest(),
        "jurisdiction": receipt["jurisdiction"],
        "upstream_commit": receipt["upstream_commit"],
        "system": platform.platform(),
        "python": platform.python_version(),
        "commands": commands,
        "partition_exit_codes": exit_codes,
        "exit_code": exit_code,
        "product_store_ga_ready": False,
    }
    with (work / "summary.json").open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return exit_code


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generated", type=Path)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    return run(args.generated, full=args.full)


if __name__ == "__main__":
    raise SystemExit(main())
