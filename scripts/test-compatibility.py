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
    "test_pass138_local_api_abuse_resistance_acceptance.py",
    "test_pass191_jurisdiction_pack_interface_acceptance.py",
    "test_pass192_fictional_second_state_reference_acceptance.py",
    "test_security_privacy_fortress.py",
    "test_security_governance_pass12.py",
    "test_pdf_raster_preview.py",
    "test_v520_local_request_hardening.py",
    "test_specialist_protected_spans.py",
    "test_chunking_citations_v1.py",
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
    fixtures = work / "fixtures"
    if full and receipt["jurisdiction"] == "US-ME":
        # The compact-model tests exercise the real repository-dist boundary.
        sandbox = app / "dist" / "core-qualification"
        if sandbox.resolve() != sandbox:
            raise ValueError("Repository-dist test fixtures must use a direct directory")
        sandbox.mkdir(parents=True)
        fixtures = sandbox / "fixtures"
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
    })
    targets = ["tests"] if full else [f"tests/{name}" for name in COMMON_TESTS]
    command = [
        sys.executable, "-B", "-m", "pytest", *targets,
        f"--basetemp={fixtures}",
        f"--junitxml={work / 'results.xml'}", "-ra", "--tb=short",
    ]
    with (work / "dependencies.json").open("wb") as stream:
        subprocess.run(
            [sys.executable, "-m", "pip", "list", "--format=json"],
            check=True, stdout=stream, cwd=app, env=env,
        )
    result = subprocess.run(command, cwd=app, env=env, check=False)
    summary = {
        "scope": "full-regression" if full else "focused-compatibility",
        "materialization_sha256": hashlib.sha256(raw).hexdigest(),
        "jurisdiction": receipt["jurisdiction"],
        "upstream_commit": receipt["upstream_commit"],
        "system": platform.platform(),
        "python": platform.python_version(),
        "command": command,
        "exit_code": result.returncode,
        "product_store_ga_ready": False,
    }
    with (work / "summary.json").open("x", encoding="utf-8") as stream:
        json.dump(summary, stream, indent=2, sort_keys=True)
        stream.write("\n")
    return result.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("generated", type=Path)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    return run(args.generated, full=args.full)


if __name__ == "__main__":
    raise SystemExit(main())
