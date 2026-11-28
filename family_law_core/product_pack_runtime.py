"""Generate the selected-pack entry point in the two pinned desktop products."""

import hashlib
from importlib.resources import files
from pathlib import Path

from family_law_core.state_packs import ADAPTERS
from family_law_core.states import STATES


def _replace(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise ValueError(f"Selected-pack integration point changed: {old[:64]}")
    return source.replace(old, new)


def install_pack_runtime(app: Path, product: str, jurisdiction: str, adapter: str) -> dict[str, str]:
    """Install a minimal, wheel-independent runtime into the generated application."""
    installed = {}

    def write(path: Path, data: bytes):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        installed[path.relative_to(app).as_posix()] = hashlib.sha256(data).hexdigest()

    package = files("family_law_core")
    for relative in (
        "__init__.py", "jurisdiction.py", "pack_workspace.py", "pack_signatures.py",
        "source_lookup.py", "pack_scope.py", "state_packs/__init__.py", f"state_packs/{adapter}/citation_parser.py",
        "security/strict_json.py", "security/durable_io.py",
    ):
        write(app / "family_law_core" / relative, package.joinpath(*relative.split("/")).read_bytes())
    # Desktop editions can only activate their own jurisdiction. Include just
    # that product's state name and native adapter in its packaged registry.
    local_states = {jurisdiction: STATES[jurisdiction]}
    local_adapters = {jurisdiction: ADAPTERS[jurisdiction]}
    write(app / "family_law_core/states.py",
          f"from types import MappingProxyType\n\nSTATES = MappingProxyType({local_states!r})\n".encode())
    write(app / "family_law_core/state_packs/builtin_adapters.py",
          f"ADAPTERS = {local_adapters!r}\n".encode())

    for root in (app / "src" / product, app / product):
        api = root / "api.py"
        source = api.read_text(encoding="utf-8")
        anchor = "            request._body = body"
        source = _replace(source, anchor, '''            if not request.scope.get("state", {}).get("pack_scope_checked"):
                from family_law_core.pack_scope import scope_error
                reason = scope_error(request.url.path, body)
                if reason:
                    return JSONResponse(status_code=409, content={"detail": reason})
''' + anchor)
        source = _replace(source, "class AskRequest(BaseModel):",
                          "class AskRequest(BaseModel):\n    pack_matter_id: str | None = Field(default=None, min_length=3, max_length=80)")
        for name in ("ask", "ask_stream", "api_ask", "api_chat"):
            source = _replace(source, f"def {name}(payload: AskRequest)",
                              f"def {name}(payload: AskRequest, request: Request = None)")
        for name in ("api_ask", "api_chat"):
            anchor = f"def {name}(payload: AskRequest, request: Request = None) -> dict[str, Any]:\n        return ask(payload)"
            source = _replace(source, anchor, anchor.replace("return ask(payload)", "return ask(payload, request)"))
        anchor = "        question_result = harden_text_input(payload.question, max_length=MAX_INTAKE_CHARS)"
        start = source.index("    def ask(payload: AskRequest,")
        before, after = source[:start], source[start:]
        helper = """        if payload.pack_matter_id is not None:
            from ._selected_pack import selected_pack_answer
            if request is None:
                raise HTTPException(status_code=403, detail="pack_request_identity_required")
            identity = _require_local_dashboard_identity(request)
            if identity["role"] not in {"admin", "attorney", "reviewer"}:
                raise HTTPException(status_code=403, detail="reviewer_role_required")
            return selected_pack_answer(identity["tenant_id"], payload.pack_matter_id, payload.question)
"""
        source = before + _replace(after, anchor, helper + anchor)
        # Surface binding failures before committing HTTP 200 to a streaming response.
        anchor = "return StreamingResponse(\n            iter_stream_answer_events(payload, ask),"
        source = _replace(source, anchor, """runner = ask
        if payload.pack_matter_id is not None:
            bound_response = ask(payload, request)
            runner = lambda _: bound_response
        return StreamingResponse(
            iter_stream_answer_events(payload, runner),""")
        write(api, source.encode())

        prefix = "NHFL" if jurisdiction == "US-NH" else "MFL"
        bridge = f'''"""Connect desktop identity and encrypted selection to core source lookup."""

import os
from pathlib import Path

from fastapi import HTTPException
from family_law_core.jurisdiction import PackBindingError
from family_law_core.pack_workspace import load_selection, local_catalog_path
from family_law_core.source_lookup import lookup_sources
from legal.jurisdiction.packs import (
    JurisdictionPackCatalog, JurisdictionPackError, JurisdictionPackSelectionStore,
)


def selected_pack_answer(tenant: str, matter: str, question: str) -> dict:
    configured = os.environ.get("{prefix}_JURISDICTION_PACK_ROOT", "").strip()
    if not configured:
        raise HTTPException(status_code=409, detail="jurisdiction_pack_root_required")
    try:
        store = JurisdictionPackSelectionStore()
        selection = store.status(tenant_id=tenant, matter_id=matter)["selection"]
        project = os.environ.get("{prefix}_PROJECT_ROOT") or Path(__file__).resolve().parents[2]
        catalog = JurisdictionPackCatalog(local_catalog_path(Path(configured)), project_root=project)
        bound = load_selection(catalog.root, "{jurisdiction}", selection)
        return lookup_sources(bound, question, catalog.root)
    except (PackBindingError, JurisdictionPackError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
'''
        write(root / "_selected_pack.py", bridge.encode())
        js = root / "ui" / "workbench.js"
        source = js.read_text(encoding="utf-8")
        start = source.index("(function installJurisdictionPackControl()")
        end = source.index("}());", start)
        control = _replace(source[start:end], "'X-Tenant-Id':'local_release_evaluation'}",
                           "'X-Tenant-Id':'local_release_evaluation','Content-Type':'application/json'}")
        source = source[:start] + control + source[end:]
        anchor = '<button class="secondary" id="jurisdiction-pack-list"'
        source = _replace(source, anchor, '<label><input type="checkbox" id="pack-chat-lookup" /> '
                          'Use this matter’s selected pack for citation lookup in chat</label>' + anchor)
        anchor = "const matterId = section.querySelector('#jurisdiction-pack-matter-id');"
        source = _replace(source, anchor, anchor + """
      const lookup = section.querySelector('#pack-chat-lookup');
      const launcher = document.createElement('button');
      launcher.type = 'button';
      launcher.id = 'chat-state-pack';
      launcher.className = 'secondary compact-action';
      launcher.textContent = 'State pack';
      launcher.setAttribute('aria-haspopup', 'dialog');
      const dialog = document.createElement('dialog');
      dialog.id = 'chat-state-pack-dialog';
      launcher.setAttribute('aria-controls', dialog.id);
      dialog.setAttribute('aria-labelledby', 'chat-state-pack-title');
      section.querySelector('strong').id = 'chat-state-pack-title';
      const done = document.createElement('button');
      done.type = 'button';
      done.className = 'secondary';
      done.textContent = 'Return to chat';
      dialog.append(done);
      document.body.append(dialog);
      askButton.before(launcher);
      const originalPosition = document.createComment('jurisdiction pack control');
      section.before(originalPosition);
      launcher.addEventListener('click', () => {
        done.before(section);
        dialog.showModal();
        matterId.focus();
      });
      done.addEventListener('click', () => dialog.close());
      dialog.addEventListener('close', () => {
        originalPosition.after(section);
        launcher.focus();
      });
      lookup.addEventListener('change', () => {
        launcher.textContent = lookup.checked ? 'State pack lookup on' : 'State pack';
      });""")
        anchor = "const streamed = await fetchAnswerStream({"
        source = _replace(source, anchor, """const usePack = document.getElementById('pack-chat-lookup')?.checked;
        const streamed = await fetchAnswerStream({
          ...(usePack ? {pack_matter_id: document.getElementById('jurisdiction-pack-matter-id').value.trim()} : {}),""")
        anchor = "headers: localRequestHeaders({'Content-Type': 'application/json', 'Accept': 'text/event-stream'}),"
        source = _replace(source, anchor, """headers: localRequestHeaders({
            'Content-Type': 'application/json', 'Accept': 'text/event-stream',
            ...(payload.pack_matter_id !== undefined ? {'X-Tenant-Id': 'local_release_evaluation'} : {})
          }),""")
        write(js, source.encode())

    gateway = app / "app/api/local_gateway.py"
    source = gateway.read_text(encoding="utf-8")
    anchor = "            delivered = False"
    source = _replace(source, anchor, '''            from family_law_core.pack_scope import scope_error
            reason = scope_error(path, body)
            if reason:
                await deny(409, reason)
                return
            scope["state"]["pack_scope_checked"] = True
''' + anchor)
    write(gateway, source.encode())

    staging = app / "scripts/stage-whisper-vc-runtime.ps1"
    write(staging, package.joinpath("windows-whisper-runtime.ps1").read_bytes())
    provision = app / "scripts/provision-whisper-engine.ps1"
    source = provision.read_text(encoding="utf-8")
    anchor = "$manifest = [ordered]@{"
    source = _replace(source, anchor, '''. (Join-Path $PSScriptRoot "stage-whisper-vc-runtime.ps1")
$redistributables = Install-WhisperVisualCppRuntime $Destination

''' + anchor + '\n  visual_cpp_runtime = $redistributables')
    write(provision, source.encode())

    if jurisdiction == "US-ME":
        auth = package.joinpath("security/authenticode.py").read_bytes()
        write(app / "family_law_core/security/authenticode.py", auth)
        installer = app / "legal/local_ai/installer.py"
        source = installer.read_text(encoding="utf-8")
        start = source.index("def signature_valid(path):\n")
        end = source.index("\n\ndef engine_path():", start)
        source = source[:start] + '''def signature_valid(path):
    from family_law_core.security.authenticode import verified_publisher

    return verified_publisher(path) == "Ollama Inc."
''' + source[end:]
        write(installer, source.encode())

    spec = app / "store" / "pyinstaller" / (product + ".spec")
    source = spec.read_text(encoding="utf-8")
    launcher_manifest = spec.parent / "windows-app.manifest"
    manifest_bytes = files("family_law_core").joinpath("windows-app.manifest").read_bytes()
    manifest_setting = 'manifest=str(ROOT / "store" / "pyinstaller" / "windows-app.manifest"),'
    if jurisdiction == "US-ME":
        source = _replace(source, "    icon=str(ICON_PATH),", "    icon=str(ICON_PATH),\n    " + manifest_setting)
    elif launcher_manifest.read_bytes() != manifest_bytes or source.count(manifest_setting) != 1:
        raise ValueError("Unexpected NH desktop launcher manifest")
    write(launcher_manifest, manifest_bytes)
    anchor = 'datas += collect_source_package_files(ROOT / "legal", destination="src/legal")'
    source = _replace(source, anchor, anchor + '\ndatas += collect_source_package_files(ROOT / "family_law_core", destination="family_law_core")')
    anchor = "hiddenimports = sorted(set(hiddenimports))"
    source = _replace(source, anchor, f'hiddenimports.append("family_law_core.state_packs.{adapter}.citation_parser")\n' + anchor)
    # These source tools are used by the build/test harness, which operates
    # outside the app. The runtime offers no entry point for these modules.
    anchor = 'datas += collect_source_package_files(ROOT / "legal", destination="src/legal")'
    tooling = '''
qualification_only = {
    ROOT / "src" / PRODUCT / name
    for name in ("install_lifecycle_qualification.py", "installed_runtime.py", "package_optimization.py")
}
datas = [(source, target) for source, target in datas if Path(source) not in qualification_only]
'''.replace("PRODUCT", repr(product))
    source = _replace(source, anchor, tooling + anchor)
    write(spec, source.encode())
    return installed
