# Family Law Core

The versioned core package holds common security, document, and evidence code
used by both state applications. The two applications retain their existing
package identities, versions, source data, and runtime paths.

The materializer copies canonical core modules into their original module paths
in a disposable app build input. This preserves the current imports, serialized
names, and installer hooks. Both apps' receipts record shared implementations
including strict JSON, DOCX/PDF baseline extraction, draft provenance, and crash
recovery. The durable storage implementation uses each app's existing disk
reserve environment variable. Wheel consumers using the baseline document
extractor can install the `documents` extra.

Run from this checkout. Both donors must already contain their pinned commits:

```powershell
New-Item -ItemType Directory -Force dist/compatibility
python -m family_law_core.materialize --jurisdiction US-ME --source-repo D:/dev/Maine-Family-Law-LLM-github-main --output dist/compatibility/maine
python -m family_law_core.materialize --jurisdiction US-NH --source-repo D:/dev/NHFamilyLawLLM/nh-family-law-llm --output dist/compatibility/nh
python -m pytest --basetemp dist/core-tests
python scripts/test-compatibility.py dist/compatibility/maine
python scripts/test-compatibility.py dist/compatibility/nh
```

Each output contains `app/` and a separate `materialization.json` receipt.
The shared wheel carries the 50-state registry. The generated desktop
application carries only its own registry entry and citation parser.
The materializer reads committed Git objects. Use a new output directory on
each run. Build intermediates and test data belong under `dist/`.
The compatibility runner checks the recorded module hashes before exercising
the application and records dependency versions and JUnit results outside the
generated application. It uses the selected interpreter's installed state-app
test dependencies. Pass `--full` to run the entire state application's suite.

Use each generated application's existing `scripts/build-msix.ps1` from its
`app/` directory to build an unsigned Essential candidate. Install Visual
Studio C++ Build Tools with the x64 CRT and OpenMP redistributable files on
the build machine. The build stages the signed libraries beside the pinned
Whisper executable and records their versions and hashes. The portable
exporter takes that MSIX, its passing build summary, and the materialization
receipt. It writes a ZIP beside the receipt, restores Windows filenames from
the package block map, and verifies every shipped byte against the sealed
package.

```powershell
python scripts/export-portable.py --package dist/compatibility/nh/app/dist/core-candidate/msix/NHFamilyLawLLM_8.0.10.0_x64.msix --materialization dist/compatibility/nh/materialization.json --output dist/compatibility/nh/NHFamilyLawLLM-portable-x64.zip
```

The shared jurisdiction verifier accepts an authenticated matter's existing
selection, the expected jurisdiction, a trusted signing key, and the exact
component bytes. The existing Maine and New Hampshire jurisdiction catalogs
use the same declaration and signature verifier as this binding. A signed
citation profile binds the parser implementation to
the jurisdiction. Existing parsers are preserved in the two state-pack folders.
Each product's activation route requires the signed pack ID to match the
requested ID and rejects a pack signed for a different jurisdiction.
Both generated desktop products expose **State pack** beside the chat send
button. Enter a matter ID and a provisioned pack ID, select the pack, enable
lookup and return to chat. Escape closes the dialog and restores keyboard
focus. The same control is available in the release panel. Each request checks the
tenant's encrypted selection, current trust keys, component bytes, source
snapshot and signed date window. The HTTP and streaming chat routes use the
same lookup. An explicitly scoped request to an unsupported JSON mutation route
is blocked. Ordinary unscoped product workflows still use their existing state
implementations. Drafting, calculations, and filing exports need qualified
state-specific integrations before they can consume selected packs.

The Windows build workflow exercises the unpacked package, keyboard access to
pack selection, chat streaming and a changed-source refusal. Its hosted
qualification step also runs the product's isolated install checks and native
WACK. The shared reader verifies the native report's package identity,
publisher, architecture and reported file hashes against the tested MSIX.
It requires coverage of all 24 Desktop Bridge tests in the qualified SDK.
A failed optional test blocks the engineering gate even if the SDK reports
an overall pass. The recorded package hash distinguishes a QA identity from
the unsigned candidate.

**Qualify sealed Windows candidates** runs both existing MSIX files on fresh
hosted workers. Its matrix pins the digest of each draft release asset. A rerun
preserves native XML and individual install receipts even when WACK fails.

For a Windows client run, provision a fresh offline Hyper-V Windows 11 VM
named `FamilyLawCore-QA-*` with the Windows SDK packaging tools and App
Certification Kit. Take a checkpoint with an administrator signed in. Start
each product from that checkpoint and run the following in the elevated guest
desktop. Supply the original candidate digest from its build receipt.

```powershell
./scripts/test-client-windows.ps1 -Jurisdiction US-NH -Package $candidate -Sha256 $sha256 -Work C:/FLQ/run
```

Pass `-OfflineFixtures` with a directory containing `fictional-document.png`
and `fictional-speech.wav` to exercise the installed engines with networking
disconnected. Both installed engine checks are required for a passing client
qualification. The image must read “FICTIONAL DOCUMENT NUMBER TWO.” The
recording must say “The fictional record contains two documents.”

Copy the guest's `evidence/` directory and `isolated-qa.msix` to the test
workspace. Run the verifier from the repository root. It checks the original
and test-signed package block maps, recorded installation, cleanup, identities,
digests and every native WACK result. The client must record the native report
digest during the test run. Historical receipts without the digest can still be
inspected. A blocked result exits with code 1.

```powershell
python -B -m scripts.checks.verify_client_qualification --jurisdiction US-NH --candidate $candidate --qa dist/run/isolated-qa.msix --evidence dist/run/evidence --output dist/run/verified.json
```

## Develop and inspect a state pack

The core accepts the 50 US state identifiers. Maine and New Hampshire have
Windows product definitions. The other 48 can use the core package and CLI.
Production release requires independently sourced and reviewed state content
and separate application qualification.

```powershell
family-law-packs list-states
family-law-packs new-state --jurisdiction US-VT --output D:/pack-development/vermont
```

The output directory must be new and its parent must exist. The generator
writes seven content-addressed JSON objects and an unsigned, reference-only
manifest in `packs/`. It creates no authorities, private keys or trust records.
Source data, publisher keys and selections stay outside the application.

For an externally provisioned pack, `objects/<sha256>` holds exact source and
component bytes. The signed `family-law-core.literal-citations.v1` profile
lists the exact citation strings in `citations`. The signed citation index maps
those strings to source IDs. The forms catalog maps form IDs to source IDs in
`forms`. Each component includes its jurisdiction. A source manifest entry
contains `source_url`, `sha256`, `effective_on`, `checked_on`, `current_through`
and `ends_before`. Dates use YYYY-MM-DD. The first three dates are inclusive.
`ends_before` is an exclusive transition date or JSON null. The lookup reads
the original local bytes and verifies the digest each time. The URL is
provenance supplied by the signer. Independent review establishes whether
the source is authoritative and supports a particular proposition.

Use the published pack ID, version, component-manifest digest and independently
provisioned public key. The CLI returns a review receipt, exact source hash
and date window or exits with a blocking reason. It does not access case data.

```powershell
family-law-packs lookup --catalog $catalog --jurisdiction US-VT --pack-id $packId --pack-version $version --component-manifest-hash $digest --citation $citation
family-law-packs lookup --catalog $catalog --jurisdiction US-VT --pack-id $packId --pack-version $version --component-manifest-hash $digest --form $formId
```

The copied modules have attribution to Maine Family Law LLM and New Hampshire
Family Law LLM. The original license and notice files are in `licenses/`.
