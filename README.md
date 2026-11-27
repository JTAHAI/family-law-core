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
The materializer reads committed Git objects. Use a new output directory on
each run. Build intermediates and test data belong under `dist/`.
The compatibility runner checks the recorded module hashes before exercising
the application and records dependency versions and JUnit results outside the
generated application. It uses the selected interpreter's installed state-app
test dependencies. Pass `--full` to run the entire state application's suite.

Use each generated application's existing `scripts/build-msix.ps1` from its
`app/` directory to build an unsigned Essential candidate. The portable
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
Product answering and drafting still need to consume that binding and perform
their existing authority and currentness checks. Independent legal review
remains required. Separate Windows package and installed-app qualification is
required for each product.

The copied modules have attribution to Maine Family Law LLM and New Hampshire
Family Law LLM. The original license and notice files are in `licenses/`.
