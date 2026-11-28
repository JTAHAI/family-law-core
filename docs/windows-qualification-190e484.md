# Windows qualification for the November 28, 2026 candidates

The Essential x64 packages built from `190e4840ff8e7ee8417e16f20bc7c297864f9348`
passed the clean Windows 11 install lifecycle. The engineering release gate
remains blocked by native WACK test 88 for both products.

| Product | Unsigned candidate SHA-256 | Verified installed payload files | Windows 11 WACK |
| --- | --- | ---: | --- |
| New Hampshire 8.0.10.0 | `e7797695106fcc8d76269577d48c7ebd7c152ff0039d7eef77f1a2d7e6e570c4` | 2,154 | 23 passed, 1 failed |
| Maine 9.0.1.0 | `ca27d39b153beeae6a97cb54d235f3e0de344a9a7c3732c8ef73aee13a87e9b7` | 3,015 | 23 passed, 1 failed |

Each Windows 11 Enterprise LTSC evaluation run began at the same offline
Hyper-V checkpoint with SDK platform metadata installed and an active desktop.
Windows registered a temporarily signed QA identity. The verifier compared
every application's payload bytes and block map with the original candidate,
and checked the manifest changes for the QA identity, publisher and protocol.
Both applications ran from the registration, restarted, uninstalled and
reinstalled. The synthetic preservation marker survived, and the guest removed
the temporary registrations and trust certificates.

| Product | Client native-report.xml SHA-256 | Verified QA MSIX SHA-256 |
| --- | --- | --- |
| NH | `c68e367dc1317b60cd7964616b553b1510b6a37a6785eab003bc411b7a173da8` | `7466ec3efe4ba5b01f1809037dfb825dfb020ebf61c8e2a0bdfcdf0f88f48989` |
| ME | `45abac0159190aff49e5bcabb818b32b0e0de276f48b1382ca2bc14090010a79` | `485868404fc55f16b448cc95d016b4361c580845d705a0562b1d366a71c2f5d9` |

The first hosted run found a missing PerMonitorV2 declaration in Maine's
launcher. The rebuilt launcher passed native DPI validation on both platforms.
The compatibility run also exercised the Python 3.11 catalog path correction
and the declared multipart dependency. [Original package run](https://github.com/JTAHAI/family-law-core/actions/runs/46133554021) · [Rebuilt package run and raw native reports](https://github.com/JTAHAI/family-law-core/actions/runs/46135208900) · [Linux and Windows compatibility](https://github.com/JTAHAI/family-law-core/actions/runs/46136121160)

## Remaining native finding

WACK marked **Blocked executables** as an optional failure. It reported 78
messages in NH and 104 in Maine. The reports include process-launch imports
in the desktop runtime, character matches in OCR and speech model data, and
application source matches. For example, the model adapter lists prohibited
shell executables in its refusal logic. Maine's local AI installer also
invokes Windows PowerShell to validate an optional installer's Authenticode
signature. These findings have different causes. The native engines still
passed local speech transcription and OCR on synthetic inputs.

The qualification bundle maps all 182 messages to member paths and SHA-256
digests in the original MSIX files. Five messages in each product identify a
basename shared by multiple members. The inventory retains each possible
match. A replacement for a runtime component must
preserve offline OCR, transcription and signed-installer verification. Rebuild
the affected candidate and rerun both its installed lifecycle and the full
native test on its new digest. Independent legal review and Microsoft approval
remain separate release requirements. No Store submission was performed.
