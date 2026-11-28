# Shared-core Windows qualification

Both Essential x64 packages were rebuilt from `c3a896abf2fe7a187e19aab9ca5054dd3c2085f2`.
The offline Windows 11 Enterprise LTSC client was restored to its clean
checkpoint for each product. Installation used temporary QA identities.
The verifier compared the registered payload, the QA package and the
original unsigned MSIX.

| Product | Unsigned MSIX SHA-256 |
| --- | --- |
| New Hampshire 8.0.10.0 | `9f2fd5a73a994fb5c1d0ac161849268f8e0362e09c396c56695a6cc9b2f9b70c` |
| Maine 9.0.1.0 | `fa8a743fbeffc2d8a28218260520014a1faf790cadb3967bd24c5354a2597fe8` |

The initial installed Whisper probe exited with `0xc0000135`. PE imports
confirmed dependencies on the Visual C++ CRT and OpenMP runtime. The clean
client lacked those DLLs. The rebuilt packages carry the four signed x64
redistributable DLLs beside the pinned Whisper binary. The engine manifests
record their versions and SHA-256 digests.

Both products recognized the synthetic image and transcribed the synthetic
recording from the installed package context with networking disconnected.
Both passed install, restart, uninstall and reinstall. Each synthetic owner
marker survived and both QA registrations and certificates were removed.
The two unpacked packages passed keyboard-driven chat and tracked DOCX.
The native transcription API passed against each sealed package's engine.

Maine's optional Ollama installer now checks the Authenticode signature
through Windows' trust API. A genuinely signed Ollama binary passed.
A Microsoft-signed binary, a modified Ollama binary, an unsigned file and
a missing file were rejected. The build kept three development-only
qualification modules in the source tree and excluded them from the MSIX.

The shared suite passed 134 tests on Windows and 134 under Ubuntu WSL. The
generated state suites passed 147 focused tests for NH and 177 for Maine.
Maine's installer suite passed 20 additional tests. All four hosted
compatibility jobs passed. [GitHub Actions](https://github.com/JTAHAI/family-law-core/actions/runs/46138796986)

## Native WACK

| Product | Installed files matched | Passed | Failed | Test 88 messages |
| --- | ---: | ---: | ---: | ---: |
| New Hampshire | 2,155 | 23 | 1 | 78 → 75 |
| Maine | 3,017 | 23 | 1 | 104 → 99 |

WACK completed all 24 tests for each package. Both native reports returned
overall `PASS` and recorded a `FAIL` for optional test 88, **Blocked
executables**. The new reports omit the references from the three unshipped
development tools and both PowerShell references from Maine's Authenticode
check. Neither report added a test 88 message. Remaining messages include
process-launch imports in the packaged runtimes, executable names in
explicit refusal rules and strings in pinned OCR and speech data.

The project gate continues to block on the recorded test result. Microsoft
describes this optional Desktop Bridge test as informational for onboarding
and recommends investigating calls to external executables. Store approval
and independent legal review remain separate release requirements.
[Microsoft Desktop Bridge test documentation](https://learn.microsoft.com/en-us/windows/uwp/debug-test-perf/windows-desktop-bridge-app-tests#42-blocked-executables)
