# Windows one-directory bootloader

The Family Law Windows packages freeze an expanded one-directory Python
runtime. PyInstaller's standard Windows bootloader also implements
self-extracting one-file applications and imports `CreateProcessW` for that
feature. The pinned source patch disables that feature at compile time and
rejects one-file archives before creating an extraction directory.

Run on x64 Windows with Python, Git, Visual Studio C++ Build Tools and the
Windows SDK. From the core checkout, use a fresh build directory.

```powershell
py -3.11 -B scripts/build-windows-onedir-bootloader.py dist/onedir-bootloader
```

The build checks the exact upstream commit, uses Control Flow Guard as enabled
by upstream, and records the patch and output digests in `build-receipt.json`.
Use the reported windowed bootloader only with a PyInstaller 6.21.0 expanded
Windows bundle. To select it for a state package diagnostic build, set
`FAMILY_LAW_WINDOWS_ONEDIR_BOOTLOADER` to the full path to the reported
`runw.exe` before running the state's packaging script. The spec rejects
this input for console, debug, and one-file builds. The build requires upstream
source access. Packaged OCR and
transcription continue to use their own existing, pinned runtime inputs.

This change addresses one launch import. Package qualification still requires
the exact installed payload, an unmodified native WACK report, working offline
engines, and separate accessibility evidence.

[PyInstaller bootloader build documentation](https://pyinstaller.org/en/v6.21.0/bootloader-building.html)
