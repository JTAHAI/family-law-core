# Run inside the signed-in desktop of a dedicated, offline Hyper-V client VM.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('US-ME','US-NH')][string]$Jurisdiction,
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][string]$Work,
    [string]$OfflineFixtures,
    [switch]$DiagnosticPackage
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
$session = (Get-Process -Id $PID).SessionId
$vm = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters').VirtualMachineName
if ($os.ProductType -ne 1 -or $vm -notlike 'FamilyLawCore-QA-*' -or $session -eq 0) {
    throw 'Client qualification requires an interactive dedicated FamilyLawCore-QA Hyper-V client.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Certificate trust requires elevation in the disposable guest.'
}
if (Get-NetAdapter | Where-Object Status -eq Up) { throw 'Disconnect the test guest from the network.' }
$package = (Resolve-Path -LiteralPath $Package).Path
function Digest([string]$File) {
    # WindowsApps can make a legal package member exceed MAX_PATH even when
    # the unpacked copy fits. Use the local extended path without changing
    # the clean client's long-path policy.
    if ($File.Length -ge 260 -and $File -cmatch '^[A-Za-z]:\\') {
        $File = '\\?\' + $File
    }
    (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
}
if ((Digest $package) -ne $Sha256) { throw 'Unexpected candidate digest.' }
if (Test-Path -LiteralPath $Work) { throw 'Each candidate requires a fresh output directory.' }
$work = (New-Item -ItemType Directory -Path $Work).FullName
$out = (New-Item -ItemType Directory -Path (Join-Path $work 'evidence')).FullName
$expectedName = if ($Jurisdiction -eq 'US-NH') {'TAHAIWebServices.NewHampshireFamilyLawLLM'} else {'TAHAIWebServices.MaineFamilyLawLLM'}
$inputName = if ($DiagnosticPackage) {
    if ($Jurisdiction -eq 'US-NH') {'NHFamilyLawLLM.LocalQA'} else {'MaineFamilyLawLLM.LocalQA'}
} else { $expectedName }
$qaName = $expectedName + '.Q'
if ((Get-AppxPackage -Name $expectedName) -or (Get-AppxPackage -Name $qaName)) {
    throw 'The candidate identities must be absent before the clean installation.'
}
$report = [ordered]@{status='blocked'; jurisdiction=$Jurisdiction; candidate_sha256=$Sha256.ToLowerInvariant();
    os=$os.Caption; build=$os.BuildNumber; session_id=$session; vm=$vm; qa_identity=$qaName;
    input_identity=$inputName; diagnostic_package=[bool]$DiagnosticPackage;
    lifecycle='pending'; wack_execution='not_run'; cleanup=$false; microsoft_certified=$false;
    offline_engines_requested=[bool]$OfflineFixtures}
function Save-Receipt {
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $out 'client.json') -Encoding UTF8
}
function Tool([string]$Name) {
    $item = Get-ChildItem -LiteralPath "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -File -Recurse -Filter $Name |
        Where-Object { $_.Directory.Name -eq 'x64' } | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $item) { throw "Windows SDK tool unavailable: $Name" }
    $item.FullName
}
function Run-Smoke($Registration, [string]$Label) {
    $result = Join-Path $out ($Label + '.json')
    $exe = Join-Path $Registration.InstallLocation $launcher
    Invoke-CommandInDesktopPackage -PackageFamilyName $Registration.PackageFamilyName -AppId $app.Id -Command $exe -Args ('--smoke-test --smoke-json "' + $result + '"') -PreventBreakaway
    $deadline = [DateTime]::UtcNow.AddMinutes(6)
    while (-not (Test-Path -LiteralPath $result)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw "Installed smoke timed out: $Label" }
        Start-Sleep -Milliseconds 500
    }
    $smoke = Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
    if ($smoke.launch_result -ne 'pass' -or $smoke.api_health_result -ne $true -or
        $smoke.external_data_boundary_verification -ne $true -or $smoke.bundled_ocr_available -ne $true -or
        $smoke.fictional_sample_workflow_result -ne $true) { throw "Installed smoke failed: $Label" }
    $grounded = $smoke.answer_grounded -eq $true -and $smoke.answer_failure_class -eq 'none'
    $refused = $smoke.answer_grounded -eq $false -and $smoke.answer_failure_class -eq 'official_authority_product_unavailable'
    if (-not ($grounded -or $refused)) { throw 'Installed authority safeguard failed.' }
}
function Invoke-NativeFixture([string]$Executable, [string]$Arguments, [string]$Expected) {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $Executable
    $info.WorkingDirectory = Split-Path -Parent $Executable
    $info.Arguments = $Arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(90000)) { $process.Kill(); throw 'Offline fixture timed out.' }
        if (-not $stdout.Wait(10000) -or -not $stderr.Wait(10000)) { throw 'Offline fixture output timed out.' }
        if ($process.ExitCode -ne 0 -or $stdout.Result.Trim() -notmatch $Expected) {
            $details = ($stderr.Result + "`n" + $stdout.Result).Trim()
            $details = $details.Substring(0, [Math]::Min(1200, $details.Length))
            throw "Offline fixture failed: $(Split-Path -Leaf $Executable), exit $($process.ExitCode). $details"
        }
        return @{status='pass'; sha256=(Digest $Executable); result=$stdout.Result.Trim()}
    } finally { $process.Dispose() }
}
function Test-OfflineEngines($Registration) {
    $dir = (Resolve-Path -LiteralPath $OfflineFixtures).Path
    $probe = Join-Path $work 'offline-engines.ps1'
    $receipt = Join-Path $out 'offline-engines.json'
    # WindowsApps only admits these packaged helpers from the corresponding
    # desktop package context. Run the evidence probe within that context.
    $head = 'param([string]$Root,[string]$Fixtures,[string]$Receipt)' + "`r`n" +
        '$ErrorActionPreference = ''Stop''' + "`r`n" +
        'function Digest { param([string]$File) (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant() }' + "`r`n" +
        'function Invoke-NativeFixture {' + "`r`n" + ${function:Invoke-NativeFixture}.ToString() + "`r`n}`r`n"
    $body = @'
try {
    $image = (Resolve-Path -LiteralPath (Join-Path $Fixtures 'fictional-document.png')).Path
    $speech = (Resolve-Path -LiteralPath (Join-Path $Fixtures 'fictional-speech.wav')).Path
    $tess = Join-Path $Root 'store\tesseract'
    $whisper = Join-Path $Root 'store\whisper'
    $ocr = Invoke-NativeFixture (Join-Path $tess 'tesseract.exe') ('"' + $image + '" stdout --tessdata-dir "' +
        (Join-Path $tess 'tessdata') + '" -l eng --psm 6') 'FICTIONAL DOCUMENT NUMBER TWO'
    $text = Invoke-NativeFixture (Join-Path $whisper 'whisper-cli.exe') ('-m "' +
        (Join-Path $whisper 'ggml-tiny.en-q5_1.bin') + '" -f "' + $speech + '" -nt -np') 'fictional record contains two documents'
    $result = @{status='pass'; ocr=$ocr; transcription=$text; image_sha256=(Digest $image); speech_sha256=(Digest $speech)}
} catch { $result = @{status='fail'; error=$_.Exception.Message} }
$result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath ($Receipt + '.tmp') -Encoding UTF8
Move-Item -LiteralPath ($Receipt + '.tmp') -Destination $Receipt
'@
    Set-Content -LiteralPath $probe -Value ($head + $body) -Encoding UTF8
    $shell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argsText = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Root "{1}" -Fixtures "{2}" -Receipt "{3}"' -f
        $probe, $Registration.InstallLocation, $dir, $receipt
    Invoke-CommandInDesktopPackage -PackageFamilyName $Registration.PackageFamilyName -AppId $app.Id -Command $shell -Args $argsText -PreventBreakaway
    $deadline = [DateTime]::UtcNow.AddMinutes(4)
    while (-not (Test-Path -LiteralPath $receipt)) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'The package-context offline probe did not complete.' }
        Start-Sleep -Milliseconds 500
    }
    $result = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
    if ($result.status -cne 'pass') { throw $result.error }
    $report.offline_engines = $result
}
$cert = $null
try {
    $makeappx = Tool 'makeappx.exe'
    $signtool = Tool 'signtool.exe'
    $payload = Join-Path $work 'payload'
    & $makeappx unpack /p $package /d $payload /o > (Join-Path $work 'unpack.log')
    if ($LASTEXITCODE) { throw 'Candidate unpack failed.' }
    $manifestPath = Join-Path $payload 'AppxManifest.xml'
    [xml]$manifest = Get-Content -Raw -LiteralPath $manifestPath
    if ($manifest.Package.Identity.Name -cne $inputName) { throw 'Candidate identity mismatch.' }
    $apps = @($manifest.SelectNodes("//*[local-name()='Applications']/*[local-name()='Application']"))
    if ($apps.Count -ne 1) { throw 'Expected one desktop application.' }
    $app = $apps[0]
    $launcher = $app.Executable
    $nonce = [guid]::NewGuid().ToString('N')
    $publisher = 'CN=FamilyLawCore.DisposableQA.' + $nonce
    $manifest.Package.Identity.Name = $qaName
    $manifest.Package.Identity.Publisher = $publisher
    foreach ($protocol in $manifest.SelectNodes("//*[local-name()='Protocol']")) {
        $protocol.SetAttribute('Name', 'flqa-' + $nonce)
    }
    $manifest.Save($manifestPath)
    foreach ($generated in @('[Content_Types].xml','AppxBlockMap.xml','AppxSignature.p7x')) {
        $path = Join-Path $payload $generated
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    $qa = Join-Path $work 'isolated-qa.msix'
    & $makeappx pack /d $payload /p $qa /o > (Join-Path $work 'pack.log')
    if ($LASTEXITCODE) { throw 'QA packaging failed.' }
    $cert = New-SelfSignedCertificate -Type Custom -Subject $publisher -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyUsage DigitalSignature -KeyExportPolicy NonExportable -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1) -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3','2.5.29.19={text}')
    $public = Join-Path $work 'qa-public.cer'
    Export-Certificate -Cert $cert -FilePath $public | Out-Null
    Import-Certificate -FilePath $public -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople' | Out-Null
    & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $qa
    if ($LASTEXITCODE) { throw 'Disposable QA signing failed.' }
    & $signtool verify /pa $qa
    if ($LASTEXITCODE) { throw 'Disposable QA signature verification failed.' }
    $report.qa_sha256 = Digest $qa
    Save-Receipt
    try {
        $marker = Join-Path $work 'synthetic-owner-marker.txt'
        Set-Content -LiteralPath $marker -Value $nonce
        $originalMarker = Digest $marker
        Add-AppxPackage -Path $qa
        $registration = Get-AppxPackage -Name $qaName
        $report.registered_name = $registration.PackageFullName
        $count = 0
        foreach ($file in Get-ChildItem -LiteralPath $payload -Recurse -File) {
            $relative = $file.FullName.Substring($payload.Length + 1)
            if ($relative -eq 'AppxManifest.xml') { continue }
            if ((Digest $file.FullName) -cne (Digest (Join-Path $registration.InstallLocation $relative))) {
                throw "Installed payload differs from candidate: $relative"
            }
            $count++
        }
        $report.verified_payload_files = $count
        Run-Smoke $registration 'install'
        if ($OfflineFixtures) { Test-OfflineEngines $registration }
        Run-Smoke $registration 'restart'
        Remove-AppxPackage -Package $registration.PackageFullName -Confirm:$false
        if (Get-AppxPackage -Name $qaName) { throw 'Uninstall failed.' }
        Add-AppxPackage -Path $qa
        Run-Smoke (Get-AppxPackage -Name $qaName) 'reinstall'
        if ((Digest $marker) -ne $originalMarker) { throw 'External preservation marker changed.' }
        $report.lifecycle = 'pass'
    } catch { $report.lifecycle = 'fail'; $report.lifecycle_error = $_.Exception.Message }
    $registration = Get-AppxPackage -Name $qaName
    if ($registration) { Remove-AppxPackage -Package $registration.PackageFullName -Confirm:$false }
    Save-Receipt
    $wack = "${env:ProgramFiles(x86)}\Windows Kits\10\App Certification Kit\appcert.exe"
    & $wack reset
    if ($LASTEXITCODE) { throw 'WACK reset failed.' }
    $report.wack_execution = 'started'
    Save-Receipt
    $xml = Join-Path $out 'native-report.xml'
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $wack
    $start.Arguments = 'test -appxpackagepath "' + $qa + '" -reportoutputpath "' + $xml + '"'
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($start)
    try {
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(900000)) { $p.Kill(); throw 'WACK timed out.' }
        $report.wack_exit = $p.ExitCode
        if (-not $stdout.Wait(10000) -or -not $stderr.Wait(10000)) { throw 'WACK log capture timed out.' }
        $stdout.GetAwaiter().GetResult() | Set-Content (Join-Path $out 'appcert.stdout')
        $stderr.GetAwaiter().GetResult() | Set-Content (Join-Path $out 'appcert.stderr')
        $report.wack_execution = if ($p.ExitCode -eq 0 -and (Test-Path -LiteralPath $xml)) {'completed'} else {'failed'}
        if ($report.wack_execution -eq 'completed') {
            if ((Digest $qa) -cne $report.qa_sha256) { throw 'QA MSIX changed during the WACK run.' }
            $report.wack_report_sha256 = Digest $xml
        }
    } finally { $p.Dispose() }
} catch { $report.error = $_.Exception.Message }
finally {
    try {
        $registered = Get-AppxPackage -Name $qaName
        if ($registered) { Remove-AppxPackage -Package $registered.PackageFullName -Confirm:$false }
        if ($cert) {
            foreach ($store in @('Cert:\LocalMachine\TrustedPeople','Cert:\CurrentUser\My')) {
                $path = Join-Path $store $cert.Thumbprint
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
            }
        }
        if ((Get-AppxPackage -Name $qaName) -or (Get-AppxPackage -Name $expectedName) -or (Digest $package) -ne $Sha256) { throw 'Isolation check failed.' }
        $report.cleanup = $true
    } catch { $report.cleanup_error = $_.Exception.Message }
    if ($report.cleanup -and $report.lifecycle -eq 'pass' -and $report.wack_execution -eq 'completed') {
        $report.status = 'awaiting_native_report_verification'
    }
    Save-Receipt
}
if ($report.status -ne 'awaiting_native_report_verification') { exit 1 }
