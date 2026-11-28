# Run inside the signed-in desktop of a dedicated, offline Hyper-V client VM.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('US-ME','US-NH')][string]$Jurisdiction,
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][string]$Work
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
function Digest([string]$File) { (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant() }
if ((Digest $package) -ne $Sha256) { throw 'Unexpected candidate digest.' }
if (Test-Path -LiteralPath $Work) { throw 'Each candidate requires a fresh output directory.' }
$work = (New-Item -ItemType Directory -Path $Work).FullName
$out = (New-Item -ItemType Directory -Path (Join-Path $work 'evidence')).FullName
$expectedName = if ($Jurisdiction -eq 'US-NH') {'TAHAIWebServices.NewHampshireFamilyLawLLM'} else {'TAHAIWebServices.MaineFamilyLawLLM'}
$qaName = $expectedName + '.Q'
if ((Get-AppxPackage -Name $expectedName) -or (Get-AppxPackage -Name $qaName)) {
    throw 'The candidate identities must be absent before the clean installation.'
}
$report = [ordered]@{status='blocked'; jurisdiction=$Jurisdiction; candidate_sha256=$Sha256.ToLowerInvariant();
    os=$os.Caption; build=$os.BuildNumber; session_id=$session; vm=$vm; qa_identity=$qaName;
    lifecycle='pending'; wack_execution='not_run'; cleanup=$false; microsoft_certified=$false}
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
$cert = $null
try {
    $makeappx = Tool 'makeappx.exe'
    $signtool = Tool 'signtool.exe'
    $payload = Join-Path $work 'payload'
    & $makeappx unpack /p $package /d $payload /o > (Join-Path $work 'unpack.log')
    if ($LASTEXITCODE) { throw 'Candidate unpack failed.' }
    $manifestPath = Join-Path $payload 'AppxManifest.xml'
    [xml]$manifest = Get-Content -Raw -LiteralPath $manifestPath
    if ($manifest.Package.Identity.Name -cne $expectedName) { throw 'Candidate identity mismatch.' }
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
