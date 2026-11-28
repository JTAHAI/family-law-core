[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('US-NH','US-ME')][string]$Jurisdiction,
    [Parameter(Mandatory=$true)][string]$ApplicationRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') {
    throw 'Installed QA qualification requires a disposable GitHub-hosted Windows worker.'
}
$root = (Resolve-Path -LiteralPath $ApplicationRoot).Path
$build = Join-Path $root 'dist/core-candidate'
$packages = @(Get-ChildItem -LiteralPath (Join-Path $build 'msix') -File -Filter '*.msix')
if ($packages.Count -ne 1) { throw 'Expected exactly one candidate package.' }
$package = $packages[0].FullName
$digest = (Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant()
$work = Join-Path $root 'dist/hosted-qualification'
if (Test-Path -LiteralPath $work) { throw 'Installed qualification needs a fresh work directory.' }
if ($Jurisdiction -eq 'US-NH') {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'scripts/test-store-msix-lifecycle.ps1') -PackagePath $package -WorkRoot $work -IsolatedTestEnvironment
    if ($LASTEXITCODE -ne 0) { throw 'NH installed lifecycle failed.' }
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'scripts/test-store-qa-wack.ps1') -WorkRoot $work -ExpectedCandidateSha256 $digest
    if ($LASTEXITCODE -ne 0) { throw 'NH WACK qualification failed.' }
    return
}

$qaIdentity = 'TAHAIWebServices.MaineFamilyLawLLM.QA' + [Guid]::NewGuid().ToString('N').Substring(0,12)
if (Get-AppxPackage -Name $qaIdentity) { throw 'Generated QA identity already exists.' }
$evidence = Join-Path $build 'evidence/isolated-qa'
try {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'scripts/qualify-v700-qa-msix.ps1') -RepoRoot $root -FinalMsix $package -EvidenceRoot $evidence -WorkRoot $work -QaIdentity $qaIdentity
    if ($LASTEXITCODE -ne 0) { throw 'Maine installed lifecycle failed.' }
    $receipt = Get-Content -LiteralPath (Join-Path $evidence 'install-report.json') -Raw | ConvertFrom-Json
    if ($receipt.status -ne 'pass' -or $receipt.final_msix_sha256 -ne $digest -or $receipt.qa_identity -cne $qaIdentity) {
        throw 'Maine installed evidence does not qualify this candidate.'
    }
} finally {
    $registered = Get-AppxPackage -Name $qaIdentity
    if ($registered) { Remove-AppxPackage -Package $registered.PackageFullName -Confirm:$false }
    if (Get-AppxPackage -Name $qaIdentity) { throw 'QA registration cleanup failed.' }
}
$wack = Join-Path $build 'evidence/wack'
$null = New-Item -ItemType Directory -Path $wack
$tool = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/App Certification Kit/appcert.exe'
$xml = Join-Path $wack 'native-report.xml'
$outcome = 'not_run'
$reason = 'Windows App Certification Kit unavailable'
if (Test-Path -LiteralPath $tool -PathType Leaf) {
    $arguments = @('test','-appxpackagepath',('"{0}"' -f $package),'-reportoutputpath',('"{0}"' -f $xml))
    $process = Start-Process -FilePath $tool -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
    $outcome = if ($process.ExitCode -eq 0) { 'completed' } else { 'failed' }
    $reason = "Native process exit $($process.ExitCode)"
}
if ((Get-FileHash -LiteralPath $package -Algorithm SHA256).Hash.ToLowerInvariant() -cne $digest) {
    throw 'Maine candidate changed during qualification.'
}
& python -B (Join-Path $root 'scripts/verify-native-wack.py') --package $package --output-root $wack --execution-status $outcome --reason $reason --output (Join-Path $wack 'wack-result.json')
if ($LASTEXITCODE -ne 0) { throw 'Maine WACK did not qualify this package.' }
