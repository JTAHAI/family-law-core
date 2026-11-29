# Run on a clean, disconnected interactive Windows client, as its disposable QA user.
[CmdletBinding(DefaultParameterSetName='Upgrade')]
param(
    [Parameter(Mandatory)][ValidateSet('US-ME','US-NH')][string]$Jurisdiction,
    [Parameter(Mandatory,ParameterSetName='Upgrade')][string]$Baseline,
    [Parameter(Mandatory,ParameterSetName='Upgrade')][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$BaselineSha256,
    [Parameter(Mandatory,ParameterSetName='Launcher')][switch]$LauncherOnly,
    [Parameter(Mandatory)][string]$Candidate,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CandidateSha256,
    [Parameter(Mandatory)][string]$Work,
    [Parameter(Mandatory,ParameterSetName='Upgrade')][string]$BrowserHarness,
    [Parameter(Mandatory,ParameterSetName='Upgrade')][string]$Node
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$client=Get-CimInstance Win32_OperatingSystem
$vm=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters').VirtualMachineName
$session=(Get-Process -Id $PID).SessionId
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($client.ProductType -ne 1 -or $vm -notlike 'FamilyLawCore-QA-*' -or $session -eq 0 -or
    -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
    (Get-NetAdapter | Where-Object Status -eq Up)) { throw 'An isolated, interactive client QA desktop is required.' }
function Digest([string]$Path) {
    if ($Path.Length -ge 260 -and $Path -cmatch '^[A-Za-z]:\\') { $Path='\\?\'+$Path }
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
$before=if (-not $LauncherOnly) { (Resolve-Path -LiteralPath $Baseline).Path }
$after=(Resolve-Path -LiteralPath $Candidate).Path
if (($before -and (Digest $before) -ne $BaselineSha256) -or (Digest $after) -ne $CandidateSha256) {
    throw 'Input digest mismatch.'
}
if (Test-Path -LiteralPath $Work) { throw 'A fresh output directory is required.' }
$work=(New-Item -ItemType Directory -Path $Work).FullName
$out=(New-Item -ItemType Directory -Path (Join-Path $work 'evidence')).FullName
$identity=if ($Jurisdiction -eq 'US-NH') {'TAHAIWebServices.NewHampshireFamilyLawLLM'} else {'TAHAIWebServices.MaineFamilyLawLLM'}
$mainName=if ($Jurisdiction -eq 'US-NH') {'NHFamilyLawLLM'} else {'MaineFamilyLawLLM'}
$qaName=$mainName+'.UpgradeQA'
foreach ($name in @($identity,($identity+'.Q'),$qaName,($mainName+'.LocalQA'))) {
    if (Get-AppxPackage -Name $name) { throw 'A product registration is already present.' }
}
$nonce=[guid]::NewGuid().ToString('N')
$publisher='CN=FamilyLawCore.UpgradeQA.'+$nonce
$report=[ordered]@{schema='family_law_client_upgrade.v1'; jurisdiction=$Jurisdiction; build=$client.BuildNumber;
    session_id=$session; baseline_sha256=$(if($before){Digest $before}); candidate_sha256=(Digest $after);
    package_identity=$qaName; upgrade='blocked'; launcher_accessibility='not_run'; workbench_accessibility='not_run';
    cleanup=$false; diagnostic_only=$true; microsoft_certified=$false}
if ($LauncherOnly) { $report.upgrade='not_requested' }
function Save-Receipt {
    $report | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $out 'upgrade-accessibility.json') -Encoding UTF8
}
function Tool([string]$Name) {
    $programs=[Environment]::GetEnvironmentVariable('ProgramFiles(x86)')
    $item=Get-ChildItem -LiteralPath "$programs\Windows Kits\10\bin" -File -Recurse -Filter $Name |
        Where-Object {$_.Directory.Name -eq 'x64'} | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $item) { throw "Windows SDK tool unavailable: $Name" }
    $item.FullName
}
function Read-Payload([string]$Package,[string]$Role,[string]$ExpectedIdentity) {
    $root=Join-Path $work $Role
    & $makeappx unpack /p $Package /d $root > (Join-Path $work ($Role+'-unpack.log'))
    if ($LASTEXITCODE) { throw "Unpack failed for $Role." }
    $file=Join-Path $root 'AppxManifest.xml'
    [xml]$manifest=Get-Content -LiteralPath $file -Raw
    $id=$manifest.Package.Identity
    $apps=@($manifest.SelectNodes("//*[local-name()='Applications']/*[local-name()='Application']"))
    if ($id.Name -cne $ExpectedIdentity -or $id.ProcessorArchitecture -cne 'x64' -or
        $apps.Count -ne 1 -or $apps[0].Executable -cne ($mainName+'.exe')) {
        throw "Unexpected manifest for $Role."
    }
    [pscustomobject]@{root=$root; path=$file; document=$manifest; version=[version]$id.Version; app=$apps[0]; role=$Role}
}
function Sign-Payload($Payload,[version]$Version) {
    $id=$Payload.document.Package.Identity
    $id.Name=$qaName
    $id.Publisher=$publisher
    $id.Version=$Version.ToString()
    foreach ($protocol in $Payload.document.SelectNodes("//*[local-name()='Protocol']")) {
        $protocol.SetAttribute('Name','flqa-'+$nonce)
    }
    $Payload.document.Save($Payload.path)
    foreach ($name in @('[Content_Types].xml','AppxBlockMap.xml','AppxSignature.p7x','AppxMetadata\CodeIntegrity.cat')) {
        $file=Join-Path $Payload.root $name
        if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file -Force }
    }
    $package=Join-Path $work ($Payload.role+'.msix')
    & $makeappx pack /d $Payload.root /p $package > (Join-Path $work ($Payload.role+'-pack.log'))
    if ($LASTEXITCODE) { throw "Repack failed for $($Payload.role)." }
    & $signtool sign /fd SHA256 /sha1 $cert.Thumbprint /s My $package | Out-Null
    if ($LASTEXITCODE) { throw "QA signing failed for $($Payload.role)." }
    & $signtool verify /pa $package | Out-Null
    if ($LASTEXITCODE) { throw "QA signature verification failed for $($Payload.role)." }
    $package
}
function Assert-Payload($Registration,$Payload) {
    $count=0
    foreach ($file in Get-ChildItem -LiteralPath $Payload.root -Recurse -File) {
        $name=$file.FullName.Substring($Payload.root.Length+1)
        if ($name -ceq 'AppxManifest.xml') { continue }
        if ((Digest $file.FullName) -cne (Digest (Join-Path $Registration.InstallLocation $name))) {
            throw "Installed $($Payload.role) file differs: $name"
        }
        $count++
    }
    $count
}
function Start-LocalApp($Registration,$Payload,[string]$Arguments) {
    $exe=Join-Path $Registration.InstallLocation $Payload.app.Executable
    $launch=@{PackageFamilyName=$Registration.PackageFamilyName; AppId=$Payload.app.Id; Command=$exe; PreventBreakaway=$true}
    if ($Arguments) { $launch.Args=$Arguments }
    Invoke-CommandInDesktopPackage @launch | Out-Null
}
function Run-Smoke($Registration,$Payload,[string]$Label) {
    $path=Join-Path $out ($Label+'.json')
    Start-LocalApp $Registration $Payload ('--smoke-test --smoke-json "'+$path+'"')
    $deadline=[DateTime]::UtcNow.AddMinutes(5)
    do {
        Start-Sleep -Milliseconds 500
        if (Test-Path -LiteralPath $path) {
            try { $smoke=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json } catch { $smoke=$null }
        } else { $smoke=$null }
    } while (-not $smoke -and [DateTime]::UtcNow -lt $deadline)
    if (-not $smoke -or $smoke.launch_result -ne 'pass' -or $smoke.api_health_result -ne $true -or
        $smoke.external_data_boundary_verification -ne $true -or $smoke.fictional_sample_workflow_result -ne $true) {
        throw "Installed smoke failed at $Label."
    }
    if ((-not $smoke.answer_grounded -or $smoke.answer_failure_class -cne 'none') -and
        ($smoke.answer_grounded -ne $false -or $smoke.answer_failure_class -cne 'official_authority_product_unavailable')) {
        throw "The installed authority control failed at $Label."
    }
    $smoke
}
function Read-CorpusFixture($Registration,$Payload,[string]$Phase,[string]$Sample,[string]$AppDataRoot) {
    # MSIX can redirect LocalAppData. Run the probe using each installed version.
    $probe=Join-Path $work 'test-corpus-persistence.ps1'
    if (-not (Test-Path -LiteralPath $probe)) {
        @'
param([string]$Phase,[string]$Sample,[string]$Destination,[string]$Receipt)
$ErrorActionPreference='Stop'
try {
    if ($Phase -eq 'baseline') {
        $null=Get-Item -LiteralPath (Join-Path $Sample '15_PROOF_VALIDATION\CASE_BUILD_PROOF.json')
        if (Test-Path -LiteralPath $Destination) { throw 'Fixture destination already exists.' }
        Copy-Item -LiteralPath $Sample -Destination $Destination -Recurse
    }
    $entries=@(Get-ChildItem -LiteralPath $Destination -Recurse -File | Sort-Object FullName | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link in fictional corpus.' }
        @{name=$_.FullName.Substring($Destination.Length+1);
          sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}
    })
    if ($entries.Count -lt 2) { throw 'The persisted fictional corpus is incomplete.' }
    $result=@{status='pass'; files=$entries}
} catch { $result=@{status='fail'; error=$_.Exception.Message} }
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath ($Receipt+'.tmp') -Encoding UTF8
Move-Item -LiteralPath ($Receipt+'.tmp') -Destination $Receipt
'@ | Set-Content -LiteralPath $probe -Encoding UTF8
    }
    $dest=Join-Path $AppDataRoot ('upgrade-fictional-'+$nonce)
    $receipt=Join-Path $out ('corpus-'+$Phase+'.json')
    $shell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arguments='-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Phase {1} -Sample "{2}" -Destination "{3}" -Receipt "{4}"' -f $probe,$Phase,$Sample,$dest,$receipt
    Invoke-CommandInDesktopPackage -PackageFamilyName $Registration.PackageFamilyName -AppId $Payload.app.Id -Command $shell -Args $arguments -PreventBreakaway | Out-Null
    $until=[DateTime]::UtcNow.AddSeconds(90)
    while (-not (Test-Path -LiteralPath $receipt)) {
        if ([DateTime]::UtcNow -ge $until) { throw 'The package-context fictional corpus probe timed out.' }
        Start-Sleep -Milliseconds 400
    }
    $result=Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
    if ($result.status -cne 'pass') { throw $result.error }
    @($result.files | ForEach-Object { $_.name+' '+$_.sha256 })
}
function Test-Launcher($Registration,$Payload) {
    Add-Type -AssemblyName Accessibility,UIAutomationClient,UIAutomationTypes,System.Windows.Forms
    Add-Type -ReferencedAssemblies ([Accessibility.IAccessible].Assembly.Location) -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Accessibility;

namespace FamilyLaw.QA {
    public static class Window {
        [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] public static extern IntPtr GetAncestor(IntPtr handle, uint flags);
        [DllImport("user32.dll")] public static extern IntPtr GetMenu(IntPtr handle);
        [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr handle);
        [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr handle, out uint pid);
        [DllImport("user32.dll")] static extern bool AttachThreadInput(uint first, uint second, bool attach);
        [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
        [DllImport("oleacc.dll")] static extern int AccessibleObjectFromWindow(
            IntPtr handle, uint objectId, ref Guid iid, [MarshalAs(UnmanagedType.Interface)] out IAccessible result);

        public static uint ForegroundProcess() {
            uint pid;
            GetWindowThreadProcessId(GetForegroundWindow(), out pid);
            return pid;
        }

        // The scheduled test can start behind the interactive desktop's foreground window.
        public static void ActivateLauncher(IntPtr handle) {
            uint ignored;
            uint foregroundThread = GetWindowThreadProcessId(GetForegroundWindow(), out ignored);
            uint caller = GetCurrentThreadId();
            bool attached = foregroundThread != 0 && foregroundThread != caller &&
                AttachThreadInput(caller, foregroundThread, true);
            try { SetForegroundWindow(handle); }
            finally { if (attached) AttachThreadInput(caller, foregroundThread, false); }
        }

        public static string[] MenuNames(IntPtr handle) {
            var names = new List<string>();
            ReadNames(GetMenuAccessibilityObject(handle), names, 0);
            return names.ToArray();
        }

        public static bool InvokeMenuItem(IntPtr handle, string name) {
            return InvokeNamed(GetMenuAccessibilityObject(handle), name, 0);
        }

        static IAccessible GetMenuAccessibilityObject(IntPtr handle) {
            Guid iid = typeof(IAccessible).GUID;
            IAccessible menu;
            return AccessibleObjectFromWindow(handle, unchecked((uint)-3), ref iid, out menu) == 0 ? menu : null;
        }

        static bool InvokeNamed(IAccessible menu, string name, int depth) {
            if (menu == null || depth > 3) return false;
            int count = Math.Min(menu.accChildCount, 50);
            for (int child = 1; child <= count; child++) {
                try {
                    string label = menu.get_accName(child);
                    if (label != null && String.Equals(label.Replace("&", ""), name, StringComparison.Ordinal)) {
                        menu.accDoDefaultAction(child);
                        return true;
                    }
                } catch (COMException) {}
                try {
                    if (InvokeNamed(menu.get_accChild(child) as IAccessible, name, depth + 1)) return true;
                } catch (COMException) {}
            }
            return false;
        }

        static void ReadNames(IAccessible menu, List<string> names, int depth) {
            if (menu == null || depth > 3) return;
            int count = Math.Min(menu.accChildCount, 50);
            for (int child = 1; child <= count; child++) {
                try {
                    var name = menu.get_accName(child);
                    if (!String.IsNullOrWhiteSpace(name)) names.Add(name.Replace("&", ""));
                } catch (COMException) {}
                try {
                    ReadNames(menu.get_accChild(child) as IAccessible, names, depth + 1);
                } catch (COMException) {}
            }
        }
    }
}
'@
    $exe=Join-Path $Registration.InstallLocation $Payload.app.Executable
    $beforeIds=@(Get-Process -Name $mainName -ErrorAction SilentlyContinue | ForEach-Object Id)
    $process=$null
    try {
        Start-LocalApp $Registration $Payload ''
        $deadline=[DateTime]::UtcNow.AddSeconds(70)
        do {
            $process=Get-Process -Name $mainName -ErrorAction SilentlyContinue |
                Where-Object {$_.Id -notin $beforeIds -and $_.Path -eq $exe -and $_.MainWindowHandle -ne 0} |
                Select-Object -First 1
            if (-not $process) { Start-Sleep -Milliseconds 350 }
        } while (-not $process -and [DateTime]::UtcNow -lt $deadline)
        if (-not $process) { throw 'The installed launcher did not expose a main window.' }
        $rootWindow=[FamilyLaw.QA.Window]::GetAncestor($process.MainWindowHandle,2)
        if ($rootWindow -eq [IntPtr]::Zero) { $rootWindow=$process.MainWindowHandle }
        $nativeMenu=[FamilyLaw.QA.Window]::GetMenu($rootWindow) -ne [IntPtr]::Zero
        $element=[System.Windows.Automation.AutomationElement]::FromHandle($rootWindow)
        $items=$element.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
        $controls=@(foreach ($item in $items) {
            $props=$item.Current
            $patterns=@($item.GetSupportedPatterns() | ForEach-Object ProgrammaticName)
            [ordered]@{name=$props.Name; type=$props.ControlType.ProgrammaticName; focusable=$props.IsKeyboardFocusable;
                offscreen=$props.IsOffscreen; invoke=$patterns -contains 'InvokePatternIdentifiers.Pattern'}
        })
        $shell=New-Object -ComObject WScript.Shell
        $activationRequested=$shell.AppActivate($process.Id)
        try { $element.SetFocus() } catch {}
        [FamilyLaw.QA.Window]::ActivateLauncher($rootWindow)
        Start-Sleep -Milliseconds 250
        $foreground=[FamilyLaw.QA.Window]::ForegroundProcess()
        $activated=$foreground -eq $process.Id
        $focus=@()
        for ($i=0; $i -lt 14; $i++) {
            if ([FamilyLaw.QA.Window]::ForegroundProcess() -ne $process.Id) { break }
            [System.Windows.Forms.SendKeys]::SendWait('{TAB}')
            Start-Sleep -Milliseconds 80
            $current=[System.Windows.Automation.AutomationElement]::FocusedElement.Current
            $focus+=@([ordered]@{name=$current.Name; type=$current.ControlType.ProgrammaticName; process=$current.ProcessId})
        }
        $action=@($controls | Where-Object {$_.name -ceq 'Open Local AI Chat' -and $_.type -ceq 'ControlType.Button' -and $_.focusable})
        $keyboardNamed=@($focus | Where-Object {$_.process -eq $process.Id -and $_.name -and $_.type -cne 'ControlType.Window'})
        $menuNames=@()
        if ($nativeMenu) {
            $menuNames+=@([FamilyLaw.QA.Window]::MenuNames($rootWindow))
        }
        $openedChat=$false
        $assistiveActionRequested=$false
        if ($activated -and [FamilyLaw.QA.Window]::ForegroundProcess() -eq $process.Id) {
            [System.Windows.Forms.SendKeys]::SendWait('%f')
            Start-Sleep -Milliseconds 500
            $processMatch=[System.Windows.Automation.PropertyCondition]::new(
                [System.Windows.Automation.AutomationElement]::ProcessIdProperty,[int]$process.Id)
            $menuMatch=[System.Windows.Automation.PropertyCondition]::new(
                [System.Windows.Automation.AutomationElement]::ControlTypeProperty,[System.Windows.Automation.ControlType]::MenuItem)
            $windows=[System.Windows.Automation.AutomationElement]::RootElement.FindAll(
                [System.Windows.Automation.TreeScope]::Children,$processMatch)
            $menuNames+=@(foreach ($window in $windows) {
                $items=$window.FindAll([System.Windows.Automation.TreeScope]::Descendants,$menuMatch)
                foreach($entry in $items){
                    if(-not $entry.Current.IsOffscreen){ $entry.Current.Name.Replace('&','') }
                }
            })
            if ($nativeMenu) {
                $menuNames+=@([FamilyLaw.QA.Window]::MenuNames($rootWindow))
            }
            if ('Open Local AI Chat' -cin $menuNames) {
                [System.Windows.Forms.SendKeys]::SendWait('l')
                $openedChat=Wait-LauncherChat $exe $beforeIds
            } else {
                [System.Windows.Forms.SendKeys]::SendWait('{ESC}')
            }
        }
        $assistiveOpenedChat=$false
        if (-not $openedChat -and $nativeMenu -and [FamilyLaw.QA.Window]::InvokeMenuItem($rootWindow,'File')) {
            Start-Sleep -Milliseconds 500
            $menuNames+=@([FamilyLaw.QA.Window]::MenuNames($rootWindow))
            $assistiveActionRequested=[FamilyLaw.QA.Window]::InvokeMenuItem($rootWindow,'Open Local AI Chat')
            if ($assistiveActionRequested) { $assistiveOpenedChat=Wait-LauncherChat $exe $beforeIds }
        }
        $requiredMenu=@('Open Local AI Chat','Try the Fictional Sample','Create New Case Corpus','Open Existing Case Corpus','Open Review Portal','About / Help')
        $menuNames=@($menuNames | Select-Object -Unique)
        $menuReady=@($requiredMenu | Where-Object {$_ -cnotin $menuNames}).Count -eq 0 -and $openedChat
        $status=if ($activated -and (($action -and $keyboardNamed) -or $menuReady)) {'pass'} else {'fail'}
        [ordered]@{status=$status; window_title=$element.Current.Name; focus_acquired=[bool]$activated;
            activation_requested=[bool]$activationRequested; foreground_pid=$foreground;
            launcher_pid=$process.Id; native_menu_bar=$nativeMenu;
            exposed_controls=$controls; tab_focus=$focus; chat_button_exposed=[bool]$action;
            accessible_keyboard_menu=$menuNames; chat_started_with_menu_access_key=$openedChat;
            chat_assistive_action_requested=$assistiveActionRequested; chat_started_with_assistive_action=$assistiveOpenedChat;
            scope='Windows UI Automation and real keyboard input for primary launcher actions'}
    } finally {
        foreach ($owned in @(Get-Process -Name $mainName -ErrorAction SilentlyContinue |
            Where-Object {$_.Id -notin $beforeIds -and $_.Path -eq $exe})) {
            if (-not $owned.HasExited) { Stop-Process -Id $owned.Id -Force }
        }
    }
}
function Wait-LauncherChat([string]$Executable,[int[]]$BeforeIds) {
    $pidHeader=if ($Jurisdiction -eq 'US-NH') {'X-NHFL-Service-Pid'} else {'X-MFL-Service-Pid'}
    $until=[DateTime]::UtcNow.AddSeconds(60)
    do {
        try {
            $health=Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8000/api/health' -TimeoutSec 2
            $servicePid=[int]$health.Headers[$pidHeader]
            $owner=Get-Process -Id $servicePid -ErrorAction Stop
            if ($health.StatusCode -eq 200 -and $owner.Path -eq $Executable -and $owner.Id -notin $BeforeIds) { return $true }
        } catch {}
        Start-Sleep -Milliseconds 400
    } while ([DateTime]::UtcNow -lt $until)
    return $false
}
function Test-Workbench($Registration,$Payload) {
    $exe=Join-Path $Registration.InstallLocation $Payload.app.Executable
    $beforeIds=@(Get-Process -Name $mainName -ErrorAction SilentlyContinue | ForEach-Object Id)
    $port=8384
    $origin="http://127.0.0.1:$port"
    $env:TEMP=$work
    $env:TMP=$work
    $env:PW_PACKAGE=Join-Path (Split-Path -Parent $Node) 'playwright-core'
    try {
        Start-LocalApp $Registration $Payload "--serve-local-api --port $port"
        $deadline=[DateTime]::UtcNow.AddMinutes(3)
        do {
            try { $ok=(Invoke-WebRequest -UseBasicParsing -Uri "$origin/api/health" -TimeoutSec 2).StatusCode -eq 200 }
            catch { $ok=$false; Start-Sleep -Milliseconds 500 }
        } while (-not $ok -and [DateTime]::UtcNow -lt $deadline)
        if (-not $ok) { throw 'Installed loopback workbench did not become healthy.' }
        $browserLog=Join-Path $out 'browser.log'
        & $Node $BrowserHarness $origin $out $Jurisdiction *> $browserLog
        if ($LASTEXITCODE) { throw "Installed Edge accessibility checks failed. See browser.log and browser.json." }
    } finally {
        foreach ($proc in @(Get-Process -Name $mainName -ErrorAction SilentlyContinue |
            Where-Object {$_.Id -notin $beforeIds -and $_.Path -eq $exe})) {
            if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
        }
    }
}
function Record-Launcher($Registration,$Payload) {
    try {
        $launcher=Test-Launcher $Registration $Payload
        $launcher | ConvertTo-Json -Depth 7 | Set-Content -LiteralPath (Join-Path $out 'launcher-uia.json') -Encoding UTF8
        $report.launcher_accessibility=$launcher.status
    } catch { $report.launcher_accessibility='fail'; $report.launcher_error=$_.Exception.Message }
}
$cert=$null
try {
    $makeappx=Tool 'makeappx.exe'
    $signtool=Tool 'signtool.exe'
    $new=Read-Payload $after 'candidate' ($mainName+'.LocalQA')
    $newVersion=$new.version
    if ($before) {
        $old=Read-Payload $before 'baseline' ($identity+'.Q')
        if ($newVersion -eq $old.version) {
            if ($newVersion.Revision -ge 65535) { throw 'No vNext diagnostic package revision is available.' }
            $newVersion=[version]::new($newVersion.Major,$newVersion.Minor,$newVersion.Build,($newVersion.Revision+1))
        }
        if ($newVersion -le $old.version) { throw 'The candidate must have a greater QA package version.' }
        $report.baseline_version=$old.version.ToString()
    }
    $report.candidate_source_version=$new.version.ToString()
    $report.candidate_installed_version=$newVersion.ToString()
    $cert=New-SelfSignedCertificate -Type Custom -Subject $publisher -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyUsage DigitalSignature -KeyExportPolicy NonExportable -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddDays(1) -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3','2.5.29.19={text}')
    $public=Join-Path $work 'qa-public.cer'
    Export-Certificate -Cert $cert -FilePath $public | Out-Null
    Import-Certificate -FilePath $public -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople' | Out-Null
    $newPackage=Sign-Payload $new $newVersion
    $report.qa_candidate_sha256=Digest $newPackage
    if ($LauncherOnly) {
        Add-AppxPackage -Path $newPackage
        $registration=Get-AppxPackage -Name $qaName
        if (-not $registration -or $registration.Version -ne $newVersion) { throw 'Wrong launcher-probe registration.' }
        $report.candidate_payload_files=Assert-Payload $registration $new
        Record-Launcher $registration $new
        if ($report.launcher_accessibility -ne 'pass') { exit 1 }
        exit 0
    }
    $oldPackage=Sign-Payload $old $old.version
    $report.qa_baseline_sha256=Digest $oldPackage
    Save-Receipt
    Add-AppxPackage -Path $oldPackage
    $oldInstall=Get-AppxPackage -Name $qaName
    if (-not $oldInstall -or $oldInstall.Version -ne $old.version) { throw 'Wrong baseline registration.' }
    $report.baseline_payload_files=Assert-Payload $oldInstall $old
    $baselineSmoke=Run-Smoke $oldInstall $old 'baseline-smoke'
    $sampleRoot=[IO.Path]::GetFullPath($baselineSmoke.sample_case_root)
    $expectedLocal=Join-Path $env:LOCALAPPDATA $mainName
    if (-not $sampleRoot.StartsWith($expectedLocal+'\',[StringComparison]::OrdinalIgnoreCase)) {
        throw 'The baseline did not create its fictional corpus under the expected application data root.'
    }
    $initialCorpus=@(Read-CorpusFixture $oldInstall $old 'baseline' $sampleRoot $expectedLocal)
    $registeredLocal=New-Item -ItemType Directory -Force -Path (Join-Path $env:LOCALAPPDATA ('Packages\'+$oldInstall.PackageFamilyName+'\LocalState'))
    $marker=Join-Path $registeredLocal.FullName 'fictional-upgrade-preference.txt'
    Set-Content -LiteralPath $marker -Value 'fictional preference written before in-place update'
    $markerDigest=Digest $marker
    Add-AppxPackage -Path $newPackage
    $current=Get-AppxPackage -Name $qaName
    if (-not $current -or $current.PackageFamilyName -cne $oldInstall.PackageFamilyName -or $current.Version -ne $newVersion -or
        $current.PackageFullName -ceq $oldInstall.PackageFullName) { throw 'In-place update did not change the installed version within the same family.' }
    $report.same_package_family=$true
    $report.candidate_payload_files=Assert-Payload $current $new
    $null=Run-Smoke $current $new 'upgraded-smoke'
    $upgradedCorpus=@(Read-CorpusFixture $current $new 'upgraded' $sampleRoot $expectedLocal)
    if (@(Compare-Object $initialCorpus $upgradedCorpus -CaseSensitive).Count -or (Digest $marker) -cne $markerDigest) {
        throw 'App-owned or package-local test data changed during the upgrade.'
    }
    $report.corpus_files_preserved=$upgradedCorpus.Count
    $report.local_state_sha256=$markerDigest
    $report.upgrade='pass'
    Save-Receipt
    Record-Launcher $current $new
    try {
        Test-Workbench $current $new
        $report.workbench_accessibility='pass'
    } catch { $report.workbench_accessibility='fail'; $report.workbench_error=$_.Exception.Message }
} catch { $report.error=$_.Exception.Message }
finally {
    try {
        $registered=Get-AppxPackage -Name $qaName
        if ($registered) { Remove-AppxPackage -Package $registered.PackageFullName -Confirm:$false }
        if ($cert) {
            foreach ($store in @('Cert:\LocalMachine\TrustedPeople','Cert:\CurrentUser\My')) {
                $item=Join-Path $store $cert.Thumbprint
                if (Test-Path -LiteralPath $item) { Remove-Item -LiteralPath $item -Force }
            }
        }
        if ((Get-AppxPackage -Name $qaName) -or ($before -and (Digest $before) -ne $BaselineSha256) -or
            (Digest $after) -ne $CandidateSha256) { throw 'Cleanup or original package preservation failed.' }
        $report.cleanup=$true
    } catch { $report.cleanup_error=$_.Exception.Message }
    Save-Receipt
    if ($LauncherOnly -and -not $report.cleanup) { exit 1 }
}
if (-not $report.cleanup -or $report.upgrade -ne 'pass' -or $report.launcher_accessibility -ne 'pass' -or
    $report.workbench_accessibility -ne 'pass') { exit 1 }
