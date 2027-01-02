# SPDX-License-Identifier: GPL-3.0-or-later
#
# Installs an MSI quietly, checks what it left, reinstalls it over a running agent to see the
# installer stop it, upgrades it to a second MSI and uninstalls that. Run it elevated, on a machine where chaveiro is not
# installed and no agent of your account runs: it uses the real %ProgramFiles%\chaveiro, the
# machine PATH and your account's control pipe, and leaves them as it found them.
#
#   smoke-msi.ps1 -Msi chaveiro.msi -Version 0.1.0-rc.1 -NextMsi next.msi -NextVersion 0.1.0-rc.2
#
# The second MSI has the same three numbers in its version, as the next candidate and the
# release have. Windows Installer decides which files to copy before it removes the old
# product, so an upgrade that leaves the version as it is could end with a file missing.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Msi,
    # The version every program must print.
    [Parameter(Mandatory)] [string] $Version,
    # An MSI built from the same programs, and the version of its install receipt.
    [Parameter(Mandatory)] [string] $NextMsi,
    [Parameter(Mandatory)] [string] $NextVersion
)

$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path -LiteralPath $Msi).Path
$NextMsi = (Resolve-Path -LiteralPath $NextMsi).Path
# What an MSI can carry of the version: its three numbers.
$msiVersion = $Version.Split('-')[0]
$installDirectory = Join-Path $env:ProgramFiles 'chaveiro'
$logDirectory = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$programs = @('chaveiro', 'chaveiro-agent', 'chaveiro-browser-host', 'chaveiro-prompt', 'chaveiro-gui', 'chaveiro-wsl')
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$machinePathKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'

function Fail([string] $what, [string] $expected, [string] $received) {
    throw "($what): expected $expected | received: $received"
}

function Invoke-Msiexec([string] $label, [string[]] $arguments, [string] $interface = '/qn') {
    $log = Join-Path $logDirectory "chaveiro-msi-$label.log"
    $process = Start-Process -FilePath msiexec.exe -ArgumentList ($arguments + @($interface, '/norestart', '/l*v', "`"$log`"")) -Wait -PassThru
    if ($process.ExitCode -ne 0) {
        if (Test-Path $log) { Get-Content $log -Tail 60 | Write-Host }
        # 3010 is "success, a restart is needed": a program was in use and not closed.
        Fail "msiexec $label" 'exit status 0, no restart needed' "$($process.ExitCode) (log: $log)"
    }
}

# What `program --version` prints. `&` neither waits for nor captures a program built for
# the Windows subsystem, such as the agent, so the process is started and read by hand.
function Get-VersionText([string] $program) {
    $start = New-Object Diagnostics.ProcessStartInfo $program, '--version'
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($start)
    $output = $process.StandardOutput.ReadToEnd()
    $errors = $process.StandardError.ReadToEnd()
    $process.WaitForExit()
    if ($process.ExitCode -ne 0) {
        Fail "$program --version" 'exit status 0' "$($process.ExitCode): $errors"
    }
    return $output.Trim()
}

# The rows of the MSI's Upgrade table: the products it replaces or refuses to replace.
function Get-UpgradeRows([string] $msi) {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.OpenDatabase($msi, 0)
    $view = $database.OpenView('SELECT VersionMin, VersionMax, Attributes FROM Upgrade')
    [void] $view.Execute()
    $rows = @()
    while ($record = $view.Fetch()) {
        $rows += [pscustomobject]@{
            VersionMin = $record.StringData(1)
            VersionMax = $record.StringData(2)
            Attributes = [int] $record.StringData(3)
        }
    }
    [void] $view.Close()
    return $rows
}

# The receipt `chaveiro update` reads: this install came from the MSI of `version`.
function Test-Receipt([string] $version) {
    $receiptPath = Join-Path $installDirectory 'install-receipt.json'
    if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
        Fail 'install receipt' "install-receipt.json in $installDirectory" 'missing'
    }
    $text = (Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8).Trim()
    $receipt = $text | ConvertFrom-Json
    if ($receipt.schema -ne 1 -or $receipt.kind -ne 'msi' -or $receipt.version -ne $version -or $receipt.target -notmatch '-pc-windows-msvc$') {
        Fail 'install receipt' "schema 1, kind msi, version $version, a windows-msvc target" $text
    }
}

# The installs of chaveiro that Windows lists in Apps & features.
function Get-RegisteredInstalls {
    @(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'chaveiro' })
}

function Get-MachinePathEntries {
    $path = (Get-ItemProperty -Path $machinePathKey -Name Path).Path
    return $path -split ';' | Where-Object { $_ }
}

function Test-OnMachinePath {
    return [bool] ((Get-MachinePathEntries | ForEach-Object { $_.TrimEnd('\') }) -contains $installDirectory)
}

if (Test-Path -LiteralPath $installDirectory) {
    Fail 'install directory before the test' 'none, a clean runner' "$installDirectory exists"
}
if (Test-OnMachinePath) {
    Fail 'machine PATH before the test' "no $installDirectory entry" 'one is there'
}
# An MSI of the same version, from a pull request or a branch, must replace the release one
# and not sit beside it: the row that finds the older products has to include this version.
$msidbUpgradeAttributesVersionMaxInclusive = 0x200
$replacesSameVersion = Get-UpgradeRows $Msi | Where-Object {
    $_.VersionMax -eq $msiVersion -and ($_.Attributes -band $msidbUpgradeAttributesVersionMaxInclusive)
}
if (-not $replacesSameVersion) {
    Fail 'MSI upgrade table' "a row for products up to and including $msiVersion (AllowSameVersionUpgrades)" ((Get-UpgradeRows $Msi | ForEach-Object { "max=$($_.VersionMax) attributes=$($_.Attributes)" }) -join '; ')
}
$runValueBefore = (Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue).'chaveiro-agent'

$installed = $false
# The MSI that is installed, for the uninstall.
$current = $Msi
try {
    Invoke-Msiexec 'install' @('/i', "`"$Msi`"")
    $installed = $true

    foreach ($program in $programs) {
        $path = Join-Path $installDirectory "$program.exe"
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            Fail "$program" "a file in $installDirectory" "no file at $path"
        }
        # chaveiro-wsl names its role after the version: "(listener)" or "(relay)".
        $output = Get-VersionText $path
        Write-Host $output
        if ($output -ne "$program $Version" -and -not $output.StartsWith("$program $Version (")) {
            Fail "$program --version" "$program $Version" $output
        }
    }
    foreach ($document in 'chaveiro-wsl-linux', 'LICENSE', 'README.md', 'CHANGELOG.md', 'THIRD-PARTY-LICENSES.txt') {
        if (-not (Test-Path -LiteralPath (Join-Path $installDirectory $document))) {
            Fail 'installed files' "$document in $installDirectory" 'missing'
        }
    }
    Test-Receipt $Version

    if (-not (Test-OnMachinePath)) {
        Fail 'machine PATH after the install' "an entry for $installDirectory" ((Get-MachinePathEntries) -join ';')
    }

    # No per-user state: the start at login stays with `chaveiro autostart enable`.
    $runValueAfter = (Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue).'chaveiro-agent'
    if ($runValueAfter -ne $runValueBefore) {
        Fail 'Run value of the installing user' "unchanged ($runValueBefore)" "$runValueAfter"
    }

    # A running agent is stopped before the programs are replaced: Restart Manager cannot
    # see it, so the installer asks it through its control channel. The agent runs from the
    # install with its files in a directory of its own, and a reinstall of the same MSI must
    # end it. The installer's StopAgent action does not see this script's environment, so the
    # agent keeps the default pipe, the one `chaveiro stop` finds. The agent restricts access
    # to its own process: it is found through Win32_Process, which does not need that access.
    $controlPipe = "\\.\pipe\chaveiro-$($env:USERNAME)-control"
    if (Test-Path -LiteralPath $controlPipe) {
        Fail 'control pipe before the agent starts' "none, no other agent of $($env:USERNAME)" "$controlPipe exists"
    }
    # The installer's log shows what the stop prints as the program wrote it. WixQuietExec
    # reads the output as the ANSI code page, so the action passes --ansi-code-page; a log
    # with `nÃ£o` for `não` fails here. With no agent running, a reinstall logs the same
    # sentence as the installed `chaveiro` prints for itself, in whatever language this
    # machine gives it (English on a runner, so the check is the strongest on a localized
    # system, and the sentence is not written down here).
    $ansiCodePage = [int] (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').ACP
    try { [Text.Encoding]::RegisterProvider([Text.CodePagesEncodingProvider]::Instance) } catch { }
    $ansi = [Text.Encoding]::GetEncoding($ansiCodePage)
    $stopStart = New-Object Diagnostics.ProcessStartInfo (Join-Path $installDirectory 'chaveiro.exe'), 'stop --force --ansi-code-page'
    $stopStart.RedirectStandardOutput = $true
    $stopStart.StandardOutputEncoding = $ansi
    $stopStart.UseShellExecute = $false
    $stopStart.CreateNoWindow = $true
    $stopProcess = [Diagnostics.Process]::Start($stopStart)
    $stopPrinted = $stopProcess.StandardOutput.ReadToEnd().Trim()
    $stopProcess.WaitForExit()
    if ($stopProcess.ExitCode -ne 0 -or -not $stopPrinted) {
        Fail 'chaveiro stop --force --ansi-code-page with no agent' 'exit status 0 and a sentence' "exit status $($stopProcess.ExitCode), printed: '$stopPrinted'"
    }
    Invoke-Msiexec 'reinstall-no-agent' @('/i', "`"$Msi`"", 'REINSTALL=ALL', 'REINSTALLMODE=vomus')
    $noAgentLog = Join-Path $logDirectory 'chaveiro-msi-reinstall-no-agent.log'
    if ([IO.File]::ReadAllText($noAgentLog, $ansi) -notmatch ('WixQuietExec:\s*' + [regex]::Escape($stopPrinted))) {
        Fail 'install log of the stop with no agent' "a WixQuietExec line with '$stopPrinted' as the program printed it" "no such line (log: $noAgentLog)"
    }
    $agentPath = Join-Path $installDirectory 'chaveiro-agent.exe'
    function Get-InstalledAgentIds {
        @(Get-CimInstance Win32_Process -Filter "Name = 'chaveiro-agent.exe'" | Where-Object { $_.ExecutablePath -eq $agentPath } | ForEach-Object { $_.ProcessId })
    }
    $browserHost = $null
    $agentSandbox = Join-Path $logDirectory "chaveiro-msi-agent-$([guid]::NewGuid().ToString('N'))"
    try {
        $variables = [ordered]@{ CHAVEIRO_CONFIG_DIR = 'config'; CHAVEIRO_CACHE_DIR = 'cache'; CHAVEIRO_STATE_DIR = 'state' }
        foreach ($directory in $variables.Values) { New-Item -ItemType Directory -Path (Join-Path $agentSandbox $directory) | Out-Null }
        foreach ($variable in $variables.Keys) { Set-Item -Path "Env:$variable" -Value (Join-Path $agentSandbox $variables[$variable]) }
        try { Start-Process -FilePath $agentPath -WindowStyle Hidden } finally { foreach ($variable in $variables.Keys) { Remove-Item -Path "Env:$variable" } }
        $deadline = (Get-Date).AddSeconds(20)
        while (-not (Test-Path -LiteralPath $controlPipe) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
        if (-not (Test-Path -LiteralPath $controlPipe)) {
            Fail 'agent start' "the control pipe $controlPipe within 20s" "none (agent.log: $(Get-Content -ErrorAction SilentlyContinue (Join-Path $agentSandbox 'state\agent.log')))"
        }
        if (-not (Get-InstalledAgentIds)) { Fail 'agent process' "a chaveiro-agent running $agentPath" 'none' }
        # A browser with the extension's port open: the host it started has to end with the
        # agent, or its file would be in use when the installer replaces it.
        $hostStart = New-Object Diagnostics.ProcessStartInfo (Join-Path $installDirectory 'chaveiro-browser-host.exe')
        $hostStart.RedirectStandardInput = $true
        $hostStart.RedirectStandardOutput = $true
        $hostStart.UseShellExecute = $false
        $hostStart.CreateNoWindow = $true
        $browserHost = [Diagnostics.Process]::Start($hostStart)
        foreach ($message in '{"id":1,"request":"hello","oldest":1,"newest":1}', '{"id":2,"request":"challenge"}') {
            $body = [Text.Encoding]::UTF8.GetBytes($message)
            $frame = [byte[]] ([BitConverter]::GetBytes([uint32] $body.Length) + $body)
            $browserHost.StandardInput.BaseStream.Write($frame, 0, $frame.Length)
            $browserHost.StandardInput.BaseStream.Flush()
            $reader = New-Object IO.BinaryReader $browserHost.StandardOutput.BaseStream
            $answer = [Text.Encoding]::UTF8.GetString($reader.ReadBytes($reader.ReadUInt32()))
            if ($answer -match '"response":"error"') { Fail "browser host's answer to $message" 'no error' $answer }
        }
        Invoke-Msiexec 'reinstall' @('/i', "`"$Msi`"", 'REINSTALL=ALL', 'REINSTALLMODE=vomus')
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-InstalledAgentIds) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
        if (Get-InstalledAgentIds) {
            Fail 'agent after the reinstall' 'stopped by the installer' "still running, pid $((Get-InstalledAgentIds) -join ', ') (log: $(Join-Path $logDirectory 'chaveiro-msi-reinstall.log'))"
        }
        if (-not $browserHost.WaitForExit(5000)) {
            Fail 'browser host after the reinstall' 'ended with the agent' "still running, pid $($browserHost.Id)"
        }
    }
    finally {
        if ($browserHost -and -not $browserHost.HasExited) { $browserHost.Kill() }
        # Only an agent this script started, if the installer did not stop it.
        Get-InstalledAgentIds | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $agentSandbox -Recurse -Force -ErrorAction SilentlyContinue
    }

    # The install is closed: ordinary users can read and run it and cannot write it.
    $writeRights = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    $users = New-Object Security.Principal.SecurityIdentifier ([Security.Principal.WellKnownSidType]::BuiltinUsersSid, $null)
    # Asked for as SIDs: an account name in the list may not resolve on the runner.
    $rules = (Get-Acl -LiteralPath $installDirectory).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    $writable = $rules | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference -eq $users -and ($_.FileSystemRights -band $writeRights)
    }
    if ($writable) {
        Fail 'install directory access' 'no write right for BUILTIN\Users' ($writable | ForEach-Object { "$($_.IdentityReference) $($_.FileSystemRights)" })
    }

    # The upgrade from one candidate to the next: the new product replaces the old one, with
    # every file there and the receipt of the new version. It is run as `chaveiro update` runs
    # it, with a command of the install waiting: closed by the installer, as Windows does
    # without MSIRMSHUTDOWN=2, the update would leave the agent stopped and say nothing (#725).
    $before = @(Get-ChildItem -LiteralPath $installDirectory | ForEach-Object { $_.Name } | Sort-Object)
    $waitingStart = New-Object Diagnostics.ProcessStartInfo (Join-Path $installDirectory 'chaveiro.exe'), 'git-credential get'
    $waitingStart.RedirectStandardInput = $true
    $waitingStart.UseShellExecute = $false
    $waitingStart.CreateNoWindow = $true
    $waitingCommand = [Diagnostics.Process]::Start($waitingStart)
    try {
        # It waits for its input; one that ended by itself would prove nothing.
        if ($waitingCommand.WaitForExit(2000)) {
            Fail 'command before the upgrade' 'chaveiro git-credential waiting for its input' "ended with $($waitingCommand.ExitCode)"
        }
        Invoke-Msiexec 'upgrade' @('/i', "`"$NextMsi`"", 'MSIRMSHUTDOWN=2') '/passive'
        $current = $NextMsi
        if ($waitingCommand.HasExited) {
            Fail 'command that waits for the upgrade' 'still running' ('closed with 0x{0:X8}' -f $waitingCommand.ExitCode)
        }
    }
    finally {
        if (-not $waitingCommand.HasExited) { $waitingCommand.Kill(); $waitingCommand.WaitForExit() }
    }
    $after = @(Get-ChildItem -LiteralPath $installDirectory | ForEach-Object { $_.Name } | Sort-Object)
    if (($after -join ', ') -ne ($before -join ', ')) {
        Fail 'files after the upgrade' ($before -join ', ') ($after -join ', ')
    }
    Test-Receipt $NextVersion
    $registered = Get-RegisteredInstalls
    if ($registered.Count -ne 1) {
        Fail 'installs registered after the upgrade' 'one' "$($registered.Count): $(($registered | ForEach-Object { $_.PSChildName }) -join ', ')"
    }
    if (-not (Test-OnMachinePath)) {
        Fail 'machine PATH after the upgrade' "an entry for $installDirectory" ((Get-MachinePathEntries) -join ';')
    }
}
finally {
    if ($installed) {
        Invoke-Msiexec 'uninstall' @('/x', "`"$current`"")
    }
}

if (Test-Path -LiteralPath $installDirectory) {
    Fail 'install directory after the uninstall' 'removed' "$installDirectory still exists: $((Get-ChildItem $installDirectory).Name -join ', ')"
}
if (Test-OnMachinePath) {
    Fail 'machine PATH after the uninstall' "no $installDirectory entry" 'it is still there'
}
Write-Host "MSI smoke test passed: $Msi"
