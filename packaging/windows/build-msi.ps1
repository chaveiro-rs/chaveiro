# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the MSI of one Windows release archive.
#
#   build-msi.ps1 -Version 0.1.0 -Architecture x64 -ProgramsDir <unpacked archive> -Output chaveiro.msi
#
# Needs `wix` (the WiX v6 dotnet tool) on the PATH, with the WixToolset.UI.wixext and
# WixToolset.Util.wixext extensions added: `dotnet tool install --global wix --version 6.0.2`,
# `wix extension add --global WixToolset.UI.wixext/6.0.2` and
# `wix extension add --global WixToolset.Util.wixext/6.0.2`.
[CmdletBinding()]
param(
    # The workspace version. An MSI version has three numeric fields, so 0.1.0-rc.1 makes an
    # MSI of version 0.1.0; the programs and the install receipt keep the whole version. The
    # MSIs of 0.1.0-rc.1, 0.1.0-rc.2 and 0.1.0 therefore replace each other in any order
    # (AllowSameVersionUpgrades in chaveiro.wxs): only `chaveiro update` tells which is newer.
    [Parameter(Mandatory)] [string] $Version,
    [Parameter(Mandatory)] [ValidateSet('x64', 'arm64')] [string] $Architecture,
    # The directory of the unpacked release archive: the six programs, the Linux
    # listener for WSL and the documents.
    [Parameter(Mandatory)] [string] $ProgramsDir,
    [Parameter(Mandatory)] [string] $Output
)

$ErrorActionPreference = 'Stop'

# Windows Installer reads the first three fields: major and minor up to 255, build up to 65535.
if ($Version -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,5})(-[0-9A-Za-z.-]+)?$' -or [int]$Matches[1] -gt 255 -or [int]$Matches[2] -gt 255 -or [int]$Matches[3] -gt 65535) {
    throw "(MSI version): expected major.minor.build with major and minor up to 255 and build up to 65535, with an optional pre-release suffix | received: $Version"
}
$msiVersion = $Version.Split('-')[0]

$programs = @('chaveiro', 'chaveiro-agent', 'chaveiro-browser-host', 'chaveiro-prompt', 'chaveiro-gui', 'chaveiro-wsl') | ForEach-Object { "$_.exe" }
$files = $programs + @('chaveiro-wsl-linux', 'LICENSE', 'README.md', 'CHANGELOG.md', 'THIRD-PARTY-LICENSES.txt')
foreach ($name in $files) {
    $path = Join-Path $ProgramsDir $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "(MSI contents): expected $name in the unpacked archive | received: no file at $path"
    }
}

# The wizard's licence page wants RTF: the LICENSE text in a fixed-width font, with the
# characters RTF reserves escaped.
$work = Join-Path ([IO.Path]::GetTempPath()) "chaveiro-msi-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $license = [IO.File]::ReadAllText((Join-Path $ProgramsDir 'LICENSE'))
    $escaped = $license.Replace('\', '\\').Replace('{', '\{').Replace('}', '\}')
    $body = ($escaped -split "`r?`n") -join "\par`n"
    $rtfPath = Join-Path $work 'LICENSE.rtf'
    [IO.File]::WriteAllText($rtfPath, "{\rtf1\ansi\deff0{\fonttbl{\f0\fmodern Courier New;}}\f0\fs18`n$body}", [Text.Encoding]::ASCII)

    # The receipt `chaveiro update` reads before it modifies this install. It says the install
    # came from the MSI, so an update downloads the MSI and runs it. Plain ASCII, no BOM.
    $target = if ($Architecture -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
    $receiptPath = Join-Path $work 'install-receipt.json'
    [IO.File]::WriteAllText($receiptPath, "{`"schema`":1,`"kind`":`"msi`",`"version`":`"$Version`",`"target`":`"$target`"}`n", [Text.Encoding]::ASCII)

    $wixSource = Join-Path $PSScriptRoot 'chaveiro.wxs'
    $outputPath = [IO.Path]::GetFullPath($Output)
    & wix build $wixSource `
        -arch $Architecture `
        -pdbtype none `
        -ext WixToolset.UI.wixext `
        -ext WixToolset.Util.wixext `
        -d "Version=$msiVersion" `
        -d "BinDir=$((Resolve-Path -LiteralPath $ProgramsDir).Path)" `
        -d "LicenseRtf=$rtfPath" `
        -d "ReceiptJson=$receiptPath" `
        -o $outputPath
    if ($LASTEXITCODE -ne 0) {
        throw "(wix build): expected exit status 0 | received: $LASTEXITCODE"
    }
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
