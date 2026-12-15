#Requires -Version 5.1
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Run this script from 64-bit PowerShell.' }
$files = @('PIA-AmneziaWG-Finder.exe','wintun.dll','WINTUN-LICENSE.txt','README.md','COPYING','THIRD-PARTY-NOTICES.txt')
foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $file) -PathType Leaf)) { throw "Missing package file: $file" }
}
if (Get-Process -Name 'PIA-AmneziaWG-Finder' -ErrorAction SilentlyContinue) {
    throw 'Disconnect and quit Finder from its system-tray icon before reinstalling.'
}
$manager = Get-Service -Name PIAAmneziaWGFinderManager -ErrorAction SilentlyContinue
if ($manager -and $manager.Status -ne 'Stopped') { throw 'The Finder manager is still running. Quit Finder before reinstalling.' }

$dest = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PIA AmneziaWG Finder'
if (Test-Path -LiteralPath $dest) {
    if ((Get-Item -LiteralPath $dest -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected link at installation path.' }
} else {
    New-Item -Path $dest -ItemType Directory | Out-Null
}
foreach ($file in $files) {
    $target = Join-Path $dest $file
    if ((Test-Path -LiteralPath $target) -and ((Get-Item -LiteralPath $target -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected link at installed file: $file"
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $target -Force
}
Write-Host "Installed. Open PIA-AmneziaWG-Finder.exe from: $dest"
