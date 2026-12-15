#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    $env:GOTOOLCHAIN = 'local'
    $env:GOTELEMETRY = 'off'
    $env:GOOS = 'windows'
    $env:GOARCH = 'amd64'
    $env:CGO_ENABLED = '0'
    $deps = Join-Path $PSScriptRoot '.finder-deps'
    $out = Join-Path $PSScriptRoot 'dist\finder'
    New-Item -ItemType Directory -Force $deps,$out | Out-Null
    $archive = Join-Path $deps 'wintun-0.14.1.zip'
    if ($env:WINTUN_ZIP) { $archive = $env:WINTUN_ZIP }
    if (-not (Test-Path $archive)) {
        if ($env:WINTUN_ZIP) { throw 'WINTUN_ZIP does not exist.' }
        Invoke-WebRequest -UseBasicParsing 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile "$archive.part"
        Move-Item "$archive.part" $archive
    }
    if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51') {
        throw 'The Wintun archive SHA-256 did not match. Refusing to build.'
    }
    Expand-Archive $archive -DestinationPath (Join-Path $deps 'unpack') -Force
    & go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64 --in packaging/winres.json --out finder_resources
    if ($LASTEXITCODE -ne 0) { throw 'Resource compilation failed.' }
    & go build -mod=readonly -trimpath '-ldflags=-H windowsgui -s -w' -o (Join-Path $out 'PIA-AmneziaWG-Finder.exe') .
    if ($LASTEXITCODE -ne 0) { throw 'Go build failed.' }
    Copy-Item (Join-Path $deps 'unpack\wintun\bin\amd64\wintun.dll') $out
    Copy-Item (Join-Path $deps 'unpack\wintun\LICENSE.txt') (Join-Path $out 'WINTUN-LICENSE.txt')
    Copy-Item Install-Finder.ps1,README.md,COPYING,THIRD-PARTY-NOTICES.txt,docs/BUILD-VERIFICATION.md $out
    $files = @('PIA-AmneziaWG-Finder.exe','wintun.dll')
    $sum = foreach ($file in $files) { (Get-FileHash (Join-Path $out $file) -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $file }
    $sum | Set-Content (Join-Path $out 'SHA256SUMS.txt') -Encoding Ascii
    Compress-Archive -Path (Join-Path $out '*') -DestinationPath (Join-Path $PSScriptRoot 'dist\PIA-AmneziaWG-Finder-Windows-x64.zip') -Force
} finally {
    Pop-Location
}
