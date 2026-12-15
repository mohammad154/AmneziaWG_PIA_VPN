#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
export GOTOOLCHAIN=local GOTELEMETRY=off
wintun_sha=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
zipfile="${WINTUN_ZIP:-.finder-deps/wintun-0.14.1.zip}"
mkdir -p .finder-deps dist/finder
if [ ! -f "$zipfile" ]; then
  [ "$zipfile" = .finder-deps/wintun-0.14.1.zip ] || { echo "WINTUN_ZIP does not exist" >&2; exit 1; }
  curl --fail --show-error --silent --location --max-time 90 https://www.wintun.net/builds/wintun-0.14.1.zip -o "$zipfile.part"
  mv "$zipfile.part" "$zipfile"
fi
printf '%s  %s\n' "$wintun_sha" "$zipfile" | sha256sum -c -
export GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)"
go run github.com/tc-hib/go-winres@v0.3.3 make --arch amd64 --in packaging/winres.json --out finder_resources
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-H windowsgui -s -w" -o dist/finder/PIA-AmneziaWG-Finder.exe .
unzip -p "$zipfile" wintun/bin/amd64/wintun.dll > dist/finder/wintun.dll
unzip -p "$zipfile" wintun/LICENSE.txt > dist/finder/WINTUN-LICENSE.txt
cp Install-Finder.ps1 README.md COPYING THIRD-PARTY-NOTICES.txt docs/BUILD-VERIFICATION.md dist/finder/
(
  cd dist/finder
  sha256sum PIA-AmneziaWG-Finder.exe wintun.dll > SHA256SUMS.txt
  rm -f ../PIA-AmneziaWG-Finder-Windows-x64.zip
  zip -q -9 ../PIA-AmneziaWG-Finder-Windows-x64.zip PIA-AmneziaWG-Finder.exe wintun.dll WINTUN-LICENSE.txt Install-Finder.ps1 README.md COPYING THIRD-PARTY-NOTICES.txt BUILD-VERIFICATION.md SHA256SUMS.txt
)
