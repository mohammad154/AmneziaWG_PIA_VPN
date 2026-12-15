# Build verification

The Finder release bundle was cross-built on Linux for Windows x64 using Go 1.25.14 and the MIT-licensed upstream client. The installed VPN engine is unchanged. The ZIP includes the official Wintun 0.14.1 AMD64 DLL and license; its source archive SHA-256 was checked.

Checks performed:

- `go test -race -count=1 ./pia ./piatest`: parser, rendered config, local mock registration/fallback, TLS chain and CN/SAN rejection, no proxy/redirect credential leaks, and fake sequential tester, including cancellation and stop failures.
- Windows `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...`: compilation only.
- Windows PE verification: AMD64 GUI EXE with a Windows manifest/resources, no Authenticode signature. ZIP CRC and inner EXE/DLL hashes checked.
- Public PIA catalog fetched without authentication: 215 regions and 490 native AWG registration server entries at the time of the check.

Not tested here: installing or running the UI on native Windows, Cloudflare speed measurements through Wintun, Windows Credential Manager behavior, actual PIA login/registration, or reachability from Iran. First native smoke test: install the ZIP as described, generate and test one location with low data limits, verify the tunnel stops, then try two locations in sequence. No PIA credentials are required for building or running unit tests.
