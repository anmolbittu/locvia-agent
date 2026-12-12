# Locvia portable agent (2.1 developer beta)

Go standard-library implementation of the existing Cloud Beta HTTP agent protocol.
No Node/npm is required by users of the bundled Windows build. On startup it opens a private loopback-only browser UI. No native system tray yet. Exit from the local UI to stop sharing. The hosted dashboard still owns the projects, permissions, and preview URLs. Use Get started to download the latest public release and Quick share to select approved ports.

## Develop locally
Install Go 1.23+ (a currently supported Go release is recommended). Use a verified Cloudflare Windows amd64 executable. See `../START-HERE.md` for the build and publication process. Build script copies the third-party executable into `assets/` before compiling and removes it afterward. The source archive intentionally does not contain cloudflared or a trusted publisher key.

`go test ./...` tests the approved local HTTP forwarding, static path protection, local UI origin checks, and release signature validation.

For dev testing with a build that has no bundled tunnel runtime, run from PowerShell:
`.\Locvia.exe --cloudflared C:\Locvia\tools\cloudflared.exe --web https://YOUR-SITE.netlify.app`

Do not distribute that dev binary as standalone. A bundled release does not require command-line flags. Use the provided build script, which pins the correct API/dashboard URLs.

## Known limits
HTTP/1 request-response only, 2 MiB each direction, no HMR WebSockets, SSE, long-lived streams or native console/desktop app sharing. Supports localhost IPv4 HTTP listeners only (old Node agent remains available for approved private LAN targets). Device token memory only, max 24 hours. Local agent UI must be reopened manually if closed; no Windows tray or service yet. Do not expose production data. No Windows runtime or real cloud tunnel end-to-end test was run in the build environment.
