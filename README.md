# TrackBack Zero

Local Windows 11 investigation aid: decoy files reveal programs that go looking for passwords.

**Experimental.** Do not use it on a computer you rely on.

## Download pre-built executables (Windows x64)

Self-contained Windows x64 builds are published under **Releases** and **Actions Artifacts** (compiled `.exe` files are not committed to the `Code` tab):

- **Release page (easiest):** https://github.com/L-T-GHOST/TrackBack-Zero/releases/tag/v0.1
- **Direct zip download:** https://github.com/L-T-GHOST/TrackBack-Zero/releases/download/v0.1/TrackBackZero-win-x64.zip (`~100 MB`, experimental & unsigned)
- **SHA-256:** `56a93c4f2545d6aee889c62223fb6bb22d4d20df21dc63fa8f8d79ec1a06df6b`
- **From repo home page:** Right sidebar → **Releases** → **TrackBack Zero 0.1 (experimental)** → **Assets** → `TrackBackZero-win-x64.zip`
- **GitHub Actions build artifacts:** https://github.com/L-T-GHOST/TrackBack-Zero/actions → open the latest passing `ci` run → **Artifacts** → `TrackBackZero-windows`

No `.NET 10 SDK` install is needed to run the pre-built release. Keep each `.exe` together with the rest of the files in its folder (these are self-contained folders, not single-file `.exe`s).

| Path inside the zip | Purpose |
|---|---|
| `app\TrackBackZero.App.exe` | WPF desktop UI (run as normal user, not administrator) |
| `publish\TrackBackZero.Service.exe` | Background Windows monitoring service |
| `publish\TrackBackZero.Setup.exe` | Decoy and setup CLI helper |
| `scripts\` | Install, enable, upgrade, uninstall, and Sysmon config scripts |
| `docs\` | User guide and release notes |

> Opening `TrackBackZero.App.exe` on its own only shows the UI (monitoring reports unavailable until the service is installed). Run the `scripts\` service installation in a **Windows 11 virtual machine** only.

## Build and test (Windows 11, .NET 10 SDK)

    dotnet restore TrackBackZero.slnx
    dotnet list TrackBackZero.slnx package --vulnerable --include-transitive
    dotnet test TrackBackZero.slnx

Pushing to GitHub runs the same steps through `.github/workflows/ci.yml`, builds the self-contained Windows x64 binaries, uploads the `TrackBackZero-windows` artifact, and updates the `v0.1` pre-release on pushes to `main`.

## Install (Windows 11 virtual machine only for now)

If building from source instead of using the pre-built zip:

    dotnet publish src/TrackBackZero.Service -c Release -o publish
    dotnet publish src/TrackBackZero.Setup -c Release -o publish

1. Administrator: `scripts\Setup-TrackBackZero.ps1 -Source .\publish`
2. Normal prompt: run the `create-decoys` command that step 1 prints.
3. Administrator: `scripts\Enable-Monitoring.ps1 -Manifest <file> -UserProfile <folder>` (both printed by step 2).

User guide: `docs/USER_GUIDE.md`. Release notes: `docs/RELEASE_NOTES.md`.

Interface (run as the monitored user, not as administrator): `dotnet publish src/TrackBackZero.App -c Release -o publish-app`, then start `publish-app\TrackBackZero.App.exe` (or run `app\TrackBackZero.App.exe` from the pre-built zip).

Remove: `scripts\Uninstall-TrackBackZero.ps1` (keeps evidence unless `-DeleteEvidence`).
If PowerShell blocks scripts: `powershell -ExecutionPolicy Bypass -File <script> ...`
