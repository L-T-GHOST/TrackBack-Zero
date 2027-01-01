# TrackBack Zero

**Local-first Windows 11 credential-exposure & software-origin investigator.**  
Harmless synthetic decoy files reveal when unfamiliar programs go looking for passwords — then trace process identity, origin clues, and evidence timelines without ever touching a real secret.

![.NET 10](https://img.shields.io/badge/.NET-10.0%20LTS-512BD4?logo=dotnet)
![Platform](https://img.shields.io/badge/Platform-Windows%2011%20x64-0078D6?logo=windows11)
![CI](https://github.com/L-T-GHOST/TrackBack-Zero/actions/workflows/ci.yml/badge.svg)
![Release](https://img.shields.io/badge/Release-v0.1%20(experimental)-orange)
![Privacy](https://img.shields.io/badge/Telemetry-Local--First%20%7C%20Zero%20Cloud-2EA043)

> **Experimental.** Do not install on a computer you rely on. Test inside a **Windows 11 virtual machine**.

---

## Live Demo / Pre-Built Download (Windows x64)

- **Interactive Showcase Site (Live Demo URL):** https://docs-eta-kohl.vercel.app
- **Pre-Built Release (`v0.1`):** https://github.com/L-T-GHOST/TrackBack-Zero/releases/tag/v0.1
- **Direct Zip Download (~100 MB, no .NET SDK needed):** https://github.com/L-T-GHOST/TrackBack-Zero/releases/download/v0.1/TrackBackZero-win-x64.zip
- **SHA-256:** `56a93c4f2545d6aee889c62223fb6bb22d4d20df21dc63fa8f8d79ec1a06df6b`
- **GitHub Actions Artifacts:** https://github.com/L-T-GHOST/TrackBack-Zero/actions → latest passing `ci` run → **Artifacts** → `TrackBackZero-windows`

> Keep each `.exe` together with the rest of the files in its folder. Opening `app\TrackBackZero.App.exe` alone shows the UI (monitoring reports unavailable until the service is installed via `scripts\`).

| Path inside the zip | Purpose |
|---|---|
| `app\TrackBackZero.App.exe` | WPF desktop UI (run as normal user, not administrator) |
| `publish\TrackBackZero.Service.exe` | Background Windows monitoring service |
| `publish\TrackBackZero.Setup.exe` | Decoy and setup CLI helper |
| `scripts\` | Install, enable, upgrade, uninstall, and Sysmon config scripts |
| `docs\` | User guide and release notes |

---

## Screenshots

| Overview & Alerts | Investigation & Origin Trail | Decoy Inventory |
|---|---|---|
| *[Add screenshot: `docs/screenshots/overview.png`]* | *[Add screenshot: `docs/screenshots/investigation.png`]* | *[Add screenshot: `docs/screenshots/decoys.png`]* |

---

## What Makes It Different

- **Synthetic Decoys Only:** Places 7 fake credential-lookalike files (`.txt`, `.csv`, `.json`, `.env`, `.ini`, `.config`, generic vault-export JSON) using random `Dummy-<hex>` values and reserved `.invalid` domains. Real credential stores (`AppData`, `.ssh`, `.aws`, `.azure`, `.kube`, `.gnupg`, `.docker`, `OneDrive*`) are explicitly denied.
- **Targeted Auditing:** Uses per-file SACLs and Windows Security Event `4663` on only registered decoy objects — no broad system-wide surveillance.
- **Honest Evidence & Origin Trail:** Captures `SHA-256`, Authenticode signature status/publisher, process tree, and Mark-of-the-Web (`Zone.Identifier`). Labels every fact as `Observed`, `Unavailable`, or `Unknown`.
- **Transparent Rule Scoring (`R001`–`R012`):** Deterministic review-priority score (`0–100`) with human-readable reasons. Never a black box or a malware verdict.
- **Human Control & Redaction:** No auto-delete or process killing. Reversible quarantine is off by default and requires two confirmations with one-time tokens. Exported reports automatically redact usernames and strip URL query tokens.
- **Zero Cloud / Zero API Keys:** Everything runs locally with evidence stored in `C:\ProgramData\TrackBackZero`.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Runtime | C# / .NET 10 LTS (`net10.0`, `net10.0-windows`) |
| Desktop UI | WPF (`TrackBackZero.App`) — 7 tabs |
| Service | `Microsoft.Extensions.Hosting.WindowsServices` `10.0.11` |
| IPC | Local Named Pipes (versioned, length-prefixed JSON) |
| Database | `Microsoft.Data.Sqlite` `10.0.11` + `SQLitePCLRaw.bundle_e_sqlite3` `3.0.3` |
| Telemetry | Windows Security Log (Event `4663`), optional Sysmon |
| Tests & CI | xUnit (`2.9.3`), GitHub Actions (`windows-latest`) |

---

## Build & Test (Windows 11, .NET 10 SDK)

```powershell
dotnet restore TrackBackZero.slnx
dotnet list TrackBackZero.slnx package --vulnerable --include-transitive
dotnet build TrackBackZero.slnx --no-restore -c Release
dotnet test TrackBackZero.slnx --no-build -c Release
```

Pushing to GitHub runs these exact steps in `.github/workflows/ci.yml`, publishes self-contained `win-x64` binaries, uploads the `TrackBackZero-windows` artifact, and updates the `v0.1` pre-release on `main`.

---

## Install (Windows 11 Virtual Machine Only)

If building from source instead of downloading the pre-built zip:

```powershell
dotnet publish src/TrackBackZero.Service -c Release -o publish
dotnet publish src/TrackBackZero.Setup -c Release -o publish
dotnet publish src/TrackBackZero.App -c Release -o publish-app
```

1. **Administrator:** `scripts\Setup-TrackBackZero.ps1 -Source .\publish`
2. **Normal user prompt:** run the `create-decoys` command printed by Step 1.
3. **Administrator:** `scripts\Enable-Monitoring.ps1 -Manifest <file> -UserProfile <folder>` (printed by Step 2).
4. **Normal user:** start `publish-app\TrackBackZero.App.exe` (or `app\TrackBackZero.App.exe` from the zip).

**Uninstall:** `scripts\Uninstall-TrackBackZero.ps1` (keeps evidence unless `-DeleteEvidence`).  
If PowerShell blocks scripts: `powershell -ExecutionPolicy Bypass -File <script> ...`

---

## Configuration / Environment Variables

TrackBack Zero **does not require any `.env` file, API keys, or cloud credentials**. Configuration is handled locally via `AppConfig` and PowerShell setup flags (such as `-EnableCommandLine` on `Setup-TrackBackZero.ps1`, optional Sysmon config in `scripts/sysmon-config.xml`).

---

## Project Structure

```text
TrackBack-Zero/
├── src/
│   ├── TrackBackZero.App/       # WPF desktop UI (7 tabs)
│   ├── TrackBackZero.Core/      # Decoys, Event 4663 & Sysmon parsers, Origin, RuleEngine, Quarantine, ReportBuilder
│   ├── TrackBackZero.Data/      # SQLite store, schema v1–v3 migrations, retention, allowlist, quarantine records
│   ├── TrackBackZero.Service/   # Windows Worker Service, SecurityLogSource, Authenticode, PipeServer
│   └── TrackBackZero.Setup/     # CLI helper for decoy creation & manifest generation
├── tests/
│   └── TrackBackZero.Tests/     # 28 xUnit unit tests across 11 test files
├── scripts/                     # Setup, Enable-Monitoring, Upgrade, Uninstall, New-Package, sysmon-config.xml
├── docs/                        # USER_GUIDE.md, RELEASE_NOTES.md
├── .github/workflows/ci.yml     # Build, vulnerability scan, test, package & pre-release workflow
├── Directory.Build.props        # Shared .NET build settings
└── TrackBackZero.slnx           # Solution file
```

---

## Documentation

- [User Guide](docs/USER_GUIDE.md)
- [Release Notes](docs/RELEASE_NOTES.md)
- [Team Info & Hackathon Submission Pack](hackathon_submission/) *(local/optional — see `.gitignore`)*
