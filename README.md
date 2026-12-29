# TrackBack Zero

Local Windows 11 investigation aid: decoy files reveal programs that go looking for passwords.

**Experimental.** Not yet tested as an installed product. Do not use it on a computer you rely on.

Build and test (Windows 11, .NET 10 SDK):

    dotnet restore TrackBackZero.slnx
    dotnet list TrackBackZero.slnx package --vulnerable --include-transitive
    dotnet test TrackBackZero.slnx

Pushing to GitHub runs the same steps through `.github/workflows/ci.yml`.

## Install (Windows 11 virtual machine only for now)

    dotnet publish src/TrackBackZero.Service -c Release -o publish
    dotnet publish src/TrackBackZero.Setup -c Release -o publish

1. Administrator: `scripts\Setup-TrackBackZero.ps1 -Source .\publish`
2. Normal prompt: run the `create-decoys` command that step 1 prints.
3. Administrator: `scripts\Enable-Monitoring.ps1 -Manifest <file> -UserProfile <folder>` (both printed by step 2).

User guide: `docs/USER_GUIDE.md`. Release notes: `docs/RELEASE_NOTES.md`.

Interface (run as the monitored user, not as administrator): `dotnet publish src/TrackBackZero.App -c Release -o publish-app`, then start `publish-app\TrackBackZero.App.exe`.

Remove: `scripts\Uninstall-TrackBackZero.ps1` (keeps evidence unless `-DeleteEvidence`).
If PowerShell blocks scripts: `powershell -ExecutionPolicy Bypass -File <script> ...`
