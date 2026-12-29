# TrackBack Zero user guide

**Draft for version 0.x. It describes the code as written; it has not yet been built or tested on Windows.**

## What it does
TrackBack Zero places fake "password" files on your computer. They contain made-up data that works nowhere.
No ordinary task needs them, so when a program reads one, you get an alert showing which program it was.

It is an investigation aid. It does not block, stop or remove anything on its own, and it is not antivirus.
**An empty alert list does not prove your computer is clean.**

## Requirements
- Windows 11, 64-bit, with 500 MB free. Use a test virtual machine for now.
- An administrator account to install.
- The .NET 10 SDK to build it (see `README.md`).

## Install
Build first (`README.md`), then:
1. **As administrator:** `scripts\Setup-TrackBackZero.ps1 -Source .\publish`
2. **As the person to be monitored (normal prompt):** run the `create-decoys` command that step 1 prints.
3. **As administrator:** run `scripts\Enable-Monitoring.ps1` with the file and folder that step 2 prints.

Each script shows what it will change and asks before doing it. Add `-EnableCommandLine` in step 1 only if you
want command lines recorded: Windows then writes **every** program's command line to its Security log, and these
can contain sensitive text.

The decoys are placed in two folders in your user folder, `Account Backup` and `Project Config`.
**Do not open them** unless you want to test an alert, and never put real passwords in them.

## Interrupted quarantine
If the computer stops during a quarantine, the item shows as Failed unless the move had finished. The program
may still be next to its old location with `.tbz-` and a code added to its name; rename it back to use it.

## Upgrade
Close the app, then **as administrator:** `scripts\Upgrade-TrackBackZero.ps1 -Source <new publish folder>`.
It backs up first and puts the old version back if the new one does not stay running.

## The app
Run it as the monitored user. The line at the top always says whether monitoring is active.

| Tab | What you find there |
|---|---|
| Overview | Open alert counts, the last event and the newest alerts |
| Alerts | Every alert, with search |
| Investigation | What happened, the program, its origin, why it was ranked, and a timeline |
| Decoys | Each decoy and whether it is unchanged, modified or missing |
| Settings | What is collected, pause and resume, delete history |
| Expected | Programs you marked as expected, with revoke |
| Quarantine | Programs you moved aside, with restore |

### Reading an alert
The priority (Low to "Review first") says what to look at first. It is **not** proof of malware.
Each entry says whether it was observed, inferred or uncertain. "Unknown" and "Unavailable" mean exactly that.

Questions to ask:
- Do you recognise the program and where it is stored?
- Is it signed, and by whom? A signature shows who signed it, not that it is safe.
- Were you doing something that reads many files, such as a backup, search or antivirus scan?

If you think a program is harmful, do not enter passwords on this computer. Ask someone you trust or a security
professional, and change important passwords from a different device.

### Mark as expected
Keeps the evidence. If you also choose to remember it, later reads by **that exact file** of **that decoy** rank
lower. A changed file is not treated as expected. You can undo it.

### Export a report
Preview first, then save. User names in paths and the detail part of web addresses are hidden. This cannot
catch everything, so read the report before sharing it. Nothing is sent automatically.

### Pause
Reads that happen while paused are never recorded or filled in later.

### Quarantine (off by default)
It stays off until its security check has passed. When on, it moves one `.exe` from your user folder to a
protected folder after two confirmations. It never closes a running program: close it yourself first.
Restoring does not mean the program is safe.

## What is stored, and for how long
Everything stays on this computer, in `C:\ProgramData\TrackBackZero`.

| Data | Kept |
|---|---|
| Alerts and their events | 90 days (raw event reference removed after 30) |
| Diagnostic logs | 14 days |
| Quarantined programs | Until you restore them |
| Saved reports | Wherever you saved them; you delete them |

Real password stores, browser data and SSH or cloud settings are never read. There is no cloud upload and no AI.

## Limitations
- Only reads of the decoy files are noticed. A program that ignores them, or takes passwords another way, is not.
- Search indexers, backup tools and antivirus can read decoys and cause alerts.
- Someone with administrator rights can switch monitoring off or alter records.
- A program that runs very briefly may be reported as unidentified.
- The service might not be able to inspect programs inside your user folder; then hash and signature show
  "Unavailable". This still has to be tested.
- Certificate revocation is not checked.
- Extra Sysmon detail is off unless you install Sysmon yourself and enable it, and has not been tested.
- Reads made while the computer's Security log is full, cleared or unavailable are lost.

## Uninstall
If anything is in quarantine, restore it in the app first. Then, as administrator:
`scripts\Uninstall-TrackBackZero.ps1`

This removes the service, the decoys and its audit settings, and keeps your evidence.
`-KeepDecoys` leaves the decoy files. `-DeleteEvidence` deletes the evidence and logs, unless programs are still in quarantine.

## Third-party components
| Package | Version | Used for |
|---|---|---|
| Microsoft.Data.Sqlite | 10.0.11 | Local database |
| SQLitePCLRaw.bundle_e_sqlite3 | 3.0.3 | SQLite engine |
| Microsoft.Extensions.Hosting.WindowsServices | 10.0.11 | Windows service |
| Microsoft.NET.Test.Sdk, xunit, xunit.runner.visualstudio | 17.14.1, 2.9.3, 3.1.4 | Tests only |

The dependency vulnerability scan has not been run yet.
