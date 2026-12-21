![MECM with Shawn — Run Evaluate-STIG and report results with MECM](.github/evaluate-stig-mecm.png)

How to run [Evaluate-STIG](https://spork.navsea.navy.mil/nswc-crane-division/evaluate-stig) on every machine in an MECM collection with a classic package, plus a script that rolls all the checklists up into one report. It goes with the MECM with Shawn video "Evaluate-STIG from MECM".

**Evaluate-STIG itself is not here.** Its license doesn't allow redistribution or changes. Download it from NAVSEA's SPORK site and use the folder unchanged as your package source.

| File | What it does |
| --- | --- |
| `Get-StigRollup.ps1` | Reads every machine's checklists from the share and writes three CSV reports. |

Replace `\\server\STIGResults` and `CORP` with your own names.

## 1. Results share

On the file server, in an elevated PowerShell window:

```powershell
New-Item -Path C:\STIGResults -ItemType Directory
icacls C:\STIGResults /grant "CORP\Domain Computers:(OI)(CI)M"
New-SmbShare -Name STIGResults -Path C:\STIGResults -ChangeAccess "CORP\Domain Computers" -FullAccess "CORP\Domain Admins"
```

MECM runs the scan as SYSTEM, so the computer account writes to the share. These permissions let every domain computer read and change every machine's checklists. In production, use a group that holds only the machines you scan, and add a read-only group for reviewers.

## 2. Package and program

Package source: the unchanged folder that contains `Evaluate-STIG.ps1`. Program type: Standard program. Command line:

```
%windir%\Sysnative\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File Evaluate-STIG.ps1 -ScanType Unclassified -ExcludeSTIG PgSQL9x -ApplyTattoo -Output CKLB,CombinedCKL -OutputPath \\server\STIGResults
```

| Setting | Value |
| --- | --- |
| Run | Hidden |
| Program can run | Whether or not a user is logged on |
| Run mode | Run with administrative rights |
| Maximum allowed run time | 120 minutes |

- Keep the `Sysnative` path. Packages start 32-bit PowerShell, and Evaluate-STIG won't run in that.
- `-ExcludeSTIG PgSQL9x` skips the PostgreSQL 9 STIG. Change or remove it to suit you.
- Don't use this command in an MECM application. In testing it failed three times out of three with an out-of-memory error. Application installs run under WMI, which limits memory by default, and that fits what I saw.

## 3. Deployment

Deploy it as Required, with two schedules: as soon as possible, plus a recurring one (for example, monthly).

Set **Rerun behavior** to **Always rerun program** last. Adding a schedule changes it to "Rerun if failed previous attempt", which stops repeat scans after a success.

## 4. Check the machines

`-ApplyTattoo` writes the tool's version and the time of the scan to `HKLM\SOFTWARE\Evaluate-STIG`. To see the last scan on every online machine, run this in CMPivot on the collection:

```
Registry('HKLM:\SOFTWARE\Evaluate-STIG') | where Property == 'LastRun'
```

The client log is `C:\Windows\CCM\Logs\execmgr.log`. The checklists land in `\\server\STIGResults\<MACHINE>\Checklist`.

To clear the tattoo on a machine:

```powershell
Remove-Item -Path Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Evaluate-STIG -Recurse
```

## 5. Roll-up report

In an elevated PowerShell window, with an account that can read the share:

```powershell
.\Get-StigRollup.ps1 -ResultsPath \\server\STIGResults -ReportPath C:\Reports\STIG
```

Read-only on the checklists. Writes `OpenFindings.csv`, `Summary_ByMachine.csv` and `Summary_ByRule.csv` (each rule with how many machines have it open, CAT I first). Options: `-IncludeNotReviewed`, `-StaleDays`, `-MaxDetailLength`. Reads `.cklb` and `.ckl`, and counts a rule once per machine.

## Tested

In a lab with Evaluate-STIG 1.2404.1 (2024) and three Windows 11 clients: one Required package deployment, exit code 0 on all three, about two minutes each, checklists on the share. Repeat scans were tested on a 15-minute schedule, not a monthly one. Use the current Evaluate-STIG release for real work.

Review everything and test in your own lab first. Check with your ISSM before production use.
