# Evaluate-STIG from MECM

Two scripts for running [Evaluate-STIG](https://spork.navsea.navy.mil/nswc-crane-division/evaluate-stig) on every machine in an MECM collection and rolling the results up into one report. They go with the MECM with Shawn video "Evaluate-STIG from MECM".

**Evaluate-STIG itself is not here.** Its license doesn't allow redistribution or changes. Download it from NAVSEA's SPORK site and put the unchanged `Evaluate-STIG` folder next to `run-evaluateSTIG.ps1` in your content source.

| File | What it does |
| --- | --- |
| `run-evaluateSTIG.ps1` | Wrapper MECM runs on each machine. Runs the scan as SYSTEM, writes checklists to a share, tattoos the registry for detection, returns exit codes MECM understands. |
| `Get-StigRollup.ps1` | Reads every machine's checklists from the share and writes three CSV reports. |

## MECM application (script installer)

Installation program:
```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\run-evaluateSTIG.ps1 -OutputPath \\server\STIGResults
```
Uninstall program (removes the tattoo only): `reg.exe delete HKLM\SOFTWARE\Evaluate-STIG /f`

Detection: Registry, `HKEY_LOCAL_MACHINE\SOFTWARE\Evaluate-STIG`, value `Version`, String, 32-bit box cleared, **Equals** your tool version (search `Evaluate-STIG.ps1` for `$EvaluateStigVersion`).

Install for system, whether or not a user is logged on, hidden. Domain Computers need Modify on the share.

## What the wrapper does

- Relaunches in 64-bit PowerShell if MECM starts it as 32-bit.
- Hands the scan to a temporary SYSTEM scheduled task (`Evaluate-STIG-Scan`), waits for it, and returns its result. In testing, scans started directly by MECM (from WmiPrvSE) stopped about a minute in with exit code 1 on Windows 11; the same scan from a scheduled task finished. The task is removed afterwards.
- Writes to the share, or to `C:\ProgramData\Evaluate-STIG\Results` if the share can't be reached (written, not yet tested).
- Judges success by a new `LastRun` value under `HKLM\SOFTWARE\Evaluate-STIG`, not by the tool's exit code, which isn't reliable.
- Exit codes: `0` scan completed, `1618` another scan is running (MECM retries), `1` failure.
- Log: `C:\Windows\Temp\Evaluate-STIG_Wrapper.log`.

Parameters: `-OutputPath`, `-LocalFallback`, `-Output` (default `CKLB,CombinedCKL`), `-ExcludeSTIG` (default `PgSQL9x`), `-PreviousToKeep` (default 3).

## Roll-up report

```
.\Get-StigRollup.ps1 -ResultsPath \\server\STIGResults -ReportPath C:\Reports\STIG
```

Read-only. Writes `OpenFindings.csv`, `Summary_ByMachine.csv` and `Summary_ByRule.csv` (each rule with how many machines have it open, CAT I first). Options: `-IncludeNotReviewed`, `-StaleDays`, `-MaxDetailLength`. Reads `.cklb` and `.ckl`, and counts a rule once per machine.

## Tested

In a lab with Evaluate-STIG 1.2404.1: a Required deployment from MECM to three Windows 11 clients (about two and a half minutes each, all Success, checklists on the share), and a site server run as SYSTEM (Windows Server 2025, PowerShell 5.1). Not tested: the local fallback path, and 1618 retries through MECM.

Review the scripts and test in your own lab first. Check with your ISSM before production use.
