<#
    run-evaluateSTIG.ps1 - MECM wrapper for Evaluate-STIG

    Runs Evaluate-STIG as SYSTEM from an MECM Application/Package, writes
    checklists to a share (with a local fallback), tattoos the registry for
    detection, and returns exit codes MECM understands.

    Do NOT edit files inside the Evaluate-STIG folder: they are signed and
    hash-checked against xml\FileList.xml. A changed file breaks its
    signature, logs an integrity warning on every scan, and a changed STIG
    content file gets that STIG skipped.

    Exit codes returned to MECM:
        0     scan completed (the tool wrote a new LastRun stamp)
        1618  another Evaluate-STIG run is in progress (MECM retries)
        1     anything else (see the wrapper log)
#>
[CmdletBinding()]
param(
    [string]$OutputPath    = '\\server\path\checklists',
    [string]$LocalFallback = "$env:ProgramData\Evaluate-STIG\Results",
    [string[]]$Output      = @('CKLB', 'CombinedCKL'),
    [string[]]$ExcludeSTIG = @('PgSQL9x'),
    [int]$PreviousToKeep   = 3,
    [switch]$InTask          # internal: set when the scan runs in the hand-off task
)

# --- Relaunch in 64-bit PowerShell (MECM client can start 32-bit) -----------
if ($env:PROCESSOR_ARCHITEW6432 -eq 'AMD64') {
    $ps64 = "$env:SystemRoot\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
    $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Value -is [switch]) { if ($kv.Value) { $relaunch += "-$($kv.Key)" }; continue }
        $relaunch += "-$($kv.Key)"
        $relaunch += ($kv.Value -join ',')
    }
    & $ps64 @relaunch
    exit $LASTEXITCODE
}

# --- Logging -----------------------------------------------------------------
# Evaluate-STIG clears its own working folder, so keep the wrapper log apart.
$LogFile = "$env:SystemRoot\Temp\Evaluate-STIG_Wrapper.log"
function Write-WrapperLog([string]$Message, [string]$Level = 'INFO') {
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    Write-Output $line
}
if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 2MB) {
    Move-Item $LogFile "$LogFile.old" -Force -ErrorAction SilentlyContinue
}

# With "powershell.exe -File", a list like CKLB,CombinedCKL arrives as one
# string, so split on commas here.
$Output      = @($Output      | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$ExcludeSTIG = @($ExcludeSTIG | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

$TattooKey = 'HKLM:\SOFTWARE\Evaluate-STIG'
function Get-Tattoo { Get-ItemProperty -Path $TattooKey -ErrorAction SilentlyContinue }

Write-WrapperLog "==== Start on $env:COMPUTERNAME as $([Security.Principal.WindowsIdentity]::GetCurrent().Name), 64-bit process: $([Environment]::Is64BitProcess), PowerShell $($PSVersionTable.PSVersion)"

# --- Run the scan in a temporary SYSTEM scheduled task ---------------------
# The MECM client starts installs from WmiPrvSE.exe (logged as the process
# chain below). Started that way, Evaluate-STIG 1.2404.1 was ended with exit
# code 1 and no log entry partway through the .NET Framework 4 checks
# (V-225224, which loads user registry hives), every time, on a Windows 11
# client. The same scan as SYSTEM from a scheduled task completes. So this
# script runs itself once in a temporary SYSTEM task, waits, and returns the
# task's result. The MECM maximum run time still applies to the wait.
function Get-ParentChain {
    $names = @(); $id = $PID
    for ($i = 0; $i -lt 5; $i++) {
        $p = Get-CimInstance Win32_Process -Filter "ProcessId=$id" -ErrorAction SilentlyContinue
        if (-not $p) { break }
        $names += "$($p.Name)($id)"; $id = $p.ParentProcessId
    }
    $names -join ' < '
}

if (-not $InTask) {
    Write-WrapperLog "Process chain: $(Get-ParentChain)"
    $taskName = 'Evaluate-STIG-Scan'
    $taskArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath), '-InTask')
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Value -is [switch]) { continue }
        $taskArgs += "-$($kv.Key)"
        $taskArgs += ('"{0}"' -f ($kv.Value -join ','))
    }
    try {
        $action    = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ($taskArgs -join ' ') -WorkingDirectory $PSScriptRoot
        $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
        $settings  = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 4) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        Write-WrapperLog "Running the scan in scheduled task $taskName"
        Start-ScheduledTask -TaskName $taskName
        Start-Sleep -Seconds 5
        while ((Get-ScheduledTask -TaskName $taskName).State -in 'Running', 'Queued') { Start-Sleep -Seconds 15 }
        $result = [int](Get-ScheduledTaskInfo -TaskName $taskName).LastTaskResult
    } catch {
        Write-WrapperLog "Could not run the scan task: $($_.Exception.Message)" 'ERROR'
        $result = 1
    } finally {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
    if ($result -notin 0, 1618) { $result = 1 }
    Write-WrapperLog "==== End (task result), returning $result"
    exit $result
}

try {
    # --- Find Evaluate-STIG.ps1 (flat content source or Evaluate-STIG subfolder)
    $EvaluateSTIG = @(
        (Join-Path $PSScriptRoot 'Evaluate-STIG.ps1'),
        (Join-Path $PSScriptRoot 'Evaluate-STIG\Evaluate-STIG.ps1')
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    if (-not $EvaluateSTIG) {
        Write-WrapperLog "Evaluate-STIG.ps1 not found under $PSScriptRoot" 'ERROR'
        exit 1
    }
    Write-WrapperLog "Using $EvaluateSTIG"

    # --- Pick the output folder: share if writable, otherwise local fallback --
    $target = $LocalFallback
    try {
        if (Test-Path $OutputPath) {
            $probe = Join-Path $OutputPath ".write-test-$env:COMPUTERNAME.tmp"
            Set-Content -Path $probe -Value 'ok' -ErrorAction Stop
            Remove-Item $probe -Force -ErrorAction SilentlyContinue
            $target = $OutputPath
        } else {
            Write-WrapperLog "Share $OutputPath not reachable; using $LocalFallback" 'WARN'
        }
    } catch {
        Write-WrapperLog "Cannot write to $OutputPath ($($_.Exception.Message)). Domain Computers needs Modify on the share. Using $LocalFallback" 'WARN'
    }
    if (-not (Test-Path $target)) { New-Item -Path $target -ItemType Directory -Force | Out-Null }
    Write-WrapperLog "Output to $target ($($Output -join ','))"

    # --- Run -------------------------------------------------------------------
    # Evaluate-STIG's exit code cannot be trusted either way:
    #  - Run in this process, a normal finish has no "exit", so $LASTEXITCODE is
    #    whatever the last native command inside the scan returned.
    #  - Run as "powershell.exe -File" in a child process, the tool exits 0
    #    without scanning whenever standard input is redirected.
    # So it runs in this process and success is judged by evidence: the tool
    # writes a new LastRun stamp only after the scan and checklists are done.
    $lockMessage = 'currently processing from another source'

    # Same test the tool uses for its lock file: process name on line 1, id on line 2.
    $lockFile = "$env:SystemRoot\Temp\Evaluate-STIG\Evaluate-STIG.lck"
    $lock = @(Get-Content -Path $lockFile -ErrorAction SilentlyContinue)
    if ($lock.Count -ge 2 -and (Get-Process -Name $lock[0] -ErrorAction SilentlyContinue | Where-Object { "$($_.Id)" -eq $lock[1].Trim() })) {
        Write-WrapperLog "Another Evaluate-STIG run is in progress ($($lock[0]) id $($lock[1].Trim())); returning 1618 so MECM retries" 'WARN'
        Write-WrapperLog '==== End, returning 1618'
        exit 1618
    }

    $esArgs = @{
        ScanType       = 'Unclassified'
        Output         = $Output
        OutputPath     = $target
        PreviousToKeep = $PreviousToKeep
        ApplyTattoo    = $true
    }
    if ($ExcludeSTIG) { $esArgs.ExcludeSTIG = $ExcludeSTIG }
    Write-WrapperLog ("Arguments: " + (($esArgs.GetEnumerator() | Sort-Object Key | ForEach-Object { "-$($_.Key) $($_.Value -join ',')" }) -join ' '))

    $lastRunBefore = (Get-Tattoo).LastRun
    $sawLockMessage = $false
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $global:LASTEXITCODE = 0
    & $EvaluateSTIG @esArgs *>&1 | ForEach-Object {
        if ("$_" -like "*$lockMessage*") { $sawLockMessage = $true }
        Add-Content -Path $LogFile -Value "    $_" -ErrorAction SilentlyContinue
    }
    $code = $LASTEXITCODE
    $sw.Stop()
    $tattoo = Get-Tattoo
    Write-WrapperLog ("Evaluate-STIG returned after {0:N0} min (exit code {1}, for information only)" -f $sw.Elapsed.TotalMinutes, $code)

    if ($tattoo.Version -and $tattoo.LastRun -and $tattoo.LastRun -ne $lastRunBefore) {
        Write-WrapperLog "Scan completed. Tattoo: Version $($tattoo.Version), LastRun $($tattoo.LastRun)"
        $result = 0
    }
    elseif ($sawLockMessage) {
        Write-WrapperLog 'Another Evaluate-STIG run holds the lock; returning 1618 so MECM retries' 'WARN'
        $result = 1618
    }
    else {
        Write-WrapperLog "Scan did not complete: LastRun was not updated (still '$lastRunBefore'). Check $env:SystemRoot\Temp\Evaluate-STIG\Evaluate-STIG.log" 'ERROR'
        $result = 1
    }

    Write-WrapperLog "==== End, returning $result"
    exit $result
}
catch {
    Write-WrapperLog "Unhandled error: $($_.Exception.Message)" 'ERROR'
    exit 1
}
