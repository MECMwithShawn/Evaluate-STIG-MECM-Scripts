<#
    .SYNOPSIS
        Rolls up Evaluate-STIG checklists from every machine into one report.

    .DESCRIPTION
        Evaluate-STIG writes one set of checklists per machine:
            <ResultsPath>\<MACHINE>\Checklist\*.cklb / *.ckl
        This script reads all of them (read-only) and writes three CSV files:

            OpenFindings.csv       one row per open finding per machine
            Summary_ByMachine.csv  counts per machine, last scan date, stale flag
            Summary_ByRule.csv     each rule and how many machines have it open
                                   (sorted worst first - use this to pick what
                                   to remediate)

        Reads both .cklb and .ckl. When a machine has the same rule in more
        than one file (for example CKLB plus a combined CKL), it is counted
        once. The "Previous" folders are ignored.

        Works in Windows PowerShell 5.1 and PowerShell 7. Needs only read
        access to the results share.

    .PARAMETER ResultsPath
        The folder given to Evaluate-STIG as -OutputPath (holds one folder per
        machine). A single machine's folder also works.

    .PARAMETER ReportPath
        Folder to write the CSV files to. Default: a new StigRollup_<date>
        folder in the current directory.

    .PARAMETER IncludeNotReviewed
        Also list Not_Reviewed checks in OpenFindings.csv. These are checks
        Evaluate-STIG could not decide and a person has to review.

    .PARAMETER StaleDays
        Flag a machine as stale when its newest checklist is older than this.
        Default 35.

    .PARAMETER MaxDetailLength
        Trim the finding details and comments columns to this many
        characters. Default 1000. Use 0 to leave them out.

    .EXAMPLE
        .\Get-StigRollup.ps1 -ResultsPath \\server\path\checklists

    .EXAMPLE
        .\Get-StigRollup.ps1 -ResultsPath \\server\path\checklists -IncludeNotReviewed -ReportPath C:\Reports\STIG
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$ResultsPath,

    [string]$ReportPath,

    [switch]$IncludeNotReviewed,

    [int]$StaleDays = 35,

    [int]$MaxDetailLength = 1000,

    # Testing only. 'PSObject' forces the plain ConvertFrom-Json path. 'Dictionary'
    # (PowerShell 7) rebuilds the data in the shape Windows PowerShell 5.1 produces.
    [ValidateSet('Auto', 'PSObject', 'Dictionary')]
    [string]$JsonMode = 'Auto'
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------

# Read a value by name from a dictionary (JSON read as hashtable) or an object.
function Get-Key($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    # Windows PowerShell 5.1 path: JavaScriptSerializer returns generic
    # dictionaries, which have ContainsKey/TryGetValue but no usable Contains.
    if ($Object -is [System.Collections.Generic.Dictionary[string, object]]) {
        $value = $null
        if ($Object.TryGetValue($Name, [ref]$value)) { return $value }
        return $null
    }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return $Object[$Name] }
        return $null
    }
    $prop = $Object.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}

# Windows PowerShell 5.1's ConvertFrom-Json fails on files over about 2 MB,
# and big checklists exceed that, so use the .NET serializer there.
$script:JsonSerializer = $null
function ConvertTo-GenericDictionary($Value) {
    if ($Value -is [System.Collections.IDictionary]) {
        $d = New-Object 'System.Collections.Generic.Dictionary[string,object]'
        foreach ($k in $Value.Keys) { $d[[string]$k] = ConvertTo-GenericDictionary $Value[$k] }
        return $d
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        return , ([object[]]@($Value | ForEach-Object { , (ConvertTo-GenericDictionary $_) }))
    }
    return $Value
}
function Read-JsonFile([string]$Path) {
    $text = [System.IO.File]::ReadAllText($Path)
    if ($JsonMode -eq 'PSObject') { return ($text | ConvertFrom-Json) }
    if ($JsonMode -eq 'Dictionary') { return (ConvertTo-GenericDictionary ($text | ConvertFrom-Json -AsHashtable)) }
    if ($PSVersionTable.PSVersion.Major -ge 6) { return ($text | ConvertFrom-Json -AsHashtable) }
    try {
        if (-not $script:JsonSerializer) {
            Add-Type -AssemblyName System.Web.Extensions
            $script:JsonSerializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
            $script:JsonSerializer.MaxJsonLength = [int]::MaxValue
            $script:JsonSerializer.RecursionLimit = 200
        }
        return $script:JsonSerializer.DeserializeObject($text)
    }
    catch {
        return ($text | ConvertFrom-Json)
    }
}

function ConvertTo-StatusName([string]$Status) {
    switch -Regex ($Status.Trim()) {
        '^(open|o|fail)$'                          { return 'Open' }
        '^(notafinding|not_a_finding|nf|pass)$'    { return 'NotAFinding' }
        '^(not_applicable|notapplicable|na)$'      { return 'Not_Applicable' }
        default                                    { return 'Not_Reviewed' }
    }
}

function ConvertTo-Category([string]$Severity) {
    switch -Regex ($Severity.Trim()) {
        '^(high|cat\s*i|i|1)$'       { return 'CAT I' }
        '^(medium|cat\s*ii|ii|2)$'   { return 'CAT II' }
        '^(low|cat\s*iii|iii|3)$'    { return 'CAT III' }
        default                      { return 'Unknown' }
    }
}

function Format-Detail([string]$Text) {
    if ($MaxDetailLength -le 0 -or [string]::IsNullOrEmpty($Text)) { return '' }
    $flat = ($Text -replace '\s+', ' ').Trim()
    if ($flat.Length -gt $MaxDetailLength) { $flat = $flat.Substring(0, $MaxDetailLength) + ' ...' }
    return $flat
}

function Get-ScanDate([System.IO.FileInfo]$File) {
    if ($File.Name -match '_(\d{8}-\d{6})\.[^.]+$') {
        try { return [datetime]::ParseExact($Matches[1], 'yyyyMMdd-HHmmss', [cultureinfo]::InvariantCulture) } catch { }
    }
    return $File.LastWriteTime
}

# Each reader returns one object per rule with the same properties.
function New-RuleRecord($HostName, $Site, $Instance, $Stig, $VulnId, $RuleId, $Title, $Severity, $Override, $Status, $Details, $Comments) {
    $effective = $Severity
    if (-not [string]::IsNullOrWhiteSpace($Override)) { $effective = $Override }
    [pscustomobject]@{
        HostName   = [string]$HostName
        Site       = [string]$Site
        Instance   = [string]$Instance
        Stig       = [string]$Stig
        VulnId     = [string]$VulnId
        RuleId     = ([string]$RuleId) -replace '_rule$', ''
        Title      = [string]$Title
        Category   = ConvertTo-Category ([string]$effective)
        Overridden = (-not [string]::IsNullOrWhiteSpace($Override))
        Status     = ConvertTo-StatusName ([string]$Status)
        Details    = [string]$Details
        Comments   = [string]$Comments
    }
}

function Read-Cklb([string]$Path) {
    $doc = Read-JsonFile $Path
    $target = Get-Key $doc 'target_data'
    $hostName = Get-Key $target 'host_name'
    $site = Get-Key $target 'web_db_site'
    $instance = Get-Key $target 'web_db_instance'
    foreach ($stig in @(Get-Key $doc 'stigs')) {
        if ($null -eq $stig) { continue }
        # stig_name is the benchmark title, the same text a .ckl stores as "title".
        $stigName = Get-Key $stig 'stig_name'
        if ([string]::IsNullOrWhiteSpace($stigName)) { $stigName = Get-Key $stig 'display_name' }
        foreach ($rule in @(Get-Key $stig 'rules')) {
            if ($null -eq $rule) { continue }
            $override = Get-Key (Get-Key (Get-Key $rule 'overrides') 'severity') 'severity'
            $ruleId = Get-Key $rule 'rule_id_src'
            if ([string]::IsNullOrWhiteSpace($ruleId)) { $ruleId = Get-Key $rule 'rule_id' }
            New-RuleRecord $hostName $site $instance $stigName (Get-Key $rule 'group_id') $ruleId `
                (Get-Key $rule 'rule_title') (Get-Key $rule 'severity') $override (Get-Key $rule 'status') `
                (Get-Key $rule 'finding_details') (Get-Key $rule 'comments')
        }
    }
}

function Read-Ckl([string]$Path) {
    $xml = New-Object System.Xml.XmlDocument
    $xml.PreserveWhitespace = $false
    $xml.Load($Path)
    $asset = $xml.SelectSingleNode('/CHECKLIST/ASSET')
    $hostName = ''; $site = ''; $instance = ''
    if ($asset) {
        $n = $asset.SelectSingleNode('HOST_NAME');       if ($n) { $hostName = $n.InnerText }
        $n = $asset.SelectSingleNode('WEB_DB_SITE');     if ($n) { $site = $n.InnerText }
        $n = $asset.SelectSingleNode('WEB_DB_INSTANCE'); if ($n) { $instance = $n.InnerText }
    }
    foreach ($istig in $xml.SelectNodes('/CHECKLIST/STIGS/iSTIG')) {
        $stigName = ''
        foreach ($si in $istig.SelectNodes('STIG_INFO/SI_DATA')) {
            $sidName = $si.SelectSingleNode('SID_NAME')
            if ($sidName -and $sidName.InnerText -eq 'title') {
                $sidData = $si.SelectSingleNode('SID_DATA')
                if ($sidData) { $stigName = $sidData.InnerText }
            }
        }
        foreach ($vuln in $istig.SelectNodes('VULN')) {
            $attr = @{}
            foreach ($sd in $vuln.SelectNodes('STIG_DATA')) {
                $name = $sd.SelectSingleNode('VULN_ATTRIBUTE')
                $data = $sd.SelectSingleNode('ATTRIBUTE_DATA')
                if ($name -and -not $attr.ContainsKey($name.InnerText)) {
                    $attr[$name.InnerText] = $(if ($data) { $data.InnerText } else { '' })
                }
            }
            $field = @{}
            foreach ($f in 'STATUS', 'FINDING_DETAILS', 'COMMENTS', 'SEVERITY_OVERRIDE') {
                $n = $vuln.SelectSingleNode($f)
                $field[$f] = $(if ($n) { $n.InnerText } else { '' })
            }
            New-RuleRecord $hostName $site $instance $stigName $attr['Vuln_Num'] $attr['Rule_ID'] `
                $attr['Rule_Title'] $attr['Severity'] $field['SEVERITY_OVERRIDE'] $field['STATUS'] `
                $field['FINDING_DETAILS'] $field['COMMENTS']
        }
    }
}

# ----------------------------------------------------------------------------
# Find the machine folders
# ----------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $ResultsPath)) { throw "ResultsPath not found: $ResultsPath" }
$ResultsPath = (Resolve-Path -LiteralPath $ResultsPath).ProviderPath

if (-not $ReportPath) { $ReportPath = Join-Path (Get-Location).ProviderPath ("StigRollup_{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss')) }

if (Test-Path -LiteralPath (Join-Path $ResultsPath 'Checklist')) {
    $machineDirs = @(Get-Item -LiteralPath $ResultsPath)          # pointed at one machine
}
else {
    $machineDirs = @(Get-ChildItem -LiteralPath $ResultsPath -Directory | Where-Object { $_.Name -notlike '_Partial_*' } | Sort-Object Name)
}
if ($machineDirs.Count -eq 0) { throw "No machine folders found under $ResultsPath" }

# ----------------------------------------------------------------------------
# Read everything
# ----------------------------------------------------------------------------
$now = Get-Date
$findings = New-Object System.Collections.Generic.List[object]
$machines = New-Object System.Collections.Generic.List[object]
$rules = @{}          # VulnId -> rule summary
$problems = New-Object System.Collections.Generic.List[object]
$index = 0

foreach ($dir in $machineDirs) {
    $index++
    Write-Progress -Activity 'Reading Evaluate-STIG checklists' -Status ("{0} ({1} of {2})" -f $dir.Name, $index, $machineDirs.Count) -PercentComplete (100 * $index / $machineDirs.Count)

    $checklistDir = Join-Path $dir.FullName 'Checklist'
    $files = @()
    if (Test-Path -LiteralPath $checklistDir) {
        $files = @(Get-ChildItem -LiteralPath $checklistDir -File | Where-Object { $_.Extension -in '.cklb', '.ckl' -and $_.Name -notlike 'Partial_*' })
    }

    $m = [ordered]@{
        Machine = $dir.Name; LastScan = $null; DaysSinceScan = $null; Stale = ''
        Checklists = 0; STIGs = 0; Checks = 0
        Open_CAT_I = 0; Open_CAT_II = 0; Open_CAT_III = 0; Open_Total = 0
        Not_Reviewed = 0; NotAFinding = 0; Not_Applicable = 0
        PercentCompliant = $null; Note = ''
    }

    if ($files.Count -eq 0) {
        $m.Note = 'No checklists found'
        $m.Stale = 'Yes'
        $machines.Add([pscustomobject]$m)
        continue
    }

    # Per-STIG files first, then combined; .cklb before .ckl; newest first.
    # The first file to supply a rule wins, so nothing is counted twice.
    $ordered = $files | Sort-Object `
        @{ Expression = { if ($_.Name -like '*_COMBINED_*') { 1 } else { 0 } } },
        @{ Expression = { if ($_.Extension -eq '.cklb') { 0 } else { 1 } } },
        @{ Expression = { Get-ScanDate $_ }; Descending = $true }

    # Duplicate handling, checked against files read BEFORE the current one:
    #  - a per-STIG file skips a rule already seen for the same site/instance
    #  - a combined file skips a rule already seen anywhere on this machine,
    #    because a combined file carries one site/instance for all its STIGs
    #    and that can differ from the per-STIG file's values
    # Rules repeated inside one file (two sites, two instances) all count.
    $seenKeys = New-Object 'System.Collections.Generic.HashSet[string]'
    $seenRules = New-Object 'System.Collections.Generic.HashSet[string]'
    $stigsSeen = New-Object 'System.Collections.Generic.HashSet[string]'
    $lastScan = [datetime]::MinValue

    foreach ($file in $ordered) {
        try {
            if ($file.Extension -eq '.cklb') { $records = @(Read-Cklb $file.FullName) }
            else { $records = @(Read-Ckl $file.FullName) }
        }
        catch {
            $problems.Add([pscustomobject]@{ Machine = $dir.Name; File = $file.Name; Error = $_.Exception.Message })
            continue
        }

        $used = $false
        $scanDate = Get-ScanDate $file
        $isCombined = $file.Name -like '*_COMBINED_*'
        $fileKeys = New-Object 'System.Collections.Generic.List[string]'
        $fileRules = New-Object 'System.Collections.Generic.List[string]'
        foreach ($r in $records) {
            $ruleKey = $r.RuleId
            if ([string]::IsNullOrWhiteSpace($ruleKey)) { $ruleKey = "$($r.Stig)|$($r.VulnId)" }
            $ruleKey = $ruleKey.ToLowerInvariant()
            $fullKey = ("{0}|{1}|{2}" -f $r.Site, $r.Instance, $ruleKey).ToLowerInvariant()
            if ($isCombined) { if ($seenRules.Contains($ruleKey)) { continue } }
            elseif ($seenKeys.Contains($fullKey)) { continue }
            $fileKeys.Add($fullKey); $fileRules.Add($ruleKey)
            $used = $true
            [void]$stigsSeen.Add(("{0}|{1}|{2}" -f $r.Stig, $r.Site, $r.Instance))

            $m.Checks++
            switch ($r.Status) {
                'Open' {
                    $m.Open_Total++
                    switch ($r.Category) { 'CAT I' { $m.Open_CAT_I++ } 'CAT II' { $m.Open_CAT_II++ } 'CAT III' { $m.Open_CAT_III++ } }
                }
                'Not_Reviewed'   { $m.Not_Reviewed++ }
                'NotAFinding'    { $m.NotAFinding++ }
                'Not_Applicable' { $m.Not_Applicable++ }
            }

            # Rule summary across machines
            if (-not $rules.ContainsKey($r.VulnId)) {
                $rules[$r.VulnId] = [pscustomobject]@{
                    VulnID = $r.VulnId; STIG = $r.Stig; Severity = $r.Category; RuleTitle = $r.Title
                    Evaluated = New-Object 'System.Collections.Generic.HashSet[string]'
                    Open = New-Object 'System.Collections.Generic.HashSet[string]'
                    NotReviewed = New-Object 'System.Collections.Generic.HashSet[string]'
                }
            }
            $rs = $rules[$r.VulnId]
            if ($r.Status -ne 'Not_Applicable') { [void]$rs.Evaluated.Add($dir.Name) }
            if ($r.Status -eq 'Open') { [void]$rs.Open.Add($dir.Name) }
            if ($r.Status -eq 'Not_Reviewed') { [void]$rs.NotReviewed.Add($dir.Name) }

            if ($r.Status -eq 'Open' -or ($IncludeNotReviewed -and $r.Status -eq 'Not_Reviewed')) {
                $findings.Add([pscustomobject]@{
                        Machine            = $dir.Name
                        STIG               = $r.Stig
                        SiteOrInstance     = (@($r.Site, $r.Instance) | Where-Object { $_ }) -join ' / '
                        Severity           = $r.Category
                        VulnID             = $r.VulnId
                        RuleID             = $r.RuleId
                        Status             = $r.Status
                        RuleTitle          = ($r.Title -replace '\s+', ' ').Trim()
                        SeverityOverridden = $(if ($r.Overridden) { 'Yes' } else { '' })
                        FindingDetails     = Format-Detail $r.Details
                        Comments           = Format-Detail $r.Comments
                        ScanDate           = $scanDate.ToString('yyyy-MM-dd HH:mm')
                        SourceFile         = $file.Name
                    })
            }
        }
        foreach ($k in $fileKeys) { [void]$seenKeys.Add($k) }
        foreach ($k in $fileRules) { [void]$seenRules.Add($k) }
        if ($used) {
            $m.Checklists++
            if ($scanDate -gt $lastScan) { $lastScan = $scanDate }
        }
    }

    $m.STIGs = $stigsSeen.Count
    if ($lastScan -gt [datetime]::MinValue) {
        $m.LastScan = $lastScan.ToString('yyyy-MM-dd HH:mm')
        # The scan time is the client's local time. A client in a time zone ahead
        # of this machine can look up to a day in the future, so never go below 0.
        $m.DaysSinceScan = [int][math]::Max(0, [math]::Floor(($now - $lastScan).TotalDays))
        $m.Stale = $(if ($m.DaysSinceScan -gt $StaleDays) { 'Yes' } else { '' })
    }
    else {
        $m.Note = 'Checklists could not be read'
        $m.Stale = 'Yes'
    }
    $decided = $m.NotAFinding + $m.Open_Total + $m.Not_Reviewed
    if ($decided -gt 0) { $m.PercentCompliant = [math]::Round(100 * $m.NotAFinding / $decided, 1) }
    $machines.Add([pscustomobject]$m)
}
Write-Progress -Activity 'Reading Evaluate-STIG checklists' -Completed

# ----------------------------------------------------------------------------
# Write the report
# ----------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $ReportPath)) { $null = New-Item -Path $ReportPath -ItemType Directory -Force }

$categoryOrder = @{ 'CAT I' = 1; 'CAT II' = 2; 'CAT III' = 3; 'Unknown' = 4 }

$findingsFile = Join-Path $ReportPath 'OpenFindings.csv'
$findings | Sort-Object @{ Expression = { $categoryOrder[$_.Severity] } }, Machine, STIG, VulnID |
    Export-Csv -LiteralPath $findingsFile -NoTypeInformation -Encoding UTF8

$machineFile = Join-Path $ReportPath 'Summary_ByMachine.csv'
$machines | Sort-Object @{ Expression = 'Open_CAT_I'; Descending = $true }, @{ Expression = 'Open_Total'; Descending = $true }, Machine |
    Export-Csv -LiteralPath $machineFile -NoTypeInformation -Encoding UTF8

$ruleRows = foreach ($rs in $rules.Values) {
    if ($rs.Open.Count -eq 0 -and $rs.NotReviewed.Count -eq 0) { continue }
    $openList = @($rs.Open | Sort-Object)
    [pscustomobject]@{
        Severity            = $rs.Severity
        VulnID              = $rs.VulnID
        STIG                = $rs.STIG
        RuleTitle           = ($rs.RuleTitle -replace '\s+', ' ').Trim()
        MachinesOpen        = $rs.Open.Count
        MachinesEvaluated   = $rs.Evaluated.Count
        PercentOpen         = $(if ($rs.Evaluated.Count) { [math]::Round(100 * $rs.Open.Count / $rs.Evaluated.Count, 1) } else { 0 })
        MachinesNotReviewed = $rs.NotReviewed.Count
        OpenOn              = $(if ($openList.Count -gt 25) { (($openList | Select-Object -First 25) -join ', ') + ", ... (+$($openList.Count - 25) more)" } else { $openList -join ', ' })
    }
}
$ruleFile = Join-Path $ReportPath 'Summary_ByRule.csv'
@($ruleRows) | Sort-Object @{ Expression = { $categoryOrder[$_.Severity] } }, @{ Expression = 'MachinesOpen'; Descending = $true }, VulnID |
    Export-Csv -LiteralPath $ruleFile -NoTypeInformation -Encoding UTF8

if ($problems.Count -gt 0) {
    $problems | Export-Csv -LiteralPath (Join-Path $ReportPath 'UnreadableFiles.csv') -NoTypeInformation -Encoding UTF8
}

# ----------------------------------------------------------------------------
# Console summary
# ----------------------------------------------------------------------------
$scanned = @($machines | Where-Object { $_.Checks -gt 0 })
$sum = { param($name) [int](($machines | Measure-Object -Property $name -Sum).Sum) }
Write-Host ''
Write-Host ("Machines: {0} with results, {1} without, {2} stale (over {3} days)" -f $scanned.Count, ($machines.Count - $scanned.Count), @($machines | Where-Object { $_.Stale -eq 'Yes' }).Count, $StaleDays)
Write-Host ("Open findings: CAT I {0}, CAT II {1}, CAT III {2}" -f (& $sum 'Open_CAT_I'), (& $sum 'Open_CAT_II'), (& $sum 'Open_CAT_III'))
Write-Host ("Not reviewed (need a person): {0}" -f (& $sum 'Not_Reviewed'))
if ($problems.Count -gt 0) { Write-Warning ("{0} file(s) could not be read - see UnreadableFiles.csv" -f $problems.Count) }
Write-Host ''
Write-Host "Report written to $ReportPath"

[pscustomobject]@{
    ReportPath   = $ReportPath
    Machines     = $machines.Count
    OpenFindings = (& $sum 'Open_Total')
    NotReviewed  = (& $sum 'Not_Reviewed')
    Unreadable   = $problems.Count
}
