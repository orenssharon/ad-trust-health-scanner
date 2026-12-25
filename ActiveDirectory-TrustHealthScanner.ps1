<#
.SYNOPSIS
    Read-only Active Directory computer secure-channel health scanner.

.DESCRIPTION
    Discovers computers from one or more Active Directory OUs, or reads a
    supplied computer list. Queries each target with NLTEST and classifies
    the result as ValidTrust, BrokenTrust, or UnableToVerify.

    The script does NOT repair secure channels, reset machine-account
    passwords, modify Active Directory, change DNS, or alter target systems.

.PARAMETER Domain
    DNS name of the AD domain to query, for example corp.example.com.

.PARAMETER SearchBase
    One or more OU distinguished names to use for computer discovery.
    Requires the ActiveDirectory PowerShell module and suitable read access.

.PARAMETER ComputerListPath
    Path to a text file containing one computer name or FQDN per line.
    Blank lines and lines beginning with # are ignored.

.PARAMETER OutputDirectory
    Directory in which timestamped CSV and HTML reports are written.

.EXAMPLE
    .\ActiveDirectory-TrustHealthScanner.ps1 `
        -Domain "corp.example.com" `
        -SearchBase "OU=Workstations,DC=corp,DC=example,DC=com"

.EXAMPLE
    .\ActiveDirectory-TrustHealthScanner.ps1 `
        -Domain "corp.example.com" `
        -ComputerListPath ".\computers.txt" `
        -OutputDirectory ".\Reports"

.NOTES
    Designed for Windows PowerShell 5.1 or later.
    Requires nltest.exe and network/RPC access to target computers.
    OU discovery additionally requires the ActiveDirectory module.
#>

[CmdletBinding(DefaultParameterSetName = 'FromAD')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Domain,

    [Parameter(Mandatory = $true, ParameterSetName = 'FromAD')]
    [ValidateNotNullOrEmpty()]
    [string[]]$SearchBase,

    [Parameter(Mandatory = $true, ParameterSetName = 'FromFile')]
    [ValidateNotNullOrEmpty()]
    [string]$ComputerListPath,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory = (Join-Path -Path $PSScriptRoot -ChildPath 'TrustHealthReports')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Capture the script-level parameter set before entering helper functions.
$UseADDiscovery = ($PSCmdlet.ParameterSetName -eq 'FromAD')

function ConvertTo-HtmlSafe {
    param([AllowNull()][string]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($Value)
}

function Get-TargetComputers {
    if ($UseADDiscovery) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
        }
        catch {
            throw "The ActiveDirectory module could not be loaded. Install RSAT Active Directory tools or use -ComputerListPath. Details: $($_.Exception.Message)"
        }

        $found = foreach ($ou in $SearchBase) {
            Write-Verbose "Discovering computer accounts under the supplied search base."
            try {
                Get-ADComputer -Filter * -SearchBase $ou -Properties DNSHostName -ErrorAction Stop |
                    ForEach-Object {
                        if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name }
                    }
            }
            catch {
                Write-Warning "Could not query one supplied search base. $($_.Exception.Message)"
            }
        }
        return @($found | Where-Object { $_ } | Sort-Object -Unique)
    }

    if (-not (Test-Path -LiteralPath $ComputerListPath -PathType Leaf)) {
        throw "Computer list file not found: $ComputerListPath"
    }

    $items = Get-Content -LiteralPath $ComputerListPath -ErrorAction Stop |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') }

    return @($items | Sort-Object -Unique)
}

function Invoke-TrustQuery {
    param(
        [Parameter(Mandatory = $true)][string]$ComputerName,
        [Parameter(Mandatory = $true)][string]$DomainName,
        [Parameter(Mandatory = $true)][string]$NltestPath
    )

    $checkedAt = Get-Date
    $outputText = ''
    $exitCode = $null

    try {
        # Query the target computer remotely. No repair or modification is performed.
        $nativeOutput = & $NltestPath "/server:$ComputerName" "/sc_query:$DomainName" 2>&1
        $exitCode = $LASTEXITCODE
        $outputText = ($nativeOutput | Out-String).Trim()

        if ($outputText -match '(?i)\bNERR_Success\b|Status\s*=\s*0\s+0x0\b') {
            $status = 'ValidTrust'
            $detail = 'The secure-channel query reported success.'
        }
        elseif ($outputText -match '(?i)\b1789\b|0x0*6fd\b|ERROR_TRUSTED_RELATIONSHIP_FAILURE|trust relationship between this workstation and the primary domain failed') {
            $status = 'BrokenTrust'
            $detail = 'The query returned an explicit trust-relationship failure.'
        }
        elseif ($outputText -match '(?i)\b5\b.*access is denied|access is denied|access denied') {
            $status = 'UnableToVerify'
            $detail = 'Access was denied while querying the target.'
        }
        elseif ($outputText -match '(?i)\b1722\b|RPC server is unavailable|RPC_S_SERVER_UNAVAILABLE') {
            $status = 'UnableToVerify'
            $detail = 'The remote query could not complete because RPC was unavailable.'
        }
        elseif ($outputText -match '(?i)\b1355\b|ERROR_NO_SUCH_DOMAIN|no logon servers') {
            $status = 'UnableToVerify'
            $detail = 'The domain could not be located or no logon server was available.'
        }
        elseif ($exitCode -eq 0) {
            $status = 'UnableToVerify'
            $detail = 'The command exited successfully, but its output did not contain a recognized trust-success indicator.'
        }
        else {
            $status = 'UnableToVerify'
            $detail = "NLTEST returned exit code $exitCode. Review the command output."
        }
    }
    catch {
        $status = 'UnableToVerify'
        $detail = "The query could not be executed: $($_.Exception.Message)"
        $outputText = $_.Exception.Message
    }

    [PSCustomObject]@{
        ComputerName = $ComputerName
        Status       = $status
        Detail       = $detail
        ExitCode     = $exitCode
        CheckedAt    = $checkedAt.ToString('yyyy-MM-dd HH:mm:ss')
        RawOutput    = $outputText
    }
}

# Validate local prerequisites.
$nltestPath = Join-Path -Path $env:SystemRoot -ChildPath 'System32\nltest.exe'
if (-not (Test-Path -LiteralPath $nltestPath -PathType Leaf)) {
    throw "nltest.exe was not found at the expected Windows system path."
}

$targets = @(Get-TargetComputers)
if ($targets.Count -eq 0) {
    throw "No computer targets were discovered. Check the supplied OU search bases or computer list."
}

if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$csvPath = Join-Path $OutputDirectory "TrustHealth-$stamp.csv"
$htmlPath = Join-Path $OutputDirectory "TrustHealth-$stamp.html"

Write-Host "Discovered $($targets.Count) unique computer target(s)." -ForegroundColor Cyan
Write-Host "Running read-only secure-channel queries..." -ForegroundColor Cyan

$results = New-Object System.Collections.Generic.List[object]
$index = 0

foreach ($target in $targets) {
    $index++
    Write-Progress -Activity 'Checking Active Directory trust health' `
        -Status "$index of $($targets.Count): $target" `
        -PercentComplete (($index / $targets.Count) * 100)

    $record = Invoke-TrustQuery -ComputerName $target -DomainName $Domain -NltestPath $nltestPath
    $results.Add($record)

    $color = switch ($record.Status) {
        'ValidTrust'   { 'Green' }
        'BrokenTrust'  { 'Red' }
        default        { 'Yellow' }
    }
    Write-Host ("[{0}/{1}] {2} - {3}" -f $index, $targets.Count, $target, $record.Status) -ForegroundColor $color
}
Write-Progress -Activity 'Checking Active Directory trust health' -Completed

# Export a full CSV, including raw NLTEST output for troubleshooting.
$results |
    Select-Object ComputerName, Status, Detail, ExitCode, CheckedAt, RawOutput |
    Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

# Build a self-contained HTML summary report.
$validCount = @($results | Where-Object Status -eq 'ValidTrust').Count
$brokenCount = @($results | Where-Object Status -eq 'BrokenTrust').Count
$unknownCount = @($results | Where-Object Status -eq 'UnableToVerify').Count

$rowHtml = foreach ($item in $results) {
    $safeComputer = ConvertTo-HtmlSafe $item.ComputerName
    $safeStatus = ConvertTo-HtmlSafe $item.Status
    $safeDetail = ConvertTo-HtmlSafe $item.Detail
    $safeChecked = ConvertTo-HtmlSafe $item.CheckedAt
    $safeRaw = ConvertTo-HtmlSafe $item.RawOutput
    $statusClass = switch ($item.Status) {
        'ValidTrust'  { 'valid' }
        'BrokenTrust' { 'broken' }
        default       { 'unknown' }
    }

    "<tr><td>$safeComputer</td><td><span class='pill $statusClass'>$safeStatus</span></td><td>$safeDetail</td><td>$safeChecked</td><td><details><summary>View output</summary><pre>$safeRaw</pre></details></td></tr>"
}

$safeDomain = ConvertTo-HtmlSafe $Domain
$generated = ConvertTo-HtmlSafe (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
$rows = $rowHtml -join "`n"

$html = @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Active Directory Trust Health Report</title>
<style>
:root{color-scheme:light;--ink:#142238;--muted:#607087;--line:#e4eaf1;--panel:#fff;--bg:#f4f7fb;--blue:#2457d6}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 Segoe UI,Arial,sans-serif}
main{max-width:1200px;margin:36px auto;padding:0 22px}.top{background:#101d34;color:#fff;border-radius:18px;padding:30px}
h1{margin:0 0 8px;font-size:27px}.sub{color:#bdc9dc}.meta{display:flex;gap:22px;flex-wrap:wrap;margin-top:18px;color:#d9e3f2}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px}
.card strong{display:block;font-size:28px}.card span{color:var(--muted)}
.tablebox{background:#fff;border:1px solid var(--line);border-radius:14px;overflow:auto}
table{width:100%;border-collapse:collapse;min-width:850px}th,td{text-align:left;padding:13px 14px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#f8fafd;color:#52637a;font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.pill{display:inline-block;padding:4px 9px;border-radius:999px;font-weight:700;font-size:11px}
.valid{background:#e4f7ed;color:#137345}.broken{background:#ffebeb;color:#b42318}.unknown{background:#fff4d6;color:#8a5a00}
pre{white-space:pre-wrap;max-width:450px;background:#f5f7fa;padding:10px;border-radius:8px}
footer{color:var(--muted);font-size:12px;margin:18px 2px}
@media(max-width:650px){main{margin:16px auto;padding:0 12px}.top{padding:22px}.cards{grid-template-columns:1fr}h1{font-size:22px}}
</style>
</head>
<body><main>
<section class="top">
<h1>Active Directory Trust Health Report</h1>
<div class="sub">Read-only secure-channel verification across selected computer accounts.</div>
<div class="meta"><span><b>Domain:</b> $safeDomain</span><span><b>Generated:</b> $generated</span><span><b>Targets:</b> $($results.Count)</span></div>
</section>
<section class="cards">
<div class="card"><strong>$validCount</strong><span>Valid trust responses</span></div>
<div class="card"><strong>$brokenCount</strong><span>Explicit trust failures</span></div>
<div class="card"><strong>$unknownCount</strong><span>Unable to verify</span></div>
</section>
<section class="tablebox"><table>
<thead><tr><th>Computer</th><th>Result</th><th>Interpretation</th><th>Checked</th><th>Command output</th></tr></thead>
<tbody>$rows</tbody>
</table></section>
<footer>Generated by the Active Directory Trust Health Scanner. This report is diagnostic only. A result of “UnableToVerify” is not proof of a broken trust relationship. The scanner does not modify Active Directory or repair target computers.</footer>
</main></body></html>
"@

Set-Content -LiteralPath $htmlPath -Value $html -Encoding UTF8

Write-Host ''
Write-Host 'Scan completed.' -ForegroundColor Green
Write-Host "CSV report:  $csvPath"
Write-Host "HTML report: $htmlPath"
Write-Host ("Summary: {0} valid | {1} explicit trust failures | {2} unable to verify" -f $validCount, $brokenCount, $unknownCount)
Write-Host 'No target systems or Active Directory objects were modified.' -ForegroundColor Cyan
