<#
.SYNOPSIS
Triages FortiGate-style traffic log sessions into High, Medium and Low.

.DESCRIPTION
Reads key=value traffic log lines, merges the repeated records of each session, and
applies these rules. A session takes the highest severity of any rule it matches.

  High    Large upload to a public address (sent bytes at or above -LargeUploadMB)
  High    Long-lived session with an upload (duration at or above -LongSessionHours and
          sent at or above -LongSessionUploadMB) to a public address
  High    Host sweep: the source reaches at least -SweepDistinctHosts public addresses
  Medium  DNS (53, 853) to a public address instead of an internal resolver
  Medium  Teredo tunnel traffic (UDP 3544)
  Medium  Plain-text protocol to a public address (FTP 21, Telnet 23, TFTP 69, POP3 110, IMAP 143)
  Medium  Direct SMTP (25) to a public address that was allowed
  Low     Direct SMTP (25) blocked by the firewall
  Low     No risk indicator

Public means any IPv4 address outside RFC 1918 private ranges, loopback, link-local and
multicast. Documentation ranges (RFC 5737) count as public, which is what the sample data uses.

.PARAMETER InputPath
Traffic log file, one record per line.

.PARAMETER OutputPath
CSV file with one row per session. Defaults to sessions.csv in the current folder.

.EXAMPLE
.\Invoke-TrafficTriage.ps1 -InputPath .\sample\traffic-sample.log -OutputPath .\sessions.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $InputPath,
    [string] $OutputPath = (Join-Path (Get-Location) 'sessions.csv'),
    [double] $LargeUploadMB = 100,
    [int] $LongSessionHours = 24,
    [double] $LongSessionUploadMB = 10,
    [int] $SweepDistinctHosts = 50
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$mb = 1MB
$rank = @{ High = 0; Medium = 1; Low = 2 }

function Test-PublicIPv4 {
    param([string] $Ip)
    $o = $Ip.Split('.')
    if ($o.Count -ne 4) { return $false }
    $a = [int]$o[0]
    $b = [int]$o[1]
    if ($a -eq 10 -or $a -eq 127 -or $a -eq 0 -or $a -ge 224) { return $false }
    if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return $false }
    if ($a -eq 192 -and $b -eq 168) { return $false }
    if ($a -eq 169 -and $b -eq 254) { return $false }
    return $true
}

function Get-Number {
    param($Fields, [string] $Key)
    if ($Fields.ContainsKey($Key)) { return [double]$Fields[$Key] }
    return 0
}

# 1. Read the records and merge each session's records (counters only grow).
$sessions = @{}
$pattern = '(\w+)=("[^"]*"|\S+)'
$path = (Resolve-Path -LiteralPath $InputPath).ProviderPath
foreach ($line in [IO.File]::ReadLines($path)) {
    $f = @{}
    foreach ($m in [regex]::Matches($line, $pattern)) {
        $f[$m.Groups[1].Value] = $m.Groups[2].Value.Trim('"')
    }
    if (-not $f.ContainsKey('sessionid')) { continue }

    $id = $f['sessionid']
    $t = [datetime]::ParseExact(($f['date'] + ' ' + $f['time']), 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    if (-not $sessions.ContainsKey($id)) {
        $sessions[$id] = [pscustomobject]@{
            SessionId = $id
            Time      = $t
            SrcIp     = $f['srcip']
            DstIp     = $f['dstip']
            DstPort   = [int]$f['dstport']
            Proto     = [int]$f['proto']
            Action    = $f['action']
            Policy    = $f['policyname']
            SentBytes = 0.0
            RcvdBytes = 0.0
            Duration  = 0.0
        }
    }
    $s = $sessions[$id]
    if ($t -lt $s.Time) { $s.Time = $t }
    $s.SentBytes = [math]::Max($s.SentBytes, (Get-Number $f 'sentbyte'))
    $s.RcvdBytes = [math]::Max($s.RcvdBytes, (Get-Number $f 'rcvdbyte'))
    $s.Duration = [math]::Max($s.Duration, (Get-Number $f 'duration'))
}

if ($sessions.Count -eq 0) {
    Write-Host 'No traffic sessions found.'
    return
}

# 2. Count distinct public destinations per source, for the sweep rule.
$hostsBySource = @{}
foreach ($s in $sessions.Values) {
    if (Test-PublicIPv4 $s.DstIp) {
        if (-not $hostsBySource.ContainsKey($s.SrcIp)) {
            $hostsBySource[$s.SrcIp] = New-Object 'System.Collections.Generic.HashSet[string]'
        }
        [void]$hostsBySource[$s.SrcIp].Add($s.DstIp)
    }
}

# 3. Apply the rules to each session.
$results = New-Object System.Collections.Generic.List[object]
foreach ($s in @($sessions.Values | Sort-Object Time, SessionId)) {
    $hits = New-Object System.Collections.Generic.List[object]
    $publicDst = Test-PublicIPv4 $s.DstIp
    $sentMB = $s.SentBytes / $mb
    $sweepCount = 0
    if ($hostsBySource.ContainsKey($s.SrcIp)) { $sweepCount = $hostsBySource[$s.SrcIp].Count }

    if ($publicDst -and $sentMB -ge $LargeUploadMB) {
        $hits.Add([pscustomobject]@{ Severity = 'High'; Rule = 'Large upload to public address' })
    }
    if ($publicDst -and $s.Duration -ge ($LongSessionHours * 3600) -and $sentMB -ge $LongSessionUploadMB) {
        $hits.Add([pscustomobject]@{ Severity = 'High'; Rule = 'Long session with upload' })
    }
    if ($publicDst -and $sweepCount -ge $SweepDistinctHosts) {
        $hits.Add([pscustomobject]@{ Severity = 'High'; Rule = 'Host sweep' })
    }
    if ($publicDst -and (@(53, 853) -contains $s.DstPort)) {
        $hits.Add([pscustomobject]@{ Severity = 'Medium'; Rule = 'DNS to outside resolver' })
    }
    if ($s.Proto -eq 17 -and $s.DstPort -eq 3544) {
        $hits.Add([pscustomobject]@{ Severity = 'Medium'; Rule = 'Teredo tunnel' })
    }
    if ($publicDst -and (@(21, 23, 69, 110, 143) -contains $s.DstPort)) {
        $hits.Add([pscustomobject]@{ Severity = 'Medium'; Rule = 'Plain-text protocol to outside' })
    }
    if ($publicDst -and $s.DstPort -eq 25) {
        if ($s.Action -eq 'deny') {
            $hits.Add([pscustomobject]@{ Severity = 'Low'; Rule = 'Direct SMTP blocked' })
        }
        else {
            $hits.Add([pscustomobject]@{ Severity = 'Medium'; Rule = 'Direct SMTP to outside' })
        }
    }
    if ($hits.Count -eq 0) {
        $hits.Add([pscustomobject]@{ Severity = 'Low'; Rule = 'No risk indicator' })
    }

    $severity = @($hits | Sort-Object { $rank[$_.Severity] })[0].Severity
    $results.Add([pscustomobject]@{
        SessionId   = $s.SessionId
        Time        = $s.Time.ToString('yyyy-MM-dd HH:mm:ss')
        SrcIp       = $s.SrcIp
        DstIp       = $s.DstIp
        DstPort     = $s.DstPort
        Proto       = $s.Proto
        Action      = $s.Action
        Policy      = $s.Policy
        SentMB      = [math]::Round($sentMB, 2)
        RcvdMB      = [math]::Round($s.RcvdBytes / $mb, 2)
        DurationSec = [int]$s.Duration
        Severity    = $severity
        Rules       = (@($hits | ForEach-Object { $_.Rule })) -join '; '
    })
}

$folder = Split-Path -Parent $OutputPath
if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
$results | Sort-Object { $rank[$_.Severity] }, Time | Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host "Sessions: $($results.Count). Written to $OutputPath"
$results | Group-Object Severity | Sort-Object { $rank[$_.Name] } | ForEach-Object { Write-Host ('{0}: {1}' -f $_.Name, $_.Count) }
