<#
.SYNOPSIS
Writes a deterministic, made-up FortiGate-style traffic log for testing Invoke-TrafficTriage.ps1.

.DESCRIPTION
Every run writes the same lines. The data uses documentation IP ranges (RFC 5737) and
example names only. Each session is written as two records, as firewall logs often are:
a start record with zero counters and an end record with the totals.

.PARAMETER OutputPath
File to write. Defaults to sample\traffic-sample.log next to this script.
#>
[CmdletBinding()]
param(
    [string] $OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $OutputPath) {
    $OutputPath = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'sample\traffic-sample.log'
}

$start = [datetime]'2026-12-01T09:00:00'
$lines = New-Object System.Collections.Generic.List[string]
$script:sessionId = 1000

function Add-Session {
    param(
        [string] $Src, [string] $Dst, [int] $DstPort, [int] $Proto, [string] $Action,
        [string] $Policy, [long] $Sent, [long] $Rcvd, [int] $Duration
    )
    $script:sessionId++
    $t = $start.AddSeconds($script:sessionId - 1000)
    $srcPort = 40000 + ($script:sessionId % 20000)
    $prefix = 'date={0} time={1} devname="FW-01" srcip={2} dstip={3} srcport={4} dstport={5} proto={6} action="{7}" policyname="{8}" sessionid={9}' -f `
        $t.ToString('yyyy-MM-dd'), $t.ToString('HH:mm:ss'), $Src, $Dst, $srcPort, $DstPort, $Proto, $Action, $Policy, $script:sessionId
    $lines.Add($prefix + ' sentbyte=0 rcvdbyte=0 duration=0')
    $lines.Add($prefix + " sentbyte=$Sent rcvdbyte=$Rcvd duration=$Duration")
}

# Normal browsing: 100 sessions from workstations to web servers.
for ($i = 0; $i -lt 100; $i++) {
    Add-Session ('10.0.10.' + (20 + ($i % 10))) ('203.0.113.' + (1 + ($i % 50))) 443 6 'accept' 'LAN-to-WAN' (4000 + $i * 37) (30000 + $i * 113) (2 + ($i % 30))
}

# Host sweep: one workstation touches 60 different public addresses.
for ($j = 1; $j -le 60; $j++) {
    Add-Session '10.0.10.66' ('198.51.100.' + $j) 443 6 'accept' 'LAN-to-WAN' 600 900 1
}

# Large upload: about 150 MiB sent to one public address.
Add-Session '10.0.10.25' '203.0.113.99' 443 6 'accept' 'LAN-to-WAN' 157286400 52000 600

# Long-lived session with an upload of about 12 MiB, running for 25 hours.
Add-Session '10.0.20.7' '203.0.113.77' 443 6 'accept' 'LAN-to-WAN' 12582912 90000 90000

# DNS to an outside resolver instead of the internal one.
Add-Session '10.0.10.25' '8.8.8.8' 53 17 'accept' 'LAN-to-WAN' 80 160 0

# Teredo tunnel traffic (UDP 3544).
Add-Session '10.0.10.31' '203.0.113.200' 3544 17 'accept' 'LAN-to-WAN' 2000 2000 30

# Plain-text FTP to an outside host.
Add-Session '10.0.10.44' '198.51.100.90' 21 6 'accept' 'LAN-to-WAN' 5000 5000 20

# Direct SMTP to an outside host, blocked by the firewall.
Add-Session '10.0.10.51' '198.51.100.25' 25 6 'deny' 'LAN-to-WAN' 0 0 0

# Internal file-sharing traffic that should not be flagged.
Add-Session '10.0.10.25' '192.168.1.10' 445 6 'accept' 'LAN-to-LAN' 9000 9000 10

$folder = Split-Path -Parent $OutputPath
if ($folder -and -not (Test-Path -LiteralPath $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
[IO.File]::WriteAllLines($OutputPath, $lines.ToArray(), (New-Object System.Text.UTF8Encoding($false)))
$sessionCount = $script:sessionId - 1000
$recordCount = $lines.Count
Write-Host "Wrote $recordCount records for $sessionCount sessions to $OutputPath"
