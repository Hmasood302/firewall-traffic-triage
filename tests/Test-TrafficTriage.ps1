#Requires -Version 5.1
<#
Generates the made-up sample log into a temp folder, runs Invoke-TrafficTriage.ps1 on it,
and checks the results against the scenarios in New-SampleTrafficLog.ps1.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$generator = Join-Path $root 'New-SampleTrafficLog.ps1'
$triage = Join-Path $root 'Invoke-TrafficTriage.ps1'
$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('traffic-triage-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempDir | Out-Null
$logPath = Join-Path $tempDir 'traffic.log'
$csvPath = Join-Path $tempDir 'sessions.csv'

& $generator -OutputPath $logPath | Out-Null
& $triage -InputPath $logPath -OutputPath $csvPath | Out-Null
$rows = @(Import-Csv -LiteralPath $csvPath)

$failed = 0
function Assert-True {
    param([bool] $Condition, [string] $Message)
    if ($Condition) { Write-Host "PASS  $Message" }
    else { Write-Host "FAIL  $Message"; $script:failed++ }
}

Assert-True ($rows.Count -eq 167) ('Session count is 167 (got ' + $rows.Count + ')')
Assert-True (@($rows | Where-Object { $_.Severity -eq 'High' }).Count -eq 62) 'High sessions are 62'
Assert-True (@($rows | Where-Object { $_.Severity -eq 'Medium' }).Count -eq 3) 'Medium sessions are 3'
Assert-True (@($rows | Where-Object { $_.Severity -eq 'Low' }).Count -eq 102) 'Low sessions are 102'

$sweep = @($rows | Where-Object { $_.SrcIp -eq '10.0.10.66' })
Assert-True ($sweep.Count -eq 60 -and @($sweep | Where-Object { $_.Severity -eq 'High' -and $_.Rules -match 'Host sweep' }).Count -eq 60) 'All 60 sweep sessions from 10.0.10.66 are High with the sweep rule'

$large = @($rows | Where-Object { $_.DstIp -eq '203.0.113.99' })
Assert-True ($large.Count -eq 1 -and $large[0].Severity -eq 'High' -and $large[0].Rules -match 'Large upload' -and [double]$large[0].SentMB -eq 150) 'Large upload of 150 MB is High'

$long = @($rows | Where-Object { $_.DstIp -eq '203.0.113.77' })
Assert-True ($long.Count -eq 1 -and $long[0].Severity -eq 'High' -and $long[0].Rules -match 'Long session') 'Long upload session is High'

$dns = @($rows | Where-Object { $_.DstIp -eq '8.8.8.8' })
Assert-True ($dns.Count -eq 1 -and $dns[0].Severity -eq 'Medium' -and $dns[0].Rules -match 'DNS to outside') 'DNS to outside resolver is Medium'

$teredo = @($rows | Where-Object { $_.DstPort -eq '3544' })
Assert-True ($teredo.Count -eq 1 -and $teredo[0].Severity -eq 'Medium' -and $teredo[0].Rules -match 'Teredo') 'Teredo traffic is Medium'

$ftp = @($rows | Where-Object { $_.DstPort -eq '21' })
Assert-True ($ftp.Count -eq 1 -and $ftp[0].Severity -eq 'Medium' -and $ftp[0].Rules -match 'Plain-text') 'Plain-text FTP to outside is Medium'

$smtp = @($rows | Where-Object { $_.DstPort -eq '25' })
Assert-True ($smtp.Count -eq 1 -and $smtp[0].Severity -eq 'Low' -and $smtp[0].Rules -match 'Direct SMTP blocked') 'Blocked direct SMTP is Low'

$smb = @($rows | Where-Object { $_.DstIp -eq '192.168.1.10' })
Assert-True ($smb.Count -eq 1 -and $smb[0].Severity -eq 'Low' -and $smb[0].Rules -eq 'No risk indicator') 'Internal SMB is not flagged'

$normal = @($rows | Where-Object { $_.Rules -eq 'No risk indicator' })
Assert-True ($normal.Count -eq 101) ('Ordinary sessions are not flagged (got ' + $normal.Count + ')')

Assert-True ($rows[0].Severity -eq 'High') 'High sessions are listed first'

Remove-Item -LiteralPath $tempDir -Recurse -Force
if ($failed -gt 0) { Write-Host "$failed check(s) failed."; exit 1 }
Write-Host 'All checks passed.'
