# Firewall traffic triage

A PowerShell tool that sorts firewall traffic sessions into High, Medium and Low so an analyst can see the sessions that need a look first. It reads FortiGate-style key=value traffic logs, merges the repeated records of each session, and applies a short list of rules.

The repository includes a generator for made-up sample traffic, so you can run it without any real logs.

## Rules

A session takes the highest severity of any rule it matches.

| Severity | Rule | What it looks for |
|---|---|---|
| High | Large upload to public address | Sent bytes at or above `-LargeUploadMB` (default 100 MB) |
| High | Long session with upload | Duration at or above `-LongSessionHours` (default 24) and sent at or above `-LongSessionUploadMB` (default 10 MB) |
| High | Host sweep | One source reaches at least `-SweepDistinctHosts` (default 50) public addresses |
| Medium | DNS to outside resolver | Port 53 or 853 to a public address |
| Medium | Teredo tunnel | UDP 3544 |
| Medium | Plain-text protocol to outside | FTP 21, Telnet 23, TFTP 69, POP3 110, IMAP 143 to a public address |
| Medium | Direct SMTP to outside | Port 25 to a public address, allowed by the firewall |
| Low | Direct SMTP blocked | Port 25 to a public address, denied by the firewall |
| Low | No risk indicator | None of the above |

"Public" means any IPv4 address outside the RFC 1918 private ranges, loopback, link-local and multicast. Documentation ranges (RFC 5737) count as public, which is what the sample data uses.

## Usage

Create the made-up sample log:

```powershell
.\New-SampleTrafficLog.ps1
```

Triage it:

```powershell
.\Invoke-TrafficTriage.ps1 -InputPath .\sample\traffic-sample.log -OutputPath .\sessions.csv
```

The output CSV has one row per session with the severity, the matched rules, and the key fields: source, destination, port, protocol, action, policy, sent and received MB, and duration. The console prints a count per severity.

To run it on your own logs, point `-InputPath` at a file of key=value records that contain `date`, `time`, `sessionid`, `srcip`, `dstip`, `dstport`, `proto`, `action`, `policyname`, `sentbyte`, `rcvdbyte` and `duration`.

## Tests

```powershell
.\tests\Test-TrafficTriage.ps1
```

The test builds the sample log in a temporary folder, runs the triage, and checks 167 sessions against the expected severities, including a 60-host sweep, a 150 MB upload, a 25-hour session with an upload, DNS to an outside resolver, Teredo, FTP, and a blocked SMTP attempt.

## Limits

- The sample data is made up. It shows the rules work, not how they perform on real traffic.
- Session merging uses the largest counter values seen for each session ID. This matches how repeated records behave, but the field names and layout depend on the firewall and its log settings.
- The rules use fixed thresholds. Tune them for your network, and expect false positives from backup, update and cloud-sync traffic.
- A High or Medium severity is a lead to investigate, not a confirmed incident.
