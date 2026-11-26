# Automated Security Log Analysis and Alerting System

A Python cybersecurity automation project that analyses simulated authentication logs, identifies repeated failed logins by source IP within a rolling time window, writes incident reports, and optionally sends high-severity Discord notifications.

## Requirements
Python 3.10+; no third-party packages required.

## Run (Windows PowerShell, from project folder)
```powershell
py main.py --log sample_logs/auth.jsonl
```
Outputs are written to `output/report.json` and `output/invalid_records.json`.

## Test
```powershell
py -m unittest discover -s tests -v
```

## Optional Discord notifications
Create a private Discord channel webhook, then in PowerShell:
```powershell
$env:DISCORD_WEBHOOK_URL = 'https://discord.com/api/webhooks/YOUR_WEBHOOK'
py main.py --discord
```
Never commit or screenshot your webhook URL. Do not put it in the source code. The program only sends high alerts when `--discord` is explicitly enabled.

## Data format
One JSON object per line with keys `timestamp` (ISO 8601 with timezone), `ip` (IPv4/IPv6), `outcome` (`success` or `failure`). Sample addresses are documentation-only IP ranges.

## Detection behaviour
Default warning is 6 failures; high is 11 failures, per IP within 5 minutes. At most one alert of each severity is emitted per IP per run. Events are sorted by timestamp. Successes do not reset the failure history. This version processes a log file in batch mode, not continuous real-time monitoring.

## Limitations and evaluation
The provided tests validate detection behaviour but do not establish real-world detection rate or notification delivery latency. Discord request duration is not proof of message delivery time. The report's source file is locally supplied; no real authentication service integration is implemented yet. Threshold-based rules can produce false positives. Repeated runs may send duplicate Discord notifications.

## Stage 2: continuous monitoring
The new `--monitor` mode watches for **new, complete JSONL lines appended to a file**.
In a first VS Code terminal (with the Discord environment variable configured):
```powershell
py main.py --log sample_logs/live_auth.jsonl --monitor --discord
```
In a **second** terminal, generate simulated failed logins (no real accounts are accessed):
```powershell
py demo_events.py --log sample_logs/live_auth.jsonl --count 11
```
You should see warning/high alerts in the first terminal and one high-severity Discord message.
Reports are saved to `output/live_report.json` and `output/live_invalid_records.json`.
Stop monitoring with Ctrl+C. By default, the monitor skips existing lines; add `--from-start` to process the file's current contents. To repeat the demo, clear the live log first **while the monitor is stopped**, then start it again.

**Limitations:** The monitor polls a local file and assumes events for each IP are in chronological order. Out-of-order events are recorded as invalid. The detection state is held in memory and resets when restarted. The monitor may re-read lines after file replacement/truncation. A notification is sent once per high-severity incident, with a new incident after the rolling failure history expires. It does not connect directly to Windows Event Viewer or Linux auth logs. Discord acceptance is not a measured phone delivery time. Do not commit the Discord webhook URL.
