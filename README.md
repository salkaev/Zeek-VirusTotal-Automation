# EVTX Malware Scanner

A simple tool that parses Windows EVTX logs and checks executables against VirusTotal.

## What it does

- Converts EVTX to JSON
- Finds Sysmon Event ID 1 (process creation events)
- Pulls out file names and SHA256 hashes
- Sends each hash to VirusTotal API
- Shows detection stats (Harmless, Malicious, Suspicious, Undetected)
- Prints a warning if a file has malicious detections

## Example output

name: C:\Windows\Temp\svchost.exe SHA256: a1b2c3d4e5f6...
Harmless : 45
Malicious : 12
Suspicious : 3
Undetected : 20
Suspicious file detected!
text


## Why

Instead of checking each hash manually in a browser, this script goes through the logs and does it for you.

## How to run

1. Install what's needed:
   ```bash
   pip install evtx vt-py

    Get an API key from VirusTotal.

    Put your EVTX file in the same folder and name it evtx.evtx.

    Run:
    bash

    python3 evtx_scanner.py

Notes

    Free VirusTotal API keys are rate-limited. There's a 20-second pause between requests.

    Works with Sysmon Event ID 1. Change the Event ID filter if you need other events.
