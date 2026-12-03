# EVTX Malware Scanner

A simple tool that parses Windows EVTX logs and checks executables against VirusTotal.

## What it does

- Converts `evtx.evtx` to JSON (`events.json`)
- Finds Sysmon Event ID 1 (process creation events)
- Pulls out file names and unique SHA-256 hashes
- Sends each hash to the VirusTotal API (using a key stored via `keyring`)
- Shows detection stats (Harmless, Malicious, Suspicious, Undetected)
- Prints a warning if a file has malicious detections

## Example output

```text
name: C:\Windows\Temp\svchost.exe | SHA256: a1b2c3d4e5f6...
Harmless : 45
Malicious : 12
Suspicious : 3
Undetected : 20
Suspicious file detected!
```

## Why

Instead of checking each hash manually in a browser, this script goes through the logs and does it for you.

## How to run

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Get an API key from VirusTotal (you will be prompted on first run and the key will be saved in system keyring).
3. Put your EVTX file in the same folder and name it `evtx.evtx`.
4. Run:
   ```bash
   python3 main.py
   ```

## Notes

- Free VirusTotal API keys are rate-limited. There is a 20-second pause between requests.
- Works with Sysmon Event ID 1. Change the `event_id` filter in `main.py` if you need other events.
