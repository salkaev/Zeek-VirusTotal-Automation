from Evtx.Evtx import Evtx
import json
import re
import keyring
import time
import vt

def get_api_key():
    SERVICE_NAME = "Log-Parser-Toolkit"
    KEY_NAME = "virustotal_api_key"

    api_key = keyring.get_password(SERVICE_NAME, KEY_NAME)

    if api_key is None:
        print("Enter your VirusTotal API key:")
        api_key = input().strip()

        keyring.set_password(SERVICE_NAME, KEY_NAME, api_key)
        print("Key saved! You won't need to enter it next time.")
    else:
        print("Key loaded from storage")

    return api_key

API_KEY = get_api_key()

# Converting evtx to json
with Evtx('evtx.evtx') as evtx:
    events = []
    for record in evtx.records():
        events.append(record.xml())

with open('events.json', 'w', encoding='utf-8') as f:
    json.dump(events, f, indent=2, ensure_ascii=False)

# Reading json and finding the event id
checked_hashes = set()

with open('events.json', 'r', encoding='utf-8') as f:
    events = json.load(f)
    for event_xml in events:
        match = re.search(r'<EventID[^>]*>(\d+)</EventID>', event_xml)
        if not match:
            continue
        event_id = match.group(1)

        if event_id == "1":
            name_match = re.search(r'<Data Name="Image">([^<]+)</Data>', event_xml)
            name = name_match.group(1) if name_match else "Unknown"

            # Search for SHA256
            hash_match = re.search(r'SHA256=([A-Fa-f0-9]{64})', event_xml)
            if not hash_match:
                continue
            SHA256_hashe = hash_match.group(1)

            if SHA256_hashe in checked_hashes:
                continue
            checked_hashes.add(SHA256_hashe)

            with vt.Client(API_KEY) as client:
                try:
                    file = client.get_object(f"/files/{SHA256_hashe}")
                    analysis = file.last_analysis_stats
                    print(f"name: {name} | SHA256: {SHA256_hashe}")
                    for stat, count in analysis.items():
                        print(stat.title(), ":", count)
                    if analysis.get("malicious", 0) > 0:
                        print("Suspicious file detected!")
                except vt.APIError as e:
                    print(f"name: {name} | SHA256: {SHA256_hashe} -> VirusTotal error: {e}")

            z = ""
            while z.lower() != "y":
                z = input("Press Y to continue: ").strip()
            time.sleep(20)
