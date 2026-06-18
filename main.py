from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
import json
import re
import keyring
import requests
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

API_KEY=get_api_key()

#Converting evtx to json
with Evtx('evtx.evtx') as evtx:
    events = []
    for record in evtx.records():
        events.append(record.xml()) 

with open('events.json', 'w', encoding='utf-8') as f:
    json.dump(events, f, indent=2, ensure_ascii=False)
#Reading json and finding the event id
with open('events.json', 'r', encoding='utf-8') as f:
    events = json.load(f)
    for x in events:
        print(x)
        match = re.search(r'<EventID Qualifiers="">(\S+)</EventID>', x)
        event_id = match.group(1)
        if event_id == "1":
            match = re.search(r'<Data Name="Image">(\S+)</Data>', x)
            name = match.group(1)
        #Search for SHA256
        if event_id == '1':
            match = re.search(r"<Data Name=\"Hashes\">SHA256=(\S+)</Data>", x)
            SHA256_hashe = match.group(1)
            client = vt.Client(API_KEY)
            file = client.get_object(f"/files/{SHA256_hashe}")
            analysis = file.last_analysis_stats
            print(f"name:{name} SHA256:{SHA256_hashe}")
            for x,y in analysis.items():
                print(x.title(),":",y)
                client.close()
            if analysis["Malicious"] != "0":
                print("Suspicious file detected!")
            z = ""
            input("Press Y to continue: ")
            while z != 'y' or 'Y':
                z = input()
            time.sleep(20)