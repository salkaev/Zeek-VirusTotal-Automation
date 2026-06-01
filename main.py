from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
import json
import re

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
        match = re.search(r'<EventID Qualifiers="">(\S+)</EventID>', x)
        event_id = match.group(1)
        #Search for SHA256
        if event_id == '1':
            match = re.search(r"<Data Name=\"Hashes\">SHA256=(\S+)</Data>", x)
            SHA256_hashe = match.group(1)
            print(SHA256_hashe)
            break
