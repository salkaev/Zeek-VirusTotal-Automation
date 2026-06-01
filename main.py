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

with open('events.json', 'r', encoding='utf-8') as f:
    events = json.load(f)
    for x in events:
        match = re.search(r'<EventID Qualifiers="">(\S+)</EventID>', x)
        event_id = match.group(1)
        print(event_id)
