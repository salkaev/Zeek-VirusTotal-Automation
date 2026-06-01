from Evtx.Evtx import Evtx
import xml.etree.ElementTree as ET
import json

#
with Evtx('evtx.evtx') as evtx:
    events = []
    for record in evtx.records():
        events.append(record.xml()) 

with open('events.json', 'w', encoding='utf-8') as f:
    json.dump(events, f, indent=2, ensure_ascii=False)
