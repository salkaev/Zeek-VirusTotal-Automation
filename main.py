import subprocess

print("Print your pcap file path")
file_name = input()

directory = "C:/zeek/Zeek-VirusTotal-Automation"

subprocess.run([
    "docker", "run", 
    "-v", f"{file_name}:/pcap/input.pcap:ro",
    "-v", f"{directory}:/output",
    "zeek/zeek:latest",
    "zeek", "-r", "/pcap/input.pcap"
])