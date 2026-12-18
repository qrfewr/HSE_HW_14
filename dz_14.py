import pandas as pd
import requests
import matplotlib
import json
import seaborn
from pathlib import Path
import ipaddress

base_dir = Path(__file__).resolve().parent
log_path = base_dir / "logs" / "eve.json"

events = []
with log_path.open(encoding="utf-8") as log_file:
	for line in log_file:
		if line.strip():
			events.append(json.loads(line))

def check_ip_virustotal(ip):
	url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
	headers = {"accept": "application/json", "x-apikey": YOUR_API_KEY,}
	response = requests.get(url, headers=headers, timeout=15)
	response.raise_for_status()
	return response.json()

public_ips = set()

for event_line in events:
	for key in ("src_ip", "dest_ip"):
		ip = event_line.get(key)
		if ip:
			address = ipaddress.ip_address(ip)
			if address.is_global and not address.is_multicast:
				public_ips.add(ip)

for ip in public_ips:
	result = check_ip_virustotal(ip)
	print(json.dumps(result, indent=2, ensure_ascii=True))