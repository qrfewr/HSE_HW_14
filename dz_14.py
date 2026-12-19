import pandas as pd
import requests
import matplotlib
import json
import seaborn
from pathlib import Path
import ipaddress

base_dir = Path(__file__).resolve().parent
log_path = base_dir / "logs" / "eve.json"
API_KEY_VIRUS = input("Введите свой api ключ virustotal: ").stirp()
API_KEY_VULNERS = input("Введите свой api ключ vulners: ").stirp()

events = []
cve_ids = [
	"CVE-2017-11779", # Windows DNS Client
	"CVE-2023-32067", # c-ares
	"CVE-2017-14491", # dnsmasq
]

with log_path.open(encoding="utf-8") as log_file:
	for line in log_file:
		if line.strip():
			events.append(json.loads(line))

def check_ip_virustotal(ip, YOUR_API_KEY):
	url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
	headers = {"accept": "application/json", "x-apikey": YOUR_API_KEY,}
	response = requests.get(url, headers=headers, timeout=15)
	response.raise_for_status()
	return response.json()

def get_vulnerabilities(cve_ids, api_key):
	url = "https://vulners.com/api/v3/search/id/"
	headers = {"X-Api-Key": api_key,}
	payload = {"id": cve_ids, "fields": ["id", "title", "description","cvss", "cvss3", "href"]}
	response = requests.post(url,headers=headers,json=payload,timeout=15)
	response.raise_for_status()
	return response.json()

def analyze_dns_risk(events, cve_info, vt_stats, allowed_dns):
	scores = [info["cvss"]for info in cve_info.values()if info.get("cvss") is not None]
	max_cvss = max(scores) if scores else None
	context_points = max_cvss * 0.1 if max_cvss is not None else 0
	findings = []
	for event in events:
		if event.get("event_type") != "dns":
			continue
		dns = event["dns"]
		dns_type = dns.get("type")
		if dns_type not in ("request", "response"):
			continue
		server_key = "dest_ip" if dns_type == "request" else "src_ip"
		dns_server = event[server_key]
		related_ips = {event["src_ip"], event["dest_ip"]}
		for answer in dns.get("answers", []):
			if answer.get("rrtype") in ("A", "AAAA"):
				related_ips.add(answer["rdata"])
		public_ips = set()
		for ip in related_ips:
			address = ipaddress.ip_address(ip)
			if address.is_global and not address.is_multicast:
				public_ips.add(ip)
		checked = [vt_stats[ip] for ip in public_ips if ip in vt_stats]
		risk = context_points
		reasons = []
		if dns_server not in allowed_dns:
			risk += 2
			reasons.append("DNS-сервер вне разрешённого списка")
		if any(stats["malicious"] > 0 for stats in checked):
			risk += 6
			reasons.append("Связанный IP отмечен VirusTotal как malicious")
		elif any(stats["suspicious"] > 0 for stats in checked):
			risk += 3
			reasons.append("Связанный IP отмечен VirusTotal как suspicious")
		risk = round(min(risk, 10), 1)
		level = (
			"высокий" if risk >= 6
			else "средний" if risk >= 3
			else "низкий"
		)
		findings.append({
			"timestamp": event["timestamp"],
			"flow_id": event.get("flow_id"),
			"dns_server": dns_server,
			"domains": [
				query["rrname"] for query in dns.get("queries", [])
			],
			"risk_score": risk,
			"risk_level": level,
			"reasons": reasons,
			"related_cves": list(cve_info),
			"max_related_cvss": max_cvss,
			"cve_relation": "dns_protocol_context",
			"software_confirmed": False,
			"vt_unchecked_ips": sorted(public_ips - vt_stats.keys()),
		})
	return findings

public_ips = set()
cve_info = {}
vt_by_ip = {}
vt_stats = {}
vulners_result = get_vulnerabilities(cve_ids, API_KEY_VULNERS)
print(json.dumps(vulners_result, indent=2, ensure_ascii=True))

documents = vulners_result
if "data" in vulners_result:
	documents = vulners_result["data"]["documents"]

for event_line in events:
	for key in ("src_ip", "dest_ip"):
		ip = event_line.get(key)
		if ip:
			address = ipaddress.ip_address(ip)
			if address.is_global and not address.is_multicast:
				public_ips.add(ip)

for ip in public_ips:
	result = check_ip_virustotal(ip, API_KEY_VIRUS)
	vt_by_ip[ip] = result
	print(json.dumps(result, indent=2, ensure_ascii=True))

for cve_id in cve_ids:
	document = documents[cve_id]
	cvss3 = (document.get("cvss3") or {}).get("cvssV3") or {}
	cvss = document.get("cvss") or {}
	score = cvss3.get("baseScore")
	version = cvss3.get("version")
	if score is None:
		score = cvss.get("score")
		version = cvss.get("version")
	cve_info[cve_id] = {"cvss": score,"cvss_version": version,"description": document.get("description"),"href": document.get("href")}

for ip, response in vt_by_ip.items():
	vt_stats[ip] = (response["data"]["attributes"]["last_analysis_stats"])