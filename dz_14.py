import pandas as pd
import requests
import matplotlib.pyplot as plt
import json
import seaborn as sns
from pathlib import Path
import ipaddress
import smtplib
import ssl
from email.message import EmailMessage
import time

base_dir = Path(__file__).resolve().parent
log_path = base_dir / "logs" / "eve.json"

VIRUS_KEY = input("Введите свой api key virustotal: ")
VULNER_KEY = input("Введите свой api key vulners: ")
events = []
alerts = []
cve_ids = [
	"CVE-2017-11779", # Windows DNS Client
	"CVE-2023-32067", # c-ares
	"CVE-2017-14491", # dnsmasq
]

with log_path.open(encoding="utf-8") as log_file:
	for line in log_file:
		if line.strip():
			events.append(json.loads(line))

def check_ip_virustotal(ip, API_KEY):
	url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
	headers = {"accept": "application/json", "x-apikey": API_KEY,}
	response = requests.get(url, headers=headers, timeout=15)
	response.raise_for_status()
	return response.json()

def get_vulnerabilities(cve_ids, API_KEY):
	url = "https://vulners.com/api/v3/search/id/"
	headers = {"X-Api-Key": API_KEY}
	payload = {"id": [f"NVD:{cve_id}" for cve_id in cve_ids],"fields": ["id", "title", "description","cvss", "cvss3", "href"]}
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
			"критический" if risk >= 9
			else "высокий" if risk >= 6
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

def send_gmail_report(sender, recipient, app_password, alerts, report):
	message = EmailMessage()
	message["From"] = sender
	message["To"] = recipient
	message["Subject"] = "Мониторинг угроз: предупреждения"
	message.set_content("Результаты анализа:\n\n" + "\n\n".join(alerts))
	attachment = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
	message.add_attachment(attachment,maintype="application",subtype="json",filename="report.json")
	with smtplib.SMTP_SSL(
		"smtp.gmail.com",
		465,context=ssl.create_default_context(),
		timeout=20,
	) as server: 
		server.login(sender, app_password)
		server.send_message(message)

public_ips = set()
cve_info = {}
vt_by_ip = {}
vt_stats = {}
vulners_result = get_vulnerabilities(cve_ids, VULNER_KEY)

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

for i, ip in enumerate(sorted(public_ips)):
	if i > 0 and i % 4 == 0:
		time.sleep(61)

	try:
		result = check_ip_virustotal(ip, VIRUS_KEY)
		vt_by_ip[ip] = result

	except requests.exceptions.RequestException as error:
		print(f"Ошибка проверки {ip}: {error}")
for cve_id in cve_ids:
	document = documents.get(f"NVD:{cve_id}")
	if not document:
		print(f"Не удалось получить данные для {cve_id}")
		continue
	cvss3 = (document.get("cvss3") or {}).get("cvssV3") or {}
	cvss = document.get("cvss") or {}
	score = cvss3.get("baseScore")
	version = cvss3.get("version")
	if score is None:
		score = cvss.get("score")
		version = cvss.get("version")
	cve_info[cve_id] = {"cvss": score, "cvss_source": "NVD", "cvss_version": version,"description": document.get("description"),"href": document.get("href")}

for ip, response in vt_by_ip.items():
	vt_stats[ip] = (response["data"]["attributes"]["last_analysis_stats"])

allowed_dns = {"8.8.8.8", "8.8.4.4"}
dns_analysis = analyze_dns_risk(events,cve_info,vt_stats,allowed_dns)

for finding in dns_analysis:
	level = finding["risk_level"]
	if not finding["reasons"]:
		continue
	message = (
		f"Риск: {finding['risk_score']}/10 "
		f"({finding['risk_level']}). "
		f"DNS-сервер: {finding['dns_server']}. "
		f"Домены: {', '.join(finding['domains'])}. "
		f"Причины: {'; '.join(finding['reasons'])}."
	)

	if level == "низкий":
		finding["action"] = "Запись в отчёт"
		continue

	elif level == "средний":
		finding["action"] = "Уведомление"

	elif level == "высокий":
		finding["action"] = "Срочное уведомление"
		message = f"[СРОЧНО] {message}"

	elif level == "критический":
		finding["action"] = "Имитация блокировки и уведомление"
		message = (
			f"[КРИТИЧЕСКИЙ] {message}\n"
			f"[ИМИТАЦИЯ] Блокировка доменов: {', '.join(finding['domains'])}\n"
			f"[ИМИТАЦИЯ] Блокировка DNS-сервера: {finding['dns_server']}"
		)

	alerts.append(message)
	print(message)


if alerts:
	print(f"Анализ завершён. Предупреждений: {len(alerts)}")
else:
	print("Анализ завершён. По заданным правилам предупреждений нет.")

report = {"summary": {"log_events": len(events),"dns_events": len(dns_analysis),"checked_ips": len(vt_stats),"alerts": len(alerts),},
	"allowed_dns": sorted(allowed_dns),"vulnerabilities": cve_info,"ip_reputation": vt_stats,"dns_analysis": dns_analysis,"alerts": alerts}
report_path = base_dir / "report.json"
with report_path.open("w", encoding="utf-8") as report_file:
	json.dump(report,report_file,ensure_ascii=False,indent=2,allow_nan=False,)

risk_df = pd.DataFrame(dns_analysis, columns=["risk_level", "reasons"])
risk_df = risk_df[risk_df["reasons"].str.len() > 0]
cvss_df = pd.DataFrame([{"cve": cve_id, "cvss": info["cvss"]}for cve_id, info in cve_info.items()],columns=["cve", "cvss"],)
cvss_df = (cvss_df.dropna(subset=["cvss"]).sort_values("cvss", ascending=False))
risk_counts = risk_df["risk_level"].value_counts()
levels = ["низкий", "средний", "высокий", "критический"]
risk_counts = risk_counts.reindex(levels, fill_value=0)
print(risk_counts)

if cvss_df.empty:
	raise ValueError("Нет доступных оценок CVSS для графика")

sns.set_theme(style="whitegrid")
fig, ax = plt.subplots(figsize=(9, 5))
sns.barplot(data=cvss_df,x="cve",y="cvss",color="#4c72b0",ax=ax,)
ax.set(title="CVSS выбранных CVE — контекст DNS",xlabel="Идентификатор CVE",ylabel="Оценка CVSS",ylim=(0, 10.5),)

for container in ax.containers:
    ax.bar_label(container, fmt="%.1f", padding=3)
fig.tight_layout()
chart_path = base_dir / "cvss_chart.png"
fig.savefig(chart_path, dpi=160)
plt.close(fig)

fig, ax = plt.subplots(figsize=(9, 5))
colors = {
	"низкий": "#32965D",
	"средний": "#EABF32",
	"высокий": "#EF8134",
	"критический": "#D13D49"}
sns.set_theme(style="whitegrid")
sns.barplot(x=risk_counts.index,y=risk_counts.values,hue=risk_counts.index,palette=colors,legend=False,ax=ax)
ax.set(title="Распределение угроз по уровням риска",xlabel="Уровень риска",ylabel="Количество событий",ylim=(0, max(1, risk_counts.max()) * 1.15))

for container in ax.containers:
	ax.bar_label(container, fmt="%.1f", padding=3)

fig.tight_layout()
fig.savefig(base_dir / "risk_distribution.png", dpi=160)
plt.close(fig)
print("Сохранены report.json, cvss_chart.png и risk_distribution.png")

if alerts:
	sender = input("Твой Gmail: ").strip()
	recipient = input("Почта получателя: ").strip()
	app_password = input("Пароль приложения: ").replace(" ", "")
	send_gmail_report(sender, recipient, app_password, alerts, report)
	print("SMTP-сервер принял письмо к отправке.")