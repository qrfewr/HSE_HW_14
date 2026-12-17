import pandas as pd
import requests
import matplotlib
import json
import seaborn
from pathlib import Path

base_dir = Path(__file__).resolve().parent
log_path = base_dir / "logs" / "eve.json"

def load_suricata_logs(path):
	events = []

	with path.open(encoding="utf-8") as log_file:
		for line in log_file:
			if line.strip():
				events.append(json.loads(line))

	return events