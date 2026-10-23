import json
import os
from datetime import datetime

LOG_DIR = os.path.join(os.path.dirname(__file__), "logs")
LOG_FILE = os.path.join(LOG_DIR, "scan_logs.json")

# Klasör yoksa oluştur
os.makedirs(LOG_DIR, exist_ok=True)

# Dosya yoksa veya BOŞSA -> [] yaz
if not os.path.exists(LOG_FILE) or os.path.getsize(LOG_FILE) == 0:
    with open(LOG_FILE, "w", encoding="utf-8") as f:
        json.dump([], f, indent=2)


def log_scan(data: dict):
    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            logs = json.load(f)
    except json.JSONDecodeError:
        # JSON bozuksa sıfırla
        logs = []

    logs.append({
        "timestamp": datetime.now().isoformat(),
        **data
    })

    with open(LOG_FILE, "w", encoding="utf-8") as f:
        json.dump(logs, f, indent=2)
