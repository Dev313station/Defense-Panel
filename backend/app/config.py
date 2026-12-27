"""Runtime settings for defense-panel.

All paths default to the installed layout; tests override via env vars.
"""
from __future__ import annotations

import os
from pathlib import Path

LOG_DIR = Path(os.environ.get("DP_LOG_DIR", "/var/log/defense-panel"))
STATE_DIR = Path(os.environ.get("DP_STATE_DIR", "/var/lib/defense-panel"))
CONF_DIR = Path(os.environ.get("DP_CONF_DIR", "/etc/defense-panel"))
TOKEN_FILE = Path(os.environ.get("DP_TOKEN_FILE", str(CONF_DIR / "token")))
DB_FILE = Path(os.environ.get("DP_DB_FILE", str(STATE_DIR / "panel.db")))
INSIGHTS_FILE = Path(os.environ.get("DP_INSIGHTS_FILE", str(Path(__file__).resolve().parent.parent / "insights" / "ar.yaml")))
INSIGHTS_FILE_EN = Path(os.environ.get("DP_INSIGHTS_FILE_EN", str(INSIGHTS_FILE.parent / "en.yaml")))
GUIDES_DIR = Path(os.environ.get("DP_GUIDES_DIR", str(Path(__file__).resolve().parent.parent / "guides")))
GUIDES_EN_DIR = Path(os.environ.get("DP_GUIDES_EN_DIR", str(GUIDES_DIR / "en")))

HOST = os.environ.get("DP_HOST", "127.0.0.1")
PORT = int(os.environ.get("DP_PORT", "8787"))
RETENTION_DAYS = int(os.environ.get("DP_RETENTION_DAYS", "30"))

# Poll intervals (seconds) used by the collector loop
TAIL_INTERVAL = float(os.environ.get("DP_TAIL_INTERVAL", "2"))
OSQUERY_INTERVAL = float(os.environ.get("DP_OSQUERY_INTERVAL", "15"))
CROWDSEC_INTERVAL = float(os.environ.get("DP_CROWDSEC_INTERVAL", "30"))
POSTURE_INTERVAL = float(os.environ.get("DP_POSTURE_INTERVAL", "60"))
PRUNE_INTERVAL = float(os.environ.get("DP_PRUNE_INTERVAL", "3600"))

IFACE = os.environ.get("IFACE", "wlp3s0")

SOURCE_FILES = {
    "falco": LOG_DIR / "falco" / "falco.json",
    "suricata": LOG_DIR / "suricata" / "eve.json",
    "opensnitch": LOG_DIR / "opensnitch" / "opensnitchd.log",
    "aide": LOG_DIR / "aide" / "latest.txt",
}
