#!/usr/bin/env python3
"""
Albania CTF Panel — Config manager
© exploitcartel | Albania Team #85 | Attack&Defense
"""

import json
import os
from pathlib import Path

# Dynamic path — works both with Docker (/opt/albania) and local (./config)
_BASE = Path(__file__).parent.parent
_DEFAULT_CONFIG  = str(_BASE / "config" / "config.json")
_DEFAULT_SECRETS = str(_BASE / "config" / "secrets.json")

CONFIG_FILE  = os.environ.get("CTF_CONFIG",  _DEFAULT_CONFIG)
SECRETS_FILE = os.environ.get("CTF_SECRETS", _DEFAULT_SECRETS)

DEFAULT_CONFIG = {
    "vulnbox_ip": "",
    "vulnbox_user": "root",
    "gameserver_ip": "",
    "flag_submit_port": 8080,
    "flagid_port": 8081,
    "team_id": 85,
    "team_name": "Albania-1",
    "ip_template": "10.60.{id}.1",
    "total_teams": 87,
    "tick_seconds": 120,
    "flag_regex": "[A-Z0-9]{31}=",
    "pcap_dir": "/opt/pcap",
    "traffic_dir": "/traffic",
    "tulip_path": "/opt/tulip",
    "tulip_url": "http://localhost:3000",
    "s4dfarm_path": "/opt/s4dfarm",
    "s4dfarm_url": "http://localhost:5137",
    "exploits_dir": "",
    "services": [],
    "wizard_done": False,
    "ldf_enabled": False,
    "ldf_rate": 5,
    "ldf_delay": 0.2,
}

DEFAULT_SECRETS = {
    "vulnbox_password": "",
    "vulnbox_ssh_key": "",
    "team_token": "",
    "s4dfarm_password": "",
    "claude_api_key": "",
    "ollama_url": "http://localhost:11434",
}


def _ensure_dir(path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)


def load_config() -> dict:
    try:
        with open(CONFIG_FILE, "r") as f:
            data = json.load(f)
        return {**DEFAULT_CONFIG, **data}
    except FileNotFoundError:
        return dict(DEFAULT_CONFIG)
    except Exception:
        return dict(DEFAULT_CONFIG)


def save_config(cfg: dict):
    _ensure_dir(CONFIG_FILE)
    with open(CONFIG_FILE, "w") as f:
        json.dump(cfg, f, indent=2)


def load_secrets() -> dict:
    try:
        with open(SECRETS_FILE, "r") as f:
            data = json.load(f)
        return {**DEFAULT_SECRETS, **data}
    except FileNotFoundError:
        return dict(DEFAULT_SECRETS)
    except Exception:
        return dict(DEFAULT_SECRETS)


def save_secrets(sec: dict):
    _ensure_dir(SECRETS_FILE)
    with open(SECRETS_FILE, "w") as f:
        json.dump(sec, f, indent=2)
    try:
        os.chmod(SECRETS_FILE, 0o600)
    except Exception:
        pass
