# 🦅 Albania CTF Panel v3.0.0
**© exploitcartel | Albania Team #85 | CyberChallenge.IT 2026**

## Quick Start

```bash
# Clone / extract project
cd albania-ctf-panel

# Option 1: Full install (Linux, run as root)
sudo bash install.sh

# Option 2: Quick run (dev mode)
pip install -r requirements.txt
bash run.sh

# Access
http://localhost:8000
# Login: admin / admin  (forced password change on first login)
```

## Features
- **Dashboard** — Live vulnbox services, flag stats, tool status
- **Tulip** — Embedded traffic analyzer (iframe)
- **LDF Farm** — Embedded flag submission farm (iframe)
- **Patch-AI** — Pull services via SSH → AI-guided patching
- **Exploit-AI** — Claude AI / Ollama exploit generation from Tulip flows
  - SERVICE-EXPLOIT: Generate exploits per service
  - FLAG-OUT EXPLOIT: Counter-exploit from stolen flag traffic
- **Backup** — SSH vulnbox backup/restore
- **Discovery** — Network recon via SSH (nmap, curl etc)
- **SSH Console** — Browser-based SSH to vulnbox
- **Users** — Team role management (SOC/RED/PATCHING/SYS-ADMIN)
- **Audit Log** — Full action history
- **Settings** — All config: vulnbox, gameserver, Claude API key, Ollama

## Config Files
| File | Description |
|------|-------------|
| `config/config.json` | Competition settings (IPs, ports, tick) |
| `config/secrets.json` | Credentials & API keys (chmod 600) |
| `config/users.json` | User accounts (hashed passwords) |

## API
FastAPI auto-docs: `http://localhost:8000/docs`

## Demo Mode
Open panel → click **"Continue Demo"** — works without backend.
