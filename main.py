#!/usr/bin/env python3
"""
Albania CTF Panel — Main API
© exploitcartel | Albania Team #85 | CyberChallenge.IT 2026
"""
from __future__ import annotations
import sys, json, re, time, subprocess, datetime
from pathlib import Path
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional

from backend.auth import (
    audit, get_audit_log, login as auth_login,
    get_current_user, require_admin, change_password,
    add_user, delete_user, list_users, revoke_token,
)
from backend.config import load_config, save_config, load_secrets, save_secrets
from backend import tools as T
from backend import ai_exploits as AIX

# ── APP ───────────────────────────────────────────────────────
from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app):
    T.auto_start_pcap()
    yield

app = FastAPI(title="Albania CTF Panel", version="3.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

FRONTEND = Path(__file__).parent / "frontend" / "dist"
if FRONTEND.exists() and (FRONTEND / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND / "assets")), name="assets")

# ── STATE ─────────────────────────────────────────────────────
FLAG_LOG: list[dict] = []
FLAG_STATS = {"accepted": 0, "rejected": 0, "queued": 0, "error": 0}
EXPLOIT_PROCS: dict[str, subprocess.Popen] = {}
WS_CLIENTS: list[WebSocket] = []

# ── SLA MONITOR STATE ─────────────────────────────────────────
# { service_name: {"up": bool, "since": timestamp, "drops": int} }
SLA_STATE: dict[str, dict] = {}
SLA_LOG: list[dict] = []  # recent SLA events

# ── WEBSOCKET ─────────────────────────────────────────────────
@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    WS_CLIENTS.append(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        if ws in WS_CLIENTS:
            WS_CLIENTS.remove(ws)

async def broadcast(msg: dict):
    dead = []
    for ws in WS_CLIENTS:
        try:
            await ws.send_json(msg)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in WS_CLIENTS:
            WS_CLIENTS.remove(ws)



# ── HEALTH ────────────────────────────────────────────────────
@app.get("/api/health")
def health():
    return {"status": "ok", "version": "3.0.0", "panel": "Albania CTF © exploitcartel"}

@app.get("/")
def root():
    idx = FRONTEND / "index.html"
    return FileResponse(str(idx)) if idx.exists() else {"status": "ok"}

# ── AUTH ──────────────────────────────────────────────────────
class LoginBody(BaseModel):
    username: str
    password: str

class ChangePassBody(BaseModel):
    old_password: str
    new_password: str

class AddUserBody(BaseModel):
    username: str
    password: str
    role: str = "viewer"

@app.post("/api/auth/login")
def route_login(body: LoginBody, request: Request):
    ip = request.client.host if request.client else ""
    return auth_login(body.username, body.password, ip)

@app.post("/api/auth/logout")
def route_logout(request: Request):
    auth = request.headers.get("authorization", "")
    if auth.startswith("Bearer "):
        revoke_token(auth[7:])
    return {"ok": True}

@app.post("/api/auth/change_password")
def route_change_password(body: ChangePassBody, user: dict = Depends(get_current_user)):
    change_password(user["username"], body.old_password, body.new_password)
    audit(user["username"], "PASSWORD_CHANGED")
    return {"ok": True}

@app.get("/api/auth/me")
def route_me(user: dict = Depends(get_current_user)):
    return user

@app.get("/api/auth/users")
def route_list_users(user: dict = Depends(get_current_user)):
    require_admin(user)
    return {"users": list_users()}

@app.post("/api/auth/users")
def route_add_user(body: AddUserBody, user: dict = Depends(get_current_user)):
    require_admin(user)
    add_user(body.username, body.password, body.role, by=user["username"])
    return {"ok": True}

@app.delete("/api/auth/users/{username}")
def route_delete_user(username: str, user: dict = Depends(get_current_user)):
    require_admin(user)
    delete_user(username, by=user["username"])
    return {"ok": True}

# ── AUDIT LOG ─────────────────────────────────────────────────
@app.get("/api/logs/audit")
def route_audit(tail: int = 200, user: dict = Depends(get_current_user)):
    require_admin(user)
    return {"logs": get_audit_log(tail)}

# ── CONFIG ────────────────────────────────────────────────────
class ConfigUpdate(BaseModel):
    vulnbox_ip: Optional[str] = None
    vulnbox_user: Optional[str] = None
    gameserver_ip: Optional[str] = None
    flag_submit_port: Optional[int] = None
    flagid_port: Optional[int] = None
    team_id: Optional[int] = None
    team_name: Optional[str] = None
    tick_seconds: Optional[int] = None
    pcap_dir: Optional[str] = None
    traffic_dir: Optional[str] = None
    tulip_path: Optional[str] = None
    tulip_url: Optional[str] = None
    s4dfarm_path: Optional[str] = None
    s4dfarm_url: Optional[str] = None
    services: Optional[list] = None
    wizard_done: Optional[bool] = None

class SecretsUpdate(BaseModel):
    team_token: Optional[str] = None
    vulnbox_password: Optional[str] = None
    vulnbox_ssh_key: Optional[str] = None
    s4dfarm_password: Optional[str] = None
    claude_api_key: Optional[str] = None
    ollama_url: Optional[str] = None

@app.get("/api/config")
def get_config(user: dict = Depends(get_current_user)):
    return load_config()

@app.post("/api/config")
def update_config(u: ConfigUpdate, user: dict = Depends(get_current_user)):
    require_admin(user)
    cfg = load_config()
    for k, v in u.model_dump(exclude_none=True).items():
        cfg[k] = v
    save_config(cfg)
    audit(user["username"], "CONFIG_UPDATED")
    return {"ok": True}

@app.get("/api/secrets")
def get_secrets(user: dict = Depends(get_current_user)):
    require_admin(user)
    sec = load_secrets()
    tok = sec.get("team_token", "")
    api_key = sec.get("claude_api_key", "")
    return {
        "team_token_masked": ("***" + tok[-6:]) if len(tok) > 6 else ("set" if tok else ""),
        "vulnbox_password_set": bool(sec.get("vulnbox_password")),
        "vulnbox_ssh_key_set": bool(sec.get("vulnbox_ssh_key")),
        "s4dfarm_password_set": bool(sec.get("s4dfarm_password")),
        "claude_api_key_set": bool(api_key),
        "claude_api_key_masked": ("sk-ant-***" + api_key[-6:]) if len(api_key) > 10 else ("set" if api_key else ""),
        "ollama_url": sec.get("ollama_url", "http://localhost:11434"),
    }

@app.post("/api/secrets")
def update_secrets(u: SecretsUpdate, user: dict = Depends(get_current_user)):
    require_admin(user)
    sec = load_secrets()
    for k, v in u.model_dump(exclude_none=True).items():
        sec[k] = v
    save_secrets(sec)
    audit(user["username"], "SECRETS_UPDATED")
    return {"ok": True}

# ── VULNBOX ───────────────────────────────────────────────────
class SSHCmd(BaseModel):
    command: str
    timeout: int = 30

@app.get("/api/vulnbox/status")
def vulnbox_status(user: dict = Depends(get_current_user)):
    r = T.run_ssh("docker ps --format '{{.Names}}\\t{{.Ports}}\\t{{.Status}}' 2>/dev/null || echo NO_DOCKER")
    if not r["ok"] or "NO_DOCKER" in r["stdout"]:
        return {"online": False, "services": [], "error": r["stderr"]}
    services = []
    for line in r["stdout"].strip().splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            services.append({"name": parts[0], "ports": parts[1],
                             "status": parts[2], "up": "Up" in parts[2]})
    return {"online": True, "services": services}

@app.post("/api/vulnbox/ssh")
def vulnbox_ssh(body: SSHCmd, user: dict = Depends(get_current_user)):
    audit(user["username"], "SSH_COMMAND", body.command[:80])
    return T.run_ssh(body.command, body.timeout)

@app.post("/api/vulnbox/backup")
def vulnbox_backup(user: dict = Depends(get_current_user)):
    require_admin(user)
    ts = int(time.time())
    r = T.run_ssh(f"tar czf /tmp/albania_backup_{ts}.tar.gz /root/ /home/ /opt/ 2>/dev/null && echo OK:{ts}", timeout=120)
    ok = r["ok"] and f"OK:{ts}" in r["stdout"]
    audit(user["username"], "BACKUP_CREATED", f"ts:{ts}" if ok else "FAILED")
    return {"ok": ok, "path": f"/tmp/albania_backup_{ts}.tar.gz" if ok else None}

@app.post("/api/vulnbox/change_password")
def vulnbox_change_password(user: dict = Depends(get_current_user)):
    require_admin(user)
    import secrets as _sec
    new_pass = _sec.token_urlsafe(14)
    r = T.run_ssh(f"echo 'root:{new_pass}' | chpasswd && echo CHANGED")
    ok = r["ok"] and "CHANGED" in r["stdout"]
    if ok:
        sec = load_secrets(); sec["vulnbox_password"] = new_pass; save_secrets(sec)
    audit(user["username"], "VULNBOX_PASSWORD_CHANGED", "success" if ok else "failed")
    return {"ok": ok, "new_password": new_pass if ok else None}

@app.post("/api/vulnbox/firewall")
def vulnbox_firewall(user: dict = Depends(get_current_user)):
    require_admin(user)
    cmd = ("iptables-save > /tmp/iptables_original.rules 2>/dev/null || true && "
           "iptables -I INPUT -p tcp --dport 22 -s 10.81.0.0/16 -j ACCEPT 2>/dev/null || true && "
           "iptables -A INPUT -p tcp --dport 22 -s 10.60.0.0/14 -j DROP 2>/dev/null || true && "
           "echo FIREWALL_OK")
    r = T.run_ssh(cmd, timeout=20)
    ok = "FIREWALL_OK" in r.get("stdout", "")
    audit(user["username"], "FIREWALL_SETUP", "success" if ok else "failed")
    return {"ok": ok, "output": r["stdout"] + r["stderr"]}

# ── SLA MONITOR ───────────────────────────────────────────────
@app.post("/api/vulnbox/sla_check")
async def sla_check(user: dict = Depends(get_current_user)):
    """Poll vulnbox Docker services and detect SLA drops. Called by frontend."""
    r = T.run_ssh("docker ps --format '{{.Names}}\t{{.Status}}' 2>/dev/null || echo NO_DOCKER")
    if not r["ok"] or "NO_DOCKER" in r["stdout"]:
        return {"ok": False, "events": [], "services": [], "sla_log": SLA_LOG[-20:]}

    current: dict[str, bool] = {}
    services_out = []
    for line in r["stdout"].strip().splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            name, status = parts[0].strip(), parts[1].strip()
            up = status.lower().startswith("up")
            current[name] = up
            services_out.append({"name": name, "status": status, "up": up})

    events = []
    ts = time.strftime("%H:%M:%S")
    for name, up in current.items():
        prev = SLA_STATE.get(name)
        if prev is None:
            SLA_STATE[name] = {"up": up, "since": time.time(), "drops": 0}
        elif prev["up"] and not up:
            SLA_STATE[name]["up"] = False
            SLA_STATE[name]["since"] = time.time()
            SLA_STATE[name]["drops"] = prev["drops"] + 1
            ev = {"time": ts, "service": name, "event": "DOWN", "drops": SLA_STATE[name]["drops"]}
            events.append(ev)
            SLA_LOG.append(ev)
            audit("system", "SLA_DROP", f"service:{name}")
            await broadcast({"type": "sla_alert", "service": name, "event": "DOWN", "time": ts})
        elif not prev["up"] and up:
            down_secs = int(time.time() - prev["since"])
            SLA_STATE[name]["up"] = True
            SLA_STATE[name]["since"] = time.time()
            ev = {"time": ts, "service": name, "event": "UP", "down_for": down_secs}
            events.append(ev)
            SLA_LOG.append(ev)
            await broadcast({"type": "sla_alert", "service": name, "event": "UP", "time": ts, "down_for": down_secs})

    if len(SLA_LOG) > 200:
        del SLA_LOG[:-200]

    return {"ok": True, "events": events, "services": services_out, "sla_log": SLA_LOG[-30:]}

@app.get("/api/vulnbox/sla_log")
def get_sla_log(user: dict = Depends(get_current_user)):
    return {"sla_log": list(reversed(SLA_LOG[-100:])), "state": SLA_STATE}

@app.post("/api/vulnbox/watchdog")
def vulnbox_watchdog(user: dict = Depends(get_current_user)):
    require_admin(user)
    script = ("cat > /root/watchdog.sh << 'WDEOF'\n#!/bin/bash\nwhile true; do\n"
              "  for d in $(find /root -name docker-compose.yml -exec dirname {} \\; 2>/dev/null); do\n"
              "    cd \"$d\" && docker compose up -d 2>/dev/null || true\n  done\n  sleep 25\ndone\nWDEOF\n"
              "chmod +x /root/watchdog.sh && pkill -f watchdog.sh 2>/dev/null || true && "
              "nohup /root/watchdog.sh >/var/log/watchdog.log 2>&1 & echo WATCHDOG_OK")
    r = T.run_ssh(script, timeout=15)
    ok = "WATCHDOG_OK" in r.get("stdout", "")
    audit(user["username"], "WATCHDOG_STARTED", "success" if ok else "failed")
    return {"ok": ok}

# ── TOOLS: TULIP ──────────────────────────────────────────────
@app.post("/api/tools/tulip/start")
def tulip_start(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.tulip_start()
    audit(user["username"], "TULIP_STARTED", "success" if r["ok"] else "failed")
    return r

@app.post("/api/tools/tulip/stop")
def tulip_stop(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.tulip_stop()
    audit(user["username"], "TULIP_STOPPED")
    return r

@app.get("/api/tools/tulip/status")
def tulip_status(user: dict = Depends(get_current_user)):
    return T.tulip_status()

@app.get("/api/tools/tulip/logs")
def tulip_logs(tail: int = 100, user: dict = Depends(get_current_user)):
    return {"logs": T.tulip_logs(tail)}

# ── TOOLS: S4DFARM ────────────────────────────────────────────
@app.post("/api/tools/farm/start")
def farm_start(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.farm_start()
    audit(user["username"], "FARM_STARTED", "success" if r["ok"] else "failed")
    return r

@app.post("/api/tools/farm/stop")
def farm_stop(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.farm_stop()
    audit(user["username"], "FARM_STOPPED")
    return r

@app.get("/api/tools/farm/status")
def farm_status(user: dict = Depends(get_current_user)):
    return T.farm_status()

@app.get("/api/tools/farm/logs")
def farm_logs(tail: int = 100, user: dict = Depends(get_current_user)):
    return {"logs": T.farm_logs(tail)}

# ── TOOLS: PCAP ───────────────────────────────────────────────
@app.post("/api/tools/pcap/start")
def pcap_start(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.pcap_start()
    audit(user["username"], "PCAP_STARTED", "success" if r.get("ok") else "failed")
    return r

@app.post("/api/tools/pcap/stop")
def pcap_stop(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.pcap_stop()
    audit(user["username"], "PCAP_STOPPED")
    return r

@app.get("/api/tools/pcap/status")
def pcap_status(user: dict = Depends(get_current_user)):
    return T.pcap_status()

@app.get("/api/tools/pcap/logs")
def pcap_logs(tail: int = 150, user: dict = Depends(get_current_user)):
    return {"logs": T.pcap_logs(tail)}

# ── TOOLS: SERVICES PULL ──────────────────────────────────────
@app.post("/api/tools/pull")
def services_pull(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.services_pull()
    audit(user["username"], "SERVICES_PULLED", f"ok:{r['ok']}")
    return r

# ── TOOLS: DISCOVERY ─────────────────────────────────────────
@app.post("/api/tools/discovery")
def discovery(user: dict = Depends(get_current_user)):
    audit(user["username"], "DISCOVERY_RUN")
    cfg = load_config()
    return T.discovery_ping(our_id=cfg.get("team_id", 85))

# ── TOOLS STATUS (all at once) ────────────────────────────────
@app.get("/api/tools/status")
def tools_status_all(user: dict = Depends(get_current_user)):
    return {
        "tulip": T.tulip_status(),
        "farm": T.farm_status(),
        "pcap": T.pcap_status(),
    }

# ── FLAGS ─────────────────────────────────────────────────────
class FlagBody(BaseModel):
    flags: list[str]
    source: str = "manual"

@app.post("/api/flags/submit")
async def submit_flags(body: FlagBody, user: dict = Depends(get_current_user)):
    cfg = load_config(); sec = load_secrets()
    import requests as req
    flag_re = re.compile(cfg["flag_regex"])
    valid = list(set(f.strip() for f in body.flags if flag_re.match(f.strip())))
    if not valid:
        return {"ok": False, "error": "No valid flags"}
    try:
        r = req.put(f"http://{cfg['gameserver_ip']}:{cfg['flag_submit_port']}/flags",
                    headers={"X-Team-Token": sec["team_token"], "Content-Type": "application/json"},
                    json=valid, timeout=15)
        results = r.json()
        ts = time.strftime("%H:%M:%S")
        for res in results:
            status = res.get("status", "UNKNOWN")
            FLAG_LOG.append({"time": ts, "flag": res.get("flag", "?"),
                             "status": status, "msg": res.get("msg", ""),
                             "source": body.source, "by": user["username"]})
            FLAG_STATS[status.lower() if status.lower() in FLAG_STATS else "error"] += 1
        audit(user["username"], "FLAGS_SUBMITTED",
              f"count:{len(valid)} accepted:{sum(1 for r in results if r.get('status')=='ACCEPTED')}")
        await broadcast({"type": "flags_update", "stats": FLAG_STATS})
        return {"ok": True, "results": results, "submitted": len(valid)}
    except Exception as e:
        return {"ok": False, "error": str(e)}

@app.get("/api/flags/log")
def flag_log(limit: int = 300, user: dict = Depends(get_current_user)):
    return {"flags": list(reversed(FLAG_LOG[-limit:])), "stats": FLAG_STATS}

@app.get("/api/flags/ids")
def flag_ids(service: Optional[str] = None, user: dict = Depends(get_current_user)):
    cfg = load_config()
    import requests as req
    try:
        url = f"http://{cfg['gameserver_ip']}:{cfg['flagid_port']}/flagIds"
        r = req.get(url, params={"service": service} if service else {}, timeout=10)
        return r.json()
    except Exception as e:
        raise HTTPException(503, str(e))

# ── TEAMS ─────────────────────────────────────────────────────
@app.get("/api/teams")
def get_teams(user: dict = Depends(get_current_user)):
    cfg = load_config()
    import requests as req
    try:
        r = req.get(f"http://{cfg['gameserver_ip']}:{cfg['flagid_port']}", timeout=10)
        teams = [{"id": t["id"], "name": t["shortname"],
                  "ip": cfg["ip_template"].replace("{id}", str(t["id"]))}
                 for t in r.json().get("teams", []) if t["id"] != cfg["team_id"]]
        return {"teams": teams, "our_id": cfg["team_id"]}
    except Exception as e:
        teams = [{"id": i, "name": f"team{i}", "ip": cfg["ip_template"].replace("{id}", str(i))}
                 for i in range(0, cfg["total_teams"]) if i != cfg["team_id"]]
        return {"teams": teams, "our_id": cfg["team_id"], "error": str(e)}

# ── EXPLOITS ──────────────────────────────────────────────────
EXPLOIT_DIR = Path(__file__).parent / "exploits"

@app.get("/api/exploits")
def list_exploits(user: dict = Depends(get_current_user)):
    EXPLOIT_DIR.mkdir(parents=True, exist_ok=True)
    result = []
    for f in sorted(EXPLOIT_DIR.glob("*.py")):
        pid = EXPLOIT_PROCS.get(f.stem)
        running = pid is not None and pid.poll() is None
        result.append({"name": f.stem, "file": f.name,
                       "running": running, "size": f.stat().st_size})
    return {"exploits": result}

@app.post("/api/exploits/{name}/run")
def run_exploit(name: str, user: dict = Depends(get_current_user)):
    script = EXPLOIT_DIR / f"{name}.py"
    if not script.exists():
        raise HTTPException(404, f"Exploit {name} not found")
    if name in EXPLOIT_PROCS and EXPLOIT_PROCS[name].poll() is None:
        return {"ok": False, "error": "Already running"}
    log_path = Path(f"/tmp/exploit_{name}.log")
    with open(log_path, "w") as lf:
        proc = subprocess.Popen(["python3", str(script)], stdout=lf, stderr=lf)
    EXPLOIT_PROCS[name] = proc
    audit(user["username"], "EXPLOIT_RUN", f"name:{name} pid:{proc.pid}")
    return {"ok": True, "pid": proc.pid}

@app.post("/api/exploits/{name}/stop")
def stop_exploit(name: str, user: dict = Depends(get_current_user)):
    proc = EXPLOIT_PROCS.get(name)
    if proc is None or proc.poll() is not None:
        return {"ok": False, "error": "Not running"}
    proc.terminate()
    audit(user["username"], "EXPLOIT_STOP", f"name:{name}")
    return {"ok": True}

@app.get("/api/exploits/{name}/logs")
def exploit_logs(name: str, user: dict = Depends(get_current_user)):
    log_path = Path(f"/tmp/exploit_{name}.log")
    if log_path.exists():
        lines = log_path.read_text(errors="replace").splitlines()
        return {"logs": "\n".join(lines[-200:])}
    return {"logs": "(no output yet)"}

# ── WIZARD ────────────────────────────────────────────────────
class WizardVerify(BaseModel):
    vulnbox_ip: str
    vulnbox_password: str
    team_token: str
    gameserver_ip: str

@app.post("/api/wizard/verify")
def wizard_verify(body: WizardVerify, user: dict = Depends(get_current_user)):
    require_admin(user)
    import requests as req
    results = {}

    # Test vulnbox
    try:
        r = subprocess.run(
            ["sshpass", "-p", body.vulnbox_password, "ssh", "-o", "StrictHostKeyChecking=no",
             "-o", "ConnectTimeout=8", f"root@{body.vulnbox_ip}", "echo OK"],
            capture_output=True, text=True, timeout=12)
        results["vulnbox"] = r.returncode == 0 and "OK" in r.stdout
    except Exception:
        results["vulnbox"] = False

    # Test gameserver
    try:
        r = req.get(f"http://{body.gameserver_ip}", timeout=5)
        results["gameserver"] = r.status_code < 500
    except Exception:
        results["gameserver"] = False

    # Test flag IDs
    try:
        r = req.get(f"http://{body.gameserver_ip}:8081/flagIds", timeout=5)
        results["flagids"] = r.status_code == 200
    except Exception:
        results["flagids"] = False

    audit(user["username"], "WIZARD_VERIFY", json.dumps(results))
    return {"results": results, "all_ok": all(results.values())}

@app.post("/api/wizard/complete")
def wizard_complete(user: dict = Depends(get_current_user)):
    require_admin(user)
    cfg = load_config()
    cfg["wizard_done"] = True
    save_config(cfg)
    audit(user["username"], "WIZARD_COMPLETED")
    T.auto_start_pcap()
    return {"ok": True}


# ── LDF — Less Destructive Farm ───────────────────────────────
class LDFPushBody(BaseModel):
    flags: list[str]

class LDFConfigBody(BaseModel):
    rate: Optional[int] = None
    delay: Optional[float] = None

@app.post("/api/ldf/start")
def ldf_start(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.ldf_start()
    audit(user["username"], "LDF_STARTED")
    return r

@app.post("/api/ldf/stop")
def ldf_stop(user: dict = Depends(get_current_user)):
    require_admin(user)
    r = T.ldf_stop()
    audit(user["username"], "LDF_STOPPED")
    return r

@app.get("/api/ldf/status")
def ldf_status(user: dict = Depends(get_current_user)):
    return T.ldf_status()

@app.post("/api/ldf/push")
def ldf_push(body: LDFPushBody, user: dict = Depends(get_current_user)):
    r = T.ldf_push(body.flags)
    audit(user["username"], "LDF_PUSH", f"flags:{len(body.flags)}")
    return r

@app.get("/api/ldf/logs")
def ldf_logs(tail: int = 100, user: dict = Depends(get_current_user)):
    return {"logs": T.ldf_logs(tail)}

@app.post("/api/ldf/clear")
def ldf_clear(user: dict = Depends(get_current_user)):
    require_admin(user)
    return T.ldf_clear_queue()


@app.post("/api/ldf/config")
def ldf_config(body: LDFConfigBody, user: dict = Depends(get_current_user)):
    require_admin(user)
    cfg = load_config()
    if body.rate is not None:
        cfg["ldf_rate"] = body.rate
    if body.delay is not None:
        cfg["ldf_delay"] = body.delay
    save_config(cfg)
    return {"ok": True}


# ── AI EXPLOITS ───────────────────────────────────────────────
class AIExploitRunBody(BaseModel):
    service:      str
    port:         int = 0
    ai_provider:  str = "claude"   # "claude" | "ollama"
    ollama_model: str = "codellama"


@app.post("/api/ai-exploits/{slot_id}/run")
def ai_exploit_run(
    slot_id: int,
    body: AIExploitRunBody,
    user: dict = Depends(get_current_user),
):
    if slot_id < 0 or slot_id >= 5:
        raise HTTPException(400, "slot_id must be 0-4")
    result = AIX.slot_run(
        slot_id,
        service=body.service,
        port=body.port,
        ai_provider=body.ai_provider,
        ollama_model=body.ollama_model,
    )
    audit(user["username"], "AI_EXPLOIT_RUN", f"slot:{slot_id} svc:{body.service} provider:{body.ai_provider}")
    return result


@app.post("/api/ai-exploits/{slot_id}/send")
def ai_exploit_send(slot_id: int, user: dict = Depends(get_current_user)):
    if slot_id < 0 or slot_id >= 5:
        raise HTTPException(400, "slot_id must be 0-4")
    result = AIX.slot_send(slot_id)
    audit(user["username"], "AI_EXPLOIT_SEND", f"slot:{slot_id}")
    return result


@app.post("/api/ai-exploits/{slot_id}/pause")
def ai_exploit_pause(slot_id: int, user: dict = Depends(get_current_user)):
    if slot_id < 0 or slot_id >= 5:
        raise HTTPException(400, "slot_id must be 0-4")
    return AIX.slot_pause(slot_id)


@app.post("/api/ai-exploits/{slot_id}/resume")
def ai_exploit_resume(slot_id: int, user: dict = Depends(get_current_user)):
    if slot_id < 0 or slot_id >= 5:
        raise HTTPException(400, "slot_id must be 0-4")
    return AIX.slot_resume(slot_id)


@app.post("/api/ai-exploits/{slot_id}/stop")
def ai_exploit_stop(slot_id: int, user: dict = Depends(get_current_user)):
    if slot_id < 0 or slot_id >= 5:
        raise HTTPException(400, "slot_id must be 0-4")
    result = AIX.slot_stop(slot_id)
    audit(user["username"], "AI_EXPLOIT_STOP", f"slot:{slot_id}")
    return result


@app.get("/api/ai-exploits/{slot_id}/status")
def ai_exploit_status_single(slot_id: int, user: dict = Depends(get_current_user)):
    if slot_id < 0 or slot_id >= 5:
        raise HTTPException(400, "slot_id must be 0-4")
    return AIX.slot_status(slot_id)


@app.get("/api/ai-exploits/status")
def ai_exploit_status_all(user: dict = Depends(get_current_user)):
    return AIX.all_slots_status()


# ── NEW: AI Config endpoints ──────────────────────────────────
class AIConfigBody(BaseModel):
    claude_api_key: Optional[str] = None
    ollama_url: Optional[str] = None


@app.post("/api/ai-exploits/config")
def ai_exploit_set_config(body: AIConfigBody, user: dict = Depends(get_current_user)):
    """Save Claude API key and/or Ollama URL to secrets.json"""
    require_admin(user)
    sec = load_secrets()
    changed = []
    if body.claude_api_key is not None:
        sec["claude_api_key"] = body.claude_api_key
        changed.append("claude_api_key")
    if body.ollama_url is not None:
        sec["ollama_url"] = body.ollama_url
        changed.append("ollama_url")
    save_secrets(sec)
    audit(user["username"], "AI_CONFIG_UPDATED", f"fields:{','.join(changed)}")
    return {"ok": True, "updated": changed}


@app.get("/api/ai-exploits/config")
def ai_exploit_get_config(user: dict = Depends(get_current_user)):
    """Return AI config (masked key, ollama url)"""
    require_admin(user)
    sec = load_secrets()
    api_key = sec.get("claude_api_key", "")
    return {
        "claude_api_key_set": bool(api_key),
        "claude_api_key_masked": ("sk-ant-***" + api_key[-6:]) if len(api_key) > 10 else ("" if not api_key else "set"),
        "ollama_url": sec.get("ollama_url", "http://localhost:11434"),
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=True)
