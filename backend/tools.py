"""
Albania CTF Panel — Tools Module
Tulip | S4DFarm | LDF | PCAP Sync | Services Pull
© exploitcartel | Attack&Defense
"""
from __future__ import annotations
import shlex, subprocess, time, datetime, signal, threading
from pathlib import Path
from backend.config import load_config, load_secrets

PCAP_PID_FILE = Path("/tmp/albania_pcap.pid")
PCAP_LOG_FILE = Path("/tmp/albania_pcap.log")
PCAP_SCRIPT   = Path("/tmp/albania_pcap_sync.sh")

# LDF state
_ldf_thread: threading.Thread | None = None
_ldf_running = False
_ldf_log: list[str] = []
_ldf_stats = {"submitted": 0, "accepted": 0, "rejected": 0, "errors": 0}
_ldf_queue: list[str] = []

# ── SSH helper ────────────────────────────────────────────────
def _ssh_prefix(cfg: dict, sec: dict) -> list[str]:
    cmd = []
    if sec.get("vulnbox_password"):
        cmd += ["sshpass", "-p", sec["vulnbox_password"]]
    cmd += ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10"]
    if sec.get("vulnbox_ssh_key"):
        cmd += ["-i", sec["vulnbox_ssh_key"]]
    cmd += [f"{cfg['vulnbox_user']}@{cfg['vulnbox_ip']}"]
    return cmd

def run_ssh(command: str, timeout: int = 30) -> dict:
    cfg = load_config(); sec = load_secrets()
    try:
        r = subprocess.run(_ssh_prefix(cfg, sec) + [command],
                           capture_output=True, text=True, timeout=timeout)
        return {"ok": r.returncode == 0, "stdout": r.stdout, "stderr": r.stderr}
    except subprocess.TimeoutExpired:
        return {"ok": False, "stdout": "", "stderr": "Timeout"}
    except Exception as e:
        return {"ok": False, "stdout": "", "stderr": str(e)}

def run_local(cmd: list, cwd: str = None, timeout: int = 30) -> dict:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return {"ok": r.returncode == 0, "stdout": r.stdout, "stderr": r.stderr}
    except Exception as e:
        return {"ok": False, "stdout": "", "stderr": str(e)}

# ── TULIP ─────────────────────────────────────────────────────
def tulip_start() -> dict:
    cfg = load_config()
    path = cfg.get("tulip_path", "/opt/tulip")
    return run_local(["docker", "compose", "up", "-d"], cwd=path, timeout=60)

def tulip_stop() -> dict:
    cfg = load_config()
    path = cfg.get("tulip_path", "/opt/tulip")
    return run_local(["docker", "compose", "down"], cwd=path, timeout=30)

def tulip_status() -> dict:
    cfg = load_config()
    path = cfg.get("tulip_path", "/opt/tulip")
    r = run_local(["docker", "compose", "ps", "--format", "json"], cwd=path, timeout=10)
    if not r["ok"]:
        return {"running": False, "detail": r["stderr"][:100]}
    running = r["stdout"].count('"Running"') + r["stdout"].count('"running"')
    return {"running": running > 0, "detail": f"{running} containers up", "url": cfg.get("tulip_url")}

def tulip_logs(tail: int = 100) -> str:
    cfg = load_config()
    path = cfg.get("tulip_path", "/opt/tulip")
    r = run_local(["docker", "compose", "logs", "--tail", str(tail), "--no-color"], cwd=path, timeout=10)
    return r["stdout"] or r["stderr"] or "(no logs)"

# ── S4DFARM ───────────────────────────────────────────────────
def farm_start() -> dict:
    cfg = load_config(); sec = load_secrets()
    path = cfg.get("s4dfarm_path", "/opt/s4dfarm")
    env = {
        "SUBMISSION_URL": f"http://{cfg['gameserver_ip']}:{cfg['flag_submit_port']}",
        "TEAM_TOKEN": sec.get("team_token", ""),
        "FLAG_IDS_URL": f"http://{cfg['gameserver_ip']}:{cfg['flagid_port']}",
        "SERVER_PASSWORD": sec.get("s4dfarm_password", "Alpetg123"),
    }
    import os
    full_env = {**os.environ, **env}
    try:
        r = subprocess.run(["docker", "compose", "up", "-d", "--build"],
                           capture_output=True, text=True, timeout=120,
                           cwd=path, env=full_env)
        return {"ok": r.returncode == 0, "stdout": r.stdout, "stderr": r.stderr}
    except Exception as e:
        return {"ok": False, "stdout": "", "stderr": str(e)}

def farm_stop() -> dict:
    cfg = load_config()
    path = cfg.get("s4dfarm_path", "/opt/s4dfarm")
    return run_local(["docker", "compose", "down"], cwd=path, timeout=30)

def farm_status() -> dict:
    cfg = load_config()
    path = cfg.get("s4dfarm_path", "/opt/s4dfarm")
    r = run_local(["docker", "compose", "ps", "--format", "json"], cwd=path, timeout=10)
    if not r["ok"]:
        return {"running": False, "detail": r["stderr"][:100]}
    running = r["stdout"].count('"Running"') + r["stdout"].count('"running"')
    return {"running": running > 0, "detail": f"{running} containers up", "url": cfg.get("s4dfarm_url")}

def farm_logs(tail: int = 100) -> str:
    cfg = load_config()
    path = cfg.get("s4dfarm_path", "/opt/s4dfarm")
    r = run_local(["docker", "compose", "logs", "--tail", str(tail), "--no-color"], cwd=path, timeout=10)
    return r["stdout"] or r["stderr"] or "(no logs)"

# ── LDF — Less Destructive Farm ───────────────────────────────
def _ldf_log_add(msg: str):
    ts = time.strftime("%H:%M:%S")
    _ldf_log.append(f"[{ts}] {msg}")
    if len(_ldf_log) > 500:
        _ldf_log.pop(0)

def _ldf_worker():
    global _ldf_running
    import requests as req
    cfg = load_config()
    sec = load_secrets()
    delay = float(cfg.get("ldf_delay", 0.2))
    batch = int(cfg.get("ldf_rate", 5))
    url = f"http://{cfg['gameserver_ip']}:{cfg['flag_submit_port']}/flags"
    token = sec.get("team_token", "")
    _ldf_log_add(f"LDF started — rate={batch}/s delay={delay}s")

    while _ldf_running:
        if not _ldf_queue:
            time.sleep(0.5)
            continue
        # Take a small batch
        to_send = []
        for _ in range(min(batch, len(_ldf_queue))):
            if _ldf_queue:
                to_send.append(_ldf_queue.pop(0))
        if not to_send:
            time.sleep(delay)
            continue
        try:
            r = req.put(url,
                        headers={"X-Team-Token": token, "Content-Type": "application/json"},
                        json=to_send, timeout=10)
            results = r.json()
            for res in results:
                status = res.get("status", "ERROR")
                flag = res.get("flag", "?")[:12]
                if status == "ACCEPTED":
                    _ldf_stats["accepted"] += 1
                elif status == "REJECTED":
                    _ldf_stats["rejected"] += 1
                else:
                    _ldf_stats["errors"] += 1
                _ldf_stats["submitted"] += 1
            _ldf_log_add(f"Sent {len(to_send)} flags — acc:{_ldf_stats['accepted']} rej:{_ldf_stats['rejected']}")
        except Exception as e:
            _ldf_log_add(f"ERROR: {e}")
            _ldf_stats["errors"] += 1
        time.sleep(delay)

    _ldf_log_add("LDF stopped")

def ldf_start() -> dict:
    global _ldf_thread, _ldf_running
    if _ldf_running:
        return {"ok": False, "error": "LDF already running"}
    _ldf_running = True
    _ldf_stats.update({"submitted": 0, "accepted": 0, "rejected": 0, "errors": 0})
    _ldf_thread = threading.Thread(target=_ldf_worker, daemon=True)
    _ldf_thread.start()
    return {"ok": True}

def ldf_stop() -> dict:
    global _ldf_running
    _ldf_running = False
    return {"ok": True}

def ldf_status() -> dict:
    return {
        "running": _ldf_running,
        "queue": len(_ldf_queue),
        "stats": dict(_ldf_stats),
    }

def ldf_push(flags: list[str]) -> dict:
    import re
    cfg = load_config()
    pattern = re.compile(cfg.get("flag_regex", "[A-Z0-9]{31}="))
    valid = [f for f in flags if pattern.match(f.strip())]
    _ldf_queue.extend(valid)
    return {"ok": True, "queued": len(valid), "total_queue": len(_ldf_queue)}

def ldf_logs(tail: int = 100) -> str:
    return "\n".join(_ldf_log[-tail:]) or "(not started)"

def ldf_clear_queue() -> dict:
    count = len(_ldf_queue)
    _ldf_queue.clear()
    return {"ok": True, "cleared": count}

# ── PCAP SYNC ─────────────────────────────────────────────────
def _pcap_running() -> bool:
    if not PCAP_PID_FILE.exists():
        return False
    try:
        pid = int(PCAP_PID_FILE.read_text().strip())
        return Path(f"/proc/{pid}").exists()
    except Exception:
        return False

def _build_pcap_script(cfg: dict, sec: dict) -> str:
    remote = f"{cfg['vulnbox_user']}@{cfg['vulnbox_ip']}"
    pcap_dir = shlex.quote(cfg["pcap_dir"])
    traffic_dir = shlex.quote(cfg["traffic_dir"])
    pw = sec.get("vulnbox_password", "")
    key = sec.get("vulnbox_ssh_key", "")

    if pw:
        ssh = f"sshpass -p {shlex.quote(pw)} ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8"
        rsync_e = f"sshpass -p {shlex.quote(pw)} ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
    elif key:
        k = shlex.quote(key)
        ssh = f"ssh -i {k} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8"
        rsync_e = f"ssh -i {k} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
    else:
        ssh = "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8"
        rsync_e = ssh

    return f"""#!/bin/bash
set -uo pipefail
TRAFFIC={traffic_dir}
PCAP={pcap_dir}
REMOTE={shlex.quote(remote)}
SSH="{ssh}"
RSYNC_E="{rsync_e}"
mkdir -p "$TRAFFIC"

log() {{ echo "[$(date -u '+%H:%M:%S')] $*" >> "$TRAFFIC/sync.log"; }}
log "PCAP Sync started PID=$$"

while true; do
  if $SSH "$REMOTE" "test -d $PCAP" 2>/dev/null; then
    CLOSED=$($SSH "$REMOTE" "find $PCAP -maxdepth 1 -name '*.pcap' ! -newermt '-5 seconds' -printf '%f\\n' 2>/dev/null" 2>/dev/null || echo "")
    if [ -n "$CLOSED" ]; then
      echo "$CLOSED" | rsync -az --ignore-existing --files-from=- -e "$RSYNC_E" "$REMOTE:$PCAP/" "$TRAFFIC/" >> "$TRAFFIC/sync.log" 2>&1 || true
    fi
  fi
  TOTAL=$(find "$TRAFFIC" -maxdepth 1 -name "*.pcap" 2>/dev/null | wc -l)
  if [ "$TOTAL" -gt 200 ]; then
    find "$TRAFFIC" -maxdepth 1 -name "*.pcap" -printf "%T@ %p\\n" | sort -n | head -n $((TOTAL-200)) | awk '{{print $2}}' | xargs -r rm -f
  fi
  date -u '+%Y-%m-%d %H:%M:%S UTC' > "$TRAFFIC/last_sync.txt"
  sleep 5
done
"""

def pcap_start(auto: bool = False) -> dict:
    cfg = load_config(); sec = load_secrets()
    if not sec.get("vulnbox_password") and not sec.get("vulnbox_ssh_key"):
        return {"ok": False, "error": "No vulnbox credentials configured"}

    pcap_dir = cfg["pcap_dir"]
    r = run_ssh(
        f"mkdir -p {pcap_dir} && pkill -f tcpdump 2>/dev/null || true && sleep 0.3 && "
        f"IFACE=$(ip route | grep default | awk '{{print $5}}' | head -1) && "
        f"nohup tcpdump -i $IFACE -G 60 -w '{pcap_dir}/traffic-%H%M%S.pcap' "
        f">/var/log/tcpdump.log 2>&1 & echo TCPDUMP_OK", timeout=15
    )

    if _pcap_running():
        try:
            pid = int(PCAP_PID_FILE.read_text().strip())
            import os as _os
            _os.kill(pid, signal.SIGTERM)
            time.sleep(0.3)
        except Exception:
            pass

    Path(cfg["traffic_dir"]).mkdir(parents=True, exist_ok=True)
    script = _build_pcap_script(cfg, sec)
    PCAP_SCRIPT.write_text(script)
    PCAP_SCRIPT.chmod(0o755)

    with open(PCAP_LOG_FILE, "a") as lf:
        proc = subprocess.Popen(["/bin/bash", str(PCAP_SCRIPT)],
                                stdout=lf, stderr=lf, start_new_session=True)
    PCAP_PID_FILE.write_text(str(proc.pid))
    time.sleep(0.5)
    running = _pcap_running()
    return {"ok": running, "pid": proc.pid if running else None,
            "auto": auto, "tcpdump": "TCPDUMP_OK" in r.get("stdout", "")}

def pcap_stop() -> dict:
    if PCAP_PID_FILE.exists():
        try:
            pid = int(PCAP_PID_FILE.read_text().strip())
            import os as _os
            _os.kill(pid, signal.SIGTERM)
            PCAP_PID_FILE.unlink()
        except Exception:
            pass
    run_ssh("pkill -f tcpdump 2>/dev/null || true", timeout=10)
    return {"ok": True}

def pcap_status() -> dict:
    cfg = load_config()
    running = _pcap_running()
    traffic = Path(cfg.get("traffic_dir", "/traffic"))
    last_sync = None; pcap_count = 0; files = []

    if traffic.exists():
        ls = traffic / "last_sync.txt"
        if ls.exists():
            last_sync = ls.read_text().strip()
            age = int(time.time() - ls.stat().st_mtime)
            last_sync = f"{last_sync} ({age}s ago)"
        pcaps = sorted(traffic.glob("*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True)
        pcap_count = len(pcaps)
        files = [{"name": p.name, "size_kb": round(p.stat().st_size/1024, 1),
                  "time": datetime.datetime.fromtimestamp(p.stat().st_mtime).strftime("%H:%M:%S")}
                 for p in pcaps[:20]]
    return {"running": running, "last_sync": last_sync, "count": pcap_count, "files": files}

def pcap_logs(tail: int = 150) -> str:
    if PCAP_LOG_FILE.exists():
        lines = PCAP_LOG_FILE.read_text(errors="replace").splitlines()
        return "\n".join(lines[-tail:])
    return "(not started)"

# ── SERVICES PULL ─────────────────────────────────────────────
def services_pull(local_dir: str = "/tmp/albania-services") -> dict:
    cfg = load_config(); sec = load_secrets()
    import os; os.makedirs(local_dir, exist_ok=True)
    pw = sec.get("vulnbox_password", "")
    key = sec.get("vulnbox_ssh_key", "")
    cmd = []
    if pw:
        cmd += ["sshpass", "-p", pw]
    cmd += ["rsync", "-avz", "-e",
            "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"]
    if key:
        cmd[-1] += f" -i {key}"
    cmd += [f"{cfg['vulnbox_user']}@{cfg['vulnbox_ip']}:{cfg.get('services_dir', '/root/')}", local_dir + "/"]
    r = run_local(cmd, timeout=120)
    return {"ok": r["ok"], "local_dir": local_dir, "output": r["stdout"] + r["stderr"]}

# ── DISCOVERY ─────────────────────────────────────────────────
def discovery_ping(team_range: tuple = (0, 87), our_id: int = 85) -> dict:
    cfg = load_config()
    template = cfg.get("ip_template", "10.60.{id}.1")
    alive = []
    dead = []
    for i in range(team_range[0], team_range[1]):
        if i == our_id:
            continue
        ip = template.replace("{id}", str(i))
        r = subprocess.run(["ping", "-c", "1", "-W", "1", ip],
                           capture_output=True, timeout=3)
        if r.returncode == 0:
            alive.append({"id": i, "ip": ip})
        else:
            dead.append({"id": i, "ip": ip})
    return {"alive": alive, "dead": dead, "total_alive": len(alive)}

# ── AUTO STARTUP ──────────────────────────────────────────────
def auto_start_pcap():
    sec = load_secrets()
    if sec.get("vulnbox_password") or sec.get("vulnbox_ssh_key"):
        if not _pcap_running():
            pcap_start(auto=True)
