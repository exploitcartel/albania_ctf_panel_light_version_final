"""
Albania CTF Panel — Auth & Audit Module
© exploitcartel
"""
from __future__ import annotations
import hashlib, hmac, json, os, secrets, time
from pathlib import Path
from typing import Optional
from fastapi import HTTPException, Header, Request

USERS_FILE  = Path(__file__).parent.parent / "config" / "users.json"
AUDIT_FILE  = Path(__file__).parent.parent / "config" / "audit.log"
JWT_SECRET  = os.environ.get("JWT_SECRET", secrets.token_hex(32))
TOKEN_TTL   = 86400  # 24h

# in-memory token store: {token: {username, role, exp}}
_TOKENS: dict[str, dict] = {}

# ── password hashing ──────────────────────────────────────────
def _hash(password: str, salt: str) -> str:
    return hmac.new(salt.encode(), password.encode(), hashlib.sha256).hexdigest()

def _verify(password: str, salt: str, hashed: str) -> bool:
    return hmac.compare_digest(_hash(password, salt), hashed)

# ── user store ────────────────────────────────────────────────
def _load_users() -> dict:
    USERS_FILE.parent.mkdir(parents=True, exist_ok=True)
    if not USERS_FILE.exists():
        salt = secrets.token_hex(16)
        default = {
            "admin": {
                "salt": salt,
                "hash": _hash("admin", salt),
                "role": "admin",
                "must_change": True,
            }
        }
        USERS_FILE.write_text(json.dumps(default, indent=2))
        os.chmod(USERS_FILE, 0o600)
    return json.loads(USERS_FILE.read_text())

def _save_users(users: dict):
    USERS_FILE.write_text(json.dumps(users, indent=2))
    os.chmod(USERS_FILE, 0o600)

# ── audit log ─────────────────────────────────────────────────
def audit(username: str, action: str, detail: str = "", ip: str = ""):
    AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} | {username:<12} | {action:<22} | {detail}"
    if ip:
        line += f" | IP:{ip}"
    with open(AUDIT_FILE, "a") as f:
        f.write(line + "\n")

def get_audit_log(tail: int = 200) -> list[dict]:
    if not AUDIT_FILE.exists():
        return []
    lines = AUDIT_FILE.read_text(errors="replace").splitlines()
    result = []
    for line in reversed(lines[-tail:]):
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 3:
            result.append({
                "time": parts[0],
                "user": parts[1],
                "action": parts[2],
                "detail": parts[3] if len(parts) > 3 else "",
                "ip": parts[4].replace("IP:", "") if len(parts) > 4 else "",
            })
    return result

# ── token ops ─────────────────────────────────────────────────
def create_token(username: str, role: str, must_change: bool = False) -> str:
    token = secrets.token_urlsafe(32)
    _TOKENS[token] = {
        "username": username,
        "role": role,
        "must_change": must_change,
        "exp": time.time() + TOKEN_TTL,
    }
    return token

def verify_token(token: str) -> Optional[dict]:
    data = _TOKENS.get(token)
    if not data:
        return None
    if time.time() > data["exp"]:
        del _TOKENS[token]
        return None
    return data

def revoke_token(token: str):
    _TOKENS.pop(token, None)

# ── auth helpers ──────────────────────────────────────────────
def login(username: str, password: str, ip: str = "") -> dict:
    users = _load_users()
    user = users.get(username)
    if not user or not _verify(password, user["salt"], user["hash"]):
        audit(username, "LOGIN_FAILED", "", ip)
        raise HTTPException(401, "Invalid credentials")
    token = create_token(username, user["role"], user.get("must_change", False))
    audit(username, "LOGIN_SUCCESS", f"role:{user['role']}", ip)
    return {
        "token": token,
        "username": username,
        "role": user["role"],
        "must_change": user.get("must_change", False),
    }

def get_current_user(authorization: str = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    data = verify_token(authorization[7:])
    if not data:
        raise HTTPException(401, "Token expired or invalid")
    return data

def require_admin(user: dict = None):
    if user and user.get("role") != "admin":
        raise HTTPException(403, "Admin required")

# ── user management ───────────────────────────────────────────
def change_password(username: str, old_pass: str, new_pass: str):
    users = _load_users()
    user = users.get(username)
    if not user or not _verify(old_pass, user["salt"], user["hash"]):
        raise HTTPException(400, "Current password incorrect")
    if len(new_pass) < 8:
        raise HTTPException(400, "Password must be at least 8 characters")
    salt = secrets.token_hex(16)
    users[username]["salt"] = salt
    users[username]["hash"] = _hash(new_pass, salt)
    users[username]["must_change"] = False
    _save_users(users)
    audit(username, "PASSWORD_CHANGED")

def add_user(username: str, password: str, role: str, by: str):
    users = _load_users()
    if username in users:
        raise HTTPException(400, f"User '{username}' already exists")
    if role not in ("admin", "viewer"):
        raise HTTPException(400, "Role must be 'admin' or 'viewer'")
    if len(password) < 8:
        raise HTTPException(400, "Password must be at least 8 characters")
    salt = secrets.token_hex(16)
    users[username] = {
        "salt": salt,
        "hash": _hash(password, salt),
        "role": role,
        "must_change": True,
    }
    _save_users(users)
    audit(by, "USER_ADDED", f"username:{username} role:{role}")

def delete_user(username: str, by: str):
    users = _load_users()
    if username not in users:
        raise HTTPException(404, "User not found")
    if username == "admin":
        raise HTTPException(400, "Cannot delete admin")
    del users[username]
    _save_users(users)
    audit(by, "USER_DELETED", f"username:{username}")

def list_users() -> list[dict]:
    users = _load_users()
    return [{"username": u, "role": d["role"], "must_change": d.get("must_change", False)}
            for u, d in users.items()]
