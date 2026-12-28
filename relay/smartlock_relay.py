import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import sqlite3
import threading
import time
from collections import deque
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, Response, g, jsonify, render_template_string, request
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

try:
    from PIL import Image, ImageDraw
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

app = Flask(__name__)
app.secret_key = os.environ["SMARTLOCK_SECRET_KEY"]
# Trust exactly 1 reverse proxy hop (local Nginx) for real client IP & scheme
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

DEVICE_TOKEN  = os.environ["SMARTLOCK_DEVICE_TOKEN"]
APP_NAME      = os.environ.get("SMARTLOCK_APP_NAME", "SmartLock_MB")
CONTACT_EMAIL = os.environ.get("SMARTLOCK_CONTACT_EMAIL", "admin@example.com")
DB_PATH       = os.environ.get("SMARTLOCK_DB_PATH", "/opt/smartlock_relay/smartlock.db")

# Timing & Hardware Guardrails
STREAM_IDLE_TIMEOUT_S    = 12.0
DEVICE_ONLINE_TIMEOUT_S  = 15.0
UNLOCK_EXPIRY_S          = 10.0
GLOBAL_UNLOCK_COOLDOWN_S = 5.0       # Matches 0.5s pulse + ~4.5s magnetic auto-relock
SESSION_TTL_S            = 30 * 86400
LAN_NONCE_TTL_S          = 5.0
LAN_LEASE_TTL_S          = 300.0
REMOTE_TOKEN_TTL_S       = 86400.0   # 24 hours

# Concurrency & Flood Limits
MAX_STREAM_VIEWERS        = int(os.environ.get("SMARTLOCK_MAX_VIEWERS", "3"))
GLOBAL_UNLOCKS_PER_MIN    = int(os.environ.get("SMARTLOCK_GLOBAL_UNLOCKS_PER_MIN", "5"))
FAMILY_UNLOCKS_PER_MIN    = 3
STANDARD_UNLOCKS_PER_MIN  = 2
RATE_WINDOW_S             = 60.0

# Authentication Brute-Force Limits (5-minute sliding window)
AUTH_RATE_WINDOW_S        = 300.0
LOGIN_MAX_FAILS_IP        = 10
LOGIN_MAX_FAILS_USER      = 5
GUEST_REDEEM_MAX_FAILS_IP = 5
MAX_TRACKED_AUTH_KEYS     = 10000

# Priority Tiers
PRIORITY_ADMIN    = 100
PRIORITY_FAMILY   = 70
PRIORITY_STANDARD = 40
PRIORITY_GUEST    = 10
PRIORITY_DEMO     = 0

BASE32_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

# Precomputed dummy hash using Werkzeug's exact cost parameters to equalize login timing
DUMMY_PASSWORD_HASH = generate_password_hash("houndgate-dummy-timing-equalizer")

state_lock = threading.Lock()
frame_cond = threading.Condition(state_lock)

state = {
    "frame": None,
    "seq": 0,
    "last_frame_ts": 0.0,
    "last_device_ts": 0.0,
    "last_unlock_dispatch_ts": 0.0,
    "lockdown": False,
    "last_rssi": 0,
    "esp_local_ip": os.environ.get("SMARTLOCK_ESP_LOCAL_IP", ""),
    "last_viewer_ts": 0.0,
    # Single-flight prioritized unlock slot
    "unlock_pending": False,
    "unlock_req_ts": 0.0,
    "unlock_pending_priority": 0,
    "unlock_pending_actor": "",
    "unlock_pending_user_id": None,
    "last_unlock_dispatch_ts": 0.0,
}

# Protected by state_lock
active_viewers: dict[str, dict] = {}
global_unlock_hits: deque[float] = deque()
actor_unlock_hits: dict[str, deque[float]] = {}
auth_fail_hits: dict[str, deque[float]] = {}


# ---------------------------------------------------------------------------
# Helpers & Database
# ---------------------------------------------------------------------------

def now_ts() -> float:
    return time.time()


def iso_utc(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts or now_ts(), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def check_secret(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def client_ip() -> str:
    return (request.remote_addr or "unknown").strip()


def generate_guest_code() -> str:
    """Generate a 128-bit CSPRNG guest pass formatted in unambiguous Base32."""
    raw = base64.b32encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")  # 26 chars (A-Z, 2-7)
    chunks = [raw[i:i + 4] for i in range(0, len(raw), 4)]
    return "SL-" + "-".join(chunks)


def normalize_pass_code(code: str) -> str:
    """Normalize guest pass input to the canonical 26-char Base32 payload."""
    s = "".join(ch for ch in (code or "").strip().upper() if ch not in ("-", " ", "\t", "\r", "\n"))
    if len(s) == 28 and s.startswith("SL"):
        s = s[2:]
    return s


def hash_guest_code(code: str) -> str:
    """Keyed HMAC-SHA256 using runtime server secret (pepper not stored in SQLite)."""
    normalized = normalize_pass_code(code)
    return hmac.new(
        app.secret_key.encode("utf-8"),
        b"houndgate:guest_pass:v2:" + normalized.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def auth_retry_after(checks: list[tuple[str, int]]) -> int:
    """Return Retry-After seconds (>0) if any auth failure bucket is exceeded, else 0."""
    now = time.monotonic()
    cutoff = now - AUTH_RATE_WINDOW_S
    max_retry = 0
    with state_lock:
        for key, limit in checks:
            dq = auth_fail_hits.get(key)
            if not dq:
                continue
            prune_deque(dq, cutoff)
            if not dq:
                auth_fail_hits.pop(key, None)
                continue
            if len(dq) >= limit:
                retry = max(1, int(AUTH_RATE_WINDOW_S - (now - dq[0])) + 1)
                if retry > max_retry:
                    max_retry = retry
    return max_retry


def record_auth_failure(keys: list[str]) -> None:
    now = time.monotonic()
    cutoff = now - AUTH_RATE_WINDOW_S
    with state_lock:
        if len(auth_fail_hits) >= MAX_TRACKED_AUTH_KEYS:
            for k in list(auth_fail_hits.keys()):
                prune_deque(auth_fail_hits[k], cutoff)
                if not auth_fail_hits[k]:
                    auth_fail_hits.pop(k, None)
        for key in keys:
            dq = auth_fail_hits.setdefault(key, deque())
            prune_deque(dq, cutoff)
            dq.append(now)


def clear_auth_failure(key: str) -> None:
    with state_lock:
        auth_fail_hits.pop(key, None)


def open_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = open_db()
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = open_db()
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                username       TEXT UNIQUE NOT NULL,
                email          TEXT UNIQUE NOT NULL,
                password_hash  TEXT NOT NULL,
                role           TEXT NOT NULL DEFAULT 'user',
                priority       INTEGER NOT NULL DEFAULT 40,
                approved       INTEGER NOT NULL DEFAULT 0,
                remote_allowed INTEGER NOT NULL DEFAULT 0,
                created_at     REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash         TEXT PRIMARY KEY,
                user_id            INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                lan_verified_until REAL NOT NULL DEFAULT 0,
                expires_at         REAL NOT NULL,
                created_at         REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS lan_nonces (
                nonce      TEXT PRIMARY KEY,
                user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS daily_tokens (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                token_hash TEXT UNIQUE NOT NULL,
                issued_at  REAL NOT NULL,
                expires_at REAL NOT NULL,
                revoked    INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS guest_passes (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                label        TEXT NOT NULL,
                code_hash    TEXT UNIQUE NOT NULL,
                valid_from   REAL NOT NULL,
                valid_until  REAL NOT NULL,
                can_unlock   INTEGER NOT NULL DEFAULT 1,
                can_stream   INTEGER NOT NULL DEFAULT 1,
                max_unlocks  INTEGER NOT NULL DEFAULT 2,
                unlocks_used INTEGER NOT NULL DEFAULT 0,
                revoked      INTEGER NOT NULL DEFAULT 0,
                created_by   TEXT NOT NULL,
                created_at   REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS guest_sessions (
                token_hash    TEXT PRIMARY KEY,
                guest_pass_id INTEGER NOT NULL REFERENCES guest_passes(id) ON DELETE CASCADE,
                expires_at    REAL NOT NULL,
                created_at    REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS system_settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS access_logs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER,
                username    TEXT NOT NULL,
                action      TEXT NOT NULL,
                method      TEXT NOT NULL,
                result      TEXT NOT NULL,
                detail      TEXT NOT NULL DEFAULT '',
                timestamp   REAL NOT NULL,
                created_iso TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_logs_ts ON access_logs(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_tokens_user ON daily_tokens(user_id, revoked, expires_at);
            CREATE INDEX IF NOT EXISTS idx_guest_valid ON guest_passes(revoked, valid_until);
        """)

        # Idempotent migration for existing smartlock.db from Step 1
        user_cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
        if "priority" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN priority INTEGER NOT NULL DEFAULT 40")
            conn.execute("UPDATE users SET priority = ? WHERE role = 'admin'", (PRIORITY_ADMIN,))
            conn.execute("UPDATE users SET priority = ? WHERE role = 'demo'", (PRIORITY_DEMO,))
            conn.execute("UPDATE users SET priority = ? WHERE role = 'user' AND remote_allowed = 1", (PRIORITY_FAMILY,))

        # Idempotent migration: remove legacy plaintext code_hint & low-entropy guest passes
        guest_cols = {r["name"] for r in conn.execute("PRAGMA table_info(guest_passes)").fetchall()}
        if "code_hint" in guest_cols:
            conn.execute("DELETE FROM guest_sessions")
            conn.execute("DELETE FROM guest_passes")
            conn.execute("ALTER TABLE guest_passes DROP COLUMN code_hint")

        conn.execute("INSERT OR IGNORE INTO system_settings (key, value) VALUES ('lockdown', '0')")

        ld_row = conn.execute("SELECT value FROM system_settings WHERE key = 'lockdown'").fetchone()
        state["lockdown"] = bool(ld_row and ld_row["value"] == "1")

        # Seed Admin account if not present
        admin_user  = os.environ.get("SMARTLOCK_ADMIN_USER", "").strip().lower()
        admin_email = os.environ.get("SMARTLOCK_ADMIN_EMAIL", "").strip().lower()
        admin_pass  = os.environ.get("SMARTLOCK_ADMIN_PASS", "")
        if admin_user and admin_email and admin_pass:
            existing = conn.execute("SELECT id FROM users WHERE username = ?", (admin_user,)).fetchone()
            if not existing:
                conn.execute(
                    """INSERT INTO users (username, email, password_hash, role, priority, approved, remote_allowed, created_at)
                       VALUES (?, ?, ?, 'admin', ?, 1, 1, ?)""",
                    (admin_user, admin_email, generate_password_hash(admin_pass), PRIORITY_ADMIN, now_ts()),
                )

        # Seed Play Store Reviewer Demo account if not present
        demo_user  = os.environ.get("SMARTLOCK_DEMO_USER", "").strip().lower()
        demo_email = os.environ.get("SMARTLOCK_DEMO_EMAIL", "").strip().lower()
        demo_pass  = os.environ.get("SMARTLOCK_DEMO_PASS", "")
        if demo_user and demo_email and demo_pass:
            existing = conn.execute("SELECT id FROM users WHERE username = ?", (demo_user,)).fetchone()
            if not existing:
                cur = conn.execute(
                    """INSERT INTO users (username, email, password_hash, role, priority, approved, remote_allowed, created_at)
                       VALUES (?, ?, ?, 'demo', ?, 1, 1, ?)""",
                    (demo_user, demo_email, generate_password_hash(demo_pass), PRIORITY_DEMO, now_ts()),
                )
                demo_id = cur.lastrowid
                t = now_ts()
                conn.execute(
                    """INSERT INTO access_logs (user_id, username, action, method, result, detail, timestamp, created_iso)
                       VALUES (?, ?, 'UNLOCK', 'DEMO', 'UNLOCKED', 'Sample local Wi-Fi unlock', ?, ?)""",
                    (demo_id, demo_user, t - 3600, iso_utc(t - 3600)),
                )
                conn.execute(
                    """INSERT INTO access_logs (user_id, username, action, method, result, detail, timestamp, created_iso)
                       VALUES (?, ?, 'UNLOCK', 'DEMO', 'UNLOCKED', 'Sample 24h remote token unlock', ?, ?)""",
                    (demo_id, demo_user, t - 600, iso_utc(t - 600)),
                )

        conn.commit()
    finally:
        conn.close()


init_db()


def is_lockdown_enabled(db: sqlite3.Connection) -> bool:
    row = db.execute("SELECT value FROM system_settings WHERE key = 'lockdown'").fetchone()
    return bool(row and row["value"] == "1")


def add_log(db: sqlite3.Connection, user_id: int | None, username: str,
            action: str, method: str, result: str, detail: str = ""):
    ts = now_ts()
    db.execute(
        """INSERT INTO access_logs (user_id, username, action, method, result, detail, timestamp, created_iso)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (user_id, username, action, method, result, detail, ts, iso_utc(ts)),
    )
    db.commit()


def pseudonymize_and_delete_user(db: sqlite3.Connection, user_id: int, detail: str) -> str:
    """Delete user PII/credentials while preserving pseudonymized physical-access audit logs."""
    pseudo = f"deleted_user_{user_id}"
    ts = now_ts()
    db.execute(
        "UPDATE access_logs SET user_id = NULL, username = ? WHERE user_id = ?",
        (pseudo, user_id),
    )
    db.execute(
        """INSERT INTO access_logs (user_id, username, action, method, result, detail, timestamp, created_iso)
           VALUES (NULL, ?, 'ACCOUNT_DELETED', 'ACCOUNT', 'DELETED', ?, ?, ?)""",
        (pseudo, detail, ts, iso_utc(ts)),
    )
    # Foreign-key ON DELETE CASCADE removes sessions, lan_nonces, and daily_tokens automatically
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    return pseudo


def extract_bearer_token() -> str:
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    return ""


def get_active_remote_token_row(db: sqlite3.Connection, user_id: int):
    return db.execute(
        """SELECT id, issued_at, expires_at FROM daily_tokens
           WHERE user_id = ? AND revoked = 0 AND expires_at > ?
           ORDER BY expires_at DESC LIMIT 1""",
        (user_id, now_ts()),
    ).fetchone()


def verify_remote_token(db: sqlite3.Connection, user: dict, raw_token: str):
    if not raw_token:
        return None
    if user["role"] != "admin" and not user["remote_allowed"]:
        return None
    return db.execute(
        """SELECT id, expires_at FROM daily_tokens
           WHERE user_id = ? AND token_hash = ? AND revoked = 0 AND expires_at > ?""",
        (user["id"], sha256_hex(raw_token), now_ts()),
    ).fetchone()


def evaluate_access_gate(db: sqlite3.Connection, actor: dict, raw_remote_token: str):
    """Returns (allowed: bool, method: str | None, expires_at: float | None)."""
    t = now_ts()
    if actor["role"] == "demo":
        return True, "DEMO", t + 3600

    if actor["role"] == "guest":
        gp = db.execute(
            "SELECT valid_from, valid_until, revoked FROM guest_passes WHERE id = ?",
            (actor["guest_pass_id"],),
        ).fetchone()
        if gp and not gp["revoked"] and gp["valid_from"] <= t < gp["valid_until"]:
            return True, "GUEST_PASS", float(gp["valid_until"])
        return False, None, None

    # 1. Check 24-hour remote token (handled silently by the app for trusted users)
    rt = verify_remote_token(db, actor, raw_remote_token)
    if rt is not None:
        return True, "REMOTE_TOKEN", float(rt["expires_at"])

    # 2. Fall back to cryptographic LAN lease on current session
    if float(actor["lan_verified_until"]) > t:
        return True, "LAN", float(actor["lan_verified_until"])

    return False, None, None


def render_demo_jpeg() -> bytes:
    if not HAS_PIL:
        return b""
    img = Image.new("RGB", (640, 480), (15, 23, 42))
    draw = ImageDraw.Draw(img)
    draw.rectangle([24, 24, 616, 456], outline=(56, 189, 248), width=3)
    draw.text((48, 60), f"{APP_NAME} - Reviewer Demo Live Stream", fill=(248, 250, 252))
    draw.text((48, 110), f"UTC: {iso_utc()}", fill=(74, 222, 128))
    draw.text((48, 160), "Sandboxed mode: real door hardware is isolated.", fill=(148, 163, 184))
    x = 48 + int((time.time() * 90) % 480)
    draw.rectangle([x, 260, x + 64, 300], fill=(34, 197, 94))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    return buf.getvalue()


def prune_deque(dq: deque[float], cutoff: float):
    while dq and dq[0] < cutoff:
        dq.popleft()


# ---------------------------------------------------------------------------
# Unified Auth Decorators (Permanent Users + Time-Boxed Guest Passes)
# ---------------------------------------------------------------------------

def auth_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        raw = extract_bearer_token()
        if not raw:
            return jsonify(ok=False, error="Missing Bearer token"), 401
        t = now_ts()
        tok_hash = sha256_hex(raw)
        db = get_db()

        # 1. Permanent user session
        row = db.execute(
            """SELECT s.token_hash, s.lan_verified_until, s.expires_at AS sess_exp,
                      u.id, u.username, u.email, u.role, u.priority, u.approved, u.remote_allowed
               FROM sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ? AND s.expires_at > ?""",
            (tok_hash, t),
        ).fetchone()
        if row:
            g.actor = {
                "id": row["id"],
                "guest_pass_id": None,
                "username": row["username"],
                "email": row["email"],
                "role": row["role"],
                "priority": int(row["priority"]),
                "approved": bool(row["approved"]),
                "remote_allowed": bool(row["remote_allowed"] or row["role"] == "admin"),
                "can_unlock": True,
                "can_stream": True,
                "max_unlocks": 0,
                "unlocks_used": 0,
                "valid_until": float(row["sess_exp"]),
                "lan_verified_until": float(row["lan_verified_until"]),
                "token_hash": row["token_hash"],
            }
            return fn(*args, **kwargs)

        # 2. Temporary remote guest pass session
        grow = db.execute(
            """SELECT gs.token_hash, gs.expires_at AS sess_exp,
                      gp.id AS gp_id, gp.label, gp.valid_from, gp.valid_until,
                      gp.can_unlock, gp.can_stream, gp.max_unlocks, gp.unlocks_used, gp.revoked
               FROM guest_sessions gs
               JOIN guest_passes gp ON gp.id = gs.guest_pass_id
               WHERE gs.token_hash = ? AND gs.expires_at > ?""",
            (tok_hash, t),
        ).fetchone()
        if grow:
            if grow["revoked"]:
                return jsonify(ok=False, error="Guest pass was revoked", code="PASS_REVOKED"), 403
            if t < float(grow["valid_from"]):
                return jsonify(ok=False, error="Guest pass is not active yet", code="PASS_NOT_ACTIVE_YET"), 403
            if t >= float(grow["valid_until"]):
                return jsonify(ok=False, error="Guest pass has expired", code="PASS_EXPIRED"), 401
            g.actor = {
                "id": None,
                "guest_pass_id": grow["gp_id"],
                "username": f"guest:{grow['label']}",
                "email": "",
                "role": "guest",
                "priority": PRIORITY_GUEST,
                "approved": True,
                "remote_allowed": True,
                "can_unlock": bool(grow["can_unlock"]),
                "can_stream": bool(grow["can_stream"]),
                "max_unlocks": int(grow["max_unlocks"]),
                "unlocks_used": int(grow["unlocks_used"]),
                "valid_until": float(grow["valid_until"]),
                "lan_verified_until": 0.0,
                "token_hash": grow["token_hash"],
            }
            return fn(*args, **kwargs)

        return jsonify(ok=False, error="Invalid or expired session"), 401
    return wrapper


def approved_required(fn):
    @wraps(fn)
    @auth_required
    def wrapper(*args, **kwargs):
        if not g.actor["approved"]:
            return jsonify(
                ok=False,
                error="Account pending admin verification",
                code="PENDING_APPROVAL",
            ), 403
        return fn(*args, **kwargs)
    return wrapper


def permanent_user_required(fn):
    @wraps(fn)
    @approved_required
    def wrapper(*args, **kwargs):
        if g.actor["role"] == "guest":
            return jsonify(ok=False, error="Not available for temporary guest passes"), 403
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @auth_required
    def wrapper(*args, **kwargs):
        if g.actor["role"] != "admin":
            return jsonify(ok=False, error="Admin privileges required"), 403
        return fn(*args, **kwargs)
    return wrapper


def device_auth_ok() -> bool:
    token = request.headers.get("X-Device-Token", "")
    return bool(token) and check_secret(token, DEVICE_TOKEN)


def pop_device_headers():
    """Must be called while holding state_lock."""
    t = now_ts()
    stream_on = bool(active_viewers) or ((t - state["last_viewer_ts"]) < STREAM_IDLE_TIMEOUT_S)
    unlock_now = False
    if state["unlock_pending"]:
        if (t - state["unlock_req_ts"]) <= UNLOCK_EXPIRY_S:
            unlock_now = True
            state["last_unlock_dispatch_ts"] = t
        state["unlock_pending"] = False
        state["unlock_pending_priority"] = 0
        state["unlock_pending_actor"] = ""
        state["unlock_pending_user_id"] = None
    return {
        "X-Stream": "1" if stream_on else "0",
        "X-Unlock": "1" if unlock_now else "0",
        "X-Lockdown": "1" if state["lockdown"] else "0",
        "Cache-Control": "no-store",
    }



# ---------------------------------------------------------------------------
# Auth & Account Endpoints (Permanent Users)
# ---------------------------------------------------------------------------

@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip().lower()
    email    = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))

    if len(username) < 3 or len(username) > 32 or not username.replace("_", "").isalnum():
        return jsonify(ok=False, error="Username must be 3-32 alphanumeric/underscore characters"), 400
    if "@" not in email or "." not in email or len(email) > 120:
        return jsonify(ok=False, error="Enter a valid email address"), 400
    if len(password) < 8:
        return jsonify(ok=False, error="Password must be at least 8 characters"), 400

    db = get_db()
    try:
        db.execute(
            """INSERT INTO users (username, email, password_hash, role, priority, approved, remote_allowed, created_at)
               VALUES (?, ?, ?, 'user', ?, 0, 0, ?)""",
            (username, email, generate_password_hash(password), PRIORITY_STANDARD, now_ts()),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify(ok=False, error="Username or email already registered"), 409

    return jsonify(
        ok=True,
        status="pending_approval",
        message="Account created. Wait for the admin to verify your account.",
    ), 201


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    identifier = str(data.get("identifier") or data.get("username") or data.get("email") or "").strip().lower()
    password   = str(data.get("password", ""))

    if not identifier or not password:
        return jsonify(ok=False, error="Username/email and password required"), 400

    ip = client_ip()
    ip_key = f"login:ip:{ip}"
    id_key = f"login:id:{identifier}"
    retry_after = auth_retry_after([(ip_key, LOGIN_MAX_FAILS_IP), (id_key, LOGIN_MAX_FAILS_USER)])
    if retry_after > 0:
        resp = jsonify(
            ok=False,
            error=f"Too many failed login attempts. Try again in {retry_after}s.",
            code="AUTH_RATE_LIMITED",
            retry_after_s=retry_after,
        )
        resp.headers["Retry-After"] = str(retry_after)
        return resp, 429

    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE username = ? OR email = ?",
        (identifier, identifier),
    ).fetchone()

    # Always run password KDF against either real or dummy hash to eliminate timing leaks
    target_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    pw_ok = check_password_hash(target_hash, password)

    if not user or not pw_ok:
        record_auth_failure([ip_key, id_key])
        return jsonify(ok=False, error="Invalid credentials"), 401

    clear_auth_failure(id_key)

    raw_token = secrets.token_urlsafe(32)
    t = now_ts()
    db.execute(
        """INSERT INTO sessions (token_hash, user_id, lan_verified_until, expires_at, created_at)
           VALUES (?, ?, 0, ?, ?)""",
        (sha256_hex(raw_token), user["id"], t + SESSION_TTL_S, t),
    )
    db.commit()

    return jsonify(
        ok=True,
        token=raw_token,
        user={
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
            "priority": int(user["priority"]),
            "approved": bool(user["approved"]),
            "remote_allowed": bool(user["remote_allowed"] or user["role"] == "admin"),
        },
    )


@app.route("/api/auth/me", methods=["GET"])
@auth_required
def api_me():
    db = get_db()
    a = g.actor
    t = now_ts()

    if a["role"] == "guest":
        return jsonify(
            ok=True,
            user={
                "id": None,
                "username": a["username"],
                "role": "guest",
                "priority": a["priority"],
                "approved": True,
                "remote_allowed": True,
                "can_unlock": a["can_unlock"],
                "can_stream": a["can_stream"],
                "max_unlocks": a["max_unlocks"],
                "unlocks_used": a["unlocks_used"],
                "valid_until": a["valid_until"],
                "remaining_s": max(0, int(a["valid_until"] - t)),
            },
        )

    rt = get_active_remote_token_row(db, a["id"])
    lan_until = float(a["lan_verified_until"])
    return jsonify(
        ok=True,
        user={
            "id": a["id"],
            "username": a["username"],
            "email": a["email"],
            "role": a["role"],
            "priority": a["priority"],
            "approved": a["approved"],
            "remote_allowed": a["remote_allowed"],
            "lan_verified": lan_until > t,
            "lan_verified_until": lan_until if lan_until > t else 0,
            "has_active_remote_token": rt is not None,
            "remote_token_expires_at": float(rt["expires_at"]) if rt else 0,
        },
    )


@app.route("/api/auth/logout", methods=["POST"])
@auth_required
def api_logout():
    db = get_db()
    if g.actor["role"] == "guest":
        db.execute("DELETE FROM guest_sessions WHERE token_hash = ?", (g.actor["token_hash"],))
    else:
        db.execute("DELETE FROM sessions WHERE token_hash = ?", (g.actor["token_hash"],))
    db.commit()
    return jsonify(ok=True)


@app.route("/api/auth/account", methods=["DELETE"])
@auth_required
def api_delete_self():
    a = g.actor
    if a["role"] in ("admin", "guest"):
        return jsonify(ok=False, error="Account type cannot be self-deleted here"), 400
    data = request.get_json(silent=True) or {}
    password = str(data.get("password", ""))

    db = get_db()
    full_user = db.execute("SELECT password_hash FROM users WHERE id = ?", (a["id"],)).fetchone()
    if not full_user or not check_password_hash(full_user["password_hash"], password):
        return jsonify(ok=False, error="Invalid password"), 403

    pseudonymize_and_delete_user(db, a["id"], "Self-service account deletion; audit history pseudonymized")
    return jsonify(
        ok=True,
        message="Account and personal credentials deleted; pseudonymized access logs retained for security.",
    )




# ---------------------------------------------------------------------------
# Time-Boxed Remote Guest Pass Redemption (No Permanent Account Created)
# ---------------------------------------------------------------------------

@app.route("/api/guest/redeem", methods=["POST"])
def api_guest_redeem():
    ip_key = f"guest:ip:{client_ip()}"
    retry_after = auth_retry_after([(ip_key, GUEST_REDEEM_MAX_FAILS_IP)])
    if retry_after > 0:
        resp = jsonify(
            ok=False,
            error=f"Too many failed guest pass attempts. Try again in {retry_after}s.",
            code="AUTH_RATE_LIMITED",
            retry_after_s=retry_after,
        )
        resp.headers["Retry-After"] = str(retry_after)
        return resp, 429

    data = request.get_json(silent=True) or {}
    normalized = normalize_pass_code(str(data.get("pass_code", "")))
    if len(normalized) != 26 or any(ch not in BASE32_ALPHABET for ch in normalized):
        record_auth_failure([ip_key])
        return jsonify(ok=False, error="Enter a valid Guest Pass code"), 400

    db = get_db()
    if is_lockdown_enabled(db):
        return jsonify(ok=False, error="System is currently in admin lockdown", code="SYSTEM_LOCKDOWN"), 503

    expected_hash = hash_guest_code(normalized)
    gp = db.execute("SELECT * FROM guest_passes WHERE code_hash = ?", (expected_hash,)).fetchone()
    if not gp or not check_secret(gp["code_hash"], expected_hash):
        record_auth_failure([ip_key])
        return jsonify(ok=False, error="Invalid Guest Pass code"), 401
    if gp["revoked"]:
        return jsonify(ok=False, error="This Guest Pass has been revoked", code="PASS_REVOKED"), 403

    t = now_ts()
    if t < float(gp["valid_from"]):
        return jsonify(
            ok=False,
            error=f"Pass becomes active at {iso_utc(gp['valid_from'])}",
            code="PASS_NOT_ACTIVE_YET",
            valid_from_iso=iso_utc(gp["valid_from"]),
        ), 403
    if t >= float(gp["valid_until"]):
        return jsonify(ok=False, error="This Guest Pass has expired", code="PASS_EXPIRED"), 403

    raw_session = secrets.token_urlsafe(32)
    sess_exp = float(gp["valid_until"])
    db.execute(
        """INSERT INTO guest_sessions (token_hash, guest_pass_id, expires_at, created_at)
           VALUES (?, ?, ?, ?)""",
        (sha256_hex(raw_session), gp["id"], sess_exp, t),
    )
    add_log(db, None, f"guest:{gp['label']}", "GUEST_LOGIN", "GUEST_PASS", "ACTIVE", "Guest pass redeemed")

    return jsonify(
        ok=True,
        token=raw_session,
        guest={
            "username": f"guest:{gp['label']}",
            "role": "guest",
            "priority": PRIORITY_GUEST,
            "can_unlock": bool(gp["can_unlock"]),
            "can_stream": bool(gp["can_stream"]),
            "max_unlocks": int(gp["max_unlocks"]),
            "unlocks_used": int(gp["unlocks_used"]),
            "valid_from_iso": iso_utc(gp["valid_from"]),
            "valid_until": sess_exp,
            "valid_until_iso": iso_utc(sess_exp),
            "remaining_s": max(0, int(sess_exp - t)),
        },
    )


# ---------------------------------------------------------------------------
# Cryptographic LAN Proof Endpoints (App Runs Automatically in Background)
# ---------------------------------------------------------------------------

@app.route("/api/lan/challenge", methods=["POST"])
@permanent_user_required
def api_lan_challenge():
    nonce = secrets.token_hex(16)
    t = now_ts()
    db = get_db()
    # Expire old nonces and allow only one live challenge per user at a time
    db.execute("DELETE FROM lan_nonces WHERE expires_at <= ? OR user_id = ?", (t, g.actor["id"]))
    db.execute(
        "INSERT INTO lan_nonces (nonce, user_id, expires_at) VALUES (?, ?, ?)",
        (nonce, g.actor["id"], t + LAN_NONCE_TTL_S),
    )
    db.commit()

    with state_lock:
        esp_ip = state["esp_local_ip"]

    return jsonify(ok=True, nonce=nonce, expires_in_s=int(LAN_NONCE_TTL_S), esp_local_ip=esp_ip)


@app.route("/api/lan/verify", methods=["POST"])
@permanent_user_required
def api_lan_verify():
    data  = request.get_json(silent=True) or {}
    nonce = str(data.get("nonce", "")).strip()
    sig   = str(data.get("sig", "")).strip().lower()
    if not nonce or not sig:
        return jsonify(ok=False, error="nonce and sig are required"), 400

    t = now_ts()
    db = get_db()
    row = db.execute(
        "SELECT nonce, expires_at FROM lan_nonces WHERE nonce = ? AND user_id = ? AND expires_at > ?",
        (nonce, g.actor["id"], t),
    ).fetchone()
    if not row:
        db.execute("DELETE FROM lan_nonces WHERE nonce = ? AND expires_at <= ?", (nonce, t))
        db.commit()
        return jsonify(ok=False, error="LAN challenge expired or invalid"), 403

    db.execute("DELETE FROM lan_nonces WHERE nonce = ?", (nonce,))
    expected = hmac.new(DEVICE_TOKEN.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    if not check_secret(expected, sig):
        db.commit()
        return jsonify(ok=False, error="Invalid LAN proof signature"), 403

    elapsed_ms = max(0, int((t - (float(row["expires_at"]) - LAN_NONCE_TTL_S)) * 1000))
    lease_until = t + LAN_LEASE_TTL_S
    db.execute(
        "UPDATE sessions SET lan_verified_until = ? WHERE token_hash = ?",
        (lease_until, g.actor["token_hash"]),
    )
    db.commit()
    return jsonify(
        ok=True,
        lan_verified_until=lease_until,
        valid_for_s=int(LAN_LEASE_TTL_S),
        elapsed_ms=elapsed_ms,
    )

# ---------------------------------------------------------------------------
# Automatic 24-Hour Remote Token Endpoints (Handled Silently by App)
# ---------------------------------------------------------------------------

@app.route("/api/remote-token/status", methods=["GET"])
@permanent_user_required
def api_remote_token_status():
    a = g.actor
    db = get_db()
    rt = get_active_remote_token_row(db, a["id"])
    t = now_ts()
    return jsonify(
        ok=True,
        remote_allowed=a["remote_allowed"] or a["role"] == "demo",
        has_active_token=rt is not None,
        issued_at=float(rt["issued_at"]) if rt else 0,
        expires_at=float(rt["expires_at"]) if rt else 0,
        remaining_s=max(0, int(float(rt["expires_at"]) - t)) if rt else 0,
    )


@app.route("/api/remote-token/claim", methods=["POST"])
@app.route("/api/remote-token/ensure", methods=["POST"])
@permanent_user_required
def api_remote_token_claim():
    a = g.actor
    t = now_ts()
    if a["role"] == "demo":
        return jsonify(ok=True, token="DEMO-24H-TOKEN", expires_at=t + REMOTE_TOKEN_TTL_S, expires_in_s=int(REMOTE_TOKEN_TTL_S))

    if not a["remote_allowed"]:
        return jsonify(ok=False, error="Account is not on the trusted remote allowlist"), 403

    data = request.get_json(silent=True) or {}
    rotate = bool(data.get("rotate", False))

    db = get_db()
    existing = get_active_remote_token_row(db, a["id"])
    if existing is not None:
        if not rotate:
            return jsonify(
                ok=False,
                error="Active daily token already exists; pass rotate=true to replace it on a new device",
                expires_at=float(existing["expires_at"]),
                remaining_s=max(0, int(float(existing["expires_at"]) - t)),
            ), 409
        # Cap rotations to max 4 per 24h to prevent abuse while staying frictionless across devices
        recent_count = db.execute(
            "SELECT COUNT(*) AS c FROM daily_tokens WHERE user_id = ? AND issued_at > ?",
            (a["id"], t - REMOTE_TOKEN_TTL_S),
        ).fetchone()["c"]
        if recent_count >= 4 and a["role"] != "admin":
            return jsonify(ok=False, error="Daily token rotation limit reached; try again tomorrow"), 429
        db.execute("UPDATE daily_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0", (a["id"],))

    raw_token = secrets.token_hex(12).upper()
    exp = t + REMOTE_TOKEN_TTL_S
    db.execute(
        """INSERT INTO daily_tokens (user_id, token_hash, issued_at, expires_at, revoked)
           VALUES (?, ?, ?, ?, 0)""",
        (a["id"], sha256_hex(raw_token), t, exp),
    )
    add_log(db, a["id"], a["username"], "TOKEN_CLAIM", "REMOTE_TOKEN", "ISSUED", "24h daily token issued")

    return jsonify(
        ok=True,
        token=raw_token,
        expires_at=exp,
        expires_iso=iso_utc(exp),
        expires_in_s=int(REMOTE_TOKEN_TTL_S),
    ), 201


# ---------------------------------------------------------------------------
# Tab 1 (Status + Prioritized Unlock), Tab 2 (Capped Live Feed), Tab 3 (Logs)
# ---------------------------------------------------------------------------

@app.route("/api/status", methods=["GET"])
@approved_required
def api_status():
    a = g.actor
    t = now_ts()
    if a["role"] == "demo":
        return jsonify(
            ok=True, online=True, rssi=-58, seen_s=0.5, esp_local_ip="192.0.2.10",
            can_access=True, access_method="DEMO", access_expires_at=t + 3600,
            lockdown=False, active_viewers=1, max_viewers=MAX_STREAM_VIEWERS,
        )

    db = get_db()
    lockdown = is_lockdown_enabled(db)
    raw_rt = request.headers.get("X-Remote-Token", "").strip()
    allowed, method, exp = evaluate_access_gate(db, a, raw_rt)
    if lockdown and a["role"] != "admin":
        allowed = False

    with state_lock:
        seen = round(t - state["last_device_ts"], 1) if state["last_device_ts"] else -1
        online = state["last_device_ts"] > 0 and seen < DEVICE_ONLINE_TIMEOUT_S
        rssi = state["last_rssi"]
        esp_ip = state["esp_local_ip"] if a["role"] != "guest" else ""
        viewers = len(active_viewers)
        cooldown_left = max(0.0, GLOBAL_UNLOCK_COOLDOWN_S - (t - state["last_unlock_dispatch_ts"]))

    return jsonify(
        ok=True,
        online=online,
        rssi=rssi,
        seen_s=seen,
        esp_local_ip=esp_ip,
        can_access=allowed,
        access_method=method,
        access_expires_at=exp or 0,
        priority=a["priority"],
        lockdown=lockdown,
        active_viewers=viewers,
        max_viewers=MAX_STREAM_VIEWERS,
        cooldown_remaining_s=round(cooldown_left, 1),
    )


@app.route("/api/unlock", methods=["POST"])
@approved_required
def api_unlock():
    a = g.actor
    db = get_db()
    t = now_ts()

    if a["role"] == "demo":
        add_log(db, a["id"], a["username"], "UNLOCK", "DEMO", "UNLOCKED", "Simulated demo unlock")
        return jsonify(ok=True, message="Demo door unlocked (simulated)", method="DEMO")

    if is_lockdown_enabled(db) and a["role"] != "admin":
        add_log(db, a["id"], a["username"], "UNLOCK", "LOCKDOWN", "DENIED", "Admin lockdown active")
        return jsonify(ok=False, error="Lock is currently in admin lockdown", code="SYSTEM_LOCKDOWN"), 503

    # Guest pass specific permissions and unlock count cap
    if a["role"] == "guest":
        if not a["can_unlock"]:
            add_log(db, None, a["username"], "UNLOCK", "GUEST_PASS", "DENIED", "Pass is view-only")
            return jsonify(ok=False, error="Your Guest Pass only permits live viewing", code="VIEW_ONLY_PASS"), 403
        if a["max_unlocks"] > 0 and a["unlocks_used"] >= a["max_unlocks"]:
            add_log(db, None, a["username"], "UNLOCK", "GUEST_PASS", "DENIED", "Max unlocks reached")
            return jsonify(ok=False, error="Guest Pass unlock limit reached", code="PASS_LIMIT_REACHED"), 403

    raw_rt = request.headers.get("X-Remote-Token", "").strip()
    allowed, method, _exp = evaluate_access_gate(db, a, raw_rt)
    if not allowed:
        add_log(db, a["id"], a["username"], "UNLOCK", "NONE", "DENIED", "Missing LAN proof or valid remote token")
        return jsonify(
            ok=False,
            error="Connect to home Wi-Fi or use a trusted remote account / active Guest Pass",
            code="ACCESS_GATE_REQUIRED",
        ), 403

    actor_key = f"user:{a['id']}" if a["id"] is not None else f"guest:{a['guest_pass_id']}"
    actor_limit = FAMILY_UNLOCKS_PER_MIN if a["priority"] >= PRIORITY_FAMILY else STANDARD_UNLOCKS_PER_MIN
    preempted_actor = None
    preempted_uid = None

    with state_lock:
        if (t - state["last_device_ts"]) > DEVICE_ONLINE_TIMEOUT_S:
            add_log(db, a["id"], a["username"], "UNLOCK", method, "OFFLINE", "ESP32 lock offline")
            return jsonify(ok=False, error="Smart lock is currently offline"), 503

        # 1. Hardware motor safety cooldown (protects geared bolt from rapid re-triggering)
        since_dispatch = t - state["last_unlock_dispatch_ts"]
        if since_dispatch < GLOBAL_UNLOCK_COOLDOWN_S:
            retry = round(GLOBAL_UNLOCK_COOLDOWN_S - since_dispatch, 1)
            return jsonify(
                ok=False,
                error=f"Lock mechanism cycling — retry in {retry}s",
                code="LOCK_COOLDOWN",
                retry_after_s=retry,
            ), 429

        # 2. Sliding-window flood guardrails (non-admin only)
        if a["role"] != "admin":
            cutoff = t - RATE_WINDOW_S
            prune_deque(global_unlock_hits, cutoff)
            if len(global_unlock_hits) >= GLOBAL_UNLOCKS_PER_MIN:
                add_log(db, a["id"], a["username"], "UNLOCK", method, "RATE_LIMITED", "Global flood cap reached")
                return jsonify(
                    ok=False,
                    error="Too many unlock requests right now — please wait a moment",
                    code="GLOBAL_RATE_LIMIT",
                    retry_after_s=15,
                ), 429

            aq = actor_unlock_hits.setdefault(actor_key, deque())
            prune_deque(aq, cutoff)
            if len(aq) >= actor_limit:
                add_log(db, a["id"], a["username"], "UNLOCK", method, "RATE_LIMITED", "Per-account rate limit")
                return jsonify(
                    ok=False,
                    error="Unlock rate limit reached for your account — wait 60s",
                    code="USER_RATE_LIMIT",
                    retry_after_s=30,
                ), 429

        # 3. Single-flight pending slot with priority preemption
        if state["unlock_pending"] and (t - state["unlock_req_ts"]) <= UNLOCK_EXPIRY_S:
            if a["priority"] > state["unlock_pending_priority"]:
                preempted_actor = state["unlock_pending_actor"]
                preempted_uid = state["unlock_pending_user_id"]
            else:
                return jsonify(
                    ok=False,
                    error="Another unlock request is already in progress",
                    code="LOCK_BUSY",
                    retry_after_s=3,
                ), 429

        # Reserve the single hardware dispatch slot
        state["unlock_pending"] = True
        state["unlock_req_ts"] = t
        state["unlock_pending_priority"] = a["priority"]
        state["unlock_pending_actor"] = a["username"]
        state["unlock_pending_user_id"] = a["id"]

        if a["role"] != "admin":
            global_unlock_hits.append(t)
            actor_unlock_hits.setdefault(actor_key, deque()).append(t)

    if preempted_actor:
        add_log(db, preempted_uid, preempted_actor, "UNLOCK", "PREEMPTED", "PREEMPTED",
                f"Superseded by higher-priority user {a['username']}")

    if a["role"] == "guest":
        db.execute("UPDATE guest_passes SET unlocks_used = unlocks_used + 1 WHERE id = ?", (a["guest_pass_id"],))

    add_log(db, a["id"], a["username"], "UNLOCK", method, "UNLOCKED",
            f"Queued to ESP32-S3 (priority {a['priority']})")

    return jsonify(ok=True, message="Unlock command sent to door", method=method, priority=a["priority"])


@app.route("/stream", methods=["GET"])
@approved_required
def api_stream():
    a = g.actor
    t = now_ts()

    if a["role"] == "demo":
        def demo_gen():
            while True:
                jpg = render_demo_jpeg()
                if jpg:
                    yield (
                        b"--frame\r\nContent-Type: image/jpeg\r\n"
                        b"Content-Length: " + str(len(jpg)).encode() + b"\r\n\r\n"
                        + jpg + b"\r\n"
                    )
                time.sleep(0.5)
        return Response(
            demo_gen(),
            mimetype="multipart/x-mixed-replace; boundary=frame",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    db = get_db()
    if is_lockdown_enabled(db) and a["role"] != "admin":
        return jsonify(ok=False, error="Stream blocked during admin lockdown", code="SYSTEM_LOCKDOWN"), 503
    if a["role"] == "guest" and not a["can_stream"]:
        return jsonify(ok=False, error="Your Guest Pass does not permit live video"), 403

    raw_rt = request.headers.get("X-Remote-Token", "").strip()
    allowed, method, _exp = evaluate_access_gate(db, a, raw_rt)
    if not allowed:
        return jsonify(ok=False, error="Access gate required for live stream", code="ACCESS_GATE_REQUIRED"), 403

    # Enforce MAX_STREAM_VIEWERS with priority preemption
    viewer_id = secrets.token_hex(8)
    with frame_cond:
        if len(active_viewers) >= MAX_STREAM_VIEWERS:
            # Pick lowest priority viewer (tie-break: oldest connection)
            victim_id, victim = min(
                active_viewers.items(),
                key=lambda kv: (kv[1]["priority"], kv[1]["started_at"]),
            )
            if a["priority"] > victim["priority"]:
                victim["evicted"] = True
                active_viewers.pop(victim_id, None)
                frame_cond.notify_all()
            else:
                return jsonify(
                    ok=False,
                    error=f"Live feed is at max capacity ({MAX_STREAM_VIEWERS} viewers)",
                    code="STREAM_CAPACITY_FULL",
                ), 503

        active_viewers[viewer_id] = {
            "priority": a["priority"],
            "username": a["username"],
            "started_at": t,
            "evicted": False,
        }
        state["last_viewer_ts"] = t

    role = a["role"]
    user_id = a["id"]
    guest_pass_id = a["guest_pass_id"]
    sess_hash = a["token_hash"]
    rt_hash = sha256_hex(raw_rt) if (method == "REMOTE_TOKEN" and raw_rt) else None

    def stream_still_authorized() -> bool:
        conn = open_db()
        try:
            now = now_ts()
            if role != "admin" and is_lockdown_enabled(conn):
                return False
            if role == "guest":
                gp = conn.execute(
                    "SELECT valid_from, valid_until, can_stream, revoked FROM guest_passes WHERE id = ?",
                    (guest_pass_id,),
                ).fetchone()
                return bool(gp and not gp["revoked"] and gp["can_stream"]
                            and float(gp["valid_from"]) <= now < float(gp["valid_until"]))

            srow = conn.execute(
                """SELECT s.lan_verified_until, u.approved, u.remote_allowed, u.role
                   FROM sessions s JOIN users u ON u.id = s.user_id
                   WHERE s.token_hash = ? AND s.expires_at > ?""",
                (sess_hash, now),
            ).fetchone()
            if not srow or not srow["approved"]:
                return False
            if rt_hash:
                if srow["role"] != "admin" and not srow["remote_allowed"]:
                    return False
                trow = conn.execute(
                    """SELECT 1 FROM daily_tokens
                       WHERE user_id = ? AND token_hash = ? AND revoked = 0 AND expires_at > ?""",
                    (user_id, rt_hash, now),
                ).fetchone()
                return trow is not None
            return float(srow["lan_verified_until"]) > now
        finally:
            conn.close()

    def gen():
        last_seq = -1
        last_recheck = now_ts()
        try:
            while True:
                now = now_ts()
                if now - last_recheck >= 5.0:
                    last_recheck = now
                    if not stream_still_authorized():
                        break
                jpg = None
                with frame_cond:
                    me = active_viewers.get(viewer_id)
                    if me is None or me["evicted"]:
                        break
                    state["last_viewer_ts"] = now
                    frame_cond.wait_for(
                        lambda: state["seq"] != last_seq or viewer_id not in active_viewers
                        or active_viewers[viewer_id]["evicted"],
                        timeout=2.0,
                    )
                    me = active_viewers.get(viewer_id)
                    if me is None or me["evicted"]:
                        break
                    if state["frame"] is not None and state["seq"] != last_seq:
                        jpg = state["frame"]
                        last_seq = state["seq"]
                if jpg is None:
                    yield b"\r\n"
                    continue
                yield (
                    b"--frame\r\nContent-Type: image/jpeg\r\n"
                    b"Content-Length: " + str(len(jpg)).encode() + b"\r\n\r\n"
                    + jpg + b"\r\n"
                )
        finally:
            with state_lock:
                active_viewers.pop(viewer_id, None)

    return Response(
        gen(),
        mimetype="multipart/x-mixed-replace; boundary=frame",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@app.route("/api/logs", methods=["GET"])
@approved_required
def api_logs():
    db = get_db()
    limit = min(max(request.args.get("limit", default=50, type=int), 1), 200)
    a = g.actor
    if a["role"] == "demo":
        rows = db.execute(
            """SELECT id, username, action, method, result, detail, timestamp, created_iso
               FROM access_logs WHERE method = 'DEMO'
               ORDER BY timestamp DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    elif a["role"] == "guest":
        # Guests only see their own session's activity, never family unlock history
        rows = db.execute(
            """SELECT id, username, action, method, result, detail, timestamp, created_iso
               FROM access_logs WHERE username = ? AND action = 'UNLOCK'
               ORDER BY timestamp DESC LIMIT ?""",
            (a["username"], limit),
        ).fetchall()
    elif a["role"] == "admin":
        rows = db.execute(
            """SELECT id, username, action, method, result, detail, timestamp, created_iso
               FROM access_logs WHERE action IN ('UNLOCK', 'ACCOUNT_DELETED') AND method != 'DEMO'
               ORDER BY timestamp DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    else:
        rows = db.execute(
            """SELECT id, username, action, method, result, detail, timestamp, created_iso
               FROM access_logs WHERE action = 'UNLOCK' AND method != 'DEMO'
               ORDER BY timestamp DESC LIMIT ?""",
            (limit,),
        ).fetchall()


    return jsonify(ok=True, logs=[dict(r) for r in rows])


# ---------------------------------------------------------------------------
# Admin: User Management, Priority Tiers, Guest Passes & Lockdown
# ---------------------------------------------------------------------------

@app.route("/api/admin/users", methods=["GET"])
@admin_required
def api_admin_list_users():
    db = get_db()
    t = now_ts()
    rows = db.execute(
        """SELECT u.id, u.username, u.email, u.role, u.priority, u.approved, u.remote_allowed, u.created_at,
                  (SELECT MAX(dt.expires_at) FROM daily_tokens dt
                   WHERE dt.user_id = u.id AND dt.revoked = 0 AND dt.expires_at > ?) AS active_token_exp
           FROM users u
           ORDER BY u.approved ASC, u.priority DESC, u.created_at DESC""",
        (t,),
    ).fetchall()
    return jsonify(
        ok=True,
        users=[
            {
                "id": r["id"],
                "username": r["username"],
                "email": r["email"],
                "role": r["role"],
                "priority": int(r["priority"]),
                "approved": bool(r["approved"]),
                "remote_allowed": bool(r["remote_allowed"]),
                "has_active_token": r["active_token_exp"] is not None,
                "active_token_expires_at": float(r["active_token_exp"]) if r["active_token_exp"] else 0,
                "created_iso": iso_utc(r["created_at"]),
            }
            for r in rows
        ],
    )


@app.route("/api/admin/users/<int:uid>", methods=["POST"])
@admin_required
def api_admin_update_user(uid: int):
    data = request.get_json(silent=True) or {}
    db = get_db()
    target = db.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not target:
        return jsonify(ok=False, error="User not found"), 404
    if target["role"] == "admin":
        return jsonify(ok=False, error="Cannot modify primary admin via this endpoint"), 400

    approved = int(bool(data["approved"])) if "approved" in data else target["approved"]
    remote_allowed = int(bool(data["remote_allowed"])) if "remote_allowed" in data else target["remote_allowed"]

    if "priority" in data:
        priority = max(10, min(90, int(data["priority"])))
    elif "tier" in data:
        priority = PRIORITY_FAMILY if str(data["tier"]).lower() == "family" else PRIORITY_STANDARD
    elif "remote_allowed" in data:
        priority = PRIORITY_FAMILY if remote_allowed else PRIORITY_STANDARD
    else:
        priority = int(target["priority"])

    db.execute(
        "UPDATE users SET approved = ?, remote_allowed = ?, priority = ? WHERE id = ?",
        (approved, remote_allowed, priority, uid),
    )
    if not approved:
        db.execute("DELETE FROM sessions WHERE user_id = ?", (uid,))
        db.execute("UPDATE daily_tokens SET revoked = 1 WHERE user_id = ?", (uid,))
    elif not remote_allowed:
        db.execute("UPDATE daily_tokens SET revoked = 1 WHERE user_id = ?", (uid,))
    db.commit()

    return jsonify(ok=True, id=uid, approved=bool(approved), remote_allowed=bool(remote_allowed), priority=priority)


@app.route("/api/admin/users/<int:uid>/revoke-tokens", methods=["POST"])
@admin_required
def api_admin_revoke_tokens(uid: int):
    db = get_db()
    cur = db.execute("UPDATE daily_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0", (uid,))
    db.commit()
    return jsonify(ok=True, revoked_count=cur.rowcount)


@app.route("/api/admin/users/<int:uid>", methods=["DELETE"])
@admin_required
def api_admin_delete_user(uid: int):
    if uid == g.actor["id"]:
        return jsonify(ok=False, error="Cannot delete your own admin account"), 400
    db = get_db()
    target = db.execute("SELECT role FROM users WHERE id = ?", (uid,)).fetchone()
    if not target:
        return jsonify(ok=False, error="User not found"), 404
    if target["role"] == "admin":
        return jsonify(ok=False, error="Cannot delete an admin account"), 400
    pseudonymize_and_delete_user(db, uid, f"Deleted by admin {g.actor['username']}; audit history pseudonymized")
    return jsonify(ok=True, deleted_id=uid)


@app.route("/api/admin/guest-passes", methods=["POST"])
@admin_required
def api_admin_create_guest_pass():
    data = request.get_json(silent=True) or {}
    label = str(data.get("label", "")).strip()
    if len(label) < 2 or len(label) > 40:
        return jsonify(ok=False, error="Provide a guest label (2-40 chars), e.g. 'Rahul Demo'"), 400

    starts_in_min = max(0, min(10080, int(data.get("starts_in_minutes", 0))))
    duration_min  = max(1, min(1440, int(data.get("duration_minutes", 30))))
    can_unlock    = int(bool(data.get("can_unlock", True)))
    can_stream    = int(bool(data.get("can_stream", True)))
    max_unlocks   = max(0, min(20, int(data.get("max_unlocks", 2))))

    t = now_ts()
    valid_from = t + (starts_in_min * 60.0)
    valid_until = valid_from + (duration_min * 60.0)

    pass_code = generate_guest_code()
    code_hash = hash_guest_code(pass_code)

    db = get_db()
    cur = db.execute(
        """INSERT INTO guest_passes
           (label, code_hash, valid_from, valid_until,
            can_unlock, can_stream, max_unlocks, unlocks_used, revoked, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)""",
        (label, code_hash, valid_from, valid_until,
         can_unlock, can_stream, max_unlocks, g.actor["username"], t),
    )
    db.commit()

    return jsonify(
        ok=True,
        id=cur.lastrowid,
        label=label,
        pass_code=pass_code,
        valid_from_iso=iso_utc(valid_from),
        valid_until_iso=iso_utc(valid_until),
        duration_minutes=duration_min,
        can_unlock=bool(can_unlock),
        can_stream=bool(can_stream),
        max_unlocks=max_unlocks,
    ), 201


@app.route("/api/admin/guest-passes", methods=["GET"])
@admin_required
def api_admin_list_guest_passes():
    db = get_db()
    t = now_ts()
    rows = db.execute(
        """SELECT id, label, valid_from, valid_until, can_unlock, can_stream,
                  max_unlocks, unlocks_used, revoked
           FROM guest_passes
           ORDER BY created_at DESC LIMIT 50"""
    ).fetchall()
    out = []
    for r in rows:
        if r["revoked"]:
            st = "revoked"
        elif t < float(r["valid_from"]):
            st = "scheduled"
        elif t >= float(r["valid_until"]):
            st = "expired"
        else:
            st = "active"
        out.append({
            "id": r["id"],
            "label": r["label"],
            "status": st,
            "valid_from_iso": iso_utc(r["valid_from"]),
            "valid_until_iso": iso_utc(r["valid_until"]),
            "can_unlock": bool(r["can_unlock"]),
            "can_stream": bool(r["can_stream"]),
            "max_unlocks": int(r["max_unlocks"]),
            "unlocks_used": int(r["unlocks_used"]),
        })
    return jsonify(ok=True, guest_passes=out)


@app.route("/api/admin/guest-passes/<int:gid>/revoke", methods=["POST"])
@admin_required
def api_admin_revoke_guest_pass(gid: int):
    db = get_db()
    cur = db.execute("UPDATE guest_passes SET revoked = 1 WHERE id = ?", (gid,))
    db.execute("DELETE FROM guest_sessions WHERE guest_pass_id = ?", (gid,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify(ok=False, error="Guest pass not found"), 404
    return jsonify(ok=True, revoked_id=gid)


@app.route("/api/admin/lockdown", methods=["GET", "POST"])
@admin_required
def api_admin_lockdown():
    db = get_db()
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        enabled = bool(data.get("enabled", False))
        db.execute(
            "INSERT OR REPLACE INTO system_settings (key, value) VALUES ('lockdown', ?)",
            ("1" if enabled else "0",),
        )
        db.commit()
        with frame_cond:
            state["lockdown"] = enabled
            if enabled:
                for vid, v in list(active_viewers.items()):
                    if v["priority"] < PRIORITY_ADMIN:
                        v["evicted"] = True
                        active_viewers.pop(vid, None)
                frame_cond.notify_all()
        return jsonify(ok=True, lockdown=enabled)
    return jsonify(ok=True, lockdown=is_lockdown_enabled(db))


# ---------------------------------------------------------------------------
# ESP32-S3 Hardware Relay Endpoints
# ---------------------------------------------------------------------------

@app.route("/api/device/poll", methods=["GET"])
def device_poll():
    if not device_auth_ok():
        return ("Unauthorized", 401)
    local_ip = request.headers.get("X-Local-IP", "").strip()
    with state_lock:
        state["last_device_ts"] = now_ts()
        state["last_rssi"] = request.headers.get("X-RSSI", type=int, default=0)
        if local_ip:
            state["esp_local_ip"] = local_ip
        hdrs = pop_device_headers()
    return ("OK", 200, hdrs)


@app.route("/api/device/frame", methods=["POST"])
def device_frame():
    if not device_auth_ok():
        return ("Unauthorized", 401)
    jpg = request.get_data()
    if len(jpg) < 100 or len(jpg) > 200000 or jpg[:2] != b"\xff\xd8" or jpg[-2:] != b"\xff\xd9":
        return ("Bad JPEG", 400)
    local_ip = request.headers.get("X-Local-IP", "").strip()
    with frame_cond:
        state["frame"] = jpg
        state["seq"] += 1
        state["last_frame_ts"] = now_ts()
        state["last_device_ts"] = state["last_frame_ts"]
        state["last_rssi"] = request.headers.get("X-RSSI", type=int, default=0)
        if local_ip:
            state["esp_local_ip"] = local_ip
        hdrs = pop_device_headers()
        frame_cond.notify_all()
    return ("OK", 200, hdrs)


LOCAL_DEVICE_EVENT_MAP = {
    "local_pin_unlock": ("UNLOCK", "UNLOCKED", "Local LAN PIN unlock"),
    "local_pin_failed": ("UNLOCK", "DENIED", "Invalid local LAN PIN attempt"),
    "local_pin_lockout": ("UNLOCK", "RATE_LIMITED", "Local LAN PIN lockout active"),
    "local_pin_blocked_lockdown": ("UNLOCK", "DENIED", "Local LAN PIN blocked by admin lockdown"),
}


@app.route("/api/device/events", methods=["POST"])
def device_events():
    if not device_auth_ok():
        return ("Unauthorized", 401)
    data = request.get_json(silent=True) or {}
    events = data.get("events")
    if not isinstance(events, list):
        return jsonify(ok=False, error="events list required"), 400

    db = get_db()
    now = now_ts()
    accepted = 0
    for ev in events[:32]:
        if not isinstance(ev, dict):
            continue
        ev_type = str(ev.get("event", "")).strip()
        spec = LOCAL_DEVICE_EVENT_MAP.get(ev_type)
        if not spec:
            continue
        action, result, base_detail = spec
        ip_str = str(ev.get("ip", "")).strip()[:45]
        try:
            age_s = max(0.0, min(7 * 86400.0, float(ev.get("age_s", 0))))
        except (TypeError, ValueError):
            age_s = 0.0
        ev_ts = now - age_s
        detail = f"{base_detail} (LAN {ip_str})" if ip_str else base_detail
        db.execute(
            """INSERT INTO access_logs (user_id, username, action, method, result, detail, timestamp, created_iso)
               VALUES (NULL, 'local:lan_pin', ?, 'LOCAL_PIN', ?, ?, ?, ?)""",
            (action, result, detail, ev_ts, iso_utc(ev_ts)),
        )
        accepted += 1

    if accepted:
        db.commit()
    return jsonify(ok=True, accepted=accepted)


# ---------------------------------------------------------------------------
# Google Play Store Compliance Pages (/privacy & /delete-account)
# ---------------------------------------------------------------------------

PRIVACY_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ app_name }} - Privacy Policy</title>
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;max-width:760px;margin:32px auto;padding:0 20px;line-height:1.6}
h1,h2{color:#38bdf8}a{color:#38bdf8}</style></head><body>
<h1>{{ app_name }} Privacy Policy</h1>
<p><strong>Effective Date:</strong> December 2026</p>
<p>{{ app_name }} is a companion controller for SmartLock_MB ESP32-S3 door lock hardware.</p>
<h2>1. Data We Collect</h2>
<ul>
  <li><strong>Account Information:</strong> Username, email address, and a salted cryptographic hash of your password.</li>
  <li><strong>Temporary Guest Passes:</strong> Admin-defined label, validity window, and unlock count; no personal email or permanent account is created.</li>
  <li><strong>Access &amp; Security Logs:</strong> Username or guest label, UTC timestamp, access method, and unlock result.</li>
  <li><strong>Live Camera Frames:</strong> Transient JPEG frames are relayed strictly in server memory (RAM) while an authorized user views the live feed and are never recorded to disk.</li>
</ul>
<h2>2. How Data Is Used &amp; Protected</h2>
<p>All communication between the app, server, and hardware is encrypted in transit using HTTPS/TLS. We do not sell, rent, or share user data with third-party advertisers or analytics networks.</p>
<h2>3. Data Retention &amp; Account Deletion</h2>
<p>You may permanently delete your account, credentials, active sessions, and remote tokens at any time inside the app (Account &rarr; Delete Account) or via our web form at <a href="/delete-account">/delete-account</a>. For physical security and non-repudiation, historical door-access logs are pseudonymized (e.g., <code>deleted_user_&lt;id&gt;</code>) rather than erased.</p>
<h2>4. Contact</h2>
<p>Questions or privacy requests: <a href="mailto:{{ contact_email }}">{{ contact_email }}</a></p>
</body></html>"""

DELETE_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{ app_name }} - Delete Account</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f172a;color:#e2e8f0;font-family:system-ui,sans-serif;padding:16px}
.card{width:100%;max-width:420px;background:#1e293b;border:1px solid #334155;border-radius:14px;padding:24px}
input,button{width:100%;padding:12px;border-radius:8px;box-sizing:border-box;font-size:1rem;margin-top:10px}
input{border:1px solid #475569;background:#0f172a;color:#f8fafc}
button{border:none;background:#ef4444;color:#fff;font-weight:700;cursor:pointer}
.msg{margin-top:12px;font-size:.92rem}.ok{color:#4ade80}.err{color:#f87171}</style></head><body>
<div class="card">
  <h2 style="margin-top:0">Delete {{ app_name }} Account</h2>
  <p style="font-size:.9rem;color:#94a3b8">Submitting this form permanently deletes your account, credentials, active sessions, and 24-hour remote tokens. Historical door-access audit logs are pseudonymized and retained for physical security.</p>
  <form method="post">
    <input name="identifier" placeholder="Username or Email" required>
    <input name="password" type="password" placeholder="Account Password" required>
    <button type="submit">Permanently Delete My Account</button>
  </form>
  {% if msg %}<div class="msg {{ cls }}">{{ msg }}</div>{% endif %}
</div></body></html>"""

APP_VERSION_PATH = os.environ.get(
    "SMARTLOCK_APP_VERSION_PATH",
    "/opt/smartlock_relay/app_version.json",
)


@app.route("/api/app-version", methods=["GET"])
def api_app_version():
    try:
        with open(APP_VERSION_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return jsonify(
            ok=True,
            version_code=int(data.get("version_code", 1)),
            version_name=str(data.get("version_name", "1.0")),
            notes=str(data.get("notes", "")),
            download_url=str(data.get("download_url", "")).strip(),
        )
    except Exception:
        return jsonify(ok=False, error="Version metadata unavailable"), 404


@app.route("/privacy", methods=["GET"])
def privacy_page():
    return render_template_string(PRIVACY_HTML, app_name=APP_NAME, contact_email=CONTACT_EMAIL)


@app.route("/delete-account", methods=["GET", "POST"])
def delete_account_page():
    msg, cls = "", ""
    status_code = 200
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip().lower()
        password = request.form.get("password", "")
        ip_key = f"login:ip:{client_ip()}"
        id_key = f"login:id:{identifier}"
        retry_after = auth_retry_after([(ip_key, LOGIN_MAX_FAILS_IP), (id_key, LOGIN_MAX_FAILS_USER)])
        if retry_after > 0:
            msg, cls = f"Too many failed attempts. Try again in {retry_after}s.", "err"
            resp = Response(
                render_template_string(DELETE_HTML, app_name=APP_NAME, msg=msg, cls=cls),
                status=429,
                headers={"Retry-After": str(retry_after)},
            )
            return resp

        db = get_db()
        user = db.execute(
            "SELECT id, role, password_hash FROM users WHERE username = ? OR email = ?",
            (identifier, identifier),
        ).fetchone()
        target_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
        pw_ok = check_password_hash(target_hash, password)

        if not user or not pw_ok:
            record_auth_failure([ip_key, id_key])
            msg, cls, status_code = "Invalid username/email or password.", "err", 401
        elif user["role"] == "admin":
            msg, cls, status_code = "Primary admin account cannot be deleted from this public form.", "err", 400
        else:
            clear_auth_failure(id_key)
            pseudonymize_and_delete_user(db, user["id"], "Web self-service account deletion; audit history pseudonymized")
            msg, cls = "Your account and credentials have been deleted. Pseudonymized door-access logs are retained for security.", "ok"

    return render_template_string(DELETE_HTML, app_name=APP_NAME, msg=msg, cls=cls), status_code
