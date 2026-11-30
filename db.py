"""SQLite storage for the IT Network Monitoring system.

Every call opens its own short-lived connection, so the background collector
threads and the Streamlit UI can safely use the database at the same time
(WAL mode allows readers while a writer is active).
"""
import json
import os
import sqlite3
import time
from contextlib import contextmanager

DB_PATH = os.environ.get(
    "MONITOR_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "monitor.db"),
)

DEFAULT_SETTINGS = {
    "check_interval": 30,        # seconds between device check cycles
    "local_interval": 10,        # seconds between local system samples
    "fail_confirm": 2,           # failed cycles before a device is declared Offline
    "latency_warn_ms": 100.0,
    "jitter_warn_ms": 30.0,
    "loss_warn_pct": 25.0,
    "cpu_warn": 85.0,
    "ram_warn": 85.0,
    "disk_warn": 90.0,
    "retention_days": 14,
    "alert_emails": "",
    "alert_cooldown_min": 15,
}

DEVICE_FIELDS = [
    "name", "address", "device_type", "parent_id", "ping_enabled", "tcp_ports",
    "agent_url", "agent_token", "snmp_enabled", "snmp_community", "enabled",
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    name           TEXT NOT NULL UNIQUE,
    address        TEXT NOT NULL,
    device_type    TEXT NOT NULL DEFAULT 'Server',
    parent_id      INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    ping_enabled   INTEGER NOT NULL DEFAULT 1,
    tcp_ports      TEXT NOT NULL DEFAULT '',
    agent_url      TEXT NOT NULL DEFAULT '',
    agent_token    TEXT NOT NULL DEFAULT '',
    snmp_enabled   INTEGER NOT NULL DEFAULT 0,
    snmp_community TEXT NOT NULL DEFAULT 'public',
    enabled        INTEGER NOT NULL DEFAULT 1,
    last_status    TEXT NOT NULL DEFAULT 'Unknown',
    last_reason    TEXT NOT NULL DEFAULT '',
    last_change    REAL
);

CREATE TABLE IF NOT EXISTS icmp_checks (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts        REAL NOT NULL,
    sent      INTEGER, received INTEGER, loss REAL,
    min_ms    REAL, avg_ms REAL, max_ms REAL, jitter_ms REAL,
    error     TEXT
);
CREATE INDEX IF NOT EXISTS idx_icmp ON icmp_checks(device_id, ts);

CREATE TABLE IF NOT EXISTS tcp_checks (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id  INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts         REAL NOT NULL,
    port       INTEGER NOT NULL,
    ok         INTEGER NOT NULL,
    latency_ms REAL,
    error      TEXT
);
CREATE INDEX IF NOT EXISTS idx_tcp ON tcp_checks(device_id, port, ts);

CREATE TABLE IF NOT EXISTS telemetry (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    ts        REAL NOT NULL,
    source    TEXT NOT NULL,          -- 'agent' or 'snmp'
    ok        INTEGER NOT NULL,
    payload   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tele ON telemetry(device_id, source, ts);

CREATE TABLE IF NOT EXISTS local_metrics (
    ts   REAL PRIMARY KEY,
    cpu  REAL, ram REAL, disk REAL,
    nics TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    device_id   INTEGER,
    device_name TEXT,
    level       TEXT NOT NULL,        -- info / warning / critical
    message     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events ON events(ts);

CREATE TABLE IF NOT EXISTS users (
    username   TEXT PRIMARY KEY,
    salt       BLOB NOT NULL,
    pw_hash    BLOB NOT NULL,
    iterations INTEGER NOT NULL,
    created    REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS login_attempts (
    username TEXT NOT NULL,
    ts       REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


@contextmanager
def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_conn() as c:
        c.execute("PRAGMA journal_mode = WAL")
        c.executescript(SCHEMA)


# ------------------------------------------------------------------ settings
def get_settings():
    settings = dict(DEFAULT_SETTINGS)
    with get_conn() as c:
        for row in c.execute("SELECT key, value FROM settings"):
            if row["key"] in settings:
                try:
                    settings[row["key"]] = json.loads(row["value"])
                except ValueError:
                    pass
    return settings


def save_settings(values):
    with get_conn() as c:
        for key, value in values.items():
            if key in DEFAULT_SETTINGS:
                c.execute(
                    "INSERT INTO settings (key, value) VALUES (?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (key, json.dumps(value)),
                )


# ------------------------------------------------------------------- devices
def list_devices(enabled_only=False):
    sql = "SELECT * FROM devices"
    if enabled_only:
        sql += " WHERE enabled = 1"
    sql += " ORDER BY device_type, name"
    with get_conn() as c:
        return [dict(r) for r in c.execute(sql)]


def save_device(data, device_id=None):
    """Insert or update a device. Raises sqlite3.IntegrityError on duplicate name."""
    values = [data[k] for k in DEVICE_FIELDS]
    with get_conn() as c:
        if device_id is None:
            cur = c.execute(
                f"INSERT INTO devices ({', '.join(DEVICE_FIELDS)}) "
                f"VALUES ({', '.join('?' * len(DEVICE_FIELDS))})",
                values,
            )
            return cur.lastrowid
        c.execute(
            f"UPDATE devices SET {', '.join(k + ' = ?' for k in DEVICE_FIELDS)} WHERE id = ?",
            values + [device_id],
        )
        return device_id


def delete_device(device_id):
    with get_conn() as c:
        c.execute("DELETE FROM devices WHERE id = ?", (device_id,))


def update_status(device_id, status, reason, changed):
    with get_conn() as c:
        if changed:
            c.execute(
                "UPDATE devices SET last_status = ?, last_reason = ?, last_change = ? WHERE id = ?",
                (status, reason, time.time(), device_id),
            )
        else:
            c.execute(
                "UPDATE devices SET last_reason = ? WHERE id = ?", (reason, device_id)
            )


# -------------------------------------------------------------- check results
def save_results(device_id, ts, icmp, tcp, telemetry):
    with get_conn() as c:
        if icmp:
            c.execute(
                "INSERT INTO icmp_checks (device_id, ts, sent, received, loss, min_ms, "
                "avg_ms, max_ms, jitter_ms, error) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (device_id, ts, icmp["sent"], icmp["received"], icmp["loss"],
                 icmp["min_ms"], icmp["avg_ms"], icmp["max_ms"], icmp["jitter_ms"],
                 icmp.get("error", "")),
            )
        for r in tcp:
            c.execute(
                "INSERT INTO tcp_checks (device_id, ts, port, ok, latency_ms, error) "
                "VALUES (?,?,?,?,?,?)",
                (device_id, ts, r["port"], int(r["ok"]), r["latency_ms"], r.get("error", "")),
            )
        for source, ok, payload in telemetry:
            c.execute(
                "INSERT INTO telemetry (device_id, ts, source, ok, payload) VALUES (?,?,?,?,?)",
                (device_id, ts, source, int(ok), json.dumps(payload)),
            )


def latest_icmp():
    sql = (
        "SELECT c.* FROM icmp_checks c JOIN ("
        " SELECT device_id, MAX(ts) AS mts FROM icmp_checks GROUP BY device_id"
        ") m ON c.device_id = m.device_id AND c.ts = m.mts"
    )
    with get_conn() as c:
        return {r["device_id"]: dict(r) for r in c.execute(sql)}


def latest_tcp():
    """device_id -> list of the most recent result for each configured port."""
    sql = (
        "SELECT t.* FROM tcp_checks t JOIN ("
        " SELECT device_id, port, MAX(ts) AS mts FROM tcp_checks GROUP BY device_id, port"
        ") m ON t.device_id = m.device_id AND t.port = m.port AND t.ts = m.mts "
        "ORDER BY t.port"
    )
    out = {}
    with get_conn() as c:
        for r in c.execute(sql):
            out.setdefault(r["device_id"], []).append(dict(r))
    return out


def availability(since):
    """device_id -> uptime % since a timestamp (ICMP if available, else TCP)."""
    with get_conn() as c:
        icmp = c.execute(
            "SELECT device_id, 100.0 * SUM(CASE WHEN received > 0 THEN 1 ELSE 0 END) / COUNT(*) AS pct "
            "FROM icmp_checks WHERE ts >= ? GROUP BY device_id", (since,)).fetchall()
        tcp = c.execute(
            "SELECT device_id, 100.0 * AVG(ok) AS pct FROM tcp_checks "
            "WHERE ts >= ? GROUP BY device_id", (since,)).fetchall()
    result = {r["device_id"]: r["pct"] for r in tcp}
    result.update({r["device_id"]: r["pct"] for r in icmp})
    return result


def icmp_history(device_id, since):
    with get_conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM icmp_checks WHERE device_id = ? AND ts >= ? ORDER BY ts",
            (device_id, since))]


def tcp_history(device_id, since):
    with get_conn() as c:
        return [dict(r) for r in c.execute(
            "SELECT * FROM tcp_checks WHERE device_id = ? AND ts >= ? ORDER BY ts",
            (device_id, since))]


def latest_telemetry(device_id, source):
    with get_conn() as c:
        r = c.execute(
            "SELECT ts, ok, payload FROM telemetry WHERE device_id = ? AND source = ? "
            "ORDER BY ts DESC LIMIT 1", (device_id, source)).fetchone()
    if not r:
        return None
    return {"ts": r["ts"], "ok": bool(r["ok"]), "data": json.loads(r["payload"])}


def telemetry_history(device_id, source, since, limit=3000):
    """Successful samples only, oldest first."""
    with get_conn() as c:
        rows = c.execute(
            "SELECT ts, payload FROM telemetry WHERE device_id = ? AND source = ? "
            "AND ok = 1 AND ts >= ? ORDER BY ts DESC LIMIT ?",
            (device_id, source, since, limit)).fetchall()
    return [{"ts": r["ts"], "data": json.loads(r["payload"])} for r in reversed(rows)]


# ------------------------------------------------------------ local metrics
def save_local(ts, cpu, ram, disk, nics):
    with get_conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO local_metrics (ts, cpu, ram, disk, nics) VALUES (?,?,?,?,?)",
            (ts, cpu, ram, disk, json.dumps(nics)))


def local_history(since):
    with get_conn() as c:
        rows = c.execute(
            "SELECT ts, cpu, ram, disk, nics FROM local_metrics WHERE ts >= ? ORDER BY ts",
            (since,)).fetchall()
    return [{"ts": r["ts"], "cpu": r["cpu"], "ram": r["ram"], "disk": r["disk"],
             "nics": json.loads(r["nics"])} for r in rows]


# -------------------------------------------------------------------- events
def add_event(device_id, device_name, level, message):
    with get_conn() as c:
        c.execute(
            "INSERT INTO events (ts, device_id, device_name, level, message) VALUES (?,?,?,?,?)",
            (time.time(), device_id, device_name, level, message))


def list_events(since=0, levels=None, device_name=None, limit=500):
    sql = "SELECT * FROM events WHERE ts >= ?"
    params = [since]
    if levels:
        sql += f" AND level IN ({', '.join('?' * len(levels))})"
        params += list(levels)
    if device_name:
        sql += " AND device_name = ?"
        params.append(device_name)
    sql += " ORDER BY ts DESC LIMIT ?"
    params.append(limit)
    with get_conn() as c:
        return [dict(r) for r in c.execute(sql, params)]


# --------------------------------------------------------------------- users
def user_count():
    with get_conn() as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def list_users():
    with get_conn() as c:
        return [dict(r) for r in c.execute("SELECT username, created FROM users ORDER BY username")]


def get_user(username):
    with get_conn() as c:
        r = c.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    return dict(r) if r else None


def insert_user(username, salt, pw_hash, iterations):
    with get_conn() as c:
        c.execute(
            "INSERT INTO users (username, salt, pw_hash, iterations, created) VALUES (?,?,?,?,?)",
            (username, salt, pw_hash, iterations, time.time()))


def update_password(username, salt, pw_hash, iterations):
    with get_conn() as c:
        c.execute(
            "UPDATE users SET salt = ?, pw_hash = ?, iterations = ? WHERE username = ?",
            (salt, pw_hash, iterations, username))


def record_failed_login(username):
    with get_conn() as c:
        c.execute("INSERT INTO login_attempts (username, ts) VALUES (?, ?)", (username, time.time()))


def recent_failed_logins(username, window_s):
    with get_conn() as c:
        return c.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE username = ? AND ts >= ?",
            (username, time.time() - window_s)).fetchone()[0]


def clear_failed_logins(username):
    with get_conn() as c:
        c.execute("DELETE FROM login_attempts WHERE username = ?", (username,))


# ----------------------------------------------------------------- retention
def purge_old(days):
    cutoff = time.time() - float(days) * 86400
    with get_conn() as c:
        for table in ("icmp_checks", "tcp_checks", "telemetry", "local_metrics", "events"):
            c.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,))
        c.execute("DELETE FROM login_attempts WHERE ts < ?", (time.time() - 86400,))
