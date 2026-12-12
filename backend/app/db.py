"""SQLite storage (stdlib only). One connection per thread, WAL mode."""
import json
import sqlite3
import threading
import time
from typing import Any, Iterable, Optional

from .config import DB_PATH

_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer', email TEXT, disabled INTEGER DEFAULT 0,
  created REAL, last_login REAL);
CREATE TABLE IF NOT EXISTS credentials(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,
  username TEXT, secret BLOB NOT NULL, meta TEXT DEFAULT '{}', created REAL);
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, address TEXT NOT NULL, os_family TEXT NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'agent', tags TEXT DEFAULT '',
  role TEXT DEFAULT 'workstation', status TEXT DEFAULT 'unknown', last_seen REAL, last_scan REAL,
  info TEXT DEFAULT '{}', security TEXT DEFAULT '{}', notes TEXT DEFAULT '', created REAL);
CREATE TABLE IF NOT EXISTS software(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, name TEXT, version TEXT,
  publisher TEXT, source_name TEXT, source_version TEXT,
  FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS sw_dev ON software(device_id);
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, kind TEXT NOT NULL, ref TEXT,
  title TEXT, severity TEXT, cvss REAL, package TEXT, installed TEXT, fixed TEXT,
  kev INTEGER DEFAULT 0, status TEXT DEFAULT 'open', detail TEXT, first_seen REAL, last_seen REAL,
  UNIQUE(device_id, kind, ref, package),
  FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS compliance(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, check_id TEXT, title TEXT, severity TEXT,
  result TEXT, detail TEXT, checked REAL, UNIQUE(device_id, check_id),
  FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS tickets(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT, status TEXT DEFAULT 'open',
  priority TEXT DEFAULT 'normal', category TEXT DEFAULT 'general', requester TEXT,
  assignee TEXT, device_id INTEGER, created REAL, updated REAL, closed REAL);
CREATE TABLE IF NOT EXISTS ticket_comments(
  id INTEGER PRIMARY KEY, ticket_id INTEGER NOT NULL, author TEXT, body TEXT, created REAL,
  FOREIGN KEY(ticket_id) REFERENCES tickets(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS kb(
  id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT, tags TEXT DEFAULT '', author TEXT,
  created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS packages(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT, version TEXT,
  defs TEXT NOT NULL, created REAL);
CREATE TABLE IF NOT EXISTS package_files(
  sha256 TEXT PRIMARY KEY, name TEXT, size INTEGER, created REAL, created_by TEXT);
CREATE TABLE IF NOT EXISTS roles(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT DEFAULT '', privs TEXT DEFAULT '[]', created REAL, created_by TEXT);
CREATE TABLE IF NOT EXISTS workflows(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '', trigger TEXT DEFAULT 'manual', schedule_minutes INTEGER DEFAULT 0,
  event TEXT DEFAULT '', enabled INTEGER DEFAULT 1, steps TEXT DEFAULT '[]', created REAL, created_by TEXT, updated REAL, last_run REAL);
CREATE TABLE IF NOT EXISTS workflow_runs(
  id INTEGER PRIMARY KEY, workflow_id INTEGER, workflow_name TEXT, status TEXT DEFAULT 'running', trigger TEXT, started REAL, finished REAL,
  started_by TEXT, context TEXT DEFAULT '{}', step_index INTEGER DEFAULT 0, log TEXT DEFAULT '', waiting_for TEXT DEFAULT '',
  resume_at REAL, resume_kind TEXT, busy INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_wfruns ON workflow_runs(workflow_id, status);
CREATE TABLE IF NOT EXISTS mobile_apps(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, package_id INTEGER NOT NULL, run_id INTEGER, created REAL,
  UNIQUE(device_id, package_id), FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS deployments(
  id INTEGER PRIMARY KEY, package_id INTEGER, package_name TEXT, action TEXT, created_by TEXT,
  created REAL, finished REAL, status TEXT DEFAULT 'running');
CREATE TABLE IF NOT EXISTS deployment_runs(
  id INTEGER PRIMARY KEY, deployment_id INTEGER NOT NULL, device_id INTEGER, device_name TEXT,
  status TEXT DEFAULT 'pending', rc INTEGER, output TEXT, started REAL, finished REAL,
  FOREIGN KEY(deployment_id) REFERENCES deployments(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS net_assets(
  id INTEGER PRIMARY KEY, address TEXT UNIQUE NOT NULL, hostname TEXT, mac TEXT, os_guess TEXT,
  ports TEXT DEFAULT '[]', snmp TEXT DEFAULT '{}', first_seen REAL, last_seen REAL, device_id INTEGER);
CREATE TABLE IF NOT EXISTS monitors(
  id INTEGER PRIMARY KEY, name TEXT, kind TEXT, target TEXT, port INTEGER, interval_s INTEGER DEFAULT 300,
  status TEXT DEFAULT 'unknown', latency_ms REAL, last_check REAL, last_change REAL, detail TEXT);
CREATE TABLE IF NOT EXISTS mdm_policies(
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT, os_family TEXT,
  tag_filter TEXT DEFAULT '', checks TEXT DEFAULT '[]', auto_remediate INTEGER DEFAULT 0, created REAL);
CREATE TABLE IF NOT EXISTS jobs(
  id INTEGER PRIMARY KEY, name TEXT, kind TEXT NOT NULL, params TEXT DEFAULT '{}',
  interval_min INTEGER NOT NULL, enabled INTEGER DEFAULT 1, last_run REAL, last_status TEXT);
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY, kind TEXT, target TEXT, status TEXT DEFAULT 'queued', log TEXT DEFAULT '',
  created_by TEXT, created REAL, finished REAL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, target TEXT, detail TEXT, ip TEXT);
CREATE INDEX IF NOT EXISTS audit_actor ON audit(actor);
CREATE TABLE IF NOT EXISTS uptime_log(
  id INTEGER PRIMARY KEY, kind TEXT, ref INTEGER, name TEXT, status TEXT, ts REAL);
CREATE INDEX IF NOT EXISTS uptime_log_ref ON uptime_log(kind, ref, ts);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS vuln_cache(id TEXT PRIMARY KEY, data TEXT, fetched REAL);
CREATE TABLE IF NOT EXISTS api_keys(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT, prefix TEXT, key_hash TEXT UNIQUE NOT NULL,
  created REAL, last_used REAL,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS metrics(
  id INTEGER PRIMARY KEY, ts REAL, devices INTEGER, online INTEGER, critical INTEGER, high INTEGER,
  medium INTEGER, low INTEGER, compliance INTEGER);
CREATE TABLE IF NOT EXISTS doc_spaces(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '', icon TEXT DEFAULT 'book',
  pw_hash TEXT, editor TEXT DEFAULT 'markdown', created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS doc_pages(
  id INTEGER PRIMARY KEY, space_id INTEGER NOT NULL, parent_id INTEGER, title TEXT NOT NULL,
  body TEXT DEFAULT '', blocks TEXT, editor TEXT DEFAULT 'markdown', tags TEXT DEFAULT '', position INTEGER DEFAULT 0,
  pw_hash TEXT, author TEXT, created REAL, updated REAL, version INTEGER DEFAULT 1,
  FOREIGN KEY(space_id) REFERENCES doc_spaces(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS doc_pages_space ON doc_pages(space_id);
CREATE TABLE IF NOT EXISTS doc_versions(
  id INTEGER PRIMARY KEY, page_id INTEGER NOT NULL, title TEXT, body TEXT, blocks TEXT, editor TEXT, author TEXT,
  created REAL, FOREIGN KEY(page_id) REFERENCES doc_pages(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS webhooks(
  id INTEGER PRIMARY KEY, name TEXT, url TEXT NOT NULL, secret BLOB, events TEXT DEFAULT '*', enabled INTEGER DEFAULT 1,
  last_status TEXT, last_fired REAL, created REAL);
CREATE TABLE IF NOT EXISTS agent_jobs(
  id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, kind TEXT DEFAULT 'script', payload TEXT, status TEXT DEFAULT 'queued',
  created REAL, started REAL, finished REAL, expires REAL, rc INTEGER, out TEXT, err TEXT, timeout INTEGER DEFAULT 300, actor TEXT,
  FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE);
CREATE INDEX IF NOT EXISTS agent_jobs_dev ON agent_jobs(device_id, status);
CREATE TABLE IF NOT EXISTS backup_plans(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, device_id INTEGER, type TEXT NOT NULL DEFAULT 'full', items TEXT DEFAULT '[]',
  dest_kind TEXT DEFAULT 'local', dest TEXT DEFAULT '', days TEXT DEFAULT '[]', time TEXT DEFAULT '', interval_hours INTEGER DEFAULT 24,
  enabled INTEGER DEFAULT 1, keep_last INTEGER DEFAULT 7, keep_days INTEGER DEFAULT 30, sftp INTEGER DEFAULT 0,
  last_run REAL, last_status TEXT DEFAULT '', created REAL,
  FOREIGN KEY(device_id) REFERENCES devices(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS backup_runs(
  id INTEGER PRIMARY KEY, plan_id INTEGER, device_id INTEGER, plan_name TEXT, target TEXT, type TEXT, started REAL, finished REAL,
  status TEXT, size INTEGER DEFAULT 0, files TEXT DEFAULT '[]', dest TEXT, detail TEXT, actor TEXT);
CREATE INDEX IF NOT EXISTS backup_runs_plan ON backup_runs(plan_id, started);
CREATE TABLE IF NOT EXISTS hook_log(
  id INTEGER PRIMARY KEY, ts REAL, source TEXT, event TEXT, ok INTEGER, detail TEXT);
"""

# (table, column, definition) - additive migrations for databases created by older versions
MIGRATIONS = [
    ("users", "mfa_secret", "TEXT"), ("users", "mfa_enabled", "INTEGER DEFAULT 0"), ("users", "mfa_backup", "TEXT"),
    ("users", "mfa_last_step", "INTEGER DEFAULT 0"),
    ("devices", "last_error", "TEXT"), ("devices", "last_error_at", "REAL"), ("devices", "mobile_token", "TEXT"),
    ("devices", "managed_by", "TEXT DEFAULT 'manual'"), ("devices", "mac", "TEXT"), ("workflow_runs", "steps_state", "TEXT DEFAULT '[]'"),
    ("tasks", "device_id", "INTEGER"), ("devices", "cert_expiry", "REAL"), ("net_assets", "vendor", "TEXT DEFAULT ''"), ("devices", "cert_checked", "REAL"), ("devices", "cert_info", "TEXT"), ("workflows", "schedule_days", "TEXT DEFAULT ''"), ("workflows", "schedule_time", "TEXT DEFAULT ''"),
    ("devices", "agent_token_hash", "TEXT"), ("devices", "agent_uid", "TEXT"), ("devices", "agent_version", "TEXT"), ("devices", "agent_seen", "REAL"), ("devices", "cleanup_done", "INTEGER"), ("agent_jobs", "file", "TEXT"), ("agent_jobs", "beat", "REAL"), ("agent_jobs", "tail", "TEXT"),
    ("backup_runs", "progress", "TEXT"), ("backup_runs", "pct", "REAL"), ("backup_runs", "updated", "REAL"),
    ("doc_spaces", "slug", "TEXT"), ("doc_spaces", "published", "INTEGER DEFAULT 0"), ("doc_spaces", "published_at", "REAL"),
    ("doc_spaces", "pub_index", "INTEGER DEFAULT 0"), ("doc_pages", "access", "TEXT"), ("doc_spaces", "access", "TEXT"),
    ("doc_pages", "hide_public", "INTEGER DEFAULT 0"),
]


def conn() -> sqlite3.Connection:
    c = getattr(_local, "c", None)
    if c is None:
        c = sqlite3.connect(str(DB_PATH), timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA foreign_keys=ON")
        c.execute("PRAGMA synchronous=NORMAL")
        _local.c = c
    return c


def _migrate(c: sqlite3.Connection) -> None:
    for table, col, ddl in MIGRATIONS:
        have = {r["name"] for r in c.execute(f"PRAGMA table_info({table})").fetchall()}
        if col not in have:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def init() -> None:
    c = conn()
    c.executescript(SCHEMA)
    _migrate(c)
    c.execute("CREATE INDEX IF NOT EXISTS devices_agent_token ON devices(agent_token_hash)")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS doc_spaces_slug ON doc_spaces(slug) WHERE slug IS NOT NULL")


def sync_assets() -> None:
    """Keep discovered hosts in step with the device list: managed iff a device has the same address."""
    run("""UPDATE net_assets SET device_id=(SELECT d.id FROM devices d WHERE d.address=net_assets.address LIMIT 1)""")


def q(sql: str, args: Iterable = ()) -> list[dict]:
    return [dict(r) for r in conn().execute(sql, tuple(args)).fetchall()]


def one(sql: str, args: Iterable = ()) -> Optional[dict]:
    r = conn().execute(sql, tuple(args)).fetchone()
    return dict(r) if r else None


def run(sql: str, args: Iterable = ()) -> int:
    cur = conn().execute(sql, tuple(args))
    return cur.lastrowid


def insert(table: str, **vals: Any) -> int:
    cols = ",".join(vals)
    ph = ",".join("?" for _ in vals)
    return run(f"INSERT INTO {table}({cols}) VALUES({ph})", list(vals.values()))


def update(table: str, id_: int, **vals: Any) -> None:
    if not vals:
        return
    sets = ",".join(f"{k}=?" for k in vals)
    run(f"UPDATE {table} SET {sets} WHERE id=?", [*vals.values(), id_])


def get_setting(key: str, default: Any = None) -> Any:
    r = one("SELECT value FROM settings WHERE key=?", (key,))
    if not r:
        return default
    try:
        return json.loads(r["value"])
    except (TypeError, ValueError):
        return r["value"]


def set_setting(key: str, value: Any) -> None:
    run("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, json.dumps(value)))


def audit(actor: str, action: str, target: str = "", detail: str = "", ip: str = "") -> None:
    insert("audit", ts=time.time(), actor=actor, action=action, target=target, detail=detail[:2000], ip=ip)
