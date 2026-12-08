"""Persistence layer. Every query uses bound parameters (?). No SQL is built by string concatenation."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import get_settings

TS_FMT = "%Y-%m-%dT%H:%M:%S.%fZ"  # fixed-width UTC, so string comparison matches time order

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer', 'admin')),
  is_active INTEGER NOT NULL DEFAULT 1,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  totp_secret_enc TEXT,
  totp_last_step INTEGER,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  family_id TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS jwt_blocklist (
  jti TEXT PRIMARY KEY,
  expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  event TEXT NOT NULL,
  user_id INTEGER,
  ip TEXT,
  outcome TEXT NOT NULL,
  details TEXT NOT NULL
);
"""


class DuplicateUser(Exception):
    """Raised when the requested username is already registered."""


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or datetime.now(timezone.utc)).astimezone(timezone.utc).strftime(TS_FMT)


def parse_iso(value: str) -> datetime:
    return datetime.strptime(value, TS_FMT).replace(tzinfo=timezone.utc)


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(get_settings().database_path, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_cursor():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    Path(get_settings().database_path).parent.mkdir(parents=True, exist_ok=True)
    with db_cursor() as conn:
        conn.executescript(SCHEMA)


# ---- users ----

def create_user(username: str, password_hash: str) -> int:
    with db_cursor() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'customer')",
                (username, password_hash),
            )
        except sqlite3.IntegrityError as exc:
            raise DuplicateUser() from exc
        return int(cur.lastrowid)


def get_user_by_username(username: str) -> sqlite3.Row | None:
    with db_cursor() as conn:
        return conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()


def get_user_by_id(user_id: int) -> sqlite3.Row | None:
    with db_cursor() as conn:
        return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def set_role(user_id: int, role: str) -> None:
    """Used only by the operator seed script. No HTTP endpoint can change a role."""
    with db_cursor() as conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def update_password_hash(user_id: int, password_hash: str) -> None:
    with db_cursor() as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))


def set_totp_secret(user_id: int, secret_enc: str) -> None:
    with db_cursor() as conn:
        conn.execute("UPDATE users SET totp_secret_enc = ? WHERE id = ? AND mfa_enabled = 0", (secret_enc, user_id))


def enable_mfa(user_id: int, step: int) -> bool:
    """Atomically enable MFA. Returns False if it was already enabled or the step was already used."""
    with db_cursor() as conn:
        cur = conn.execute(
            "UPDATE users SET mfa_enabled = 1, totp_last_step = ? "
            "WHERE id = ? AND mfa_enabled = 0 AND (totp_last_step IS NULL OR totp_last_step < ?)",
            (step, user_id, step),
        )
        return cur.rowcount == 1


def advance_totp_step(user_id: int, step: int) -> bool:
    """Atomically consume a TOTP step. Returns False on replay of an already-used step."""
    with db_cursor() as conn:
        cur = conn.execute(
            "UPDATE users SET totp_last_step = ? "
            "WHERE id = ? AND mfa_enabled = 1 AND (totp_last_step IS NULL OR totp_last_step < ?)",
            (step, user_id, step),
        )
        return cur.rowcount == 1


# ---- refresh tokens ----

def add_refresh_token(family_id: str, user_id: int, token_hash: str, expires_at: str) -> None:
    with db_cursor() as conn:
        conn.execute(
            "INSERT INTO refresh_tokens (family_id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)",
            (family_id, user_id, token_hash, expires_at),
        )


def get_refresh_token(token_hash: str) -> sqlite3.Row | None:
    with db_cursor() as conn:
        return conn.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?", (token_hash,)).fetchone()


def mark_refresh_used(row_id: int) -> bool:
    """Compare-and-set: exactly one concurrent caller can consume a refresh token."""
    with db_cursor() as conn:
        cur = conn.execute(
            "UPDATE refresh_tokens SET used = 1 WHERE id = ? AND used = 0 AND revoked = 0",
            (row_id,),
        )
        return cur.rowcount == 1


def revoke_family(family_id: str) -> None:
    with db_cursor() as conn:
        conn.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (family_id,))


# ---- access-token blocklist ----

def blocklist_jti(jti: str, expires_at: str) -> None:
    with db_cursor() as conn:
        conn.execute("INSERT OR IGNORE INTO jwt_blocklist (jti, expires_at) VALUES (?, ?)", (jti, expires_at))


def is_jti_blocklisted(jti: str) -> bool:
    with db_cursor() as conn:
        return conn.execute("SELECT 1 FROM jwt_blocklist WHERE jti = ?", (jti,)).fetchone() is not None


# ---- audit ----

def record_audit(*, event: str, outcome: str, user_id: int | None, ip: str | None, details: dict) -> None:
    with db_cursor() as conn:
        conn.execute(
            "INSERT INTO audit_events (ts, event, user_id, ip, outcome, details) VALUES (?, ?, ?, ?, ?, ?)",
            (utc_iso(), event, user_id, ip, outcome, json.dumps(details, default=str)),
        )


def list_audit(limit: int) -> list[sqlite3.Row]:
    with db_cursor() as conn:
        return conn.execute(
            "SELECT id, ts, event, user_id, ip, outcome, details FROM audit_events ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
