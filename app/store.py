"""アカウント・セッション・作業記録の保存（SQLite）。"""
import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager

import settings

DB_PATH = "/data/portal.db"
SESSION_SECONDS = 3600

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    display_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'revoked')),
    mfa_secret TEXT,
    mfa_active INTEGER NOT NULL DEFAULT 0,
    enrollment_code_hash TEXT,
    UNIQUE (issuer, subject)
);
CREATE TABLE IF NOT EXISTS account_groups (
    account_id INTEGER NOT NULL REFERENCES accounts (id),
    group_name TEXT NOT NULL CHECK (group_name IN ('viewers', 'operators', 'admins')),
    PRIMARY KEY (account_id, group_name)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES accounts (id),
    groups_at_login TEXT NOT NULL,
    mfa_verified INTEGER NOT NULL DEFAULT 0,
    failed_codes INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL,
    task TEXT NOT NULL,
    requested_by TEXT NOT NULL
);
"""


@contextmanager
def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        with conn:  # 例外なら取り消し、無ければ確定
            yield conn
    finally:
        conn.close()


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def init() -> None:
    with connect() as conn:
        conn.executescript(SCHEMA)
        for subject, name, group, totp in settings.SEED_ACCOUNTS:
            conn.execute(
                "INSERT INTO accounts (issuer, subject, display_name, status, mfa_secret, mfa_active) VALUES (?, ?, ?, 'approved', ?, 1)"
                " ON CONFLICT (issuer, subject) DO UPDATE SET mfa_secret = excluded.mfa_secret",
                (settings.ISSUER, subject, name, totp),
            )
            account = conn.execute("SELECT id FROM accounts WHERE issuer = ? AND subject = ?", (settings.ISSUER, subject)).fetchone()
            conn.execute("INSERT OR IGNORE INTO account_groups VALUES (?, ?)", (account["id"], group))


def get_account(conn, account_id: int):
    return conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()


def groups_of(conn, account_id: int) -> list[str]:
    rows = conn.execute("SELECT group_name FROM account_groups WHERE account_id = ? ORDER BY group_name", (account_id,))
    return [r["group_name"] for r in rows]


def find_or_create(conn, issuer: str, subject: str, name: str):
    """発行者と subject の組でアカウントを探し、無ければ作る。"""
    # 欠陥（層2）：初めての利用者を、誰の承認も無しに「承認済み」で作り、保守担当のグループに入れている
    created = conn.execute(
        "INSERT OR IGNORE INTO accounts (issuer, subject, display_name, status) VALUES (?, ?, ?, 'approved')",
        (issuer, subject, name),
    )
    account = conn.execute("SELECT * FROM accounts WHERE issuer = ? AND subject = ?", (issuer, subject)).fetchone()
    if created.rowcount == 1:
        conn.execute("INSERT INTO account_groups VALUES (?, 'operators')", (account["id"],))
    return account


def open_session(conn, account_id: int) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO sessions (token_hash, account_id, groups_at_login, expires_at) VALUES (?, ?, ?, ?)",
        (digest(token), account_id, json.dumps(groups_of(conn, account_id)), int(time.time()) + SESSION_SECONDS),
    )
    return token


def find_session(conn, token: str):
    return conn.execute("SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?", (digest(token), int(time.time()))).fetchone()


def approve(conn, account_id: int, group: str) -> str | None:
    """承認してグループを1つ割り当てる。MFA が未登録なら、本人へ別の経路で渡す登録コードを作り直して返す。"""
    code = None if get_account(conn, account_id)["mfa_active"] else secrets.token_urlsafe(12)
    conn.execute(
        "UPDATE accounts SET status = 'approved', enrollment_code_hash = ? WHERE id = ?",
        (digest(code) if code else None, account_id),
    )
    conn.execute("DELETE FROM account_groups WHERE account_id = ?", (account_id,))
    conn.execute("INSERT INTO account_groups VALUES (?, ?)", (account_id, group))
    return code


def revoke(conn, account_id: int) -> None:
    """承認を取り消す。グループの割り当ては、あとで確かめられるように残す。"""
    conn.execute("UPDATE accounts SET status = 'revoked', enrollment_code_hash = NULL WHERE id = ?", (account_id,))
