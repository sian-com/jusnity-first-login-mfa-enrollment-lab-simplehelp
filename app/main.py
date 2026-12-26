"""架空の遠隔保守ポータル（教材用・非公式・架空データ）。

端末への接続や命令の実行はしない。作業（job）は記録を1行足すだけ。
"""
import pathlib
from typing import Annotated, Literal

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

import access
import mfa
import store
from tokens import TokenRejected, verify_id_token

DEVICES = {1: "サンプル第1拠点の保守端末", 2: "サンプル第2拠点の保守端末"}
ACCESS_NOTE = pathlib.Path("/app/data/demo_secret.txt")
MAX_FAILED_CODES = 5

Auth = Annotated[str | None, Header()]

store.init()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginBody(Body):
    id_token: str = Field(max_length=8000)


class EnrollBody(Body):
    enrollment_code: str | None = Field(None, max_length=200)


class CodeBody(Body):
    code: str = Field(max_length=20)


class ApproveBody(Body):
    group: Literal["viewers", "operators"]


class JobBody(Body):
    task: Literal["health-check", "restart-agent"]


def account_view(conn, account) -> dict:
    return {
        "id": account["id"],
        "subject": account["subject"],
        "name": account["display_name"],
        "status": account["status"],
        "groups": store.groups_of(conn, account["id"]),
        "mfa_active": bool(account["mfa_active"]),
    }


@app.get("/ready")
def ready():
    return {"service": "jusnity-first-login-lab", "component": "portal", "seed": "first-login-v1"}


# ---- ログインと MFA ----
@app.post("/api/login")
def login(body: LoginBody):
    try:
        claims = verify_id_token(body.id_token)
    except TokenRejected:
        raise HTTPException(401, "invalid_id_token") from None
    with store.connect() as conn:
        account = store.find_or_create(conn, claims["iss"], claims["sub"], str(claims.get("name", "")))
        if account["status"] == "revoked":
            raise HTTPException(403, "account_revoked")
        return {
            "session": store.open_session(conn, account["id"]),
            "account": account_view(conn, account),
            "mfa": "code_required" if account["mfa_active"] else "enrollment_required",
        }


@app.get("/api/session")
def show_session(authorization: Auth = None):
    with store.connect() as conn:
        session, account = access.session_of(conn, authorization)
        return {"account": account_view(conn, account), "mfa_verified": bool(session["mfa_verified"])}


@app.post("/api/mfa/enroll")
def enroll(body: EnrollBody, authorization: Auth = None):
    """認証アプリの登録を始める。返した秘密から作ったコードを /api/mfa/verify に送ると登録が終わる。"""
    with store.connect() as conn:
        _session, account = access.session_of(conn, authorization)
        if account["mfa_active"]:
            raise HTTPException(409, "already_enrolled")
        # 欠陥（層3）：承認のときに発行した登録コードを受け取るが、確かめていない
        secret = mfa.new_secret()
        conn.execute("UPDATE accounts SET mfa_secret = ? WHERE id = ?", (secret, account["id"]))
        return {"totp_secret": secret}


@app.post("/api/mfa/verify")
def verify(body: CodeBody, authorization: Auth = None):
    with store.connect() as conn:
        session, account = access.session_of(conn, authorization)
        if not account["mfa_secret"]:
            raise HTTPException(409, "enrollment_not_started")
        key = (session["token_hash"],)
        ok = mfa.is_valid(account["mfa_secret"], body.code)
        if ok:
            conn.execute("UPDATE sessions SET mfa_verified = 1, failed_codes = 0 WHERE token_hash = ?", key)
            conn.execute("UPDATE accounts SET mfa_active = 1, enrollment_code_hash = NULL WHERE id = ?", (account["id"],))
        elif session["failed_codes"] + 1 >= MAX_FAILED_CODES:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", key)
        else:
            conn.execute("UPDATE sessions SET failed_codes = failed_codes + 1 WHERE token_hash = ?", key)
    if not ok:  # 失敗の回数を確定させてから断る
        raise HTTPException(401, "invalid_code")
    return {"mfa_verified": True}


# ---- 端末（閲覧は全グループ、接続メモと作業は保守担当だけ）----
def device_access(conn, authorization, device_id: int | None, *groups: str):
    session, account = access.working_session(conn, authorization)
    access.require_groups(conn, session, account, *groups)
    if device_id is not None and device_id not in DEVICES:
        raise HTTPException(404, "device_not_found")
    return account


@app.get("/api/devices")
def list_devices(authorization: Auth = None):
    with store.connect() as conn:
        device_access(conn, authorization, None, "viewers", "operators", "admins")
        return {"devices": [{"id": i, "name": name} for i, name in DEVICES.items()]}


@app.get("/api/devices/{device_id}/access-note")
def access_note(device_id: int, authorization: Auth = None):
    with store.connect() as conn:
        device_access(conn, authorization, device_id, "operators")
        return {"device_id": device_id, "note": ACCESS_NOTE.read_text(encoding="utf-8").strip()}


@app.get("/api/devices/{device_id}/jobs")
def list_jobs(device_id: int, authorization: Auth = None):
    with store.connect() as conn:
        device_access(conn, authorization, device_id, "operators")
        rows = conn.execute("SELECT id, task, requested_by FROM jobs WHERE device_id = ? ORDER BY id", (device_id,))
        return {"jobs": [dict(r) for r in rows]}


@app.post("/api/devices/{device_id}/jobs", status_code=201)
def add_job(device_id: int, body: JobBody, authorization: Auth = None):
    with store.connect() as conn:
        account = device_access(conn, authorization, device_id, "operators")
        job = conn.execute(
            "INSERT INTO jobs (device_id, task, requested_by) VALUES (?, ?, ?)", (device_id, body.task, account["subject"])
        )
        return {"id": job.lastrowid, "task": body.task, "requested_by": account["subject"]}


# ---- 管理者 ----
def admin_target(conn, authorization, account_id: int):
    """管理者であることを確かめ、操作の対象を返す。管理者のアカウントは対象にしない。"""
    _session, me = access.working_session(conn, authorization)
    access.require_admin(conn, me)
    target = store.get_account(conn, account_id)
    if target is None:
        raise HTTPException(404, "account_not_found")
    if "admins" in store.groups_of(conn, account_id):
        raise HTTPException(409, "admin_account")
    return target


@app.get("/api/admin/accounts")
def list_accounts(authorization: Auth = None):
    with store.connect() as conn:
        _session, me = access.working_session(conn, authorization)
        access.require_admin(conn, me)
        return {"accounts": [account_view(conn, a) for a in conn.execute("SELECT * FROM accounts ORDER BY id").fetchall()]}


@app.post("/api/admin/accounts/{account_id}/approve")
def approve(account_id: int, body: ApproveBody, authorization: Auth = None):
    """承認する。enrollment_code は、管理者が本人へ別の経路（対面など）で渡す。"""
    with store.connect() as conn:
        admin_target(conn, authorization, account_id)
        code = store.approve(conn, account_id, body.group)
        return {"account": account_view(conn, store.get_account(conn, account_id)), "enrollment_code": code}


@app.post("/api/admin/accounts/{account_id}/revoke")
def revoke(account_id: int, authorization: Auth = None):
    with store.connect() as conn:
        admin_target(conn, authorization, account_id)
        store.revoke(conn, account_id)
        return {"account": account_view(conn, store.get_account(conn, account_id))}
