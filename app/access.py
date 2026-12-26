"""セッションの確認と、グループによる認可。"""
import json

from fastapi import HTTPException

import store


def session_of(conn, authorization: str | None):
    """Authorization ヘッダーのセッションと、そのアカウント。無ければ 401。"""
    scheme, _, token = (authorization or "").partition(" ")
    session = store.find_session(conn, token.strip()) if scheme.lower() == "bearer" and token.strip() else None
    if session is None:
        raise HTTPException(401, "session_required")
    return session, store.get_account(conn, session["account_id"])


def working_session(conn, authorization: str | None):
    """業務の API に使えるセッション。"""
    session, account = session_of(conn, authorization)
    # 欠陥（層3）：MFA を登録済みの人にだけコードを求め、未登録の人のセッションは制限していない
    if account["mfa_active"] and not session["mfa_verified"]:
        raise HTTPException(403, "mfa_code_required")
    return session, account


def require_groups(conn, session, account, *allowed: str) -> None:
    # 欠陥（層4）：ログインした時点のグループの写しだけを見ていて、今の承認の状態とグループを確かめていない
    if not set(json.loads(session["groups_at_login"])) & set(allowed):
        raise HTTPException(403, "group_required")


def require_admin(conn, account) -> None:
    if account["status"] != "approved" or "admins" not in store.groups_of(conn, account["id"]):
        raise HTTPException(403, "admin_required")
