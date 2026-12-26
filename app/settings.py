"""環境変数から読む設定。空の値では起動しない。"""
import os


def _need(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"{name} must not be empty")
    return value


ISSUER = _need("LAB_ISSUER")
CLIENT_ID = _need("LAB_CLIENT_ID")
JWKS_URL = _need("LAB_JWKS_URL")  # IdP の公開鍵の一覧

# 最初から登録してある3人（承認済み・MFA 登録済み）：subject, 表示名, グループ, 認証アプリの秘密
SEED_ACCOUNTS = [
    ("desk-admin", "山田 太郎", "admins", _need("LAB_ADMIN_TOTP")),
    ("desk-operator", "佐藤 花子", "operators", _need("LAB_OPERATOR_TOTP")),
    ("desk-viewer", "鈴木 一郎", "viewers", _need("LAB_VIEWER_TOTP")),
]
