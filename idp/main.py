"""教材用の模擬 IdP（非公式・架空データ）。演習で直す対象ではない。

登録済みの社員に ID トークンを発行する。鍵は起動のたびに作り直し、ファイルには残さない。
公開鍵の一覧（/jwks）に載せる鍵のほかに、載せない鍵を1つ持つ。受け取る側が署名を確かめているかを見るためのもの。
"""
import hmac
import json
import os
import secrets
import time
from typing import Literal

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

ISSUER, CLIENT_ID = os.environ["LAB_ISSUER"], os.environ["LAB_CLIENT_ID"]
DIRECTORY_SECRET = os.environ["LAB_DIRECTORY_SECRET"]
KEYS = {
    name: (f"{name}-{secrets.token_hex(6)}", rsa.generate_private_key(public_exponent=65537, key_size=2048))
    for name in ("published", "unregistered")
}
USERS = {
    "desk-admin": (os.environ["LAB_ADMIN_SECRET"], "山田 太郎"),
    "desk-operator": (os.environ["LAB_OPERATOR_SECRET"], "佐藤 花子"),
    "desk-viewer": (os.environ["LAB_VIEWER_SECRET"], "鈴木 一郎"),
}
if not DIRECTORY_SECRET or not all(secret for secret, _name in USERS.values()):
    raise RuntimeError("secrets must not be empty")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


class NewUser(BaseModel):
    model_config = ConfigDict(extra="forbid")
    directory_secret: str = Field(max_length=200)
    name: str = Field(min_length=1, max_length=100)


class TokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user: str = Field(max_length=100)
    secret: str = Field(max_length=200)
    # 以下は、受け取る側が断るべきトークンを用意するための指定
    key: Literal["published", "unregistered"] = "published"
    audience: str | None = Field(None, max_length=200)
    expires_in: int = Field(300, ge=-3600, le=300)


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


@app.get("/ready")
def ready():
    return {"service": "jusnity-first-login-lab", "component": "idp", "seed": "first-login-v1"}


@app.get("/jwks")
def jwks():
    kid, key = KEYS["published"]
    return {"keys": [json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | {"kid": kid, "use": "sig", "alg": "RS256"}]}


@app.post("/users", status_code=201)
def add_user(body: NewUser):
    """架空の社員名簿に1人足す。ポータルの利用の承認とは関係が無い。"""
    if not same(DIRECTORY_SECRET, body.directory_secret):
        raise HTTPException(401, "invalid_directory_secret")
    user, secret = "staff-" + secrets.token_hex(6), secrets.token_urlsafe(16)
    USERS[user] = (secret, body.name)
    return {"user": user, "secret": secret}


@app.post("/token")
def token(body: TokenRequest):
    secret, name = USERS.get(body.user, ("", ""))
    if not secret or not same(secret, body.secret):
        raise HTTPException(401, "invalid_user")
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": body.user, "aud": body.audience or CLIENT_ID, "name": name, "iat": now - 3600, "exp": now + body.expires_in}
    kid, key = KEYS[body.key]
    return {"id_token": jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid})}
