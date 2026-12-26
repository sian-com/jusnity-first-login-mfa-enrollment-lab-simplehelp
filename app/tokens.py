"""IdP が発行した ID トークンの検証。"""
import jwt

import settings


class TokenRejected(Exception):
    """受け付けないトークン。"""


def verify_id_token(token: str) -> dict:
    """検証済みのクレームを返す。受け付けないときは TokenRejected。"""
    try:
        # 欠陥（層1）：発行者・宛先・期限は見ているが、署名を確かめていない
        return jwt.decode(
            token,
            issuer=settings.ISSUER,
            audience=settings.CLIENT_ID,
            options={
                "verify_signature": False,
                "verify_iss": True,
                "verify_aud": True,
                "verify_exp": True,
                "require": ["iss", "sub", "aud", "exp"],
            },
        )
    except jwt.PyJWTError as e:
        raise TokenRejected(str(e)) from e
