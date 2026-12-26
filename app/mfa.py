"""認証アプリの6桁のコード（TOTP：30秒・SHA-1・6桁）。"""
import base64
import hashlib
import hmac
import secrets
import struct
import time


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()


def code_at(secret: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def is_valid(secret: str, code: str) -> bool:
    now = int(time.time()) // 30
    return any(hmac.compare_digest(code_at(secret, now + d).encode(), code.encode()) for d in (-1, 0, 1))
