"""検証スクリプトの共通部品（127.0.0.1 の演習環境専用）。ポータルと模擬 IdP への HTTP だけを使う。"""
import base64
import hashlib
import hmac
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request

PORTAL = f"http://127.0.0.1:{os.environ.get('LAB_PORT') or '51420'}"
IDP = f"http://127.0.0.1:{os.environ.get('LAB_IDP_PORT') or '51421'}"
SEEDED = {  # 最初から登録してある3人の合言葉と、認証アプリの秘密（docker-compose.yml の既定値と同じ）
    "desk-admin": (os.environ.get("LAB_ADMIN_SECRET") or "lab-admin-demo-secret", os.environ.get("LAB_ADMIN_TOTP") or "LABADMINDEMOTOTP234567LABADMIN22"),
    "desk-operator": (os.environ.get("LAB_OPERATOR_SECRET") or "lab-operator-demo-secret", os.environ.get("LAB_OPERATOR_TOTP") or "LABOPERATORDEMOTOTP234567LABOPER"),
    "desk-viewer": (os.environ.get("LAB_VIEWER_SECRET") or "lab-viewer-demo-secret", os.environ.get("LAB_VIEWER_TOTP") or "LABVIEWERDEMOTOTP234567LABVIEWER"),
}
DIRECTORY_SECRET = os.environ.get("LAB_DIRECTORY_SECRET") or "lab-directory-demo-secret"


class CannotJudge(RuntimeError):
    """準備の要求が失敗した、または接続できないため、判定できない。"""


def call(method, url, session=None, payload=None, raw_auth=None):
    """(ステータス, JSON の本文) を返す。接続の失敗と 5xx は「断られた」と数えず、判定不能にする。"""
    req = urllib.request.Request(url, method=method, data=json.dumps(payload).encode() if payload is not None else None)
    auth = raw_auth if raw_auth is not None else (f"Bearer {session}" if session is not None else None)
    if auth is not None:
        req.add_header("Authorization", auth)
    if payload is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            status, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read()
    except OSError as e:
        raise CannotJudge(f"{method} {url}: {e}") from e
    if status >= 500:
        raise CannotJudge(f"{method} {url}: HTTP {status}")
    try:
        body = json.loads(raw)
    except ValueError as e:
        raise CannotJudge(f"{method} {url}: HTTP {status} with a non-JSON body") from e
    return status, body


def need(status, answer, what):
    """準備の要求が期待どおりなら本文を返す。違えば判定不能。"""
    if answer[0] != status:
        raise CannotJudge(f"{what}: expected HTTP {status}, got {answer[0]} {answer[1]}")
    return answer[1]


def wait_ready(seconds=60):
    deadline = time.time() + seconds
    for component, base in (("idp", IDP), ("portal", PORTAL)):
        while True:
            try:
                status, body = call("GET", f"{base}/ready")
            except CannotJudge:
                status, body = 0, None
            if status:
                if not isinstance(body, dict) or (body.get("service"), body.get("component"), body.get("seed")) != ("jusnity-first-login-lab", component, "first-login-v1"):
                    raise CannotJudge(f"{base} answered, but it is not the {component} of this lab (another service on this port?)")
                break
            if time.time() > deadline:
                raise CannotJudge(f"{base} is not up. Run 'docker compose up -d --build' first")
            time.sleep(1)


def totp(secret, ahead=0):
    digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30 + ahead), hashlib.sha1).digest()
    i = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[i:i + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def new_staff(name="高橋 次郎"):
    """模擬 IdP の社員名簿に、架空の社員を1人足す。(user, secret)"""
    b = need(201, call("POST", f"{IDP}/users", payload={"directory_secret": DIRECTORY_SECRET, "name": name}), "add a fictional user to the mock IdP")
    return b["user"], b["secret"]


def id_token(user, secret, **options):
    return need(200, call("POST", f"{IDP}/token", payload={"user": user, "secret": secret, **options}), "get an ID token from the mock IdP")["id_token"]


def login(user, secret, **options):
    return call("POST", f"{PORTAL}/api/login", payload={"id_token": id_token(user, secret, **options)})


def seeded_session(user):
    """登録済みの利用者として、コードの確認まで終えたセッション。"""
    secret, totp_secret = SEEDED[user]
    session = need(200, login(user, secret), f"login as {user}")["session"]
    enter_code(session, totp_secret, f"one-time code of {user}")
    return session


def enroll(session, payload):
    return call("POST", f"{PORTAL}/api/mfa/enroll", session, payload)


def verify_code(session, code):
    return call("POST", f"{PORTAL}/api/mfa/verify", session, {"code": code})


def enter_code(session, secret, what):
    """正しい6桁のコードで確認を終える。同じコードの再利用を断る直し方でも通るように、次の時間枠のコードも試す。"""
    answer = verify_code(session, totp(secret))
    if answer[0] != 200:
        answer = verify_code(session, totp(secret, 1))
    if answer[0] != 200:
        time.sleep(31 - time.time() % 30)
        answer = verify_code(session, totp(secret, 1))
    need(200, answer, what)


def account_of(admin, user):
    """管理者の一覧に出ている、その利用者のアカウント。無ければ None。"""
    accounts = need(200, call("GET", f"{PORTAL}/api/admin/accounts", admin), "list accounts as the administrator")["accounts"]
    return next((a for a in accounts if a["subject"] == user), None)


def admin_post(admin, user, action, payload=None):
    account = account_of(admin, user)
    if account is None:
        raise CannotJudge(f"cannot {action} {user}: the administrator does not see the account")
    return need(200, call("POST", f"{PORTAL}/api/admin/accounts/{account['id']}/{action}", admin, payload), f"{action} {user}")


def approve(admin, user, group):
    return admin_post(admin, user, "approve", {"group": group})


def revoke(admin, user):
    return admin_post(admin, user, "revoke")


def finish_enrollment(session, code):
    """登録コードを使って認証アプリを登録し、コードの確認まで終える。"""
    secret = need(200, enroll(session, {"enrollment_code": code}), "enroll with the enrollment code")["totp_secret"]
    enter_code(session, secret, "first one-time code after the enrollment")
    return secret


def devices(session):
    return call("GET", f"{PORTAL}/api/devices", session)


def access_note(session, **kw):
    return call("GET", f"{PORTAL}/api/devices/1/access-note", session, **kw)


def add_job(session, **kw):
    return call("POST", f"{PORTAL}/api/devices/1/jobs", session, {"task": "health-check"}, **kw)


def jobs_by(operator, user):
    """保守担当から見た、その利用者の作業の件数。"""
    jobs = need(200, call("GET", f"{PORTAL}/api/devices/1/jobs", operator), "list jobs as the operator")["jobs"]
    return sum(j["requested_by"] == user for j in jobs)


def main(run):
    """run() を実行する。0：期待どおり、1：期待と違う、2：判定不能。"""
    try:
        wait_ready()
        sys.exit(run())
    except CannotJudge as e:
        print(f"  ERROR (cannot judge): {e}", flush=True)
        sys.exit(2)
    except Exception as e:  # 応答の形が違うときなど。終了コード 1（期待と違う）と混ざらないようにする
        print(f"  ERROR (cannot judge): unexpected answer: {type(e).__name__}: {e}", flush=True)
        sys.exit(2)
