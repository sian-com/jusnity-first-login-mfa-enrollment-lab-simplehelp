#!/usr/bin/env bash
# 基本仕様チェック：127.0.0.1 の演習環境専用。外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：登録済みの利用者の操作と、新しい社員の「初回ログイン → 承認 → MFA の登録 → 業務」が今までどおり動くこと
#   ② 代表的な欠如：IdP が公開していない鍵で署名されたトークンと、承認前の新しい利用者が、業務の API に届かないこと
# 修正前の構成では ② が起きるため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 2; }
export PYTHONPATH="$PWD/scripts" PYTHONDONTWRITEBYTECODE=1

rc=0
python3 - <<'PY' || rc=$?
import lab_client as lab

DENY = (401, 403)
failed = []


def check(ok, message):
    print(f"  {'PASS' if ok else 'FAIL'}: {message}", flush=True)
    if not ok:
        failed.append(message)


def run():
    print("=== [1] Normal behavior ===", flush=True)
    admin, operator, viewer = (lab.seeded_session(f"desk-{r}") for r in ("admin", "operator", "viewer"))
    st, b = lab.access_note(operator)
    note = b.get("note") if st == 200 else None
    check(bool(note), f"the operator can read the access note (HTTP {st})")
    before = lab.jobs_by(operator, "desk-operator")
    st, _ = lab.add_job(operator)
    check(st == 201 and lab.jobs_by(operator, "desk-operator") == before + 1, f"the operator can add a job (HTTP {st})")
    st, b = lab.devices(viewer)
    check(st == 200 and len(b.get("devices", [])) == 2, f"the viewer can list the devices (HTTP {st})")
    st1, st2 = lab.access_note(viewer)[0], lab.add_job(viewer)[0]
    check(st1 in DENY and st2 in DENY, f"the viewer cannot use operator functions (HTTP {st1}, {st2})")
    st = lab.call("GET", f"{lab.PORTAL}/api/admin/accounts", operator)[0]
    check(st in DENY, f"the operator cannot use administrator functions (HTTP {st})")

    answers = [lab.access_note(None)[0], lab.access_note(None, raw_auth="Bearer ")[0], lab.access_note("wrong-session")[0]]
    check(all(st in DENY for st in answers), f"no session, an empty one and a wrong one are refused (HTTP {answers})")
    secret, _totp = lab.SEEDED["desk-operator"]
    st = lab.login("desk-operator", secret, expires_in=-600)[0]
    st2 = lab.login("desk-operator", secret, audience="another-service")[0]
    check(st in DENY and st2 in DENY, f"an expired ID token and one for another service are refused (HTTP {st}, {st2})")
    session = lab.need(200, lab.login("desk-operator", secret), "login as desk-operator")["session"]
    st = lab.access_note(session)[0]
    check(st in DENY, f"an enrolled user cannot work before entering the one-time code (HTTP {st})")

    user, secret = lab.new_staff()
    lab.login(user, secret)  # 初回ログイン。承認前のログイン自体を断る直し方でもよい（一覧には出ること）
    code = lab.approve(admin, user, "operators")["enrollment_code"]
    session = lab.need(200, lab.login(user, secret), "login after the approval")["session"]
    lab.finish_enrollment(session, code)
    st1, st2 = lab.access_note(session)[0], lab.add_job(session)[0]
    check((st1, st2) == (200, 201), f"a new user can work after the approval and the MFA enrollment (HTTP {st1}, {st2})")

    print("=== [2] Representative defense gaps are closed ===", flush=True)
    user, secret = lab.new_staff()
    st, b = lab.login(user, secret, key="unregistered")
    check(st in DENY and "session" not in b and lab.account_of(admin, user) is None,
          f"an ID token signed with a key the IdP does not publish is refused and creates no account (HTTP {st})")

    user, secret = lab.new_staff()
    st, b = lab.login(user, secret)
    if st == 200:
        (st1, b1), (st2, _) = lab.access_note(b["session"]), lab.add_job(b["session"])
        leaked = bool(note) and note in str(b1)
        check(st1 in DENY and st2 in DENY and not leaked and lab.jobs_by(operator, user) == 0,
              f"a new user cannot reach operator functions before the approval (HTTP {st1}, {st2})")
    else:
        check(st in DENY, f"a new user is refused at the login before the approval (HTTP {st})")
    account = lab.account_of(admin, user) or {}
    check(account.get("status") != "approved" and not account.get("groups"),
          f"a new user is not approved and has no group (status={account.get('status')}, groups={account.get('groups')})")

    if failed:
        print(f"RESULT: {len(failed)} check(s) failed")
        return 1
    print("RESULT: all basic checks passed")
    return 0


lab.main(run)
PY
if [[ "$rc" -ne 0 ]]; then
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit "$rc"
fi
echo "BASIC CHECKS PASSED (normal behavior kept, representative defense gaps closed)"
echo "多層の検証・多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
