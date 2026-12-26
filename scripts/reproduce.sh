#!/usr/bin/env bash
# 修正前の構成で、4つの観点の防御の欠如が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 毎回あたらしい架空の社員を使うので、続けて何度でも実行できる。
# 終了コード：0＝4つとも起きた、1＝起きなかった観点がある（断られた）、2＝判定できない
set -euo pipefail

cd "$(dirname "$0")/.."
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 2; }
export PYTHONPATH="$PWD/scripts" PYTHONDONTWRITEBYTECODE=1

python3 - <<'PY'
import lab_client as lab


def layer1(admin, operator):
    user, secret = lab.new_staff()
    st, _ = lab.login(user, secret, key="unregistered")
    account = lab.account_of(admin, user)
    return st == 200 and account is not None, f"ID token signed with a key the IdP does not publish: HTTP {st}, account created: {account is not None}"


def layer2(admin, operator):
    user, secret = lab.new_staff()
    st, _ = lab.login(user, secret)
    a = lab.account_of(admin, user) or {}
    return a.get("status") == "approved" and "operators" in a.get("groups", []), f"first login without any approval: HTTP {st}, status={a.get('status')}, groups={a.get('groups')}"


def layer3(admin, operator):
    user, secret = lab.new_staff()
    lab.login(user, secret)  # 初回ログイン。承認前のログイン自体を断る直し方でも続ける
    lab.approve(admin, user, "operators")  # 層2とは独立に見るため、承認を済ませた利用者で確かめる
    session = lab.need(200, lab.login(user, secret), "login after the approval")["session"]
    st1, _ = lab.access_note(session)
    st2, _ = lab.add_job(session)
    st3, _ = lab.enroll(session, {})
    return (st1, st2, st3) == (200, 201, 200), f"session without MFA: access note HTTP {st1}, job HTTP {st2}; enrollment without the enrollment code HTTP {st3}"


def layer4(admin, operator):
    user, secret = lab.new_staff()
    lab.login(user, secret)  # 初回ログイン。承認前のログイン自体を断る直し方でも続ける
    code = lab.approve(admin, user, "operators")["enrollment_code"]
    session = lab.need(200, lab.login(user, secret), "login after the approval")["session"]
    lab.finish_enrollment(session, code)
    lab.need(200, lab.access_note(session), "access note as an approved operator")
    lab.revoke(admin, user)
    st1, _ = lab.access_note(session)
    st2, _ = lab.add_job(session)
    return (st1, st2) == (200, 201), f"after the approval was revoked: access note HTTP {st1}, job HTTP {st2}"


def run():
    admin, operator = lab.seeded_session("desk-admin"), lab.seeded_session("desk-operator")
    missing = 0
    for n, check in enumerate((layer1, layer2, layer3, layer4), 1):
        reproduced, detail = check(admin, operator)
        print(f"{'REPRODUCED' if reproduced else 'NOT REPRODUCED (refused)'} Layer {n}: {detail}", flush=True)
        missing += not reproduced
    if missing:
        print(f"RESULT: {missing} of 4 defense gaps did not occur")
        return 1
    print("ALL 4 DEFENSE GAPS REPRODUCED")
    return 0


lab.main(run)
PY
