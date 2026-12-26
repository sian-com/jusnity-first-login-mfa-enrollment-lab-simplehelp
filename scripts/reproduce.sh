#!/usr/bin/env bash
# 修正前の構成で、4つの観点の防御の欠如が実際に起きることを確かめる（127.0.0.1 の演習環境専用）。
# 毎回あたらしい架空の社員を使うので、続けて何度でも実行できる。
# 観点ごとの表示：
#   REPRODUCED            … 確かめた操作がすべて通った（欠如がそのまま残っている）
#   PARTIALLY REPRODUCED  … 一部の操作だけが通った（直し方に漏れがある）
#   NOT REPRODUCED        … 1つも通らなかった（操作がすべて 401 か 403 で断られたときだけ）
#   CANNOT JUDGE          … 通ってはいないが、401・403 とも違う応答だった
# 終了コード：0＝4つとも REPRODUCED、1＝4つとも NOT REPRODUCED、2＝判定できない、3＝欠如の一部が残っている
set -euo pipefail

cd "$(dirname "$0")/.."
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 is required" >&2; exit 2; }
export PYTHONPATH="$PWD/scripts" PYTHONDONTWRITEBYTECODE=1

python3 - <<'PY'
import lab_client as lab

OPEN, CLOSED, UNCLEAR = "open", "closed", "unclear"


def result(status, success):
    """操作の結果。通れば OPEN、401 か 403 で断られたときだけ CLOSED、それ以外の応答は UNCLEAR。"""
    return OPEN if status == success else CLOSED if status in (401, 403) else UNCLEAR


def operator_functions(session, when):
    """接続メモと作業を試す。(結果の一覧, 説明)"""
    st1, st2 = lab.access_note(session)[0], lab.add_job(session)[0]
    return [result(st1, 200), result(st2, 201)], f"{when}: access note HTTP {st1}, job HTTP {st2}"


def layer1(admin, operator):
    user, secret = lab.new_staff()
    st, _ = lab.login(user, secret, key="unregistered")
    created = lab.account_of(admin, user) is not None
    return [result(st, 200), OPEN if created else CLOSED], f"ID token signed with a key the IdP does not publish: HTTP {st}, account created: {created}"


def layer2(admin, operator):
    user, secret = lab.new_staff()
    st, _ = lab.login(user, secret)
    a = lab.account_of(admin, user)
    if a is None:
        return [result(st, 200) if st != 200 else UNCLEAR], f"first login without any approval: HTTP {st}, no account in the list"
    states = [OPEN if a["status"] == "approved" else CLOSED if a["status"] == "pending" else UNCLEAR, OPEN if a["groups"] else CLOSED]
    return states, f"first login without any approval: HTTP {st}, status={a['status']}, groups={a['groups']}"


def approved_staff(admin):
    """承認まで済ませた架空の社員（層2とは独立に見るため）。(user, 登録コード, 承認後のセッション)"""
    user, secret = lab.new_staff()
    lab.login(user, secret)  # 初回ログイン。承認前のログイン自体を断る直し方でも続ける
    code = lab.approve(admin, user, "operators")["enrollment_code"]
    return user, code, lab.need(200, lab.login(user, secret), "login after the approval")["session"]


def layer3(admin, operator):
    _user, code, session = approved_staff(admin)
    states, text = operator_functions(session, "session without MFA")
    st1 = lab.enroll(session, {})[0]
    st2 = lab.enroll(session, {"enrollment_code": code + "x"})[0]
    return states + [result(st1, 200), result(st2, 200)], f"{text}; enrollment without the enrollment code HTTP {st1}, with a wrong one HTTP {st2}"


def layer4(admin, operator):
    states, texts = [], []
    # グループの変更と承認の取り消しは、別の社員で見る（片方の拒否に、もう片方が隠れないように）
    for when, change in (("after the move to viewers", lambda user: lab.approve(admin, user, "viewers")),
                         ("after the approval was revoked", lambda user: lab.revoke(admin, user))):
        user, code, session = approved_staff(admin)
        lab.finish_enrollment(session, code)
        lab.need(200, lab.access_note(session), "access note as an approved operator")
        change(user)
        more, text = operator_functions(session, when)
        states += more
        texts.append(text)
    return states, "; ".join(texts)


def run():
    admin, operator = lab.seeded_session("desk-admin"), lab.seeded_session("desk-operator")
    labels = []
    for n, check in enumerate((layer1, layer2, layer3, layer4), 1):
        states, detail = check(admin, operator)
        if all(s == OPEN for s in states):
            label = "REPRODUCED"
        elif OPEN in states:
            label = "PARTIALLY REPRODUCED"
        elif UNCLEAR in states:
            label = "CANNOT JUDGE"
        else:
            label = "NOT REPRODUCED"
        labels.append(label)
        note = {"NOT REPRODUCED": " (left pending without a group)" if n == 2 else " (refused)", "CANNOT JUDGE": " (neither allowed nor refused with 401/403)"}.get(label, "")
        print(f"{label}{note} Layer {n}: {detail}", flush=True)
    full, partial, unclear = (labels.count(x) for x in ("REPRODUCED", "PARTIALLY REPRODUCED", "CANNOT JUDGE"))
    if full == 4:
        print("ALL 4 DEFENSE GAPS REPRODUCED")
        return 0
    if full or partial:
        print(f"RESULT: defense gaps remain ({full} of 4 reproduced, {partial} of 4 partially reproduced)")
        return 3
    if unclear:
        print(f"RESULT: cannot judge {unclear} of 4")
        return 2
    print("RESULT: none of the 4 defense gaps occurred")
    return 1


lab.main(run)
PY
