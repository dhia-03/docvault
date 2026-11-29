"""Two-factor authentication (TOTP): enrollment, sign-in, admin pages, reset."""

import json
import re

from itsdangerous import URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session

import app.auth
from app import login_throttle, mfa
from app.auth import MFA_PENDING_COOKIE, SESSION_COOKIE
from app.models import AuditLog, User

from conftest import TEST_PASSWORD, TEST_SECRET_KEY

SECRET_ON_PAGE = re.compile(r'id="totp-secret">([A-Z2-7 ]+)<')


def events(capsys) -> list[dict]:
    return [json.loads(l) for l in capsys.readouterr().out.splitlines() if l.startswith("{")]


def account(db: Session, username: str) -> User:
    db.expire_all()
    return db.scalar(select(User).where(User.username == username))


def actions(db: Session) -> list[str]:
    return [entry.action for entry in db.scalars(select(AuditLog).order_by(AuditLog.id))]


def signed_in(client) -> bool:
    return client.get("/documents").status_code == 200


def password_step(client, username: str, password: str = TEST_PASSWORD):
    return client.post("/login", data={"username": username, "password": password})


def wrong_code(right: str) -> str:
    return f"{(int(right) + 1) % 1_000_000:06d}"


def start_setup(client) -> str:
    """Starts enrollment on the account page and returns the secret it shows."""
    assert client.post("/account/2fa/setup", data={"current_password": TEST_PASSWORD}).status_code == 303
    page = client.get("/account")
    assert page.headers["cache-control"] == "no-store"
    return SECRET_ON_PAGE.search(page.text).group(1).replace(" ", "")


# Enrollment


def test_enroll_on_the_account_page(login, db: Session, capsys):
    alice, alice_elsewhere = login("alice"), login("alice")
    secret = start_setup(alice)
    page = alice.get("/account").text
    assert f"otpauth://totp/DocVault:alice?secret={secret}" in page
    # Not on yet: the code has to prove the app was set up.
    assert not account(db, "alice").totp_enabled

    code = mfa.code_at(secret, mfa.current_step())
    refused = alice.post("/account/2fa/enable", data={"code": wrong_code(code)})
    assert refused.status_code == 400 and "code is wrong" in refused.text
    assert not account(db, "alice").totp_enabled

    response = alice.post("/account/2fa/enable", data={"code": code})

    assert response.status_code == 200 and "Two-factor authentication is on" in response.text
    assert account(db, "alice").totp_enabled
    # The secret is not shown again once it is on.
    assert secret not in alice.get("/account").text
    assert signed_in(alice)
    assert not signed_in(alice_elsewhere)
    assert "mfa_enrolled" in actions(db)
    assert [e["username"] for e in events(capsys) if e["event"] == "mfa_enrolled"] == ["alice"]


def test_setup_needs_the_password(login, db: Session):
    alice = login("alice")

    response = alice.post("/account/2fa/setup", data={"current_password": "wrong"})

    assert response.status_code == 400 and "current password is wrong" in response.text
    assert account(db, "alice").totp_secret is None
    assert "mfa_setup_failed" in actions(db)


def test_starting_setup_again_replaces_the_secret(login):
    alice = login("alice")
    first = start_setup(alice)
    second = start_setup(alice)
    assert first != second
    assert alice.post(
        "/account/2fa/enable", data={"code": mfa.code_at(first, mfa.current_step())}
    ).status_code == 400


# Sign-in


def test_sign_in_asks_for_the_code_when_enabled(make_client, users, enroll, db: Session):
    secret = enroll("alice")
    client = make_client()

    response = password_step(client, "alice")

    assert response.status_code == 303 and response.headers["location"] == "/login/code"
    # Only the pending token: no session, nothing else is open yet.
    assert SESSION_COOKIE not in client.cookies
    assert client.get("/documents").headers["location"] == "/login"
    page = client.get("/login/code")
    assert page.status_code == 200 and 'name="csrf_token"' in page.text

    response = client.post("/login/code", data={"code": mfa.code_at(secret, mfa.current_step())})

    assert response.status_code == 303 and response.headers["location"] == "/documents"
    assert signed_in(client)
    assert actions(db).count("login") == 1


def test_members_without_2fa_sign_in_with_the_password(make_client, users):
    client = make_client()
    response = password_step(client, "bob")
    assert response.headers["location"] == "/documents"
    assert signed_in(client)


def test_wrong_code_is_refused(make_client, users, enroll, db: Session, capsys):
    secret = enroll("alice")
    client = make_client()
    password_step(client, "alice")

    response = client.post(
        "/login/code", data={"code": wrong_code(mfa.code_at(secret, mfa.current_step()))}
    )

    assert response.status_code == 401
    assert SESSION_COOKIE not in client.cookies
    assert "login_mfa_failed" in actions(db)
    [event] = [e for e in events(capsys) if e["event"] == "mfa_failed"]
    assert event["username"] == "alice" and event["reason"] == "invalid"


def test_replayed_code_is_refused(make_client, users, enroll, capsys):
    secret = enroll("alice")
    code = mfa.code_at(secret, mfa.current_step())
    first, second = make_client(), make_client()
    password_step(first, "alice")
    assert first.post("/login/code", data={"code": code}).status_code == 303

    password_step(second, "alice")
    response = second.post("/login/code", data={"code": code})

    assert response.status_code == 401
    assert SESSION_COOKIE not in second.cookies
    assert [e["reason"] for e in events(capsys) if e["event"] == "mfa_failed"] == ["replayed"]


def test_older_code_is_refused_after_a_newer_one(db: Session, users, enroll):
    secret = enroll("alice")
    alice = account(db, "alice")
    now = mfa.current_step() * mfa.INTERVAL_SECONDS
    later_code = mfa.code_at(secret, mfa.current_step(now) + 1)
    earlier_code = mfa.code_at(secret, mfa.current_step(now))

    assert mfa.check_code(db, alice, later_code, now) == "ok"
    assert mfa.check_code(db, alice, earlier_code, now) == "replayed"


def test_codes_outside_the_window_are_refused(enroll, users):
    secret = enroll("alice")
    step = mfa.current_step()
    assert mfa.matching_step(secret, mfa.code_at(secret, step - 1)) == step - 1
    assert mfa.matching_step(secret, mfa.code_at(secret, step - 2)) is None
    assert mfa.matching_step(secret, mfa.code_at(secret, step + 2)) is None
    assert mfa.matching_step(secret, "12345") is None
    assert mfa.matching_step(secret, "abcdef") is None


def test_wrong_codes_count_towards_the_login_throttle(make_client, users, enroll, capsys):
    secret = enroll("alice")
    client = make_client()
    password_step(client, "alice")
    bad = wrong_code(mfa.code_at(secret, mfa.current_step()))
    for _ in range(login_throttle.MAX_FAILURES):
        assert client.post("/login/code", data={"code": bad}).status_code == 401

    locked = client.post("/login/code", data={"code": mfa.code_at(secret, mfa.current_step())})

    assert locked.status_code == 429
    assert SESSION_COOKIE not in client.cookies
    # The password step is locked too, for any client.
    assert password_step(make_client(), "alice").status_code == 429
    found = events(capsys)
    assert [e["username"] for e in found if e["event"] == "account_locked"] == ["alice"]
    [alert] = [e for e in found if e["event"] == "security_alert"]
    assert alert["rule"] == "DV-A1" and alert["reason"] == "mfa"


def test_code_step_needs_the_password_step_first(client, users, enroll):
    secret = enroll("alice")
    response = client.post("/login/code", data={"code": mfa.code_at(secret, mfa.current_step())})
    assert response.headers["location"] == "/login"
    assert client.get("/login/code").headers["location"] == "/login"


def test_pending_token_is_not_a_session(make_client, users, enroll):
    enroll("alice")
    client = make_client()
    password_step(client, "alice")
    pending = client.cookies.get(MFA_PENDING_COOKIE)
    other = make_client()
    other.cookies.set(SESSION_COOKIE, pending)
    assert other.get("/documents").headers["location"] == "/login"


def test_pending_token_expires(make_client, users, enroll, monkeypatch):
    secret = enroll("alice")
    client = make_client()
    password_step(client, "alice")
    monkeypatch.setattr(app.auth, "MFA_PENDING_MAX_AGE_SECONDS", -1)

    response = client.post("/login/code", data={"code": mfa.code_at(secret, mfa.current_step())})

    assert response.headers["location"] == "/login"


def test_code_step_needs_the_csrf_token(make_client, users, enroll):
    secret = enroll("alice")
    client = make_client()
    password_step(client, "alice")
    response = client.post(
        "/login/code", data={"code": mfa.code_at(secret, mfa.current_step())}, csrf=False
    )
    assert response.status_code == 403


# Admin pages


def test_admin_without_2fa_is_sent_to_enroll(login, db: Session, capsys):
    admin = login("admin", mfa=False)

    page = admin.get("/admin/users")
    created = admin.post(
        "/admin/users", data={"username": "carol", "password": "long-enough-password", "role": "admin"}
    )

    assert page.status_code == 303 and page.headers["location"] == "/account"
    assert created.status_code == 303 and created.headers["location"] == "/account"
    assert account(db, "carol") is None
    assert "must turn on two-factor" in admin.get("/account").text
    # The rest of the app stays open.
    assert signed_in(admin)
    assert [e["path"] for e in events(capsys) if e["event"] == "mfa_required"] == [
        "/admin/users", "/admin/users",
    ]


def test_admin_enrolls_then_reaches_the_admin_pages(login):
    admin = login("admin", mfa=False)
    secret = start_setup(admin)

    enabled = admin.post("/account/2fa/enable", data={"code": mfa.code_at(secret, mfa.current_step())})

    assert enabled.status_code == 200
    assert admin.get("/admin/users").status_code == 200


def test_admin_session_without_a_code_is_refused(client, users, enroll):
    # Enrolled, but this session never passed a code (it states mfa: false).
    enroll("admin")
    token = URLSafeTimedSerializer(TEST_SECRET_KEY, salt="session").dumps(
        {"uid": users["admin"].id, "sv": 0, "mfa": False}
    )
    client.cookies.set(SESSION_COOKIE, token)

    response = client.get("/admin/users")

    assert response.headers["location"] == "/account"
    assert "sign in again with your code" in client.get("/account").text


def test_admin_signed_in_with_a_code_reaches_the_admin_pages(login):
    admin = login("admin")
    assert admin.get("/admin/users").status_code == 200


def test_members_still_get_403_on_admin_pages(login, capsys):
    # With or without 2FA: the role check comes first (alert DV-A4).
    alice = login("alice", mfa=True)
    bob = login("bob")
    capsys.readouterr()

    assert alice.get("/admin/users").status_code == 403
    assert bob.post("/admin/users/1/reset-2fa").status_code == 403

    found = events(capsys)
    assert [e["username"] for e in found if e["event"] == "role_denied"] == ["alice", "bob"]
    assert [e for e in found if e["event"] == "mfa_required"] == []


# Reset by an administrator, and turning it off oneself


def test_admin_resets_another_users_2fa(login, make_client, db: Session, capsys):
    alice = login("alice", mfa=True)
    admin = login("admin")
    capsys.readouterr()

    response = admin.post(f"/admin/users/{account(db, 'alice').id}/reset-2fa")

    assert response.status_code == 303
    alice_now = account(db, "alice")
    assert not alice_now.totp_enabled and alice_now.totp_secret is None
    assert not signed_in(alice)
    fresh = make_client()
    assert password_step(fresh, "alice").headers["location"] == "/documents"
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "reset_mfa"))
    assert entry.actor == "admin" and entry.target == "alice"
    [event] = [e for e in events(capsys) if e["event"] == "mfa_reset"]
    assert event["user"] == "admin" and event["username"] == "alice"


def test_reset_admin_must_enroll_again(login, users, db: Session, password_hash):
    db.add(User(username="admin2", password_hash=password_hash, role="admin"))
    db.commit()
    admin2_before = login("admin2")
    admin = login("admin")

    admin.post(f"/admin/users/{account(db, 'admin2').id}/reset-2fa")

    assert not signed_in(admin2_before)
    admin2 = login("admin2", mfa=False)
    assert admin2.get("/admin/users").headers["location"] == "/account"


def test_admin_cannot_reset_own_2fa(login, users, db: Session):
    admin = login("admin")
    assert admin.post(f"/admin/users/{users['admin'].id}/reset-2fa").status_code == 400
    assert account(db, "admin").totp_enabled


def test_disable_needs_the_password_and_a_code(login, make_client, fresh_code, db: Session, capsys):
    alice = login("alice", mfa=True)
    # A second browser with the same session.
    alice_elsewhere = make_client()
    alice_elsewhere.cookies.set(SESSION_COOKIE, alice.cookies.get(SESSION_COOKIE))
    code = fresh_code("alice")

    no_code = alice.post("/account/2fa/disable", data={"current_password": TEST_PASSWORD, "code": wrong_code(code)})
    no_password = alice.post("/account/2fa/disable", data={"current_password": "wrong", "code": code})
    assert no_code.status_code == 400 and no_password.status_code == 400
    assert account(db, "alice").totp_enabled

    response = alice.post("/account/2fa/disable", data={"current_password": TEST_PASSWORD, "code": code})

    assert response.status_code == 200 and "Two-factor authentication is off" in response.text
    assert not account(db, "alice").totp_enabled
    assert signed_in(alice) and not signed_in(alice_elsewhere)
    assert "mfa_disabled" in actions(db)
    assert [e["username"] for e in events(capsys) if e["event"] == "mfa_disabled"] == ["alice"]


# Log hygiene


def test_events_and_audit_log_never_contain_the_secret_or_a_code(login, make_client, db: Session, capsys):
    alice = login("alice")
    secret = start_setup(alice)
    code = mfa.code_at(secret, mfa.current_step())
    alice.post("/account/2fa/enable", data={"code": wrong_code(code)})
    alice.post("/account/2fa/enable", data={"code": code})
    other = make_client()
    password_step(other, "alice")
    other.post("/login/code", data={"code": code})  # replayed
    other.post("/login/code", data={"code": wrong_code(code)})

    output = capsys.readouterr().out
    assert "mfa_enrolled" in output and "mfa_failed" in output
    assert secret not in output
    for line in output.splitlines():
        record = json.loads(line)
        assert "code" not in record
        # The timestamp and request ID are left out: random hex digits could
        # contain the six digits by chance.
        text = json.dumps({k: v for k, v in record.items() if k not in ("ts", "request_id")})
        assert code not in text and wrong_code(code) not in text
    for entry in db.scalars(select(AuditLog)):
        assert secret not in entry.target and code not in entry.target
