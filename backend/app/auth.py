"""Password hashing, sessions and role checks."""

import threading
from collections.abc import Callable
from functools import cache

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import Depends, HTTPException, Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from app import security_events
from app.config import signing_key
from app.db import get_db
from app.models import User

SESSION_COOKIE = "docvault_session"
SESSION_MAX_AGE_SECONDS = 8 * 60 * 60
# Between the password and the two-factor code: proves the password was
# right, for a few minutes, but is not a session.
MFA_PENDING_COOKIE = "docvault_mfa_pending"
MFA_PENDING_MAX_AGE_SECONDS = 5 * 60

hasher = PasswordHasher()
# Each Argon2 hash or check takes 64 MiB of memory (argon2-cffi's default
# cost) for its duration. Requests run in a pool of up to 40 threads, so a
# dozen simultaneous sign-ins (any known username, wrong password) used to
# exceed the container's 512 MiB limit and get the app killed; ZAP's active
# scan did exactly that. At most this many run at once; the other requests
# wait their turn, which only slows sign-ins down under such a flood.
MAX_CONCURRENT_HASHES = 2
_hash_slots = threading.BoundedSemaphore(MAX_CONCURRENT_HASHES)


@cache
def session_serializer() -> URLSafeTimedSerializer:
    """Signs and checks session cookies.

    Built on first use, so the migration and seeding steps, which import this
    module for password hashing, never need the signing key.
    """
    return URLSafeTimedSerializer(signing_key(), salt="session")


@cache
def pending_serializer() -> URLSafeTimedSerializer:
    """Signs the "password checked, code pending" token.

    A different salt from the session's, so neither token is accepted in
    place of the other.
    """
    return URLSafeTimedSerializer(signing_key(), salt="mfa-pending")


class NotAuthenticated(Exception):
    """Raised when a page requires a signed-in user."""


class MfaRequired(Exception):
    """Raised when an administrator's session has not passed two-factor authentication."""


def hash_password(password: str) -> str:
    with _hash_slots:
        return hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        with _hash_slots:
            return hasher.verify(password_hash, password)
    except VerificationError:
        return False


def create_session(user: User, mfa: bool = False) -> str:
    # "sv" ties the cookie to the user's current session version: raising the
    # version (revoke sessions, password change, disable) invalidates it.
    # "mfa" records that this sign-in passed a two-factor code.
    return session_serializer().dumps(
        {"uid": user.id, "sv": user.session_version, "mfa": mfa}
    )


def create_pending(user: User) -> str:
    return pending_serializer().dumps({"uid": user.id, "sv": user.session_version})


def pending_user(request: Request, db: Session) -> User | None:
    """The user whose password was checked and who still owes a code, if any."""
    token = request.cookies.get(MFA_PENDING_COOKIE)
    if not token:
        return None
    try:
        data = pending_serializer().loads(token, max_age=MFA_PENDING_MAX_AGE_SECONDS)
    except BadSignature:
        return None
    user = db.get(User, data.get("uid"))
    # Revoking sessions or disabling the account also cancels a pending sign-in.
    if (
        user is None
        or user.disabled
        or not user.totp_enabled
        or data.get("sv") != user.session_version
    ):
        return None
    return user


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise NotAuthenticated
    try:
        data = session_serializer().loads(token, max_age=SESSION_MAX_AGE_SECONDS)
    except BadSignature as exc:
        # An expired session is normal. Any other bad signature means the
        # cookie was not made with our key: forged, or signed with a leaked
        # old key (alert DV-A2).
        security_events.invalid_session(
            client_ip(request),
            request.url.path,
            "expired" if isinstance(exc, SignatureExpired) else "bad_signature",
        )
        raise NotAuthenticated from exc
    user = db.get(User, data.get("uid"))
    reason = None
    if user is None:
        reason = "unknown_user"
    elif user.disabled:
        reason = "disabled"
    elif data.get("sv", 0) != user.session_version:
        reason = "revoked"
    if reason:
        security_events.invalid_session(client_ip(request), request.url.path, reason)
        raise NotAuthenticated
    # Lets the error handler in main.py name the user behind a refused request.
    request.state.user = user
    request.state.mfa = data.get("mfa") is True
    return user


def client_ip(request: Request) -> str | None:
    """The address the request came from, as seen by the app."""
    return request.client.host if request.client else None


def require_role(*roles: str) -> Callable[[User], User]:
    def check(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Forbidden")
        return user

    return check


def require_admin(request: Request, user: User = Depends(require_role("admin"))) -> User:
    """For the admin pages: an administrator whose sign-in passed a two-factor code.

    The role is checked first, so a member still gets 403 and alert DV-A4.
    An administrator without it is sent to /account to turn it on (see the
    MfaRequired handler in main.py); the rest of the app stays open to them.
    """
    if not (user.totp_enabled and request.state.mfa):
        security_events.mfa_required(user.username, client_ip(request), request.url.path)
        raise MfaRequired
    return user
