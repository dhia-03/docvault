"""Two-factor authentication with time-based one-time codes (TOTP, RFC 6238).

Any authenticator app (Aegis, Google Authenticator, 1Password...) turns the
shared secret into a 6-digit code that changes every 30 seconds. DocVault
asks for it after the password when the account has it turned on, and
administrators must turn it on before they can use the admin pages
(require_admin in app/auth.py).

Codes are refused when:
- they do not match the secret for the current time step, or the step just
  before or after it (a phone clock a little off, a code typed late);
- their step is not newer than the last accepted one, so a code seen over
  someone's shoulder, or captured in transit, cannot be used a second time.

The secret is stored in clear in users.totp_secret; see the comment on the
model for what would be better.
"""

import hmac
import re
import time
from typing import Literal

import pyotp
from sqlalchemy import or_, update
from sqlalchemy.orm import Session

from app.models import User

ISSUER = "DocVault"
INTERVAL_SECONDS = 30
# Steps accepted on each side of the current one.
VALID_WINDOW = 1
_CODE = re.compile(r"^\d{6}$")

CheckResult = Literal["ok", "invalid", "replayed"]


def new_secret() -> str:
    """A random secret: 32 base32 characters, so 160 bits, as RFC 4226 advises."""
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    """The otpauth:// link an authenticator app imports (or shows as a QR code)."""
    return pyotp.TOTP(secret, interval=INTERVAL_SECONDS).provisioning_uri(
        name=username, issuer_name=ISSUER
    )


def current_step(now: float | None = None) -> int:
    return int(time.time() if now is None else now) // INTERVAL_SECONDS


def code_at(secret: str, step: int) -> str:
    """The code for one time step."""
    return pyotp.TOTP(secret, interval=INTERVAL_SECONDS).generate_otp(step)


def matching_step(secret: str, code: str, now: float | None = None) -> int | None:
    """The time step whose code this is, within the window; None if none matches."""
    code = code.replace(" ", "").strip()
    if not _CODE.fullmatch(code):
        return None
    step = current_step(now)
    for candidate in range(step - VALID_WINDOW, step + VALID_WINDOW + 1):
        # Constant-time comparison, so response times do not leak digits.
        if hmac.compare_digest(code, code_at(secret, candidate)):
            return candidate
    return None


def check_code(db: Session, user: User, code: str, now: float | None = None) -> CheckResult:
    """Checks a code against the user's secret and, if accepted, records its step.

    Works for a secret that is still being enrolled too, so enrollment can
    confirm that the user's app produces the right codes.
    """
    if not user.totp_secret:
        return "invalid"
    step = matching_step(user.totp_secret, code, now)
    if step is None:
        return "invalid"
    # One conditional UPDATE, not a read then a write: two requests racing
    # with the same code cannot both see the old step and both succeed.
    result = db.execute(
        update(User)
        .where(
            User.id == user.id,
            or_(User.totp_last_step.is_(None), User.totp_last_step < step),
        )
        .values(totp_last_step=step)
    )
    db.commit()
    if result.rowcount != 1:
        return "replayed"
    db.refresh(user)
    return "ok"


def clear(user: User) -> None:
    """Turns two-factor authentication off for the user (the caller commits)."""
    user.totp_secret = None
    user.totp_enabled = False
    user.totp_last_step = None
