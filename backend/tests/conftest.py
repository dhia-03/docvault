"""Shared fixtures for the DocVault test suite.

app.config reads its settings when it is imported, and app.main checks the
signing key when it is imported, so the environment is set here, before any
app module is imported.

Database: every test gets its own SQLite file in tmp_path. The app's get_db
dependency is overridden to open sessions on that file. app.db still builds
its own engine at import time, from DATABASE_URL below, but that engine points
at an empty in-memory database with no tables: if some code path ever used it
instead of get_db, the test would fail loudly ("no such table") rather than
silently share data between tests. Overriding the dependency is more reliable
than re-pointing DATABASE_URL per test, because the engine is created only
once, when app.db is first imported.

Storage: STORAGE_DIR is copied into app.main at import time, so each test
patches app.main.STORAGE_DIR (and app.config.STORAGE_DIR) to a fresh folder.
"""

import os
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

TEST_SECRET_KEY = "test-signing-key-for-pytest-only-0123456789abcdef"
TEST_PASSWORD = "correct-horse-battery-staple"

os.environ["DATABASE_URL"] = "sqlite://"
os.environ["STORAGE_DIR"] = "/nonexistent/docvault-tests"  # Patched per test.
os.environ["SECRET_KEY"] = TEST_SECRET_KEY
os.environ.pop("SECRET_KEY_FILE", None)
os.environ.pop("DATABASE_PASSWORD", None)
os.environ.pop("DATABASE_PASSWORD_FILE", None)
# The test client talks plain http, so it would never send back a cookie
# marked Secure. The F03 fix reads this setting; older code ignores it.
os.environ["SESSION_COOKIE_SECURE"] = "false"

# Make "import app" work whether pytest runs from the repository root or
# from backend/.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import Session, sessionmaker  # noqa: E402

import app.config  # noqa: E402
import app.main  # noqa: E402
from app import login_throttle, mfa, security_events  # noqa: E402
from app.auth import SESSION_COOKIE, hash_password  # noqa: E402
from app.csrf import CSRF_COOKIE, new_cookie_value, token_for  # noqa: E402
from app.db import get_db  # noqa: E402
from app.models import Base, User  # noqa: E402

USERS = (
    ("admin", "admin"),
    ("alice", "member"),
    ("bob", "member"),
    ("auditor", "auditor"),
)


class FormClient(TestClient):
    """A test client that submits forms the way a browser submits the app's.

    It holds a CSRF cookie and adds the matching csrf_token field to every
    POST, as the hidden field in each form does. Tests of the CSRF check
    itself pass csrf=False, or their own csrf_token.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.csrf_cookie = new_cookie_value()
        self.cookies.set(CSRF_COOKIE, self.csrf_cookie)

    def post(self, url, *args, csrf: bool = True, data=None, **kwargs):
        if csrf:
            data = {"csrf_token": token_for(self.csrf_cookie), **(data or {})}
        return super().post(url, *args, data=data, **kwargs)


@pytest.fixture(autouse=True)
def fresh_counters() -> Iterator[None]:
    """In-memory counters (alerts, login throttle) start empty for each test."""
    security_events.reset()
    login_throttle.reset()
    yield
    security_events.reset()
    login_throttle.reset()


@pytest.fixture(scope="session")
def password_hash() -> str:
    """One Argon2 hash shared by all test users, since hashing is slow."""
    return hash_password(TEST_PASSWORD)


@pytest.fixture
def storage_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # Nested two levels deep, so that a "../../" traversal from the storage
    # folder still lands inside tmp_path, where the F04 test can look for it.
    path = tmp_path / "srv" / "data" / "documents"
    path.mkdir(parents=True)
    monkeypatch.setattr(app.main, "STORAGE_DIR", str(path))
    monkeypatch.setattr(app.config, "STORAGE_DIR", str(path))
    return path


@pytest.fixture
def session_factory(tmp_path: Path) -> Iterator[sessionmaker[Session]]:
    engine = create_engine(
        f"sqlite:///{tmp_path / 'docvault.sqlite3'}",
        # Sync routes run in a thread pool, not in the test's thread.
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    yield factory
    engine.dispose()


@pytest.fixture
def db(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """A session for the test itself, to seed data and check results."""
    with session_factory() as session:
        yield session


@pytest.fixture
def users(db: Session, password_hash: str) -> dict[str, User]:
    """The four demo accounts, all with TEST_PASSWORD."""
    created = {}
    for username, role in USERS:
        user = User(username=username, password_hash=password_hash, role=role)
        db.add(user)
        created[username] = user
    db.commit()
    return created


@pytest.fixture
def app_instance(
    session_factory: sessionmaker[Session], storage_dir: Path
) -> Iterator[object]:
    def test_db() -> Iterator[Session]:
        with session_factory() as session:
            yield session

    app.main.app.dependency_overrides[get_db] = test_db
    yield app.main.app
    app.main.app.dependency_overrides.clear()


@pytest.fixture
def make_client(app_instance) -> Iterator[Callable[[], TestClient]]:
    """Builds a new client with its own cookie jar."""
    clients: list[TestClient] = []

    def make() -> TestClient:
        client = FormClient(app_instance, follow_redirects=False)
        clients.append(client)
        return client

    yield make
    for client in clients:
        client.close()


@pytest.fixture
def client(make_client) -> TestClient:
    """An anonymous client."""
    return make_client()


@pytest.fixture
def enroll(session_factory: sessionmaker[Session]) -> Callable[[str], str]:
    """Turns on two-factor authentication for a user, straight in the database.

    Returns the secret, generated for each test (never a fixed one in the
    code). test_mfa.py covers enrolling through the account page.
    """

    def turn_on(username: str) -> str:
        with session_factory() as session:
            user = session.scalar(select(User).where(User.username == username))
            if not user.totp_enabled:
                user.totp_secret = mfa.new_secret()
                user.totp_enabled = True
                user.totp_last_step = None
                session.commit()
            return user.totp_secret

    return turn_on


@pytest.fixture
def fresh_code(session_factory: sessionmaker[Session]) -> Callable[[str], str]:
    """A code the app will accept for the user now.

    Codes cannot be used twice, so when the current step was already used
    (a second sign-in within 30 seconds) this takes the next step's code,
    which the app also accepts.
    """

    def code(username: str) -> str:
        with session_factory() as session:
            user = session.scalar(select(User).where(User.username == username))
            step = mfa.current_step()
            if user.totp_last_step is not None and user.totp_last_step >= step:
                step = user.totp_last_step + 1
            assert step <= mfa.current_step() + mfa.VALID_WINDOW, "no unused code left"
            return mfa.code_at(user.totp_secret, step)

    return code


@pytest.fixture
def login(make_client, users, session_factory, enroll, fresh_code) -> Callable[..., TestClient]:
    """Returns a new client signed in as the given user.

    Each user gets a separate client, so session cookies never mix.
    Administrators get two-factor authentication turned on and sign in with
    a code, as the admin pages require; pass mfa=False to sign one in with
    the password only, or mfa=True to do the same for any other role.
    """

    def sign_in(username: str, mfa: bool | None = None) -> TestClient:
        if mfa is None:
            with session_factory() as session:
                role = session.scalar(select(User.role).where(User.username == username))
            mfa = role == "admin"
        if mfa:
            enroll(username)
        client = make_client()
        response = client.post(
            "/login", data={"username": username, "password": TEST_PASSWORD}
        )
        if mfa:
            assert response.headers.get("location") == "/login/code", response.text
            response = client.post("/login/code", data={"code": fresh_code(username)})
        assert response.status_code == 303, response.text
        assert response.headers["location"] == "/documents"
        assert SESSION_COOKIE in client.cookies
        return client

    return sign_in
