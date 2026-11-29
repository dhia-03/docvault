"""Access control test for DocVault: replays one user's URLs as other users.

ZAP scans as a single user, so it cannot see broken access control between
users, such as F01 (any signed-in user could download any document by ID).
This test signs in as alice, bob and the auditor, and:

1. as alice, uploads two private documents and one shared with bob;
2. collects every URL alice can open (GET with HTTP 200): it follows the links
   from her pages, and adds the URLs ZAP found if a list is given (--urls);
3. replays each URL as bob, as the auditor and without a session, and checks
   the result against the expected rights: the owner and the users a document
   is shared with may read it, signed-in pages need a session, and the role
   pages follow the role matrix (/admin for admin only, /audit for admin and
   auditor);
4. tries, as bob and the auditor, to share, change and delete one of alice's
   private documents, and checks that bob's document list does not show
   alice's private titles.

Any result other than the expected one is a finding and the exit status is 1.
The test copes with the vulnerable baseline (tag v0-vulnerable), which has no
CSRF tokens and previews files by name (/preview?file=...).

The admin account is not used: its sign-in may need a second factor.

Usage:
    SEED_PASSWORD=... python3 scripts/ci/authz_check.py \
        [--base-url https://127.0.0.1:18000] [--cacert CA.crt] [--urls FILE] \
        [--report FILE.json]

Over HTTPS the server's certificate is always checked: against --cacert (the
kind cluster's CA, ~/.cache/docvault/clusters/<cluster>/ca.crt), or else the
system's CAs, which honour SSL_CERT_FILE.

Only the standard library is used, so it runs wherever dast.sh runs. When
GITHUB_STEP_SUMMARY is set, the result table is written there too.
Exit status: 0 passed, 1 findings, 2 the test could not run.
"""

import argparse
import html
import http.cookiejar
import json
import os
import re
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

ANONYMOUS = "anonymous"
MEMBER_OWNER = "alice"
OTHER_MEMBER = "bob"
AUDITOR = "auditor"
ROLES = {MEMBER_OWNER: "member", OTHER_MEMBER: "member", AUDITOR: "auditor"}

# Pages each role may open; every other signed-in user must get 403.
ROLE_PAGES = {
    "/admin/users": {"admin"},
    "/audit": {"admin", "auditor"},
    "/audit/export.csv": {"admin", "auditor"},
}
# Open to anyone, so not tested.
PUBLIC = re.compile(r"^/(login|healthz|static/.*)?$")
# Never requested: signing out would end the session; deleting is tested on
# purpose, once, at the end.
SKIPPED = re.compile(r"^/(logout|documents/\d+/delete)")
# Pages every signed-in user may open, whatever the query string.
SIGNED_IN_PAGES = {"/documents", "/account"}
DOCUMENT = re.compile(r"^/documents/(\d+)(/download|/preview)?$")
# Requests made while collecting alice's URLs, at most.
MAX_URLS = 500
# The sign-in throttle locks a username for 300 s (app/login_throttle.py).
LOCK_WAIT_SECONDS = 330
LOCK_POLL_SECONDS = 15

TOKEN_FIELD = re.compile(r'name="csrf_token" value="([^"]*)"')
LINK = re.compile(r'href="([^"]+)"')
OWNER_FIELD = re.compile(r"<dt>Owner</dt><dd>([^<]*)</dd>")
FILE_FIELD = re.compile(r"<dt>File</dt><dd>([^<]*)</dd>")
LISTED = re.compile(r'href="/documents/(\d+)"')


class SetupError(Exception):
    """The test could not prepare its users or documents."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # A redirect is a result to check, not something to follow.
    def redirect_request(self, *args, **kwargs):
        return None


@dataclass
class Response:
    status: int
    location: str
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class Client:
    """One browser: its own cookies, and the CSRF token of its forms."""

    # Certificate checks for HTTPS; main() sets it from --cacert.
    tls = ssl.create_default_context()

    def __init__(self, base_url: str, name: str) -> None:
        self.base_url = base_url
        self.name = name
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect(),
            urllib.request.HTTPSHandler(context=self.tls),
        )
        self.csrf_token: str | None = None

    def request(self, method: str, path: str, body: bytes | None = None,
                content_type: str | None = None) -> Response:
        request = urllib.request.Request(self.base_url + path, data=body, method=method)
        if content_type:
            request.add_header("Content-Type", content_type)
        try:
            with self.opener.open(request, timeout=30) as response:
                return Response(response.status, response.headers.get("Location", ""), response.read())
        except urllib.error.HTTPError as error:
            return Response(error.code, error.headers.get("Location", ""), error.read())

    def get(self, path: str) -> Response:
        return self.request("GET", path)

    def token(self) -> str:
        # The current app puts a token in every form and checks it on every
        # POST (O1 fix). The baseline has none and ignores the empty field.
        if self.csrf_token is None:
            match = TOKEN_FIELD.search(self.get("/login").text)
            self.csrf_token = html.unescape(match.group(1)) if match else ""
        return self.csrf_token

    def post(self, path: str, fields: dict[str, str]) -> Response:
        body = urllib.parse.urlencode({"csrf_token": self.token(), **fields}).encode()
        return self.request("POST", path, body, "application/x-www-form-urlencoded")

    def upload(self, title: str, filename: str, content: bytes) -> Response:
        boundary = "authz" + secrets.token_hex(12)
        parts = []
        for name, value in (("csrf_token", self.token()), ("title", title)):
            parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
            )
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
            "Content-Type: text/plain\r\n\r\n".encode() + content + b"\r\n"
        )
        parts.append(f"--{boundary}--\r\n".encode())
        return self.request("POST", "/documents", b"".join(parts),
                            f"multipart/form-data; boundary={boundary}")


def sign_in(base_url: str, username: str, password: str) -> Client:
    client = Client(base_url, username)
    response = client.post("/login", {"username": username, "password": password})
    # ZAP's active scan sends alice's username with injected passwords to the
    # sign-in form, and wrong current passwords to her account forms. Both
    # count as failed sign-ins (O2), so the throttle may have locked her for
    # up to 300 s. That is the app working as designed: wait for the lock to
    # end rather than skip the test.
    waited = 0
    while response.status == 429 and waited < LOCK_WAIT_SECONDS:
        if not waited:
            print(f"Note: {username} is locked by the sign-in throttle (O2), "
                  "most likely by ZAP's attacks on the sign-in and account forms; waiting for the lock to end.")
        time.sleep(LOCK_POLL_SECONDS)
        waited += LOCK_POLL_SECONDS
        response = client.post("/login", {"username": username, "password": password})
    if waited and response.status != 429:
        print(f"Note: {username} could sign in again after {waited} s.")
    if response.status not in (302, 303) or not response.location.endswith("/documents"):
        raise SetupError(f"could not sign in as {username}: HTTP {response.status}")
    return client


# Sessions opened before the ZAP scan. ZAP's fuzzing of the login form makes
# the login lock (O2 fix) refuse alice for 5 minutes, but a session that
# already exists keeps working, so dast.sh signs in first (--save-sessions)
# and replays with those sessions after the scan (--sessions).
SIGNED_IN_USERS = ("alice", "bob", "auditor")


def save_sessions(base_url: str, password: str, path: str) -> None:
    sessions = {}
    for user in SIGNED_IN_USERS:
        client = sign_in(base_url, user, password)
        sessions[user] = {"cookies": {c.name: c.value for c in client.jar}, "csrf": client.token()}
    # The file holds live session cookies: only this user may read it.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as target:
        json.dump(sessions, target)


def load_sessions(base_url: str, path: str) -> dict[str, "Client"]:
    with open(path, encoding="utf-8") as source:
        sessions = json.load(source)
    clients = {}
    for user, saved in sessions.items():
        client = Client(base_url, user)
        cookie = "; ".join(f"{name}={value}" for name, value in saved["cookies"].items())
        client.opener.addheaders.append(("Cookie", cookie))
        client.csrf_token = saved["csrf"]
        clients[user] = client
    return clients


def redirects_to_login(response: Response) -> bool:
    return 300 <= response.status < 400 and urllib.parse.urlsplit(response.location).path == "/login"


@dataclass
class Document:
    id: int
    owner: str
    filename: str
    title: str = ""
    shared_with: set[str] = field(default_factory=set)

    def readers(self) -> set[str]:
        return {self.owner, *self.shared_with}


@dataclass
class Rule:
    """Who may open a URL. readers=None means any signed-in user.

    known=False: the test cannot tell which users may open it, so only the
    anonymous request is checked.
    """

    readers: set[str] | None
    what: str
    flaw: str = ""
    known: bool = True


def flaw_hint(path: str, query: str) -> str:
    if path.endswith("/download"):
        return "F01"
    if path == "/preview" and "file=" in query:
        return "F04"  # The baseline previews by file name, with no access check.
    return "A01"


def classify(url: str, documents: dict[int, Document]) -> Rule | None:
    """The rule for a URL, or None when it is public or not to be requested."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path
    if PUBLIC.match(path) or SKIPPED.match(path):
        return None
    if path in ROLE_PAGES:
        # Role checks use the users' roles, not their names.
        allowed = ROLE_PAGES[path]
        return Rule({user for user, role in ROLES.items() if role in allowed},
                    f"role page ({', '.join(sorted(allowed))})", "A01")
    match = DOCUMENT.match(path)
    if match:
        document = documents.get(int(match.group(1)))
        if document is None:
            # Its page did not name an owner, so only the session is checked.
            return Rule(None, "document of unknown owner", known=False)
        return Rule(document.readers(), f"document {document.id} of {document.owner}",
                    flaw_hint(path, parts.query))
    if path == "/preview":
        name = urllib.parse.parse_qs(parts.query).get("file", [""])[0]
        matches = [d for d in documents.values() if d.filename == name]
        if len(matches) == 1:
            document = matches[0]
            return Rule(document.readers(), f"preview of document {document.id} of {document.owner}",
                        flaw_hint(path, parts.query))
    if path in SIGNED_IN_PAGES:
        return Rule(None, "signed-in page")
    return Rule(None, "page not in the rules", known=False)


@dataclass
class Result:
    user: str
    method: str
    url: str
    expected: str
    actual: str
    ok: bool
    what: str
    flaw: str = ""
    exposed: bool = False


def check(user: str, method: str, url: str, rule: Rule, response: Response,
          success: str = "200") -> Result:
    """Compares one response with the rule.

    A GET succeeds with 200; a form POST succeeds with a redirect that is not
    to the login page. Allowed signed-in users must succeed; other signed-in
    users must get 403 or 404; anonymous requests must be sent to /login.
    """
    actual = str(response.status) + (f" -> {response.location}" if response.location else "")
    if method == "GET":
        succeeded = 200 <= response.status < 300
    else:
        succeeded = (200 <= response.status < 300) or (
            300 <= response.status < 400 and not redirects_to_login(response)
        )
    if user == ANONYMOUS:
        expected = "303 -> /login"
        ok = redirects_to_login(response) or response.status in (401, 403)
    elif rule.readers is None or user in rule.readers:
        expected = success
        ok = succeeded
    else:
        expected = "403 or 404"
        ok = response.status in (403, 404)
    if method == "POST" and b"CSRF token" in response.body:
        # Refused before the access check ran, so the check was not tested.
        actual += " (CSRF refusal)"
        ok = False
    return Result(user, method, url, expected, actual, ok, rule.what, rule.flaw,
                  exposed=not ok and succeeded)


def same_origin_path(base_url: str, page: str, link: str) -> str | None:
    """The path and query of a link if it points into the app."""
    absolute = urllib.parse.urljoin(base_url + page, html.unescape(link))
    parts = urllib.parse.urlsplit(absolute)
    base = urllib.parse.urlsplit(base_url)
    if (parts.scheme, parts.netloc) != (base.scheme, base.netloc):
        return None
    return parts.path + (f"?{parts.query}" if parts.query else "")


def harvest(alice: Client, base_url: str, seeds: list[str], documents: dict[int, Document]
            ) -> list[str]:
    """Every URL alice can open: the seeds, and the links on her pages.

    Document pages also say who owns each document and its file name, which
    tells the rules about documents the test did not create (ZAP's uploads).
    """
    queue = list(dict.fromkeys(seeds))
    seen = set(queue)
    reachable = []
    fetched = 0
    while queue and fetched < MAX_URLS:
        url = queue.pop(0)
        path = urllib.parse.urlsplit(url).path
        if PUBLIC.match(path) or SKIPPED.match(path):
            continue
        response = alice.get(url)
        fetched += 1
        if response.status != 200:
            continue
        reachable.append(url)
        page = response.text
        # The detail page names the owner of a download or preview.
        match = DOCUMENT.match(path)
        if match and f"/documents/{match.group(1)}" not in seen:
            seen.add(f"/documents/{match.group(1)}")
            queue.append(f"/documents/{match.group(1)}")
        match = re.fullmatch(r"/documents/(\d+)", path)
        if match:
            document_id = int(match.group(1))
            owner, filename = OWNER_FIELD.search(page), FILE_FIELD.search(page)
            if document_id not in documents and owner and filename:
                documents[document_id] = Document(document_id, html.unescape(owner.group(1)),
                                                  html.unescape(filename.group(1)))
        for link in LINK.findall(page):
            target = same_origin_path(base_url, url, link)
            if target and target not in seen:
                seen.add(target)
                queue.append(target)
    return reachable


def read_url_list(base_url: str, path: str) -> list[str]:
    """URLs from a file (one per line), such as ZAP's export, kept if in the app."""
    urls = []
    try:
        with open(path, encoding="utf-8") as source:
            for line in source:
                line = line.strip()
                if line and not line.startswith("#"):
                    target = same_origin_path(base_url, "/", line)
                    if target:
                        urls.append(target)
    except OSError as error:
        print(f"Note: no URL list read from {path} ({error.strerror}).")
    return urls


def created_id(response: Response) -> int:
    match = re.search(r"/documents/(\d+)$", response.location)
    if response.status not in (302, 303) or not match:
        raise SetupError(f"upload as alice failed: HTTP {response.status}")
    return int(match.group(1))


def run(base_url: str, password: str, url_files: list[str],
        saved: dict[str, Client] | None = None) -> tuple[list[Result], int]:
    run_id = secrets.token_hex(4)

    def session(user: str) -> Client:
        return saved[user] if saved and user in saved else sign_in(base_url, user, password)

    alice = session(MEMBER_OWNER)
    others = {user: session(user) for user in (OTHER_MEMBER, AUDITOR)}
    others[ANONYMOUS] = Client(base_url, ANONYMOUS)

    documents: dict[int, Document] = {}
    for kind in ("private", "shared", "target"):
        title, filename = f"authz-{kind}-{run_id}", f"authz-{kind}-{run_id}.txt"
        document_id = created_id(alice.upload(title, filename, f"{kind} {run_id}\n".encode()))
        documents[document_id] = Document(document_id, MEMBER_OWNER, filename, title)
    private, shared, target = documents.values()
    response = alice.post(f"/documents/{shared.id}/share", {"username": OTHER_MEMBER})
    if response.status not in (302, 303):
        raise SetupError(f"sharing as alice failed: HTTP {response.status}")
    shared.shared_with.add(OTHER_MEMBER)

    seeds = ["/documents", "/account", *ROLE_PAGES]
    for document in documents.values():
        seeds += [f"/documents/{document.id}", f"/documents/{document.id}/download",
                  f"/documents/{document.id}/preview"]
    for path in url_files:
        seeds += read_url_list(base_url, path)
    reachable = harvest(alice, base_url, seeds, documents)

    # Documents this run did not create (the sample, ZAP's uploads, earlier
    # runs) may have been shared with bob or the auditor, and this test cannot
    # know it. Each user's own document list says which: the list is a
    # separate query from the pages and downloads that are tested. This run's
    # documents keep the shares the test made itself.
    created = {private.id, shared.id, target.id}
    for user in (OTHER_MEMBER, AUDITOR):
        listed = {int(i) for i in LISTED.findall(others[user].get("/documents").text)}
        for document in documents.values():
            if document.id not in created and document.id in listed:
                document.shared_with.add(user)

    results = []
    # Role pages are tested for every user, including alice, because the
    # URLs alice can open never include the pages her role forbids.
    tested = list(dict.fromkeys([*reachable, *ROLE_PAGES]))
    for url in tested:
        rule = classify(url, documents)
        if rule is None:
            continue
        users = [MEMBER_OWNER, *others] if url in ROLE_PAGES else list(others)
        if not rule.known:
            print(f"Note: {url} ({rule.what}): only checked without a session.")
            users = [ANONYMOUS]
        clients = {MEMBER_OWNER: alice, **others}
        responses = {user: clients[user].get(url) for user in users}
        if url in ROLE_PAGES and all(r.status == 404 for r in responses.values()):
            print(f"Note: {url} does not exist in this version; not tested.")
            continue
        results += [check(user, "GET", url, rule, responses[user]) for user in users]

    # Bob's list must not show alice's private titles, even if each page
    # and download were protected.
    for user in (OTHER_MEMBER, AUDITOR):
        page = others[user].get("/documents").text
        leaked = [d.title for d in (private, target) if d.title in page]
        results.append(Result(
            user, "GET", "/documents", "no private title of alice",
            f"shows {', '.join(leaked)}" if leaked else "none shown", not leaked,
            "document list", "A01", exposed=bool(leaked),
        ))

    # Changing someone else's document. Deleting comes last, because it
    # would remove the target if the check were missing.
    rule = Rule(target.readers(), f"document {target.id} of {target.owner}", "A01")
    actions = [
        (f"/documents/{target.id}/share", {"username": "auditor"}),
        (f"/documents/{target.id}/metadata", {"metadata": "tags: [authz-test]"}),
        (f"/documents/{target.id}/delete", {}),
    ]
    for path, fields in actions:
        for user, client in others.items():
            results.append(check(user, "POST", path, rule, client.post(path, fields), "303"))
    return results, len(tested)


def table(results: list[Result]) -> list[str]:
    rows = [
        "| Result | User | Request | Expected | Actual | Resource | Flaw |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in results:
        verdict = "pass" if r.ok else ("**EXPOSED**" if r.exposed else "**MISMATCH**")
        rows.append(
            f"| {verdict} | {r.user} | `{r.method} {r.url}` | {r.expected} "
            f"| `{r.actual}` | {r.what} | {r.flaw or '-'} |"
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", default="https://127.0.0.1:18000")
    parser.add_argument("--cacert", help="CA certificate to check the server's certificate against")
    parser.add_argument("--urls", action="append", default=[],
                        help="file of extra URLs alice may open, one per line (ZAP's export)")
    parser.add_argument("--report", help="write every result to this JSON file")
    parser.add_argument("--verbose", action="store_true",
                        help="print every check, not only the findings")
    parser.add_argument("--save-sessions", metavar="FILE",
                        help="only sign in as alice, bob and the auditor, and save the sessions (before ZAP)")
    parser.add_argument("--sessions", metavar="FILE",
                        help="reuse sessions saved with --save-sessions instead of signing in")
    args = parser.parse_args()
    base_url = args.base_url.rstrip("/")
    host = urllib.parse.urlsplit(base_url).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("Refusing to test a target other than this machine.", file=sys.stderr)
        return 2
    password = os.environ.get("SEED_PASSWORD")
    if not password:
        print("Set SEED_PASSWORD.", file=sys.stderr)
        return 2
    if args.cacert:
        Client.tls = ssl.create_default_context(cafile=args.cacert)

    try:
        if args.save_sessions:
            save_sessions(base_url, password, args.save_sessions)
            print(f"Signed in as {', '.join(SIGNED_IN_USERS)}; sessions saved for the replay.")
            return 0
        saved = load_sessions(base_url, args.sessions) if args.sessions else None
        results, url_count = run(base_url, password, args.urls, saved)
    except (SetupError, OSError, ValueError, KeyError) as error:
        print(f"Access control test could not run: {error}", file=sys.stderr)
        return 2

    failed = [r for r in results if not r.ok]
    flaws = sorted({r.flaw for r in failed if r.exposed and r.flaw})
    if failed:
        verdict = (
            f"**Blocked:** {len(failed)} of {len(results)} checks failed, "
            f"{sum(r.exposed for r in failed)} of them gave access that should be refused. "
            f"Flaws: {', '.join(flaws) or 'none'}."
        )
    else:
        verdict = f"**Passed:** {len(results)} checks on {url_count} URLs, as alice, bob, auditor and anonymous."

    # Findings first, then a count of the passes, to keep the log readable.
    lines = ["## Access control test (replay as other users)", "", verdict, ""]
    if failed:
        lines += ["### Findings", "", *table(failed), ""]
    passed: dict[str, int] = {}
    for r in results:
        passed[r.user] = passed.get(r.user, 0) + r.ok
    lines.append("Passed checks: " + ", ".join(f"{u} {n}" for u, n in passed.items()) + ".")
    print("\n".join(lines + (["", *table(results)] if args.verbose else [])))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        lines += ["", "<details><summary>All checks</summary>", "", *table(results), "", "</details>"]
        with open(summary, "a", encoding="utf-8") as target:
            target.write("\n".join(lines) + "\n\n")
    if args.report:
        with open(args.report, "w", encoding="utf-8") as target:
            json.dump([r.__dict__ for r in results], target, indent=2)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
