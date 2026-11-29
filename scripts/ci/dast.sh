#!/usr/bin/env bash
# Authenticated OWASP ZAP scan of DocVault, as deployed by deploy.sh, then
# an access control test that replays alice's URLs as other users.
# CI and local runs use this same script.
#
# Usage: scripts/ci/dast.sh
#   Needs SEED_PASSWORD in the environment (the test users' password).
#   Pass the same KIND_CLUSTER and APP_TEST_PORT as to deploy.sh. The app is
#   reached over HTTPS, and its certificate is checked against the deploy's
#   certificate authority, which deploy.sh writes to DOCVAULT_CA_CERT
#   (default ~/.cache/docvault/clusters/$KIND_CLUSTER/ca.crt).
#   Reports go to reports/zap/ (ignored by Git).
#
# Blocking conditions: any High risk alert (see docs/security-policy.md), and
# any access control finding: a URL that bob, the auditor or an anonymous
# visitor can open although the role and sharing rules forbid it.
set -euo pipefail

ZAP_IMAGE="zaproxy/zap-stable:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"

REPO_ROOT="$(git rev-parse --show-toplevel)"
APP_TEST_PORT="${APP_TEST_PORT:-18000}"
TARGET="https://127.0.0.1:$APP_TEST_PORT"
CA_CERT="${DOCVAULT_CA_CERT:-${XDG_CACHE_HOME:-$HOME/.cache}/docvault/clusters/${KIND_CLUSTER:-docvault}/ca.crt}"
REPORT_DIR="$REPO_ROOT/reports/zap"

: "${SEED_PASSWORD:?Set SEED_PASSWORD}"

if [ ! -f "$CA_CERT" ]; then
  echo "No CA certificate at $CA_CERT. Run scripts/ci/deploy.sh up first (same KIND_CLUSTER)." >&2
  exit 1
fi
# Every curl below checks the certificate against the deploy's CA.
CURL=(curl --cacert "$CA_CERT")
if [ "$("${CURL[@]}" -fsS "$TARGET/healthz" 2>/dev/null)" != "ok" ]; then
  echo "DocVault is not answering on $TARGET. Run scripts/ci/deploy.sh up first." >&2
  exit 1
fi

# Give the scan something to find: a fresh database has no documents, so
# the document pages, preview and sharing forms would never be reached.
echo "==> Uploading a sample document as alice"
cookie_jar="$(mktemp)"
work_dir="$(mktemp -d)"
# Sessions for the access control test, kept outside the folder mounted
# into ZAP's container.
sessions_dir="$(mktemp -d)"
trap 'rm -rf "$cookie_jar" "$work_dir" "$sessions_dir"' EXIT
# Forms need the CSRF cookie and the matching token from the login page.
csrf_token="$("${CURL[@]}" -fsS -c "$cookie_jar" "$TARGET/login" \
  | sed -nE 's/.*name="csrf_token" value="([^"]*)".*/\1/p' | head -1)"
# The password is read from standard input, so it never appears in the
# process list.
printf '%s' "$SEED_PASSWORD" | "${CURL[@]}" -fsS -o /dev/null -b "$cookie_jar" -c "$cookie_jar" \
  "$TARGET/login" --data-urlencode "csrf_token=$csrf_token" \
  --data-urlencode "username=alice" --data-urlencode "password@-"
# ZAP's active scan fuzzes the login form as alice, which locks her name for
# 5 minutes (O2 fix). Existing sessions keep working, so the access control
# test signs in now and reuses these sessions after the scan.
echo "==> Access control: signing in as alice, bob and the auditor before the scan"
python3 "$REPO_ROOT/scripts/ci/authz_check.py" --base-url "$TARGET" --cacert "$CA_CERT" \
  --save-sessions "$sessions_dir/sessions.json"
printf 'Quarterly figures, test data only.\n' \
  | "${CURL[@]}" -fsS -o /dev/null -b "$cookie_jar" "$TARGET/documents" -F "csrf_token=$csrf_token" \
    -F "title=Quarterly report" -F "file=@-;filename=quarterly-report.txt"

echo "==> ZAP: authenticated spider and active scan of $TARGET"
# ZAP runs as its own unprivileged user, so its work folder must be writable
# by that user. It is a fresh temporary folder, deleted on exit.
chmod 0777 "$work_dir"
# ZAP does not expand environment variables in every field (the login check
# URL stayed literal), so write the target into a copy of the plan. The
# password is still read from the environment by ZAP.
sed "s|\${DAST_TARGET}|$TARGET|g" "$REPO_ROOT/scripts/ci/zap/plan.yaml" > "$work_dir/plan.yaml"
# Host networking lets ZAP reach the app on this machine's loopback address.
# SEED_PASSWORD is passed by name, so its value is not on the command line.
# ZAP does not check server certificates: it is an attack proxy, built to
# scan sites whatever their certificate, and it has no option to trust a
# given CA. That is acceptable here because the target is fixed to
# 127.0.0.1, where nothing can intercept the connection; the certificate is
# checked by the smoke test in deploy.sh and by every other client below.
zap_status=0
docker run --rm \
  --network host \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  -e SEED_PASSWORD \
  -v "$work_dir:/zap/wrk" \
  "$ZAP_IMAGE" \
  zap.sh -cmd -autorun /zap/wrk/plan.yaml || zap_status=$?

mkdir -p "$REPORT_DIR"
rm -f "$REPORT_DIR"/zap-report.* "$REPORT_DIR/zap-urls.txt" "$REPORT_DIR/authz-report.json"
cp "$work_dir"/zap-report.* "$work_dir/zap-urls.txt" "$REPORT_DIR/" 2>/dev/null || true
gate_status=0
if [ ! -f "$REPORT_DIR/zap-report.json" ]; then
  echo "ZAP did not produce a report (exit status $zap_status)." >&2
  gate_status=1
# The plan sets failOnError, so status 1 means the scan itself failed, for
# example because sign-in did not work. Status 2 only flags plan warnings.
elif [ "$zap_status" -eq 1 ]; then
  echo "ZAP reported a plan error; the results may be incomplete." >&2
  gate_status=1
# ZAP stops early and discards its session, alerts included, after repeated
# authentication failures, and still reports success. A scan of DocVault
# always raises at least informational alerts (its sign-in form), so an
# empty report means the scan did not really run.
elif ! python3 -I -c 'import json, sys; sys.exit(not any(s["alerts"] for s in json.load(open(sys.argv[1]))["site"]))' \
  "$REPORT_DIR/zap-report.json"; then
  echo "ZAP's report has no alert at all: the scan stopped early (for example, it could not stay signed in)." >&2
  gate_status=1
else
  echo "==> Reports in $REPORT_DIR"
  python3 "$REPO_ROOT/scripts/ci/zap_gate.py" "$REPORT_DIR/zap-report.json" || gate_status=$?
fi

# ZAP scans as alice only, so it cannot see one user reaching another's
# documents (F01). This test signs in as alice, bob and the auditor, and
# replays every URL alice can open, including the ones ZAP found, as the
# others and anonymously. It runs even if the ZAP gate failed, so both
# results are shown.
echo "==> Access control: replaying alice's URLs as bob, the auditor and anonymously"
authz_status=0
python3 "$REPO_ROOT/scripts/ci/authz_check.py" --base-url "$TARGET" --cacert "$CA_CERT" \
  --sessions "$sessions_dir/sessions.json" \
  --urls "$REPORT_DIR/zap-urls.txt" --report "$REPORT_DIR/authz-report.json" || authz_status=$?

if [ "$gate_status" -ne 0 ] || [ "$authz_status" -ne 0 ]; then
  echo "DAST failed: ZAP gate status $gate_status, access control test status $authz_status." >&2
  exit 1
fi
