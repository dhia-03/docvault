#!/usr/bin/env bash
# Live demo for the defence: one command deploys DocVault to a local kind
# cluster and shows, step by step, that the planted flaws are fixed, that
# the cluster refuses unsafe or unsigned pods, and that attacks are
# detected and reach the security dashboard.
#
# Usage: scripts/demo.sh [--no-pause] [--with-dast] [--down]
#   --no-pause   run every step without waiting for Enter
#   --with-dast  also run the authenticated ZAP scan and the access control
#                test (about 7 more minutes)
#   --down       delete the cluster at the end
#   Reads POSTGRES_PASSWORD, SEED_PASSWORD and SECRET_KEY from .env (local,
#   ignored by Git) unless they are already set. Nothing secret is printed.
#   KIND_CLUSTER, APP_TEST_PORT and DASHBOARD_PORT are passed on to
#   deploy.sh. A first run takes about 10 minutes, a later one about 5.
set -euo pipefail

REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

PAUSE=1
WITH_DAST=0
DOWN=0
for arg in "$@"; do
  case "$arg" in
    --no-pause) PAUSE=0 ;;
    --with-dast) WITH_DAST=1 ;;
    --down) DOWN=1 ;;
    *) sed -n '7,15p' "$0" >&2; exit 2 ;;
  esac
done

if [ -z "${SEED_PASSWORD:-}" ] && [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091 # Local file, not in the repository.
  . ./.env
  set +a
fi
: "${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD (or create .env from .env.example)}"
: "${SEED_PASSWORD:?Set SEED_PASSWORD}" "${SECRET_KEY:?Set SECRET_KEY}"

export KIND_CLUSTER="${KIND_CLUSTER:-docvault}"
export APP_TEST_PORT="${APP_TEST_PORT:-18000}"
export DASHBOARD_PORT="${DASHBOARD_PORT:-13000}"
export DEPLOY_DASHBOARD=1
TARGET="https://127.0.0.1:$APP_TEST_PORT"
STATE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/docvault/clusters/$KIND_CLUSTER"
CA_CERT="$STATE_DIR/ca.crt"
KUBECTL="${XDG_CACHE_HOME:-$HOME/.cache}/docvault/bin/kubectl-v1.37.0"
# The same versions as backend/requirements*.txt.
PYTHON=(uv run --quiet --no-project --python 3.12 --with httpx==0.28.1 --with itsdangerous==2.2.0 python)

step=0
results=()
section() {
  step=$((step + 1))
  printf '\n\033[1m=== Step %s: %s\033[0m\n' "$step" "$1"
  printf '%s\n' "${@:2}" | sed 's/^/    /'
  if [ "$PAUSE" = "1" ]; then
    read -r -p "    Press Enter to run it... " _
  fi
}
record() { results+=("$(printf '%-44s %s' "$1" "$2")"); }
run_step() {
  local name="$1"
  shift
  if "$@"; then record "$name" "OK"; else record "$name" "FAILED"; fi
}

section "Deploy to a throwaway kind cluster" \
  "Builds the image, signs it and attaches its SBOM, then deploys over HTTPS." \
  "Watch for: Kyverno refusing a root pod and an unsigned image, the network" \
  "policy blocking other pods from the database, and the certificate check."
run_step "Deploy, admission and HTTPS checks" bash scripts/ci/deploy.sh up

section "Replay the attacks on the planted flaws" \
  "The same exploits that worked on tag v0-vulnerable, now against the fixed app." \
  "Expected: no flaw exploitable (F06 and F07 are shown by the scans and Kyverno)."
run_step "Exploits on the fixed app" \
  "${PYTHON[@]}" scripts/exploits/run_all.py --base-url "$TARGET" --cacert "$CA_CERT"

section "Application detection (DV-A1 to DV-A4)" \
  "Brute force, document probing, admin probing and a forged session." \
  "Expected: each alert appears in the app's logs."
run_step "Application alerts" \
  "${PYTHON[@]}" scripts/security/app_detection_demo.py --base-url "$TARGET" --cacert "$CA_CERT" \
  --logs "$KUBECTL --context kind-$KIND_CLUSTER -n docvault logs deploy/docvault -c app"

section "Runtime detection with Falco (DV-R1 to DV-R4)" \
  "A shell in the app container, an unexpected program, reads of the secrets." \
  "Expected: Falco raises each rule."
run_step "Falco alerts" bash scripts/security/detection-demo.sh

section "Security dashboard" \
  "Checks that every alert from steps 3 and 4 reached Loki, through Grafana's API."
run_step "Dashboard has every alert" python3 scripts/security/dashboard_check.py

if [ "$WITH_DAST" = "1" ]; then
  section "Authenticated ZAP scan and access control test" \
    "ZAP attacks the app as alice; then alice's URLs are replayed as bob," \
    "the auditor and anonymously. Expected: no High alert, no access granted."
  run_step "ZAP and access control test" bash scripts/ci/dast.sh
fi

printf '\n\033[1m=== Summary\033[0m\n'
printf '    %s\n' "${results[@]}"
cat <<EOF

    App:        $TARGET  (alice, bob, auditor, admin; password SEED_PASSWORD in .env; admin sets up 2FA at first sign-in)
    Dashboard:  https://127.0.0.1:$DASHBOARD_PORT  (user admin, password in $STATE_DIR/grafana-admin-password)
    Browsers warn about the certificate unless $CA_CERT is imported; it changes with every deploy.
EOF

if [ "$DOWN" = "1" ]; then
  bash scripts/ci/deploy.sh down
else
  echo "    Delete the cluster afterwards with: scripts/ci/deploy.sh down"
fi

case "${results[*]}" in *FAILED*) exit 1 ;; esac
