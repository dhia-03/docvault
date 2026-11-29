"""Checks that the security dashboard shows the alerts of both layers.

Run it after `scripts/ci/deploy.sh up` (with DEPLOY_DASHBOARD=1), the
application detection demo and the Falco detection demo. It signs in to
Grafana's API as admin, over HTTPS checked against the deploy's CA, and:

1. checks that the provisioned dashboard "DocVault security" exists;
2. runs each of its panels' own Loki queries through Grafana (over the last
   WINDOW instead of the panel's time range) and prints the result: alert
   counts per rule for DV-A and DV-R, failed sign-ins and refused requests
   per event, and the newest rows of the "Latest alerts" table;
3. counts the same alerts in the pods' logs with kubectl, and fails if a
   rule the demos raise (DV-A1 to DV-A4, DV-R1 to DV-R3) is missing from
   Loki, or if Loki has fewer alerts than the pods' current logs (lost lines).

Usage:
    python3 scripts/security/dashboard_check.py
Environment: KIND_CLUSTER (default docvault) and DASHBOARD_PORT (default
13000), as given to deploy.sh. The admin password is read from the file
deploy.sh wrote and is never printed or passed on a command line.
Only the standard library is used. Exit status: 0 passed, 1 failed.
"""

import base64
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

CLUSTER = os.environ.get("KIND_CLUSTER", "docvault")
PORT = os.environ.get("DASHBOARD_PORT", "13000")
BASE = f"https://127.0.0.1:{PORT}"
STATE_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "docvault" / "clusters" / CLUSTER
REPO_ROOT = Path(__file__).resolve().parents[2]
DASHBOARD_UID = "docvault-security"
WINDOW = "24h"
# The rules the two demos must raise; DV-R4 is optional there too.
REQUIRED = ("DV-A1", "DV-A2", "DV-A3", "DV-A4", "DV-R1", "DV-R2", "DV-R3")
DV_R = re.compile(r'"rule":"(DV-R\d+)')


def kubectl() -> list[str]:
    version = re.search(r'^KUBECTL_VERSION="([^"]+)"', (REPO_ROOT / "scripts/ci/deploy.sh").read_text(), re.M)
    path = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "docvault/bin" / f"kubectl-{version.group(1)}"
    return [str(path), "--context", f"kind-{CLUSTER}"]


class Grafana:
    def __init__(self) -> None:
        password = (STATE_DIR / "grafana-admin-password").read_text().strip()
        self.auth = "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()
        self.tls = ssl.create_default_context(cafile=str(STATE_DIR / "ca.crt"))

    def get(self, path: str, **params: str) -> dict:
        url = BASE + path + ("?" + urllib.parse.urlencode(params) if params else "")
        request = urllib.request.Request(url, headers={"Authorization": self.auth})
        with urllib.request.urlopen(request, context=self.tls, timeout=60) as response:
            return json.load(response)

    def loki(self, endpoint: str, **params: str) -> list[dict]:
        # Grafana's data source proxy: the query goes through Grafana to Loki,
        # as the dashboard's do. Loki itself is not reachable from the host.
        body = self.get(f"/api/datasources/proxy/uid/loki/loki/api/v1/{endpoint}", **params)
        return body["data"]["result"]


def metric_counts(grafana: Grafana, expr: str) -> dict[str, int]:
    expr = expr.replace("$__auto", WINDOW).replace("$__range", WINDOW)
    counts = {}
    for sample in grafana.loki("query", query=expr):
        key = ",".join(sample["metric"].values()) or "total"
        counts[key] = int(float(sample["value"][1]))
    return counts


def latest_rows(grafana: Grafana, expr: str, limit: int = 5) -> list[tuple[int, dict]]:
    now = time.time_ns()
    streams = grafana.loki("query_range", query=expr, limit=str(limit), direction="backward",
                           start=str(now - 24 * 3600 * 10**9), end=str(now))
    rows = [(int(ts), stream["stream"]) for stream in streams for ts, _ in stream["values"]]
    return sorted(rows, key=lambda row: row[0], reverse=True)[:limit]


def pod_log_counts() -> Counter:
    """Alerts per rule in the current pods' logs, as kubectl logs shows them."""
    counts: Counter = Counter()
    app = subprocess.run([*kubectl(), "-n", "docvault", "logs", "deploy/docvault", "-c", "app", "--tail=-1"],
                         capture_output=True, text=True, check=True).stdout
    for line in app.splitlines():
        if '"security_alert"' in line:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("event") == "security_alert":
                counts[record["rule"]] += 1
    falco = subprocess.run([*kubectl(), "-n", "falco", "logs", "-l", "app.kubernetes.io/name=falco",
                            "-c", "falco", "--tail=-1"], capture_output=True, text=True, check=True).stdout
    for line in falco.splitlines():
        match = DV_R.search(line)
        if match and line.startswith("{"):
            counts[match.group(1)] += 1
    return counts


def main() -> int:
    try:
        grafana = Grafana()
        health = grafana.get("/api/health")
        dashboard = grafana.get(f"/api/dashboards/uid/{DASHBOARD_UID}")["dashboard"]
    except (OSError, urllib.error.URLError) as error:
        print(f"Cannot reach the dashboard on {BASE}: {error}", file=sys.stderr)
        return 1
    print(f"==> Grafana {health.get('version')} on {BASE} (certificate verified against {STATE_DIR / 'ca.crt'})")
    print(f"    dashboard: {dashboard['title']} ({len(dashboard['panels'])} panels), signed in as admin")

    print(f"==> The dashboard's panels, queried through Grafana over the last {WINDOW}")
    in_loki: Counter = Counter()
    for panel in dashboard["panels"]:
        for target in panel["targets"]:
            expr = target["expr"]
            if panel["type"] == "table":
                rows = latest_rows(grafana, expr)
                print(f"    {panel['title']} [{target['refId']}]: newest {len(rows)} rows")
                for ts, labels in rows:
                    when = time.strftime("%H:%M:%S", time.gmtime(ts / 1e9))
                    print(f"      {when}Z  {labels.get('rule', '?'):6} {labels.get('layer', ''):11} "
                          f"{labels.get('who', ''):40} {labels.get('alert', '')}")
                continue
            counts = metric_counts(grafana, expr)
            shown = ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "none"
            print(f"    {panel['title']}: {shown}")
            if panel["type"] == "timeseries" and "(DV-" in panel["title"]:
                in_loki.update({k: v for k, v in counts.items() if k.startswith("DV-")})

    print("==> Alerts per rule: in Loki (dashboard) and in the pods' current logs (kubectl logs)")
    in_pods = pod_log_counts()
    failed = []
    for rule in sorted(set(in_loki) | set(in_pods) | set(REQUIRED)):
        note = ""
        if rule in REQUIRED and not in_loki[rule]:
            note = "  MISSING from the dashboard"
            failed.append(rule)
        elif in_loki[rule] < in_pods[rule]:
            note = "  FEWER than in the pod logs"
            failed.append(rule)
        print(f"    {rule}: {in_loki[rule]:4} in Loki, {in_pods[rule]:4} in pod logs{note}")
    if failed:
        print(f"Dashboard check failed for {', '.join(failed)}. Run both detection demos first.", file=sys.stderr)
        return 1
    print("Every alert the demos raised reached the dashboard.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
