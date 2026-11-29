# Deployment

Kubernetes manifests, Kyverno admission policies, the security dashboard and the local registry configuration for DocVault.

## Hardening (F07 fix)

The baseline manifests (tag `v0-vulnerable`) had no hardening. They are now hardened:

- [`k8s/`](k8s/): both workloads run as UID 10001 with no privilege escalation, no capabilities, the default seccomp profile, a read-only root filesystem, no service account token, resource limits, probes and passwords mounted as files. Network policies deny all traffic except users to the app and the app to the database.
- [`kyverno/`](kyverno/): admission policies that reject any pod outside these rules, in every namespace except the system ones and `falco` (see [Runtime detection](#runtime-detection-falco)); `log-collector` is excluded from the service account token rule only (see [Security dashboard](#security-dashboard)). [`kyverno/supply-chain.yaml`](kyverno/supply-chain.yaml) also requires a signed DocVault image, and images from the local registry by digest (see [Supply chain](#supply-chain-registry-sbom-signature)).
- The app serves HTTPS only, with a certificate from a certificate authority made for each deploy (see [HTTPS](#https)).
- [`monitoring/`](monitoring/): the optional security dashboard, Loki, Grafana Alloy and Grafana, hardened the same way (see [Security dashboard](#security-dashboard)).

Checkov passes with no exception. The two it used to have (E1, E2: pull policy not `Always`, app image not pinned by digest) came from having no image registry, and were closed by adding one.

## Deploying locally

[`scripts/ci/deploy.sh`](../scripts/ci/deploy.sh) deploys to a throwaway [kind](https://kind.sigs.k8s.io/) cluster. CI runs the same script before the ZAP scan. It also installs Kyverno and the policies, and Falco. It needs Docker on Linux x86_64 (WSL works). It downloads pinned versions of kind, kubectl, Helm, the Falco chart, syft, cosign and crane and checks their checksums, so nothing else needs installing.

```bash
set -a; . ./.env; set +a          # test passwords, never committed
scripts/ci/deploy.sh up            # cluster, image, deploy, smoke test
```

`up` then runs these checks, and stops at the first failure:

1. Kyverno must refuse a pod with no security context and an image referenced by a local tag.
2. Kyverno must refuse a fully compliant pod whose DocVault image was pushed without this deploy's signature, and admit the same pod with the signed image.
3. The database must not answer a pod from another namespace.
4. `/healthz` must answer over HTTPS with a certificate that verifies against this deploy's CA, must not verify without it, and plain HTTP must not be served; the test user `alice` must be able to sign in and get a session cookie with the `Secure` flag, and the response must carry `Strict-Transport-Security` (see [HTTPS](#https)).
5. Falco must have raised no DocVault alert during all of this (see [Runtime detection](#runtime-detection-falco)).

With `DEPLOY_DASHBOARD=1` (the default), `up` also installs the [security dashboard](#security-dashboard) before the application, and waits until it answers over HTTPS. CI sets `DEPLOY_DASHBOARD=0`.

The cluster pulls the app and PostgreSQL images from its local registry (see below), by digest, with pull policy `Always`. Kyverno's and Falco's images are pulled on the host and loaded into the cluster (Falco's by digest, then tagged), because DNS inside the kind node is sometimes unreliable on WSL and the local registry needs none.

The app is then reachable on https://127.0.0.1:18000, from this machine only, and its certificate verifies against `~/.cache/docvault/clusters/docvault/ca.crt` (see [HTTPS](#https)). [`test/access.yaml`](test/access.yaml) exposes it as a node port, which the kind cluster maps to the host's loopback address. It is test access only, not part of the application deployment.

To run the authenticated ZAP scan that CI runs after the deploy (reports go to `reports/zap/`):

```bash
scripts/ci/dast.sh
```

`scripts/ci/deploy.sh logs` prints pod status, events and logs. `scripts/ci/deploy.sh down` deletes the cluster, its registry and `~/.cache/docvault/clusters/<cluster>/` (the CA certificate and the dashboard password).

An init container waits for the database and runs the migrations before the app starts.

`KIND_CLUSTER` names the cluster (default `docvault`). With a different `APP_TEST_PORT`, `DASHBOARD_PORT` and `REGISTRY_PORT`, a second cluster can run next to the first, for example `KIND_CLUSTER=docvault-2 APP_TEST_PORT=18200 DASHBOARD_PORT=13200 REGISTRY_PORT=5002 scripts/ci/deploy.sh up`. Pass the same `KIND_CLUSTER` to `logs`, `down`, the detection demo and `dashboard_check.py`, the same `KIND_CLUSTER` and `APP_TEST_PORT` to `dast.sh`, and the same `DASHBOARD_PORT` to `dashboard_check.py`.

## HTTPS

In the kind cluster the app is served over HTTPS only. Docker Compose stays on plain HTTP for local development (`http://127.0.0.1:8000`, with `SESSION_COOKIE_SECURE=false` in `docker-compose.yml`), so a developer needs no certificate.

**How.** For each deploy, `up` makes a certificate authority with `openssl` (EC P-256, valid 30 days) and has it sign two server certificates: one for the app and one for the [dashboard](#security-dashboard). Both name `127.0.0.1` and their in-cluster service name. They are stored in the Secrets `docvault-tls` and `grafana-tls`; uvicorn serves TLS itself (`--ssl-certfile`, `--ssl-keyfile` in [`k8s/20-app.yaml`](k8s/20-app.yaml)), with TLS 1.2 or later and, for TLS 1.2, only ECDHE ciphers with AES-GCM or ChaCha20. The certificate and key are mounted next to the app's other secrets, so Falco's DV-R3 reports any other process opening the key. The probes use `scheme: HTTPS` (the kubelet does not check the certificate). A pod annotation carries the CA's fingerprint, so each `up` restarts the app with its new certificate even when the image is unchanged.

This was chosen over an ingress controller or cert-manager because it adds no component, image or CRD to the cluster, and the connection is encrypted up to the app's process, with nothing in between. It is enough for one service on a test cluster; several services behind one address would justify an ingress.

**The CA.** Its private key never leaves `up`'s temporary directory and is deleted when `up` ends, so no other certificate can be issued under it. Its certificate is written to `~/.cache/docvault/clusters/<cluster>/ca.crt`, which every client of the cluster trusts explicitly. It carries name constraints (`127.0.0.1` and names under `svc` only), so trusting it cannot make any other site trusted. The certificates name `127.0.0.1`, not `localhost`: browsers ignore HSTS for IP addresses, so the cluster's HSTS header cannot later force `http://localhost:8000` (Compose) to HTTPS.

**In the app.** `SESSION_COOKIE_SECURE` keeps its default (`true`), so the session and CSRF cookies are only sent over HTTPS. The app adds `Strict-Transport-Security: max-age=31536000` to HTTPS responses only (never over Compose's HTTP).

**Who checks the certificate.**

| Client | Checks against the deploy's CA |
| --- | --- |
| `deploy.sh` smoke test | Yes (`curl --cacert`, `openssl s_client -verify_return_error -verify_ip 127.0.0.1`), and it also checks that without the CA the certificate is refused and that plain HTTP gets no answer |
| `scripts/ci/dast.sh` (its `curl` calls) and `authz_check.py` | Yes (`--cacert`, `DOCVAULT_CA_CERT` to override the path) |
| `app_detection_demo.py`, `scripts/exploits/run_all.py` | Yes, with `--cacert`; without it they use the system's CAs (or `SSL_CERT_FILE`), so they fail rather than skip the check |
| `dashboard_check.py` | Yes, for Grafana |
| ZAP | No. ZAP is an attack proxy and does not check server certificates; it has no option to trust a given CA. Its target is fixed to `127.0.0.1`, where nothing can intercept the connection |
| Kubelet probes | No (Kubernetes never checks probe certificates); they only decide readiness |

To call the app by hand: `curl --cacert ~/.cache/docvault/clusters/docvault/ca.crt https://127.0.0.1:18000/healthz`. A browser shows a warning unless the CA is imported; importing it is safe because of its name constraints, but it changes with every deploy.

**In production** the certificate would come from a public CA, usually through ACME (Let's Encrypt) with [cert-manager](https://cert-manager.io/), which also renews it; TLS would typically terminate at an ingress or gateway, with HSTS kept and, once every subdomain serves HTTPS, `includeSubDomains` and preloading. The traffic between the ingress and the pods would be encrypted too (a service mesh or cert-manager's internal CA).

## Supply chain: registry, SBOM, signature

`deploy.sh up` makes the cluster run only the image it has just built and signed, by digest.

**Local registry.** Each cluster gets its own registry: `registry:3.1.2` (distribution, pinned by digest) in a container named `<cluster>-registry` on the `kind` Docker network, configured by [`registry/config.yml`](registry/config.yml). The node and Kyverno reach it as `<cluster>-registry:5000`; the host pushes to it on `127.0.0.1:$REGISTRY_PORT` (default 5001), on the loopback interface only. It speaks plain HTTP and has no authentication: it is only reachable from this machine and holds throwaway images. The kind cluster is created with a containerd patch that reads per-registry settings from `/etc/containerd/certs.d`, where `up` declares the registry as plain HTTP. A cluster created before this change has no such patch, and `up` asks for `down` first. `down` deletes the registry with the cluster.

**Build, push, SBOM, signature.** In order:

1. `docker build`, then `docker push` to the registry. The digest the registry reports is used for everything that follows.
2. [syft](https://github.com/anchore/syft) 1.57.1 reads that digest from the registry and writes an SPDX JSON SBOM to `reports/sbom/docvault-app.spdx.json` (a CI artifact, `sbom`).
3. [cosign](https://github.com/sigstore/cosign) 3.1.4 generates a key pair for this deploy in a temporary directory (mode 700, deleted when the script ends; the private key is never written anywhere else), signs the image by digest, and attaches the SBOM as a signed in-toto attestation (`--type spdxjson`). Signing is offline: no transparency log, no signing service.
4. [crane](https://github.com/google/go-containerregistry) 0.22.1 copies PostgreSQL from Docker Hub into the registry, keeping the digest pinned in [`k8s/10-db.yaml`](k8s/10-db.yaml). That digest is the multi-platform index's, so the index is stored byte for byte with only its linux/amd64 image (about 120 MB, instead of close to 1 GB for all eight platforms); the registry configuration allows that. `up` checks that the registry reports the pinned digest. A copy already in the registry is reused.

**Digests in the manifests.** The app's digest changes with every build, so the committed manifest cannot hold it. [`k8s/20-app.yaml`](k8s/20-app.yaml) names the image `docvault-registry:5000/docvault-app@sha256:000…000` (64 zeros). `up` copies `k8s/` and `kyverno/` to its temporary directory, replaces the placeholder digest with the one just pushed and `docvault-registry:5000` with the cluster's registry, fills in the public key, and applies that copy. It refuses to apply it if a placeholder is left or if any DocVault image is not `<registry>/…@sha256:<digest>`. Applied as committed, the manifest names an image that does not exist, so nothing unsigned runs by mistake. Checkov sees digests and `imagePullPolicy: Always` on every container, so it needs no exception. Because each build has a new digest, applying the manifests rolls out a new image by itself; `up` no longer restarts the deployment.

**Kyverno.** [`kyverno/supply-chain.yaml`](kyverno/supply-chain.yaml) has two policies, enforced at admission:

| Policy | Applies to | Requires |
| --- | --- | --- |
| `verify-docvault-image` | Pods using `<registry>/docvault-app*`, in every namespace except the excluded ones | A cosign signature made with this deploy's public key (embedded in the policy by `up`), and an SPDX SBOM attestation signed with the same key. The image must already be pinned by digest: Kyverno does not turn tags into digests (`mutateDigest: false`) |
| `require-image-digest` | Every pod in the `docvault` namespace | Every container image, init containers included, from `<registry>/` and referenced by `@sha256:` |

Kyverno loads the SBOM attestation (about 2.5 MB) into the policy's context, which it caps at 2 MiB by default against memory exhaustion, so `up` raises that cap to 8 MiB (`maxContextSize` in the `kyverno` ConfigMap). Checking the signature and the attestation takes Kyverno a few seconds per admission; later checks of the same digest are cached.

Check 1 shows `require-image-digest` refusing a local tag. Check 2 builds a copy of the app image with one extra label (so a different digest), pushes it unsigned, as someone without the key could, and asks the API server to create a compliant pod with it (`--dry-run=server`): Kyverno must refuse it with `verify-docvault-image`, then admit the same pod with the signed digest. The real deploy then goes through the same policies. To check the signature by hand, take the public key from the policy (the key pair's files are deleted when `up` ends) and use the cosign that `deploy.sh` downloaded (`~/.cache/docvault/bin/cosign-v3.1.4`):

```bash
kubectl --context kind-docvault get clusterpolicy verify-docvault-image \
  -o jsonpath='{.spec.rules[0].verifyImages[0].attestors[0].entries[0].keys.publicKeys}' > /tmp/docvault.pub
cosign verify --key /tmp/docvault.pub --insecure-ignore-tlog localhost:5001/docvault-app@<digest>
```

Known limits:

- The key is made per deploy and lives only for its duration. It proves that the image Kyverno admits is the one this run built, not who built it or from which commit: it is not a release-signing key. Production would sign in CI with keyless signing (Sigstore: a short-lived certificate tied to the CI workflow's identity, recorded in a transparency log) and have Kyverno check that identity.
- Kyverno checks signatures at admission only (`background: false`); pods already running are not re-checked when the policy changes. A second `up` on the same cluster makes a new key and signs the image again, so the previous signatures stay in the registry but no longer satisfy the policy.
- PostgreSQL is pinned and copied by digest but not signed and not scanned; `verify-docvault-image` only covers the DocVault image. Kyverno's and Falco's own images are loaded, not pulled from the registry.
- The registry has no TLS or authentication, which is acceptable only because it is reachable from this machine alone.
- The SBOM lists what syft finds in the image; it is evidence for audit and vulnerability lookup, not a guarantee that nothing else is inside.

## Runtime detection (Falco)

Kyverno and the network policies prevent; [Falco](https://falco.org/) detects what still happens inside the running containers. `deploy.sh up` installs it in the cluster before the application, so the whole deploy is watched:

- Falco 0.45.2, from its Helm chart 9.2.2 rendered with `helm template` (Helm 4.3.1) and [`falco/values.yaml`](falco/values.yaml). Helm, the chart and the image are pinned and checked by SHA-256 or digest.
- The modern eBPF probe: no kernel module, nothing downloaded at start-up. It needs a kernel with BTF (`/sys/kernel/btf/vmlinux`), which WSL2 and GitHub's Ubuntu runners have.
- Container and pod names come from the kind node's containerd (`/run/containerd/containerd.sock`).
- Falco's default rules, plus the DocVault rules in [`falco/docvault_rules.yaml`](falco/docvault_rules.yaml). Alerts are JSON lines on Falco's standard output (`kubectl -n falco logs daemonset/falco`).
- Falco runs privileged in its own namespace, `falco`, which the Kyverno policies exclude: a node-level security agent needs that access, and nothing else runs there.

The DocVault rules only look at the `docvault` namespace. Each rule name starts with its ID, also present as a tag, so the incident response plan can refer to it.

| ID | Detects | Why it matters | How normal activity is excluded |
| --- | --- | --- | --- |
| DV-R1 | A shell (`sh`, `bash`, `dash`, `ash`...) starting in any DocVault container | `kubectl exec` or an attacker with code execution (command injection, `COPY ... FROM PROGRAM` in PostgreSQL) | The init container's exact command and PostgreSQL's entrypoint script, each as PID 1 of its container, and shells descended from `initdb` and `pg_ctl` during database creation and start-up (including `sh -c locale -a`). Shells started by the running PostgreSQL server are reported. |
| DV-R2 | Any program other than Python or uvicorn starting in the `app` container (`id`, `cat`, `curl`, `wget`, `apt`...) | Reconnaissance, data access or tools brought in. The app never starts programs. | Shells are left to DV-R1, so one command raises one alert. For DV-R1 and DV-R2, the runtime's own helpers seen inside the container are ignored: `runc init` on each `kubectl exec`, and kind's container-creation hook (`mount-product-files.sh`, with `jq` and `cp`). |
| DV-R3 | An attempt, successful or not, to open `/etc/shadow` and similar account files or a Kubernetes service account token, in any DocVault container; or to open the app's secrets (`/run/secrets/docvault/`) from any process other than the app | Credential access. A failed attempt counts: the app runs as UID 10001 and has no token, so a real attacker would fail too. | The app's own process (PID 1 in its container, uvicorn runs a single process) reads its secrets at start-up. The init container and PostgreSQL are not covered by the secrets part, because several of their start-up processes read secrets. |
| DV-R4 | A connection attempt from the `app` container to anything other than port 5432 (PostgreSQL) or 53 (DNS) on a private address | Exfiltration, a reverse shell or downloading tools. The network policy blocks it, but does not record it. | Loopback is ignored. |

At the end of `up`, check 4 makes sure the rules are quiet: the deploy (database creation, migrations, seeding), the checks and the smoke test must raise no DocVault alert.

[`scripts/security/detection-demo.sh`](../scripts/security/detection-demo.sh) proves the detection. It triggers each rule harmlessly with `kubectl exec` (a shell in the app and database containers, `id`, `cat /etc/shadow`, the token path, opening the secret file without reading it, a connection to the documentation address 203.0.113.10), then reads Falco's alerts and prints `DETECTED` or `MISSED` for each, with the matching alert. It fails if a DV-R1 to DV-R3 check is missed. CI runs it after the ZAP scan, which also lists any DocVault alert the scan's attacks raised. The alerts are saved in `reports/falco/` (a CI artifact).

```bash
scripts/security/detection-demo.sh
```

Known limits:

- Falco sees every system call on the machine's kernel, not only the kind cluster's. With two kind clusters on one machine, each cluster's Falco also sees the other's containers, but without their names, so the DocVault rules, which need the namespace, only match their own cluster.
- Names can be faked: a shell copied under another name escapes DV-R1 (DV-R2 still catches it in the app container, not in PostgreSQL's). A process inside the app (Python code run by an exploit within uvicorn itself) is the app's own process, so DV-R3 does not see it read the secrets; DV-R1, DV-R2 and DV-R4 still catch what such an exploit usually does next.
- DV-R4 is reported by the demo but not required, and port-based: a connection to another private address on port 5432 or 53 is not reported.
- Alerts go to Falco's log, which is lost with the pod, and, with the [security dashboard](#security-dashboard), to Loki, which lives as long as its own pod. A real deployment would forward them to lasting storage and alert routing (Falcosidekick, a SIEM).
- The modern eBPF probe needs BTF and a recent kernel (5.8 or later). Without them Falco does not start and `up` fails.

## Security dashboard

One page shows the security signals of both detection layers ([docs/runtime-detection.md](../docs/runtime-detection.md)): the application's events and alerts (DV-A1 to DV-A4, JSON lines on the app's standard output) and Falco's alerts (DV-R1 to DV-R4, JSON on Falco's standard output). `deploy.sh up` installs it when `DEPLOY_DASHBOARD=1`, the default locally. CI sets `DEPLOY_DASHBOARD=0`: the dashboard adds about 600 MB of images and about 3 minutes to a fresh deploy (measured on WSL: 546 s instead of 356 s, about 2 minutes to copy the images and 75 s to start; about 30 s on a later `up`, with the images already in the registry), and CI's detection demos already check the alerts from the logs.

**Open it** at https://127.0.0.1:13000 (`DASHBOARD_PORT`), user `admin`, with the password in `~/.cache/docvault/clusters/<cluster>/grafana-admin-password`. The home page is the dashboard "DocVault security". The certificate comes from the deploy's CA (see [HTTPS](#https)), so a browser warns unless that CA is imported.

**Stack**, in [`monitoring/`](monitoring/), all pinned by digest and copied into the cluster's local registry like PostgreSQL (multi-platform index digest, linux/amd64 only):

| Component | Version (release date) | Role | Namespace |
| --- | --- | --- | --- |
| [Loki](https://grafana.com/oss/loki/) | 3.7.10 (2026-11-13) | Stores the log lines, indexed by `job`, `namespace`, `pod` and `container`; the JSON is parsed at query time. One process, data on the pod's disk (lost with the pod), kept at most 7 days | `monitoring` |
| [Grafana Alloy](https://grafana.com/oss/alloy/) | 1.21.3 (2026-10-28) | Reads the logs of the app container and of Falco through the Kubernetes API and sends them to Loki | `log-collector` |
| [Grafana](https://grafana.com/oss/grafana/) | 12.4.15 (2026-11-10) | Serves the provisioned dashboard and its Loki data source, read-only, over HTTPS | `monitoring` |

Grafana 12.4 rather than 13.x: the 12.4 line still receives security fixes, and its image is about 300 MB instead of 500 MB.

**Panels** ([`monitoring/dashboards/docvault-security.json`](monitoring/dashboards/docvault-security.json)): totals for the selected range (application alerts, Falco alerts, failed sign-ins, refused requests); DV-A alerts over time by rule; DV-R alerts over time by rule; failed sign-ins (`login_failed`, `mfa_failed`) over time; refused requests over time by event (`document_denied`, `role_denied`, `csrf_rejected`, `login_throttled`, `invalid_session`, `mfa_required`); and the latest alerts of both layers as one table (time, layer, rule, alert, severity, and the username or address for the app, the pod and container for Falco).

**Why it reads logs through the API.** A collector usually reads `/var/log/pods` on each node, which needs root and host paths, and so the same exclusion from every Kyverno policy as Falco. Alloy instead reads logs through the Kubernetes API, as `kubectl logs` does. It then runs as UID 10001 with no capability, a read-only root filesystem and no host path, and passes the restricted Pod Security policy. What it needs is a service account token, which `disallow-service-account-token` refuses everywhere else, so that one policy excludes the `log-collector` namespace, which holds only Alloy. The token is limited by RBAC to listing pods and reading their logs in `docvault` and `falco` (a Role in each, no ClusterRole); it cannot read Secrets, change anything or see other namespaces. A namespace is excluded rather than a pod label, because Kyverno stops checking Deployments for a whole policy once a rule excludes by label. Loki and Grafana are in `monitoring`, which no policy excludes, and `require-image-digest` now covers both namespaces.

**Access.** Grafana requires a password; anonymous access and sign-up are off. Read-only anonymous access bound to 127.0.0.1 would be simpler, but every local process and user of the machine could then read usernames and addresses from the alerts, and the port is the same on a shared machine. The password is generated by `up` for each deploy (`openssl rand`), written only to that file (mode 600), given to Grafana as a mounted Secret file, and never printed. Grafana's secret key is generated the same way instead of its public default. The node port in [`test/dashboard-access.yaml`](test/dashboard-access.yaml) is mapped to 127.0.0.1 only. Port mappings are fixed when the kind cluster is created, so `up` always adds it; a cluster created before it existed needs `down` first.

**Network policies** ([`monitoring/40-network-policies.yaml`](monitoring/40-network-policies.yaml)): both namespaces deny by default. Only Alloy and Grafana reach Loki; Grafana is reachable on its HTTPS port and reaches only Loki; Alloy reaches only Loki and the API server (ports 443 and 6443, by port because the API server is not a pod). Nothing reaches the internet, so Grafana's plugin downloads, update checks and usage reports are turned off.

**Proof.** After `up`, run both demos, then the check, which signs in to Grafana's API, runs each panel's own query through Grafana over the last 24 hours, prints the counts per rule and the newest table rows, and compares the alert counts with `kubectl logs`. It fails if a rule the demos raise (DV-A1 to DV-A4, DV-R1 to DV-R3) is missing, or if Loki has fewer alerts than the pod logs.

```bash
python3 scripts/security/app_detection_demo.py --base-url https://127.0.0.1:18000 \
  --cacert ~/.cache/docvault/clusters/docvault/ca.crt \
  --logs "$HOME/.cache/docvault/bin/kubectl-v1.37.0 --context kind-docvault -n docvault logs deploy/docvault -c app"
scripts/security/detection-demo.sh
python3 scripts/security/dashboard_check.py
```

Known limits:

- Logs are kept in an `emptyDir`: a restarted Loki pod starts empty, and the dashboard covers at most the cluster's lifetime. Production would store them in object storage, with retention set by policy, outside the cluster being watched.
- Alloy reads logs through the API server; if it is down for longer than the kubelet keeps logs, lines are lost. It runs as a single replica.
- The application's alerts are also counted per process in memory (see [docs/runtime-detection.md](../docs/runtime-detection.md)); the dashboard shows them, it does not compute them. Nothing pages anyone: Grafana alerting or Falcosidekick would be the next step.
- Loki and Grafana talk plain HTTP inside the `monitoring` namespace, protected only by the network policies.

## Docker Compose after the F07 fix

The image now runs as UID 10001. A `documents` volume created by the old root image is owned by root, so uploads fail. Recreating the volumes fixes it, and deletes the local test data:

```bash
docker compose down -v && docker compose up -d --build
```
