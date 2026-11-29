# Security policy

The build fails on any exposed secret and on any high-impact issue that we can actually fix. This policy states what breaks the pipeline, why, which exceptions are allowed and for how long.

## What breaks the build

| Control | Tool | Build fails on | Why this threshold | Status |
| --- | --- | --- | --- | --- |
| Secret detection, with redaction | Gitleaks | Any finding in the working tree or Git history | One valid credential is enough for a compromise, so severity levels do not apply | Active |
| Static analysis | Semgrep, with the public packs and DocVault's own rules ([scripts/ci/semgrep/](../scripts/ci/semgrep/)) | Any `ERROR`-severity finding, or a failing test of DocVault's rules | These rules target directly exploitable classes such as injection. DocVault's rules guard the patterns behind F01, F03 and F04, which the public packs missed. Lower severities produce more false positives, and blocking on them would encourage blanket exceptions | Active |
| Dependencies | Trivy | `HIGH` or `CRITICAL` with a fix available | These can lead to remote compromise or data loss, and an upgrade path exists. Blocking on unfixable issues would stop delivery with no action available to the developer | Active |
| Container image | Trivy | `HIGH` or `CRITICAL` with a fix available | Same reasoning as dependencies. It also covers operating-system packages that a dependency scan cannot see | Active |
| Deployment files | Checkov | Any failed check on the Dockerfile or Kubernetes manifests | These files are ours and small, and each failure can be fixed by a configuration change without waiting for anyone | Active |
| Dynamic testing, after deployment to a throwaway kind cluster | OWASP ZAP, then an access control test ([authz_check.py](../scripts/ci/authz_check.py)) | Any `High` risk alert; a ZAP report that is missing, empty or never reached a document page (the scan did not run signed in); any URL that alice can open and bob, the auditor or an anonymous visitor can open too, or any refused or unexpected answer on the role pages | This covers exploitable behavior on the running application, such as SQL injection. `Medium` alerts are often missing headers and are tracked instead of blocking | Active |
| Supply chain, at deployment (same job as ZAP) | syft, cosign, Kyverno | Kyverno admitting an unsigned DocVault image in the deploy's check, or refusing the deploy itself: the app image not signed with this deploy's key or without a signed SBOM, or any image in the `docvault` namespace not taken from the local registry by digest | Pinning by digest stops a tag from being moved to another image after review, and the signature proves the cluster runs the image this run built and described in its SBOM. The SBOM is kept as a CI artifact for audit and later vulnerability lookups | Active |
| Runtime detection, after deployment (same job as ZAP) | Application alerts and Falco | Any application alert DV-A1 to DV-A4, or Falco rule DV-R1 to DV-R3, that does not fire when its demo triggers it; or any DocVault Falco alert during a normal deploy | Detection that silently stops working gives false confidence, and a noisy rule gets ignored. Both are checked on every run. DV-R4 is reported but not required | Active |

## Keeping dependencies current

[Dependabot](../.github/dependabot.yml) opens weekly pull requests for the Python packages, the GitHub Actions and the Docker base image. It waits 14 days after a release, like the project's own pinning rule, so a bad release has time to be noticed; security updates are not delayed. Its pull requests must pass the same required checks as any other change. Dependabot alerts and security updates are enabled in the repository settings (2026-11-24).

## Deliberately vulnerable version

The initial version is expected to fail this pipeline. Those failures are kept as evidence, and no exception is used to make that version pass.

## Exceptions

An exception is allowed only when all of these are recorded in the register below: the finding, the reason, a compensating control, an owner and an expiry date.

| Finding type | Exception allowed? | Maximum duration | Reason |
| --- | --- | --- | --- |
| Real secret | No | None | Revoke it first, then purge it from history |
| Secret false positive | Yes, by fingerprint | Reviewed before final submission | The value is confirmed not to be a credential |
| ZAP false positive | Yes, filtered by rule, path and parameter in the ZAP plan | Reviewed before final submission | The code path is read and shown not to be vulnerable; the filter is as narrow as possible |
| Critical, fix available | No | None | Upgrading is cheaper than accepting the risk |
| Critical, no fix available | Yes | 7 days | Enough time to mitigate or replace the component, while keeping the exposure short |
| High | Yes | 14 days | Allows for an upgrade that breaks compatibility, provided a compensating control is in place |
| ZAP `Medium` alert | Yes | 30 days | Usually hardening rather than direct exploitation |

These durations are judgments sized to a short project and are not an external benchmark. No exception may remain open at final submission.

Each exception is approved by a team member other than its author, normally M2 (CI and secrets), in the pull request that adds it. Only the repository owner has write access on GitHub and pull requests need no approval there, so this separation of duties is a team rule, not enforced by GitHub. This is a known weakness.

## Exception register

Open exceptions:

| ID | Finding | Reason | Compensating control | Owner | Expires |
| --- | --- | --- | --- | --- | --- |
| E3 | ZAP rule 40018 (SQL Injection), `POST /account/*`, parameter `current_password`: false positive | The value only goes to Argon2's `verify_password`, never to SQL (`own_password_error` in `main.py`). ZAP's own wrong guesses trip the login lock (O2) between its two boolean probes, so the two pages differ ("wrong password" then "too many attempts") and ZAP reads that as an injection (CI run on PR #23, 2026-11-29) | The filter covers only this rule, path and parameter; every other SQL injection finding still blocks; Semgrep and the tests cover the query code | M3 (DAST) | Final submission |

Closed exceptions:

| ID | Finding | Closed | How |
| --- | --- | --- | --- |
| E1 | Checkov `CKV_K8S_15`: image pull policy `IfNotPresent`, not `Always`, on both workloads, because images were loaded into kind with no registry to pull from | 2026-11-29 | `deploy.sh` runs a local registry for the cluster; both workloads pull from it with `Always` |
| E2 | Checkov `CKV_K8S_43`: the app image `docvault-app:dev` referenced by tag, not digest, because a locally built image had no registry digest | 2026-11-29 | The app image is pushed to that registry and the manifest is applied with its digest (see [deploy/README.md](../deploy/README.md#supply-chain-registry-sbom-signature)) |

## Exposed secret procedure

1. Revoke or rotate the secret first, because anyone may already have copied it.
2. Confirm that the old value no longer works.
3. Purge it from Git history.
4. Run Gitleaks across the whole history to confirm it is gone.
5. Record the event in the vulnerability register.

## What this policy does not prove

A passing pipeline does not mean DocVault is secure.

- Scanners do not reliably find business-logic flaws such as broken access control. F01 is covered by the pytest suite (`Tests (pytest)` in CI), which signs in as two users.
- The public Semgrep rule packs missed two planted flaws, F03 (XSS) and F04 (path traversal), at every severity. ZAP found both. DocVault's own rules now catch F01, F03 and F04 on the baseline, but they were written after the flaws were known: they guard against regressions, they do not prove these flaws were predictable.
- Semgrep's `WARNING` and `INFO` rules are not run in the blocking stage.
- Semgrep rule packs are downloaded at scan time and are not version-pinned, so results can change between runs.
- Checkov's "any failed check" threshold includes checks that are good practice rather than security, such as liveness probes. Any that does not fit is handled through a recorded exception, not by lowering the threshold.
- Checkov reads the committed manifests, where the app image's digest is a placeholder of zeros that `deploy.sh` replaces at deploy time. Checkov therefore checks that a digest is used, not which one; `deploy.sh` and the Kyverno policies check the real one.
- The image scan only covers the application image. The PostgreSQL image is copied as-is by digest and is neither scanned nor signed.
- The signing key is generated for each deploy and deleted at its end. A signature proves that the image the cluster admits is the one that run built, not who built it or from which commit: it is not a release-signing key, and anyone who can run `deploy.sh` can sign. The production way is keyless signing in CI (Sigstore: a short-lived certificate tied to the workflow's identity, recorded in a public transparency log), with Kyverno checking that identity. Signing here is offline, so there is no transparency log entry either.
- Kyverno checks signatures when a pod is admitted only. A pod already running is not re-checked.
- The local registry has no TLS and no authentication. It is reachable only from the machine running the cluster and is deleted with it.
- Kyverno publishes no checksum for `install.yaml` in v1.19.2. `deploy.sh` checks it against a SHA-256 recorded on first download, which only proves the file has not changed since then.
- The Kyverno policies use the `kyverno.io/v1` `ClusterPolicy` format, which Kyverno 1.19 marks as deprecated in favour of CEL-based policies. It still works; migrating is future work.
- Kyverno and the network policies are tested on kind only. Whether a given cluster enforces network policies depends on its network plugin.
- Checkov exceptions are recorded as `checkov.io/skip` annotations on the resources, which point to the register above. Anyone who can edit a manifest can add one, so each new annotation must be reviewed in the pull request.
- `--ignore-unfixed` hides vulnerabilities that have no fix yet. A critical issue with no fix does not fail the build.
- Vulnerability scanners only find publicly known issues.
- ZAP only tests the pages and inputs it reaches, as the single test user `alice`. The access control test that follows it replays alice's URLs as other users, which catches F01 (54 findings on the baseline); it only checks status codes and the document lists, only alice owns resources, and admin pages are not replayed (two-factor sign-in).
- Every night (02:17 UTC) the whole pipeline runs again on `main`, so a vulnerability published for unchanged code is found within a day; GitHub e-mails the owner when that run fails.
- ZAP did not report the stored XSS in document titles, only the reflected one.
- ZAP's attacks on the sign-in and account forms lock its own account (`alice`) through the O2 login lock. Until 2026-11-29 ZAP signed in itself; once locked it could not sign in again, and after enough failures it stopped and discarded its results while still reporting success, so the gate could pass on a partial or empty report. ZAP is now given alice's session, opened by `dast.sh` before the scan (a session keeps working while the name is locked), it is never given the password, and the gate fails if the report is empty or never reached a document page. Scans before that date may have covered less than they reported.
- ZAP does not check the server's certificate: it is an attack proxy and has no option to trust a given CA. The target is fixed to 127.0.0.1, and every other client (curl, the access control test, the demos) checks the certificate against the deploy's CA.
- HTTPS covers the kind cluster only, with a certificate authority made for each deploy. Docker Compose stays on plain HTTP for local development, and a real deployment would need a public CA (for example ACME through cert-manager).
- The ZAP environment is a throwaway kind cluster, not the final deployment. Hardening differences between the two are not tested.
