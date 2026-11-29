#!/usr/bin/env bash
# Deploys DocVault to a throwaway kind cluster on this machine, for DAST and
# demos. CI and local runs use this same script.
#
# Usage: scripts/ci/deploy.sh [up|logs|down]
#   up    create the cluster and its local registry if needed, build the
#         app image, push it to the registry, write its SBOM to reports/sbom/,
#         sign it and the SBOM with a key pair made for this deploy, copy the
#         pinned PostgreSQL image to the registry, make a certificate
#         authority and the HTTPS certificates for this deploy, install
#         Kyverno and its policies, install Falco and the DocVault detection
#         rules, install the security dashboard (if DEPLOY_DASHBOARD=1), check
#         that a non-compliant pod and an unsigned image are rejected, deploy
#         by digest, check the network policies, check that the app answers
#         over verified HTTPS only and that a test user gets a Secure session
#         cookie, then check that Falco raised no DocVault alert during all
#         of that.
#         Needs POSTGRES_PASSWORD, SEED_PASSWORD and SECRET_KEY in the
#         environment.
#         The app is then reachable on https://127.0.0.1:$APP_TEST_PORT only,
#         with the certificate authority in $STATE_DIR/ca.crt (printed), and
#         the dashboard on https://127.0.0.1:$DASHBOARD_PORT.
#   logs  print pod status, events and logs, for debugging a failed deploy
#   down  delete the cluster, its registry and its state directory
#
# KIND_CLUSTER names the cluster (default docvault), so a second cluster, on
# another APP_TEST_PORT, DASHBOARD_PORT and REGISTRY_PORT, can run next to
# the first one.
# DEPLOY_DASHBOARD=1 (the default) installs the security dashboard: Loki,
# Grafana Alloy and Grafana (deploy/monitoring/). CI sets 0, because it adds
# about 600 MB of images and a few minutes, and CI checks the alerts directly.
set -euo pipefail

CLUSTER="${KIND_CLUSTER:-docvault}"
NAMESPACE="docvault"
APP_IMAGE="docvault-app:dev" # Local tag of the build, on the host only.
APP_REPO="docvault-app"
APP_TEST_PORT="${APP_TEST_PORT:-18000}"
NODE_PORT=30080 # Must match deploy/test/access.yaml.
DEPLOY_DASHBOARD="${DEPLOY_DASHBOARD:-1}"
DASHBOARD_PORT="${DASHBOARD_PORT:-13000}"
DASHBOARD_NODE_PORT=30300 # Must match deploy/test/dashboard-access.yaml.
MONITORING_NAMESPACE="monitoring"
COLLECTOR_NAMESPACE="log-collector"
# What the host keeps about a cluster while it exists: the certificate of
# this deploy's certificate authority, which dast.sh and the demos trust,
# and the dashboard's admin password. `down` deletes it.
STATE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/docvault/clusters/$CLUSTER"
CA_CERT="$STATE_DIR/ca.crt"
DASHBOARD_PASSWORD_FILE="$STATE_DIR/grafana-admin-password"

# Each cluster gets its own local registry, a container on the kind Docker
# network named after the cluster. The node and Kyverno reach it by that name
# on port 5000; the host pushes to it on 127.0.0.1:$REGISTRY_PORT. Both names
# lead to the same storage, so a digest is the same through either.
REGISTRY_NAME="$CLUSTER-registry"
REGISTRY_HOST="$REGISTRY_NAME:5000"
REGISTRY_PORT="${REGISTRY_PORT:-5001}"
REGISTRY_PUSH="localhost:$REGISTRY_PORT"
# The committed manifests and policies name the default cluster's registry
# and a placeholder app digest; see render_manifests().
MANIFEST_REGISTRY="docvault-registry:5000"
PLACEHOLDER_DIGEST="sha256:0000000000000000000000000000000000000000000000000000000000000000"
# Days the deploy's certificate authority and certificates are valid. Each
# `up` makes new ones; a cluster kept longer needs another `up`.
CERT_DAYS=30

# Pinned tools, verified against the checksums published with each release.
KIND_VERSION="v0.33.0"
KIND_SHA256="aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d"
KUBECTL_VERSION="v1.37.0"
KUBECTL_SHA256="6129359f4e1f3848a5572ccb0b26cf28b8ca08cef38c95a765b2f64a2c961a2f"
NODE_IMAGE="kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
# Kyverno publishes no checksum for install.yaml in this release, so this
# SHA-256 was recorded on first download (2026-11-23).
KYVERNO_VERSION="v1.19.2"
KYVERNO_SHA256="4f785937dc7fe49a0731108b15def1538923c73d9236255bc69d94d498037969"
# Falco is installed by rendering its Helm chart with `helm template`. Helm's
# checksum is the one published next to the release archive on get.helm.sh.
# The chart's checksum is the digest listed for it in the chart repository's
# index (https://falcosecurity.github.io/charts/index.yaml). The image is
# pulled by its digest (the multi-platform index digest) and tagged on the
# host, because an image referenced by digest in the manifest could not be
# loaded into the cluster (see up()).
HELM_VERSION="v4.3.1" # Released 2026-10-15.
HELM_SHA256="0403a88ae20913d11b10a2467b50087721fea7581736da6b9d3992f5357fe54b"
FALCO_CHART_VERSION="9.2.2" # Released 2026-10-30, for Falco 0.45.2.
FALCO_CHART_SHA256="b8a1aa984c3d513ab1639be760e6a07a9eb203d4da77a45a1512d382b6d3687d"
FALCO_IMAGE="docker.io/falcosecurity/falco:0.45.2" # Released 2026-10-29.
FALCO_IMAGE_DIGEST="sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e"
FALCO_NAMESPACE="falco"
# Supply chain. The registry image is the multi-platform index digest of the
# official image's 3.1.2 tag (distribution 3.1.2, released 2026-09-24; the
# image was last rebuilt 2026-11-11). syft, cosign and crane are checked
# against the checksums file of their GitHub release.
REGISTRY_IMAGE="docker.io/library/registry:3.1.2@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"
SYFT_VERSION="v1.57.1" # Released 2026-11-09.
SYFT_SHA256="bf52519eb57f675d47c07d43213cb6dff6449f3d6d1147ff6701ed91f44eef0c"
COSIGN_VERSION="v3.1.4" # Released 2026-10-20.
COSIGN_SHA256="424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa"
CRANE_VERSION="v0.22.1" # go-containerregistry, released 2026-09-04.
CRANE_SHA256="0ab7a1d6932a213aed964ce97666c3077fe691c8606413674a8b3e0b9ec4cda0"

REPO_ROOT="$(git rev-parse --show-toplevel)"
TOOLS_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/docvault/bin"

# Downloads a file once, refusing it unless its checksum matches.
fetch_file() {
  local path="$TOOLS_DIR/$1" sha256="$2" url="$3"
  if [ ! -f "$path" ]; then
    mkdir -p "$TOOLS_DIR"
    curl -fsSL -o "$path.tmp" "$url"
    echo "$sha256  $path.tmp" | sha256sum --check --quiet
    mv "$path.tmp" "$path"
  fi
  echo "$path"
}

fetch_tool() {
  local path
  path="$(fetch_file "$1-$2" "$3" "$4")"
  chmod +x "$path"
  echo "$path"
}

# Downloads a release archive (name, version, checksum, URL) and extracts one
# program from it (path in the archive).
fetch_archived_tool() {
  local archive path="$TOOLS_DIR/$1-$2"
  archive="$(fetch_file "$1-$2.tar.gz" "$3" "$4")"
  if [ ! -x "$path" ]; then
    tar -xzf "$archive" -O "$5" > "$path.tmp"
    chmod +x "$path.tmp"
    mv "$path.tmp" "$path"
  fi
  echo "$path"
}

setup_tools() {
  if [ "$(uname -sm)" != "Linux x86_64" ]; then
    echo "deploy.sh supports Linux x86_64 only (WSL works)." >&2
    exit 1
  fi
  KIND="$(fetch_tool kind "$KIND_VERSION" "$KIND_SHA256" \
    "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64")"
  KUBECTL_BIN="$(fetch_tool kubectl "$KUBECTL_VERSION" "$KUBECTL_SHA256" \
    "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl")"
  KYVERNO_MANIFEST="$(fetch_file "kyverno-install-$KYVERNO_VERSION.yaml" "$KYVERNO_SHA256" \
    "https://github.com/kyverno/kyverno/releases/download/$KYVERNO_VERSION/install.yaml")"
  FALCO_CHART="$(fetch_file "falco-chart-$FALCO_CHART_VERSION.tgz" "$FALCO_CHART_SHA256" \
    "https://github.com/falcosecurity/charts/releases/download/falco-$FALCO_CHART_VERSION/falco-$FALCO_CHART_VERSION.tgz")"
  HELM="$(fetch_archived_tool helm "$HELM_VERSION" "$HELM_SHA256" \
    "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz" linux-amd64/helm)"
  SYFT="$(fetch_archived_tool syft "$SYFT_VERSION" "$SYFT_SHA256" \
    "https://github.com/anchore/syft/releases/download/$SYFT_VERSION/syft_${SYFT_VERSION#v}_linux_amd64.tar.gz" syft)"
  COSIGN="$(fetch_tool cosign "$COSIGN_VERSION" "$COSIGN_SHA256" \
    "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-amd64")"
  CRANE="$(fetch_archived_tool crane "$CRANE_VERSION" "$CRANE_SHA256" \
    "https://github.com/google/go-containerregistry/releases/download/$CRANE_VERSION/go-containerregistry_Linux_x86_64.tar.gz" crane)"
  # Always target this cluster, whatever the current kubectl context is.
  KUBECTL=("$KUBECTL_BIN" --context "kind-$CLUSTER")
}

# Prints every image referenced by the given manifests.
images_in() {
  sed -nE 's/^[[:space:]]*image:[[:space:]]*"?([^"[:space:]]+)"?.*/\1/p' "$@" | sort -u
}

# Runs a command, and shows its output only if it fails.
quietly() {
  local output
  if ! output="$("$@" 2>&1)"; then
    echo "$output" >&2
    return 1
  fi
}

up() {
  : "${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD}" "${SEED_PASSWORD:?Set SEED_PASSWORD}"
  : "${SECRET_KEY:?Set SECRET_KEY (see .env.example)}"

  if "$KIND" get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
    echo "==> Using existing kind cluster '$CLUSTER'"
    if ! docker exec "$CLUSTER-control-plane" grep -q 'config_path = "/etc/containerd/certs.d"' \
      /etc/containerd/config.toml; then
      echo "Cluster '$CLUSTER' was created before the local registry existed: run '$0 down' first." >&2
      exit 1
    fi
    if [ "$DEPLOY_DASHBOARD" = "1" ] \
      && [ -z "$(docker port "$CLUSTER-control-plane" "$DASHBOARD_NODE_PORT/tcp" 2>/dev/null)" ]; then
      echo "Cluster '$CLUSTER' was created before the dashboard's port mapping existed: run '$0 down' first." >&2
      exit 1
    fi
  else
    echo "==> Creating kind cluster '$CLUSTER'"
    # Map the app's and the dashboard's test node ports to the host's
    # loopback interface only. Port mappings can only be set when the cluster
    # is created, so the dashboard's is made even when it is not installed.
    # The containerd patch makes the node read per-registry settings from
    # /etc/containerd/certs.d, where start_registry() tells it how to reach
    # the local registry.
    "$KIND" create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --wait 120s --config - <<KIND
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry]
      config_path = "/etc/containerd/certs.d"
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: $NODE_PORT
        hostPort: $APP_TEST_PORT
        listenAddress: 127.0.0.1
      - containerPort: $DASHBOARD_NODE_PORT
        hostPort: $DASHBOARD_PORT
        listenAddress: 127.0.0.1
KIND
  fi
  start_registry

  # Passwords go through files, not command-line arguments, so other
  # processes cannot read them from the process list.
  local work_dir secret_dir
  work_dir="$(mktemp -d)"
  # shellcheck disable=SC2064 # Expand now: work_dir is local to this function.
  trap "rm -rf '$work_dir'" EXIT
  secret_dir="$work_dir/secrets"
  mkdir "$secret_dir"
  printf '%s' "$POSTGRES_PASSWORD" > "$secret_dir/POSTGRES_PASSWORD"
  printf '%s' "$SEED_PASSWORD" > "$secret_dir/SEED_PASSWORD"
  printf '%s' "$SECRET_KEY" > "$secret_dir/SECRET_KEY"

  make_certificates "$work_dir/tls"

  local falco_manifest="$work_dir/falco.yaml"
  render_falco "$falco_manifest" "$work_dir/helm"

  echo "==> Building $APP_IMAGE and pushing it to $REGISTRY_NAME"
  docker build -t "$APP_IMAGE" "$REPO_ROOT/backend"
  docker tag "$APP_IMAGE" "$REGISTRY_PUSH/$APP_REPO:dev"
  docker push --quiet "$REGISTRY_PUSH/$APP_REPO:dev" >/dev/null
  # The digest the registry computed is the one everything below refers to:
  # the SBOM, the signature, Kyverno's check and the manifests.
  local app_digest
  app_digest="$("$CRANE" digest "$REGISTRY_PUSH/$APP_REPO:dev")"
  echo "    $REGISTRY_HOST/$APP_REPO@$app_digest"
  sign_app_image "$app_digest" "$work_dir/cosign"
  local mirrored=("$REPO_ROOT"/deploy/k8s/*.yaml)
  if [ "$DEPLOY_DASHBOARD" = "1" ]; then
    mirrored+=("$REPO_ROOT"/deploy/monitoring/*.yaml)
  fi
  mirror_images "$work_dir" "${mirrored[@]}"
  render_manifests "$work_dir/rendered" "$app_digest" "$work_dir/cosign/cosign.pub" \
    "$(ca_fingerprint "$work_dir/tls/ca.crt")"

  # Kyverno's and Falco's images are pulled on the host and loaded into the
  # cluster, so the cluster does not download them itself: DNS inside the
  # kind node can be unreliable (seen on WSL), and this also avoids registry
  # rate limits. The node pulls DocVault's own images from the local
  # registry instead, which needs no DNS outside the machine. Falco's image
  # is referenced by tag so that it can be loaded, and pulled here by its
  # digest, which Docker checks.
  local image
  local images=()
  while read -r image; do
    if [ "$image" = "$FALCO_IMAGE" ]; then
      docker pull --quiet --platform linux/amd64 "${FALCO_IMAGE%:*}@$FALCO_IMAGE_DIGEST" >/dev/null
      docker tag "${FALCO_IMAGE%:*}@$FALCO_IMAGE_DIGEST" "$FALCO_IMAGE"
    else
      docker pull --quiet --platform linux/amd64 "$image" >/dev/null
    fi
    images+=("$image")
  done < <(images_in "$KYVERNO_MANIFEST" "$falco_manifest")
  echo "==> Loading into the cluster: ${images[*]}"
  "$KIND" load docker-image --name "$CLUSTER" "${images[@]}"

  install_kyverno "$work_dir/rendered/kyverno"
  # Before the application, so its whole start-up is watched.
  install_falco "$falco_manifest"
  # One second early, so an alert in the same second is not missed.
  local falco_since
  falco_since="$(date -u -d '-1 second' +%Y-%m-%dT%H:%M:%SZ)"

  "${KUBECTL[@]}" apply -f "$work_dir/rendered/k8s/00-namespace.yaml"
  # Before the application too, so its first log lines are collected.
  if [ "$DEPLOY_DASHBOARD" = "1" ]; then
    install_dashboard "$work_dir/rendered/monitoring" "$work_dir/tls"
  else
    echo "==> Security dashboard not installed (DEPLOY_DASHBOARD=$DEPLOY_DASHBOARD)"
  fi

  echo "==> Deploying"
  check_admission
  check_signature "$app_digest"
  "${KUBECTL[@]}" -n "$NAMESPACE" create secret generic docvault-secrets \
    --from-file="$secret_dir" --dry-run=client -o yaml \
    | "${KUBECTL[@]}" apply -f -
  "${KUBECTL[@]}" -n "$NAMESPACE" create secret tls docvault-tls \
    --cert="$work_dir/tls/app.crt" --key="$work_dir/tls/app.key" --dry-run=client -o yaml \
    | "${KUBECTL[@]}" apply -f -
  # Each build has its own digest, so applying the manifests rolls out a new
  # image by itself, and leaves the deployment alone when the image did not
  # change.
  "${KUBECTL[@]}" apply -f "$work_dir/rendered/k8s/"
  "${KUBECTL[@]}" apply -f "$REPO_ROOT/deploy/test/access.yaml"
  "${KUBECTL[@]}" -n "$NAMESPACE" rollout status statefulset/db --timeout=300s
  "${KUBECTL[@]}" -n "$NAMESPACE" rollout status deployment/docvault --timeout=300s

  check_network_policy "$work_dir/rendered/k8s/10-db.yaml"
  smoke_test "$secret_dir/SEED_PASSWORD"
  check_falco_quiet "$falco_since"
}

# Starts the cluster's registry if it is not running, and tells the node's
# containerd to reach it over plain HTTP.
start_registry() {
  if [ "$(docker inspect -f '{{.State.Running}}' "$REGISTRY_NAME" 2>/dev/null)" = "true" ]; then
    echo "==> Using existing registry '$REGISTRY_NAME' on $REGISTRY_PUSH"
  else
    echo "==> Starting registry '$REGISTRY_NAME' ($REGISTRY_HOST, $REGISTRY_PUSH on the host)"
    docker rm -f -v "$REGISTRY_NAME" >/dev/null 2>&1 || true # A stopped one.
    docker create --name "$REGISTRY_NAME" --network kind \
      -p "127.0.0.1:$REGISTRY_PORT:5000" \
      --cap-drop ALL --security-opt no-new-privileges \
      "$REGISTRY_IMAGE" >/dev/null
    docker cp --quiet "$REPO_ROOT/deploy/registry/config.yml" "$REGISTRY_NAME:/etc/distribution/config.yml"
    docker start "$REGISTRY_NAME" >/dev/null
  fi
  local attempt
  for attempt in $(seq 30); do
    if curl -fsS -o /dev/null "http://$REGISTRY_PUSH/v2/"; then break; fi
    if [ "$attempt" -eq 30 ]; then
      echo "The registry does not answer on $REGISTRY_PUSH." >&2
      exit 1
    fi
    sleep 1
  done
  local node dir="/etc/containerd/certs.d/$REGISTRY_HOST"
  for node in $("$KIND" get nodes --name "$CLUSTER"); do
    docker exec "$node" mkdir -p "$dir"
    printf '[host."http://%s"]\n  capabilities = ["pull", "resolve"]\n' "$REGISTRY_HOST" \
      | docker exec -i "$node" cp /dev/stdin "$dir/hosts.toml"
  done
}

# Writes the SBOM of the pushed app image, then signs the image and attaches
# the SBOM as a signed attestation, with a key pair made for this deploy.
sign_app_image() {
  local digest="$1" key_dir="$2"
  local ref="$REGISTRY_PUSH/$APP_REPO@$digest" sbom="$REPO_ROOT/reports/sbom/$APP_REPO.spdx.json"

  echo "==> SBOM (syft ${SYFT_VERSION#v}, SPDX JSON): reports/sbom/${sbom##*/}"
  mkdir -p "${sbom%/*}"
  # Scanned from the registry, so the SBOM describes exactly this digest.
  SYFT_CHECK_FOR_APP_UPDATE=false SYFT_REGISTRY_INSECURE_USE_HTTP=true \
    "$SYFT" scan --quiet --source-name "$APP_REPO" "registry:$ref" -o "spdx-json=$sbom"
  echo "    $(grep -oE '"SPDXID": ?"SPDXRef-Package-' "$sbom" | wc -l) packages"

  echo "==> Signing the image and its SBOM (cosign ${COSIGN_VERSION#v}, key made for this deploy)"
  # The private key exists only in this temporary directory, readable by
  # this user only and deleted when the script ends, so it is not encrypted
  # with a password. Signing is offline: nothing goes to a transparency log
  # or a signing service, and cosign's trust root cache stays here too.
  mkdir -m 700 "$key_dir"
  local cosign_env=(env COSIGN_PASSWORD= TUF_ROOT="$key_dir/tuf")
  local offline=(--yes --tlog-upload=false --use-signing-config=false --new-bundle-format=false
    --key "$key_dir/cosign.key")
  quietly "${cosign_env[@]}" "$COSIGN" generate-key-pair --output-key-prefix "$key_dir/cosign"
  # The signature names the image as the cluster sees it, not by the
  # host-side address it was pushed to.
  quietly "${cosign_env[@]}" "$COSIGN" sign "${offline[@]}" \
    --sign-container-identity "$REGISTRY_HOST/$APP_REPO" "$ref"
  quietly "${cosign_env[@]}" "$COSIGN" attest "${offline[@]}" \
    --type spdxjson --predicate "$sbom" "$ref"
  echo "    signed: $REGISTRY_HOST/$APP_REPO@$digest"
  echo "    signature and SBOM attestation: $("$CRANE" ls "$REGISTRY_PUSH/$APP_REPO" \
    | grep -E "^${digest/:/-}\.(sig|att)$" | paste -sd ' ')"
}

# Copies the images DocVault uses but does not build (PostgreSQL, and the
# dashboard's Loki, Alloy and Grafana) from the given manifests into the
# local registry, keeping their pinned digest: the manifests name each as
# docvault-registry:5000/<name>:<tag>@<digest>, for Docker Hub's image
# <name> (an official image when <name> has no slash). Only the
# multi-platform index and its linux/amd64 image are copied;
# deploy/registry/config.yml explains why the registry accepts that.
mirror_images() {
  local work_dir="$1" ref
  shift
  while read -r ref; do
    [[ "$ref" == "$MANIFEST_REGISTRY/$APP_REPO@"* ]] && continue
    local path="${ref#"$MANIFEST_REGISTRY"/}"
    local name="${path%%[:@]*}" digest="${path#*@}" tag="${path%@*}"
    tag="${tag#*:}"
    local source="docker.io/library/$name" target="$REGISTRY_PUSH/$name"
    if [[ "$name" == */* ]]; then source="docker.io/$name"; fi
    if "$CRANE" manifest "$target@$digest" >/dev/null 2>&1; then
      echo "==> $name:$tag@$digest: already in $REGISTRY_NAME"
      continue
    fi
    echo "==> Copying $name:$tag@$digest (linux/amd64) from Docker Hub to $REGISTRY_NAME"
    local platform_digest index index_type
    platform_digest="$("$CRANE" digest --platform linux/amd64 "$source@$digest")"
    quietly "$CRANE" copy "$source@$platform_digest" "$target@$platform_digest"
    # crane checks that the index it fetches by digest matches that digest.
    # It is stored byte for byte, so the registry gives it the same digest.
    index="$work_dir/${name//\//_}-index.json"
    "$CRANE" manifest "$source@$digest" > "$index"
    index_type="$(python3 -I -c 'import json, sys; print(json.load(sys.stdin)["mediaType"])' < "$index")"
    local reference
    for reference in "$digest" "$tag"; do
      curl -fsS -o /dev/null -X PUT -H "Content-Type: $index_type" --data-binary "@$index" \
        "http://$REGISTRY_PUSH/v2/$name/manifests/$reference"
    done
    if [ "$("$CRANE" digest "$target:$tag")" != "$digest" ]; then
      echo "The copy of $name in $REGISTRY_NAME does not have the pinned digest." >&2
      exit 1
    fi
    echo "    same digest in $REGISTRY_NAME"
  done < <(images_in "$@")
}

# The committed manifests cannot know the digest of the next build, nor the
# name of a registry that only exists with the cluster, nor this deploy's
# certificate authority. Copies deploy/k8s/, deploy/monitoring/ and
# deploy/kyverno/ to a directory with the placeholders filled in: the app's
# digest, the registry's name, the deploy's public key, the fingerprint of
# its CA (a pod annotation, so a new certificate restarts the pods that
# serve it) and the dashboard's address. Applying that copy is the only way
# they are deployed.
render_manifests() {
  local out="$1" app_digest="$2" public_key="$3" ca_sha256="$4" file dir
  mkdir -p "$out/k8s" "$out/monitoring" "$out/kyverno"
  for dir in k8s monitoring; do
    for file in "$REPO_ROOT/deploy/$dir"/*.yaml; do
      sed -e "s|$MANIFEST_REGISTRY/$APP_REPO@$PLACEHOLDER_DIGEST|$REGISTRY_HOST/$APP_REPO@$app_digest|g" \
        -e "s|$MANIFEST_REGISTRY/|$REGISTRY_HOST/|g" \
        -e "s|DEPLOY_CA_FINGERPRINT|$ca_sha256|g" \
        -e "s|DASHBOARD_ROOT_URL|https://127.0.0.1:$DASHBOARD_PORT/|g" \
        "$file" > "$out/$dir/${file##*/}"
    done
  done
  # The key replaces the DEPLOY_PUBLIC_KEY line, with the same indentation.
  for file in "$REPO_ROOT"/deploy/kyverno/*.yaml; do
    sed "s|$MANIFEST_REGISTRY|$REGISTRY_HOST|g" "$file" \
      | awk -v key_file="$public_key" '
          /^[[:space:]]*DEPLOY_PUBLIC_KEY$/ {
            indent = substr($0, 1, index($0, "D") - 1)
            while ((getline line < key_file) > 0) print indent line
            close(key_file)
            next
          }
          { print }' > "$out/kyverno/${file##*/}"
  done
  if grep -rqE "$PLACEHOLDER_DIGEST|^[[:space:]]*DEPLOY_PUBLIC_KEY$|DEPLOY_CA_FINGERPRINT|DASHBOARD_ROOT_URL" "$out"; then
    echo "A placeholder was left in the rendered manifests." >&2
    exit 1
  fi
  # Everything the cluster runs for DocVault and its dashboard must come
  # from the local registry, by digest.
  local unexpected
  unexpected="$(images_in "$out"/k8s/*.yaml "$out"/monitoring/*.yaml \
    | grep -vE "^$REGISTRY_HOST/[^@]+@sha256:[0-9a-f]{64}$" || true)"
  if [ -n "$unexpected" ]; then
    echo "The rendered manifests use unexpected images: $unexpected" >&2
    exit 1
  fi
}

# Makes this deploy's certificate authority and the HTTPS certificates it
# signs, in $1: app.crt/app.key for DocVault and grafana.crt/grafana.key for
# the dashboard. The CA's certificate is copied to $CA_CERT, which the smoke
# test, dast.sh and the demos trust. Its private key stays in the temporary
# directory and is deleted when the script ends, so once the certificates are
# signed nobody can issue another one under this CA.
#
# The CA can also only vouch for 127.0.0.1 and in-cluster service names (its
# name constraints), so trusting it cannot make any other site trusted. The
# certificates name 127.0.0.1, not localhost: browsers ignore HSTS for an IP
# address, so the app's Strict-Transport-Security header cannot make a
# browser refuse Docker Compose's plain HTTP on localhost:8000 later.
make_certificates() {
  local dir="$1"
  echo "==> HTTPS: certificate authority and certificates for this deploy (valid $CERT_DAYS days)"
  mkdir -m 700 "$dir"
  quietly openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 \
    -days "$CERT_DAYS" -keyout "$dir/ca.key" -out "$dir/ca.crt" \
    -subj "/O=DocVault test/CN=DocVault $CLUSTER deploy CA $(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,permitted;IP:127.0.0.1/255.255.255.255,permitted;DNS:svc"
  issue_certificate "$dir" app docvault.docvault.svc "IP:127.0.0.1,DNS:docvault.docvault.svc"
  issue_certificate "$dir" grafana grafana.monitoring.svc "IP:127.0.0.1,DNS:grafana.monitoring.svc"
  mkdir -p "$STATE_DIR"
  cp "$dir/ca.crt" "$CA_CERT"
  echo "    CA certificate: $CA_CERT"
  echo "    SHA-256 fingerprint: $(ca_fingerprint "$CA_CERT")"
}

# Issues a server certificate signed by the deploy's CA.
#   issue_certificate DIR NAME COMMON_NAME SUBJECT_ALT_NAMES
issue_certificate() {
  local dir="$1" name="$2"
  quietly openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 \
    -keyout "$dir/$name.key" -out "$dir/$name.csr" -subj "/O=DocVault test/CN=$3"
  printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
    "extendedKeyUsage=serverAuth" "subjectAltName=$4" > "$dir/$name.ext"
  quietly openssl x509 -req -in "$dir/$name.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -days "$CERT_DAYS" -sha256 \
    -extfile "$dir/$name.ext" -out "$dir/$name.crt"
  quietly openssl verify -CAfile "$dir/ca.crt" -purpose sslserver "$dir/$name.crt"
}

# The SHA-256 fingerprint of a certificate, as lowercase hex without colons
# (it is also used as a Kubernetes annotation value).
ca_fingerprint() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 | sed -E 's/.*=//; s/://g' | tr 'A-F' 'a-f'
}

# Installs the security dashboard (deploy/monitoring/): Loki stores the
# logs, Grafana Alloy reads the app's and Falco's logs and sends them to
# Loki, and Grafana shows them, over HTTPS, on 127.0.0.1:$DASHBOARD_PORT.
install_dashboard() {
  local manifests="$1" tls_dir="$2" start="$SECONDS"
  echo "==> Installing the security dashboard (Loki, Grafana Alloy, Grafana)"
  "${KUBECTL[@]}" apply -f "$manifests/00-namespaces.yaml" >/dev/null
  # Generated for each deploy, written to a file only this user can read, and
  # never printed. The secret key replaces Grafana's well-known default.
  local secrets="$tls_dir/grafana-admin"
  mkdir -m 700 "$secrets"
  (umask 077 && openssl rand -hex 24 > "$DASHBOARD_PASSWORD_FILE")
  tr -d '\n' < "$DASHBOARD_PASSWORD_FILE" > "$secrets/admin-password"
  openssl rand -hex 32 | tr -d '\n' > "$secrets/secret-key"
  "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" create secret generic grafana-admin \
    --from-file="$secrets" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
  "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" create secret tls grafana-tls \
    --cert="$tls_dir/grafana.crt" --key="$tls_dir/grafana.key" --dry-run=client -o yaml \
    | "${KUBECTL[@]}" apply -f - >/dev/null
  "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" create configmap grafana-dashboards \
    --from-file="$REPO_ROOT/deploy/monitoring/dashboards/" --dry-run=client -o yaml \
    | "${KUBECTL[@]}" apply -f - >/dev/null
  "${KUBECTL[@]}" apply -f "$manifests/" >/dev/null
  "${KUBECTL[@]}" apply -f "$REPO_ROOT/deploy/test/dashboard-access.yaml" >/dev/null
  "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" rollout status deployment/loki --timeout=300s
  "${KUBECTL[@]}" -n "$COLLECTOR_NAMESPACE" rollout status deployment/alloy --timeout=300s
  "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" rollout status deployment/grafana --timeout=300s

  local url="https://127.0.0.1:$DASHBOARD_PORT"
  local attempt
  for attempt in $(seq 60); do
    if curl -fsS --cacert "$CA_CERT" -o /dev/null "$url/api/health" 2>/dev/null; then break; fi
    if [ "$attempt" -eq 60 ]; then
      echo "The dashboard does not answer on $url." >&2
      exit 1
    fi
    sleep 2
  done
  echo "    $url/ (certificate verified against this deploy's CA)"
  echo "    user admin, password stored in $DASHBOARD_PASSWORD_FILE"
  echo "    installed in $((SECONDS - start)) s"
}

# Renders the Falco chart into a manifest, with the DocVault rules added as a
# custom rules file. Helm only renders: it keeps no state in the cluster, and
# its configuration and cache stay in a temporary directory.
render_falco() {
  local output="$1" helm_home="$2"
  HELM_CONFIG_HOME="$helm_home/config" HELM_CACHE_HOME="$helm_home/cache" \
    HELM_DATA_HOME="$helm_home/data" \
    "$HELM" template falco "$FALCO_CHART" --namespace "$FALCO_NAMESPACE" \
    --values "$REPO_ROOT/deploy/falco/values.yaml" \
    --set "image.tag=${FALCO_IMAGE##*:}" \
    --set-file "customRules.docvault_rules\.yaml=$REPO_ROOT/deploy/falco/docvault_rules.yaml" \
    > "$output"
  # Only the image verified in up() may be deployed.
  local rendered
  rendered="$(images_in "$output")"
  if [ "$rendered" != "$FALCO_IMAGE" ]; then
    echo "The Falco manifest uses unexpected images: $rendered" >&2
    exit 1
  fi
}

install_falco() {
  local manifest="$1"
  echo "==> Installing Falco ${FALCO_IMAGE##*:} (modern eBPF probe) and the DocVault rules"
  "${KUBECTL[@]}" create namespace "$FALCO_NAMESPACE" --dry-run=client -o yaml \
    | "${KUBECTL[@]}" apply -f - >/dev/null
  "${KUBECTL[@]}" apply -f "$manifest" >/dev/null
  "${KUBECTL[@]}" -n "$FALCO_NAMESPACE" rollout status daemonset/falco --timeout=300s
  # Ready only means Falco's web server answers. Wait until the probe is
  # attached, so the deploy below is watched from its start.
  local attempt log=""
  for attempt in $(seq 30); do
    log="$("${KUBECTL[@]}" -n "$FALCO_NAMESPACE" logs daemonset/falco -c falco --tail=-1 2>/dev/null || true)"
    if grep -q "Opening 'syscall' source with modern BPF probe" <<<"$log"; then break; fi
    if [ "$attempt" -eq 30 ]; then
      echo "Falco did not start its modern eBPF probe:" >&2
      tail -n 30 <<<"$log" >&2
      exit 1
    fi
    sleep 2
  done
  grep -E "Opening 'syscall' source|docvault_rules.yaml" <<<"$log" | sed -E 's/^[^ ]+: /    /' | sort -u
}

# Proves the rules are quiet on normal activity: the deploy (init container,
# database initialisation, migrations, seeding), the checks and the smoke
# test must not raise any DocVault alert.
check_falco_quiet() {
  local since="$1" alerts
  echo "==> Falco: no DocVault alert during the deploy and the smoke test"
  # Alerts reach the log within a second or two.
  sleep 5
  alerts="$("${KUBECTL[@]}" -n "$FALCO_NAMESPACE" logs -l app.kubernetes.io/name=falco -c falco \
    --since-time="$since" --tail=-1 | grep -F '"rule":"DV-R' || true)"
  if [ -n "$alerts" ]; then
    echo "Falco raised DocVault alerts during a normal deploy (false positives):" >&2
    echo "$alerts" >&2
    exit 1
  fi
  echo "    no DV-R alert since $since"
}

install_kyverno() {
  local policies="$1"
  echo "==> Installing Kyverno $KYVERNO_VERSION and the DocVault policies"
  # Server-side apply: the CRDs are too large for client-side apply.
  "${KUBECTL[@]}" apply --server-side --force-conflicts -f "$KYVERNO_MANIFEST" >/dev/null
  "${KUBECTL[@]}" -n kyverno wait deployment --all --for=condition=Available --timeout=300s
  # Kyverno loads the SBOM attestation into a policy's context, which it caps
  # at 2 MiB by default against memory exhaustion. The app's SPDX SBOM is
  # about 2.5 MB, so the cap is raised to 8 MiB, which leaves room to grow and
  # is still small. Kyverno reads this ConfigMap while it runs.
  "${KUBECTL[@]}" -n kyverno patch configmap kyverno --type merge \
    -p '{"data":{"maxContextSize":"8Mi"}}' >/dev/null
  # The deployments report Available a little before the webhook serves, and
  # applying a policy goes through that webhook, so retry for a while.
  local attempt
  for attempt in $(seq 24); do
    if "${KUBECTL[@]}" apply -f "$policies" 2>/dev/null; then break; fi
    if [ "$attempt" -eq 24 ]; then
      "${KUBECTL[@]}" apply -f "$policies" # Show the error.
    fi
    sleep 5
  done
  "${KUBECTL[@]}" wait clusterpolicy --all --for=condition=Ready --timeout=120s
}

# Proves the policies are enforced: a pod like the baseline's, with no
# security context and its image referenced by a local tag, must be refused
# at admission.
check_admission() {
  echo "==> Kyverno: a pod with no security context and an image tag must be rejected"
  local output
  if output="$("${KUBECTL[@]}" -n "$NAMESPACE" run kyverno-check --image="$APP_IMAGE" \
    --restart=Never --dry-run=server -o name 2>&1)"; then
    echo "Kyverno admitted a non-compliant pod." >&2
    exit 1
  fi
  if ! grep -q 'admission webhook "validate.kyverno.svc' <<<"$output"; then
    echo "The pod was refused, but not by Kyverno:" >&2
    echo "$output" >&2
    exit 1
  fi
  grep -oE '(pod-security-restricted|require-read-only-root-filesystem|require-resource-limits|disallow-service-account-token|require-image-digest)' \
    <<<"$output" | sort -u | sed 's/^/    rejected by policy: /'
}

# Proves the signature check: an image pushed to the registry without this
# deploy's signature must be refused, and the signed one admitted. Both pods
# meet every other policy, so the signature is the only difference.
check_signature() {
  local signed="$1" unsigned output
  echo "==> Kyverno: an unsigned DocVault image must be refused, the signed one admitted"
  # A copy of the app image with one more label: its digest differs, and it
  # is pushed like the real one, by someone who does not have the key.
  docker build --quiet -t "$REGISTRY_PUSH/$APP_REPO:unsigned-check" - >/dev/null <<DOCKERFILE
FROM $APP_IMAGE
LABEL org.opencontainers.image.description="Unsigned copy, for the admission check in deploy.sh"
DOCKERFILE
  docker push --quiet "$REGISTRY_PUSH/$APP_REPO:unsigned-check" >/dev/null
  unsigned="$("$CRANE" digest "$REGISTRY_PUSH/$APP_REPO:unsigned-check")"

  if output="$(compliant_pod signature-check "$REGISTRY_HOST/$APP_REPO@$unsigned" \
    | "${KUBECTL[@]}" apply --dry-run=server -o name -f - 2>&1)"; then
    echo "Kyverno admitted an unsigned DocVault image." >&2
    exit 1
  fi
  if ! grep -q 'verify-docvault-image' <<<"$output"; then
    echo "The unsigned image was refused, but not by the signature policy:" >&2
    echo "$output" >&2
    exit 1
  fi
  echo "    refused: $APP_REPO@$unsigned"
  # Kyverno's reason, without the image name printed just above.
  grep -oE 'signed-by-this-deploy: .*' <<<"$output" | head -1 \
    | sed -E 's/failed to verify image [^ ]+: //; s/^/      /'

  if ! output="$(compliant_pod signature-check "$REGISTRY_HOST/$APP_REPO@$signed" \
    | "${KUBECTL[@]}" apply --dry-run=server -o name -f - 2>&1)"; then
    echo "Kyverno refused the signed DocVault image:" >&2
    echo "$output" >&2
    exit 1
  fi
  echo "    admitted: $APP_REPO@$signed (signature and SBOM attestation verified)"
}

# Prints a pod in the docvault namespace that meets every policy except,
# possibly, the signature one.
compliant_pod() {
  cat <<POD
apiVersion: v1
kind: Pod
metadata:
  name: $1
  namespace: $NAMESPACE
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: check
      image: $2
      imagePullPolicy: Always
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: 100m
          memory: 64Mi
POD
}

# Proves the network policies are enforced: a pod outside the namespace must
# not reach the database, which only accepts connections from the app.
check_network_policy() {
  echo "==> Network policy: the database must be unreachable from another namespace"
  local check_ns="netpol-check" db_image
  db_image="$(images_in "$1" | head -1)"
  "${KUBECTL[@]}" create namespace "$check_ns" --dry-run=client -o yaml | "${KUBECTL[@]}" apply -f - >/dev/null
  "${KUBECTL[@]}" -n "$check_ns" delete pod probe --ignore-not-found >/dev/null
  "${KUBECTL[@]}" -n "$check_ns" apply -f - >/dev/null <<POD
apiVersion: v1
kind: Pod
metadata:
  name: probe
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: probe
      image: $db_image
      imagePullPolicy: IfNotPresent
      # -U is needed: UID 10001 has no user entry to take a default name from.
      command: ["pg_isready", "-U", "docvault", "-h", "db.$NAMESPACE.svc.cluster.local", "-p", "5432", "-t", "5"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
      resources:
        limits:
          cpu: 100m
          memory: 64Mi
POD
  "${KUBECTL[@]}" -n "$check_ns" wait pod/probe --for=jsonpath='{.status.phase}'=Succeeded --timeout=60s >/dev/null 2>&1 \
    || "${KUBECTL[@]}" -n "$check_ns" wait pod/probe --for=jsonpath='{.status.phase}'=Failed --timeout=30s >/dev/null
  local result
  result="$("${KUBECTL[@]}" -n "$check_ns" logs probe)"
  "${KUBECTL[@]}" delete namespace "$check_ns" --wait=false >/dev/null
  if ! grep -q 'no response' <<<"$result"; then
    echo "The database answered a pod outside the namespace: $result" >&2
    exit 1
  fi
  echo "    blocked: $result"
}

# Checks that the app answers over HTTPS only, with a certificate that
# verifies against this deploy's CA, and that a test user can sign in and
# gets a session cookie with the Secure flag.
smoke_test() {
  local password_file="$1"
  local base="https://127.0.0.1:$APP_TEST_PORT"
  local tls=(--cacert "$CA_CERT")
  echo "==> Smoke test on $base"

  # The pod counts as ready once the probe answers, but the node port may
  # take a moment to route to it. Wait for /healthz.
  local ok=""
  for _ in $(seq 90); do
    if [ "$(curl -fsS "${tls[@]}" "$base/healthz" 2>/dev/null)" = "ok" ]; then ok=1; break; fi
    sleep 2
  done
  if [ -z "$ok" ]; then
    echo "Smoke test failed: /healthz did not answer over HTTPS within 3 minutes." >&2
    echo "A cluster created before the port mapping existed needs '$0 down' first." >&2
    exit 1
  fi
  echo "    /healthz answered ok over HTTPS"

  # The certificate must verify against this deploy's CA, for 127.0.0.1.
  local handshake
  if ! handshake="$(openssl s_client -brief -connect "127.0.0.1:$APP_TEST_PORT" \
    -CAfile "$CA_CERT" -verify_ip 127.0.0.1 -verify_return_error </dev/null 2>&1)" \
    || ! grep -q '^Verification: OK' <<<"$handshake"; then
    echo "Smoke test failed: the certificate does not verify against $CA_CERT:" >&2
    echo "$handshake" >&2
    exit 1
  fi
  grep -E '^(Protocol version|Ciphersuite|Peer certificate|Verification):' <<<"$handshake" \
    | sed 's/^/    /'
  echo "    issuer: $(openssl x509 -in "$CA_CERT" -noout -subject | sed 's/^subject=//')"
  # Without that CA (the system's trusted CAs only), it must not verify.
  local status=0
  curl -fsS -o /dev/null "$base/healthz" 2>/dev/null || status=$?
  if [ "$status" -ne 60 ]; then
    echo "Smoke test failed: without the deploy's CA, curl should refuse the certificate (exit 60), got $status." >&2
    exit 1
  fi
  echo "    without the deploy's CA: refused (curl exit 60, certificate not trusted)"
  # Plain HTTP on the same port must not serve the app.
  local reply
  status=0
  reply="$(curl -sS -m 10 "http://127.0.0.1:$APP_TEST_PORT/healthz" 2>&1)" || status=$?
  if [ "$status" -eq 0 ]; then
    echo "Smoke test failed: plain HTTP answered: $reply" >&2
    exit 1
  fi
  echo "    plain HTTP: no answer (curl exit $status: ${reply#curl: (*) })"

  # A successful sign-in redirects and sets the session cookie. The form
  # needs the CSRF cookie and the matching token from the login page.
  local headers jar token
  jar="$(dirname "$password_file")/cookies"
  token="$(curl -fsS "${tls[@]}" -c "$jar" "$base/login" \
    | sed -nE 's/.*name="csrf_token" value="([^"]*)".*/\1/p' | head -1)"
  headers="$(curl -sS "${tls[@]}" -o /dev/null -D - -b "$jar" "$base/login" \
    --data-urlencode "csrf_token=$token" \
    --data-urlencode "username=alice" \
    --data-urlencode "password@$password_file")"
  if ! grep -qiE '^HTTP/[0-9.]+ 30[23]' <<<"$headers" || ! grep -qi '^set-cookie: docvault_session=' <<<"$headers"; then
    echo "Smoke test failed: test user could not sign in" >&2
    exit 1
  fi
  echo "    test user 'alice' signed in"
  local cookie
  cookie="$(grep -i '^set-cookie: docvault_session=' <<<"$headers" | tr -d '\r')"
  if ! grep -qiE ';[[:space:]]*secure([;[:space:]]|$)' <<<"$cookie"; then
    echo "Smoke test failed: the session cookie has no Secure flag." >&2
    exit 1
  fi
  # The cookie's attributes, without its value.
  echo "    session cookie: $(sed -E 's/^[^;]*; *//' <<<"$cookie")"
  if ! grep -qi '^strict-transport-security: max-age=' <<<"$headers"; then
    echo "Smoke test failed: no Strict-Transport-Security header over HTTPS." >&2
    exit 1
  fi
  echo "    $(grep -i '^strict-transport-security:' <<<"$headers" | tr -d '\r')"
}

logs() {
  "${KUBECTL[@]}" -n "$NAMESPACE" get pods -o wide || true
  "${KUBECTL[@]}" -n "$NAMESPACE" get events --sort-by=.lastTimestamp || true
  "${KUBECTL[@]}" -n "$NAMESPACE" logs deployment/docvault --tail=100 || true
  "${KUBECTL[@]}" -n "$NAMESPACE" logs statefulset/db --tail=50 || true
  "${KUBECTL[@]}" -n "$FALCO_NAMESPACE" get pods -o wide || true
  "${KUBECTL[@]}" -n "$FALCO_NAMESPACE" logs daemonset/falco -c falco --tail=100 || true
  if "${KUBECTL[@]}" get namespace "$MONITORING_NAMESPACE" >/dev/null 2>&1; then
    "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" get pods -o wide || true
    "${KUBECTL[@]}" -n "$COLLECTOR_NAMESPACE" get pods -o wide || true
    "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" logs deployment/loki --tail=30 || true
    "${KUBECTL[@]}" -n "$COLLECTOR_NAMESPACE" logs deployment/alloy --tail=30 || true
    "${KUBECTL[@]}" -n "$MONITORING_NAMESPACE" logs deployment/grafana --tail=30 || true
  fi
  docker logs --tail 50 "$REGISTRY_NAME" || true
}

down() {
  "$KIND" delete cluster --name "$CLUSTER"
  # The registry only holds this cluster's throwaway images.
  if docker inspect "$REGISTRY_NAME" >/dev/null 2>&1; then
    echo "Deleting registry \"$REGISTRY_NAME\" ..."
    docker rm -f -v "$REGISTRY_NAME" >/dev/null
  fi
  # The CA certificate and the dashboard password of the deleted cluster.
  rm -rf "$STATE_DIR"
}

case "${1:-up}" in
  up) setup_tools; up ;;
  logs) setup_tools; logs ;;
  down) setup_tools; down ;;
  *)
    echo "Usage: $0 [up|logs|down]" >&2
    exit 2
    ;;
esac
