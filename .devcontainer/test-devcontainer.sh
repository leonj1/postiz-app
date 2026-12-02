#!/usr/bin/env bash
#
# Installs what is needed to test .devcontainer/devcontainer.json locally,
# then builds the dev container (running postCreateCommand, i.e. the full
# pnpm install + build) and smoke-tests it.
#
# Usage:
#   .devcontainer/test-devcontainer.sh [--keep] [--skip-install]
#
#   --keep          leave the container running after the test (default: remove it)
#   --skip-install  don't try to install missing host dependencies
#
# Env:
#   DEVCONTAINER_CLI_VERSION  version of @devcontainers/cli to use (default 0.91.0)
#   PNPM_VERSION              pnpm version to install if missing (default 10.6.1)

set -euo pipefail

KEEP=0
SKIP_INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=1 ;;
    --skip-install) SKIP_INSTALL=1 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

DEVCONTAINER_CLI_VERSION="${DEVCONTAINER_CLI_VERSION:-0.91.0}"
PNPM_VERSION="${PNPM_VERSION:-10.6.1}"
WORKSPACE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="$WORKSPACE/.devcontainer/devcontainer.json"
LABEL="postiz.devcontainer-test=$(date +%s)"

log()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[1;33mWARN: %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[1;31mERROR: %s\033[0m\n' "$*" >&2; exit 1; }

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

# ---------------------------------------------------------------------------
# 1. Host dependencies
# ---------------------------------------------------------------------------
install_docker() {
  command -v apt-get >/dev/null || die "Docker is missing and automatic install only supports apt-based systems. Install Docker manually: https://docs.docker.com/engine/install/"
  log "Installing Docker (docker.io)"
  $SUDO apt-get update
  $SUDO apt-get install -y docker.io
  $SUDO systemctl enable --now docker || true
  if [ -n "$SUDO" ]; then
    $SUDO usermod -aG docker "$USER"
    warn "Added $USER to the docker group. Log out/in (or run 'newgrp docker') and re-run this script."
    exit 1
  fi
}

install_node() {
  command -v apt-get >/dev/null || die "Node.js is missing and automatic install only supports apt-based systems. Install Node.js >= 20 manually."
  log "Installing Node.js 22 (NodeSource)"
  $SUDO apt-get update
  $SUDO apt-get install -y ca-certificates curl gnupg
  curl -fsSL https://deb.nodesource.com/setup_22.x | $SUDO -E bash -
  $SUDO apt-get install -y nodejs
}

install_pnpm() {
  log "Installing pnpm@$PNPM_VERSION"
  if npm --no-update-notifier --no-fund --global install "pnpm@$PNPM_VERSION" 2>/dev/null; then
    return
  fi
  $SUDO npm --no-update-notifier --no-fund --global install "pnpm@$PNPM_VERSION"
}

log "Checking host dependencies"

if ! command -v docker >/dev/null; then
  [ "$SKIP_INSTALL" -eq 1 ] && die "docker not found"
  install_docker
fi
docker info >/dev/null 2>&1 || die "Docker daemon is not reachable. Start it (sudo systemctl start docker) and make sure $USER is in the docker group."
echo "docker: $(docker version --format '{{.Server.Version}}')"

if ! command -v node >/dev/null; then
  [ "$SKIP_INSTALL" -eq 1 ] && die "node not found"
  install_node
fi
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 20 ] || die "Node.js >= 20 is required by @devcontainers/cli (found $(node --version))"
echo "node:   $(node --version)"

if ! command -v pnpm >/dev/null; then
  [ "$SKIP_INSTALL" -eq 1 ] && die "pnpm not found"
  install_pnpm
fi
echo "pnpm:   $(pnpm --version)"

devcontainer() {
  pnpm --silent dlx "@devcontainers/cli@$DEVCONTAINER_CLI_VERSION" "$@"
}
echo "devcontainer cli: $(devcontainer --version)"

# ---------------------------------------------------------------------------
# 2. Validate configuration
# ---------------------------------------------------------------------------
log "Validating $CONFIG"
[ -f "$CONFIG" ] || die "$CONFIG not found"

READ_LOG="$(mktemp)"
if ! RESOLVED="$(devcontainer read-configuration --workspace-folder "$WORKSPACE" 2>"$READ_LOG")"; then
  cat "$READ_LOG" >&2
  rm -f "$READ_LOG"
  die "devcontainer.json could not be parsed"
fi
rm -f "$READ_LOG"

# Bind mounts whose host source doesn't exist make 'docker run' fail late and
# with a confusing message, so check them up front.
MISSING_SOURCES="$(printf '%s' "$RESOLVED" | node -e '
  let raw = ""; process.stdin.on("data", d => raw += d).on("end", () => {
    const cfg = JSON.parse(raw).configuration || {};
    const fs = require("fs");
    for (const m of cfg.mounts || []) {
      const parts = typeof m === "string"
        ? Object.fromEntries(m.split(",").map(p => p.split("=")))
        : m;
      if ((parts.type || "volume") !== "bind") continue;
      const src = parts.source || parts.src;
      if (src && !fs.existsSync(src)) console.log(src);
    }
  });
')"
if [ -n "$MISSING_SOURCES" ]; then
  die "Bind mount source(s) do not exist on the host: $(echo "$MISSING_SOURCES" | tr '\n' ' ')
Fix the \"mounts\" entry in devcontainer.json (e.g. use \${localWorkspaceFolder}) or create the path."
fi

IMAGE="$(printf '%s' "$RESOLVED" | node -e 'let r="";process.stdin.on("data",d=>r+=d).on("end",()=>console.log(JSON.parse(r).configuration.image||""))')"
if [ -n "$IMAGE" ]; then
  log "Pulling base image $IMAGE"
  docker pull "$IMAGE" >/dev/null || die "Base image $IMAGE could not be pulled (does the tag exist?)"
fi

# ---------------------------------------------------------------------------
# 3. Build & start the container (runs postCreateCommand)
# ---------------------------------------------------------------------------
cleanup() {
  local ids
  ids="$(docker ps -aq --filter "label=$LABEL")"
  if [ -n "$ids" ]; then
    if [ "$KEEP" -eq 1 ]; then
      log "Keeping container(s): $ids  (remove with: docker rm -f $ids)"
    else
      log "Removing test container(s)"
      docker rm -f $ids >/dev/null
    fi
  fi
}
trap cleanup EXIT

log "Building dev container (this runs pnpm install + build, it can take a while)"
START=$(date +%s)
devcontainer up \
  --workspace-folder "$WORKSPACE" \
  --id-label "$LABEL" \
  --remove-existing-container \
  --log-level info \
  || die "devcontainer up failed (see output above)"
echo "devcontainer up finished in $(( $(date +%s) - START ))s"

# ---------------------------------------------------------------------------
# 4. Smoke tests inside the container
# ---------------------------------------------------------------------------
log "Running smoke tests inside the container"
dexec() { devcontainer exec --workspace-folder "$WORKSPACE" --id-label "$LABEL" "$@"; }

FAILED=0
check() {
  local desc="$1"; shift
  if dexec bash -lc "$*" >/dev/null 2>&1; then
    printf '  \033[32mPASS\033[0m %s\n' "$desc"
  else
    printf '  \033[31mFAIL\033[0m %s\n' "$desc"
    FAILED=1
  fi
}

dexec bash -lc 'echo "node $(node --version), pnpm $(pnpm --version), pm2 $(pm2 --version)"'
check "node is available"            "node --version"
check "pnpm is available"            "pnpm --version"
check "pm2 is available"             "pm2 --version"
check "nginx is installed"           "command -v nginx"
check "www user exists"              "id www"
check "node_modules installed"       "test -d node_modules"
check "backend was built"            "test -d apps/backend/dist"
check "orchestrator was built"       "test -d apps/orchestrator/dist"
check "frontend was built"           "test -d apps/frontend/.next"

if [ "$FAILED" -ne 0 ]; then
  die "One or more smoke tests failed"
fi

log "Dev container built and smoke tests passed"
