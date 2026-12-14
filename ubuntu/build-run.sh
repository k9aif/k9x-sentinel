#!/usr/bin/env bash
# K9X Sentinel — build and run helper (single container, no pod needed)
# Run from any directory on the Podman host (the script uses sudo itself).
#
# Commands:
#   build   — build the k9x-sentinel container image
#   start   — start the container (port 8114). Public only behind the redacted demo
#             login (see README "Hosting publicly"); strong SENTINEL_PASSWORD then.
#   stop    — stop the container
#   logs    — tail logs (pre-flight results appear here first)
#   run     — trigger a run now (needs SENTINEL_USER/SENTINEL_PASSWORD in .env)
#   pause   [message] — stop everything that calls a model, at once, no restart: no scheduled
#             run, no Run now, no HIL decisions acted on (they wait in Kafka); every page shows
#             a "Temporarily paused" banner (with the message, if given). Survives restarts.
#   resume  — remove the pause; waiting decisions are handled, the next scheduled run goes ahead
#   all     — build + start

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE="k9x-sentinel:latest"
CONTAINER="k9x-sentinel"
PORT=8114
# Findings, pending HIL cases and run history live here.
RUNTIME_HOST_DIR="${HOME}/containers/volumes/k9x-sentinel/runtime"
ENV_FILE="$PROJECT_DIR/.env"

env_get() { grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- | sed -e "s/^['\"]//" -e "s/['\"]$//"; }

cmd="${1:-help}"

case "$cmd" in

  build)
    echo "Building $IMAGE (context: $PROJECT_DIR) ..."
    cd "$PROJECT_DIR"
    COMMIT=$(git -C "$PROJECT_DIR" rev-parse --short HEAD 2>/dev/null || echo unknown)
    BUILT=$(date +%Y-%m-%d)
    sudo podman build -t "$IMAGE" -f ubuntu/Containerfile \
      --build-arg SENTINEL_COMMIT="$COMMIT" --build-arg SENTINEL_BUILT="$BUILT" .
    echo "Version $(cat "$PROJECT_DIR/VERSION" 2>/dev/null || echo dev) · build $COMMIT · $BUILT"
    echo "Build complete: $IMAGE"
    ;;

  start)
    [[ -f "$ENV_FILE" ]] || { echo "Error: $ENV_FILE not found. Copy .env.example to .env and edit it."; exit 1; }
    [ -d "$RUNTIME_HOST_DIR" ] || sudo mkdir -p "$RUNTIME_HOST_DIR"
    # The container runs as UID 1001 (not root), so it must be able to write here (chown only if something is not 1001's).
    [ -z "$(find "$RUNTIME_HOST_DIR" ! -uid 1001 -print -quit 2>/dev/null)" ] || sudo chown -R 1001:0 "$RUNTIME_HOST_DIR"
    echo "Starting $CONTAINER on port $PORT ..."
    sudo podman rm -f "$CONTAINER" 2>/dev/null || true
    sudo podman run -d \
      --name "$CONTAINER" \
      --restart=always \
      -p "$PORT:8114" \
      -v "$RUNTIME_HOST_DIR":/app/runtime:Z \
      --env-file "$ENV_FILE" \
      -e SENTINEL_DB_PATH=/app/runtime/sentinel.db \
      -e SENTINEL_HIL_DB_PATH=/app/runtime/hil_pending.db \
      "$IMAGE"
    HOST_IP=$(hostname -I | awk '{print $1}')
    echo ""
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo "  K9X Sentinel"
    echo "  Web UI:  http://${HOST_IP}:${PORT}/"
    echo "  Health:  http://${HOST_IP}:${PORT}/api/health"
    echo "  Check the pre-flight: $0 logs"
    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    ;;

  stop)
    sudo podman stop "$CONTAINER" && sudo podman rm "$CONTAINER"
    ;;

  logs)
    sudo podman logs -f "$CONTAINER"
    ;;

  run)
    user=$(env_get SENTINEL_USER); pass=$(env_get SENTINEL_PASSWORD)
    curl -fsS -u "${user:-admin}:${pass}" -H 'X-Sentinel-Client: build-run.sh' -X POST -H 'Content-Type: application/json' -d '{}' \
      "http://localhost:${PORT}/api/run" && echo
    ;;

  pause)
    shift
    sudo mkdir -p "$RUNTIME_HOST_DIR"
    printf '%s\n' "$*" | sudo tee "$RUNTIME_HOST_DIR/PAUSED" >/dev/null
    sudo chown 1001:0 "$RUNTIME_HOST_DIR/PAUSED"
    echo "Paused: no runs and no HIL decisions acted on until '$0 resume'. Banner: Temporarily paused${*:+ ($*)}"
    ;;

  resume)
    sudo rm -f "$RUNTIME_HOST_DIR/PAUSED"
    echo "Resumed: waiting HIL decisions are handled; the next scheduled run goes ahead (SENTINEL_MAINTENANCE in .env, if on, still applies)."
    ;;

  all)
    "$0" build
    "$0" start
    ;;

  *)
    sed -n '2,16p' "$0"
    ;;
esac
