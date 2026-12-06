#!/bin/bash
# (Re)start the simulated-internet gateway container on the honeynet. Idempotent.
set -euo pipefail
LOGS="${HONEYPOT_LOG_DIR:-/var/lib/ssh-honeypot/logs}/gateway"
mkdir -p "$LOGS"; chown -R 10001:10001 "$LOGS"; chmod 755 "$LOGS"   # gateway drops to uid 10001
docker rm -f hp-gateway >/dev/null 2>&1 || true
docker run -d --name hp-gateway --restart unless-stopped \
  --network honeynet --ip 10.20.0.2 \
  --memory 128m --memory-swap 128m --cpus 0.4 --pids-limit 150 \
  --read-only --tmpfs /tmp:rw,size=8m \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges \
  -v "$LOGS":/logs \
  -e GW_LOG_DIR=/logs \
  honeypot-gateway:latest
sleep 3
docker logs hp-gateway 2>&1 | tail -3 || true
