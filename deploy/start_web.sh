#!/bin/bash
# (Re)start the web decoy container (fake Brightwave portal on ports 80/443). Idempotent.
# Safety: the container sits on its own bridge with outbound NAT disabled, so the internet can reach its
# published ports but nothing inside can open a connection out. It is read-only, unprivileged, 64 MB.
set -euo pipefail
LOGS="${HONEYPOT_LOG_DIR:-/var/lib/ssh-honeypot/logs}/web"
BAIT_USER="${HONEYPOT_BAIT_USER:-deploy}"
BAIT_PASS="${HONEYPOT_BAIT_PASS:-Br1ghtw4ve!2024}"   # keep in step with HONEYPOT_BAIT_CREDS in honeypot.service
mkdir -p "$LOGS"; chown -R 10002:10002 "$LOGS"; chmod 755 "$LOGS"
docker network inspect webnet >/dev/null 2>&1 || docker network create --driver bridge --subnet 10.30.0.0/24 \
  -o com.docker.network.bridge.enable_ip_masquerade=false webnet
docker rm -f hp-web >/dev/null 2>&1 || true
docker run -d --name hp-web --restart unless-stopped \
  --network webnet -p 80:8080 -p 443:8443 \
  --memory 64m --memory-swap 64m --cpus 0.3 --pids-limit 96 \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=4m \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "$LOGS":/logs -e WEB_LOG_DIR=/logs -e WEB_BAIT_USER="$BAIT_USER" -e WEB_BAIT_PASS="$BAIT_PASS" \
  honeypot-web:latest
sleep 2
docker logs hp-web 2>&1 | tail -3 || true
