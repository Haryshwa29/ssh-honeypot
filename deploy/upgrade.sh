#!/bin/bash
# Upgrade an existing honeypot VM (or finish a fresh one) to the realistic-system + simulated-internet version.
# Run as root from /opt/ssh-honeypot (after copying/pulling the new code there):  sudo bash deploy/upgrade.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
cd "$(dirname "$0")/.."
LOGDIR=/var/lib/ssh-honeypot/logs

echo "[1/7] stop honeypot service"
systemctl stop honeypot 2>/dev/null || true
docker ps -q --filter label=honeypot=session | xargs -r docker kill >/dev/null 2>&1 || true

echo "[2/7] swap file (safety net for a 1 GB VM)"
if ! swapon --show | grep -q .; then
  fallocate -l 1G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
sysctl -w vm.swappiness=10 >/dev/null; echo 'vm.swappiness=10' > /etc/sysctl.d/99-honeypot.conf

echo "[3/7] build images (a few minutes the first time)"
./infra/build_image.sh

echo "[4/7] honeynet: internal, fixed subnet 10.20.0.0/24"
docker rm -f hp-gateway >/dev/null 2>&1 || true
if docker network inspect honeynet >/dev/null 2>&1; then
  subnet=$(docker network inspect honeynet --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}')
  if [ "$subnet" != "10.20.0.0/24" ]; then docker network rm honeynet; fi
fi
docker network inspect honeynet >/dev/null 2>&1 || docker network create --driver bridge --internal \
  --subnet 10.20.0.0/24 --gateway 10.20.0.1 --ip-range 10.20.0.128/25 honeynet

echo "[5/7] gateway container (the simulated internet) + web decoy container"
mkdir -p "$LOGDIR"
HONEYPOT_LOG_DIR=$LOGDIR bash deploy/start_gateway.sh
HONEYPOT_LOG_DIR=$LOGDIR bash deploy/start_web.sh

echo "[6/7] isolation + realism self-test"
bash deploy/test_isolation.sh

echo "[7/7] service"
cp deploy/honeypot.service /etc/systemd/system/honeypot.service
if command -v ufw >/dev/null 2>&1; then ufw allow 23/tcp >/dev/null; ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; fi
chown -R honeypot:honeypot /opt/ssh-honeypot 2>/dev/null || true
find "$LOGDIR" -path "$LOGDIR/gateway*" -prune -o -path "$LOGDIR/web*" -prune -o -exec chown honeypot:honeypot {} + 2>/dev/null || true
chown -R 10001:10001 "$LOGDIR/gateway"   # the gateway container writes here as uid 10001
chown -R 10002:10002 "$LOGDIR/web"       # the web decoy container writes here as uid 10002
systemctl daemon-reload
systemctl enable --now honeypot
sleep 2; systemctl --no-pager status honeypot | head -12
free -m | head -3
echo "Upgrade done. If the self-test above said PASS, you can open ports 22, 23, 80 and 443 in the cloud firewall (see deploy/DEPLOY.md)."
