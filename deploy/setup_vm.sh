#!/bin/bash
# Run as root on a FRESH Ubuntu 22.04/24.04 VM dedicated to the honeypot.
# BEFORE running: cloud firewall must allow inbound TCP 22 AND 22022 from YOUR IP only.
# AFTER it finishes: open TCP 22 to 0.0.0.0/0 (that is what exposes the honeypot).
set -euo pipefail
ADMIN_PORT=22022
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }

echo "[1/6] packages"
apt-get update -y
apt-get install -y docker.io python3-venv python3-pip git ufw fail2ban

echo "[2/6] move REAL sshd to port $ADMIN_PORT (honeypot takes 22)"
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-admin.conf <<EOC
Port $ADMIN_PORT
PasswordAuthentication no
PermitRootLogin no
EOC
# Ubuntu 22.10+ uses socket activation; make sure the new port is honored
systemctl disable --now ssh.socket 2>/dev/null || true
systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd
systemctl restart ssh 2>/dev/null || systemctl restart sshd
echo ">>> VERIFY NOW from another terminal: ssh -p $ADMIN_PORT <user>@<this-ip>"
read -rp "Admin SSH on $ADMIN_PORT works? (yes/no) " ok
[ "$ok" = yes ] || { echo "aborting before touching port 22"; exit 1; }

echo "[3/6] host firewall"
ufw default deny incoming; ufw default allow outgoing
ufw allow $ADMIN_PORT/tcp; ufw allow 22/tcp
ufw --force enable

echo "[4/6] honeypot user + code"
id honeypot &>/dev/null || useradd -r -m -d /var/lib/ssh-honeypot -s /usr/sbin/nologin honeypot
mkdir -p /opt/ssh-honeypot /var/lib/ssh-honeypot/logs
cp -a "$(cd "$(dirname "$0")/.." && pwd)/." /opt/ssh-honeypot/
cd /opt/ssh-honeypot
python3 -m venv venv && ./venv/bin/pip install paramiko
chown -R honeypot:honeypot /opt/ssh-honeypot /var/lib/ssh-honeypot

echo "[5/6] docker image + INTERNAL network"
systemctl enable --now docker
./infra/build_image.sh
docker network inspect honeynet &>/dev/null || docker network create --driver bridge --internal honeynet

echo "[6/6] service"
cp deploy/honeypot.service /etc/systemd/system/honeypot.service
systemctl daemon-reload
systemctl enable --now honeypot
sleep 2; systemctl --no-pager status honeypot | head -15
echo "Done. Logs: /var/lib/ssh-honeypot/logs/events.jsonl   Analyze: python3 deploy/analyze.py"
