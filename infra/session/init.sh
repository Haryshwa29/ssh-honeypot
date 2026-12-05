#!/bin/sh
# Runs once per session container, as root (docker exec -u root), right after start.
# Gives the container its default route + DNS (both point at the gateway) and seeds the tmpfs home.
GW="$1"
ip route replace default via "$GW" 2>/dev/null
printf 'nameserver %s\noptions timeout:2 attempts:1\n' "$GW" > /etc/resolv.conf 2>/dev/null
cp -a /opt/seed/home/. /home/ubuntu/ 2>/dev/null
chown -R 1000:1000 /home/ubuntu 2>/dev/null
chmod 700 /home/ubuntu/.ssh 2>/dev/null
chmod 600 /home/ubuntu/.my.cnf 2>/dev/null
touch /dev/shm/.hp_start
chmod 644 /dev/shm/.hp_start
exit 0
