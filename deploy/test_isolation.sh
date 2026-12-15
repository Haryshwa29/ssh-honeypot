#!/bin/bash
# Proves two things before you expose port 22:
#  A) a session container can NOT reach the real internet, even if the attacker could change routes
#  B) the simulated internet works (HTTP to any host, DNS, ping, bait hosts)
set -uo pipefail
IMG=${HONEYPOT_IMAGE:-honeypot-ssh:latest}
fail=0
ok()  { echo "  PASS  $1"; }
bad() { echo "  FAIL  $1"; fail=1; }

echo "== A. isolation"
[ "$(docker network inspect honeynet --format '{{.Internal}}')" = true ] && ok "honeynet is internal" || bad "honeynet is NOT internal"
n=$(docker inspect hp-gateway --format '{{len .NetworkSettings.Networks}}' 2>/dev/null || echo 0)
[ "$n" = 1 ] && ok "gateway is on exactly one network" || bad "gateway networks=$n"

# worst case: root inside a container with NET_ADMIN points its route at the docker bridge (host side)
real=$(docker run --rm --network honeynet --user root --cap-add NET_ADMIN --entrypoint bash "$IMG" -c \
  'ip route replace default via 10.20.0.1 2>/dev/null; curl -s -m 6 https://api.ipify.org || curl -s -m 6 http://1.1.1.1 | head -c 60' 2>/dev/null)
if [ -z "$real" ]; then ok "no route to the real internet (even as root with a rewritten route)"
else bad "LEAK: got a response from the real internet: ${real:0:60}"; fi

echo "== B. simulated internet"
run() { docker run --rm --network honeynet --user root --cap-add NET_ADMIN --sysctl "net.ipv4.ping_group_range=0 2147483647" --entrypoint bash "$IMG" -c \
  "/opt/seed/init.sh 10.20.0.2; su ubuntu -c \"\$0\"" "$1" 2>&1; }
out=$(run 'curl -s -m 8 http://example.org/__hp_selftest'); [ "$out" = "gateway-ok" ] && ok "HTTP to an arbitrary hostname reaches the gateway" || bad "HTTP selftest: '$out'"
out=$(run 'curl -s -m 8 http://93.184.216.34/__hp_selftest'); [ "$out" = "gateway-ok" ] && ok "HTTP to an arbitrary IP reaches the gateway" || bad "HTTP-by-IP selftest: '$out'"
out=$(run 'curl -sk -m 8 https://example.org/__hp_selftest'); [ "$out" = "gateway-ok" ] && ok "HTTPS works (self-signed)" || bad "HTTPS selftest: '$out'"
out=$(run 'ping -c1 -W3 8.8.8.8 | grep -c "1 received"'); [ "$out" = 1 ] && ok "ping works" || bad "ping: '$out' (attackers will notice; check iptables in gateway logs)"
out=$(run 'curl -s -m 8 ifconfig.me'); [ "$out" = "198.51.100.23" ] && ok "public-IP lookups answered" || bad "ifconfig.me: '$out'"
out=$(run 'getent hosts db-01 | cut -d" " -f1'); [ "$out" = "10.20.0.11" ] && ok "db-01 resolves" || bad "db-01: '$out'"
out=$(run 'sudo -n true 2>&1; uname -r'); [[ "$out" == *5.15.0-101-generic ]] && ok "persona fakes active" || bad "uname: '$out'"
echo "== C. web decoy"
[ "$(docker network inspect webnet --format '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}' 2>/dev/null)" = false ] \
  && ok "webnet has no outbound NAT" || bad "webnet exists without enable_ip_masquerade=false"
real=$(docker run --rm --network webnet --entrypoint python3 honeypot-web:latest -c \
  "import urllib.request;print(urllib.request.urlopen('http://1.1.1.1',timeout=6).status)" 2>/dev/null)
[ -z "$real" ] && ok "web container cannot reach the internet" || bad "LEAK: web container got an answer from the internet: $real"
out=$(curl -s -m 5 http://127.0.0.1/robots.txt); [[ "$out" == *Disallow* ]] && ok "web decoy answers on port 80" || bad "web decoy on :80 said: '${out:0:40}'"
out=$(curl -sk -m 5 https://127.0.0.1/.git/config); [[ "$out" == *fleet-portal* ]] && ok "web decoy answers on port 443 (TLS)" || bad "web decoy on :443 said: '${out:0:40}'"

echo
[ $fail = 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL (do NOT open port 22 until fixed; section A failures are critical)"; exit 1; }
