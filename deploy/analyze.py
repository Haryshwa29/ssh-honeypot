#!/usr/bin/env python3
"""Summarize honeypot activity.  Usage: analyze.py [path/to/events.jsonl]"""
import json, re, sys
from collections import Counter
from pathlib import Path

path = Path(sys.argv[1] if len(sys.argv) > 1 else "/var/lib/ssh-honeypot/logs/events.jsonl")
ev = []
for line in path.read_text(errors="replace").splitlines():
    try: ev.append(json.loads(line))
    except json.JSONDecodeError: pass

def top(counter, n=10):
    for k, v in counter.most_common(n): print(f"  {v:6}  {k}")

conns = [e for e in ev if e["type"] == "connect"]
auth = [e for e in ev if e["type"] == "auth_password"]
logins = [e for e in ev if e["type"] == "login"]
cmds = [e for e in ev if e["type"] in ("command", "exec_request")]
print(f"Events: {len(ev)}   span: {ev[0]['ts'] if ev else '-'} -> {ev[-1]['ts'] if ev else '-'}")
print(f"Connections: {len(conns)} from {len({e['src_ip'] for e in conns})} IPs; "
      f"login attempts: {len(auth)}; successful shells: {len(logins)}; commands: {len(cmds)}")
print("\nTop source IPs:");            top(Counter(e["src_ip"] for e in conns))
print("\nConnections by protocol:");   top(Counter(e.get("proto", "ssh") for e in conns))
print("\nLogin attempts by protocol:"); top(Counter(e.get("proto", "ssh") for e in auth))
print("\nTop usernames:");             top(Counter(e.get("username", "?") for e in auth))
print("\nTop passwords:");             top(Counter(e.get("password", "?") for e in auth))
print("\nTop user:pass pairs:");       top(Counter(f"{e.get('username')}:{e.get('password')}" for e in auth))
print("\nSSH client versions:");       top(Counter(e["version"] for e in ev if e["type"] == "client_version"), 8)
print("\nTop commands:");              top(Counter(e.get("cmd", "") for e in cmds), 15)
urls = Counter(u for e in cmds for u in re.findall(r"https?://[^\s'\";|]+", e.get("cmd", "")))
print("\nURLs attackers tried to fetch (malware/C2 candidates):"); top(urls, 15)
ips = Counter(i for e in cmds for i in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", e.get("cmd", "")))
print("\nIPs mentioned inside commands:"); top(ips, 10)
print("\nTunnel/forward attempts:", sum(1 for e in ev if e["type"] == "channel_refused"))

# ---- uploaded samples, what they did when run, Telnet/web decoys ----
ups = [e for e in ev if e["type"] == "upload_received"]
print(f"\nUploads through the shell: {len(ups)}")
for e in ups[:15]:
    print(f"  {e['ts']}  {e.get('src_ip')}  {e.get('ftype','?'):6} {e.get('size',0):>9}B  sha256={str(e.get('sha256',''))[:16]}")
procs = [e for e in ev if e["type"] == "proc_seen"]
if procs:
    print("\nProcesses seen running after login (what the malware ran):"); top(Counter(str(e.get("cmd", ""))[:100] for e in procs), 15)
conn_seen = [e for e in ev if e["type"] == "conn_seen"]
if conn_seen:
    print("\nSockets opened by sessions (C2 / scan targets):"); top(Counter(str(e.get("conn", "?")) for e in conn_seen), 15)
print("\nSessions closed by the client before finishing:", sum(1 for e in ev if e["type"] == "client_closed"))
print("Exec results:", dict(Counter(e.get("rc") for e in ev if e["type"] == "exec_result")))
web = path.parent / "web" / "web.jsonl"
if web.exists():
    w = []
    for line in web.read_text(errors="replace").splitlines():
        try: w.append(json.loads(line))
        except json.JSONDecodeError: pass
    rq = [x for x in w if x.get("type") == "request"]
    print(f"\nWeb decoy: {len(rq)} requests from {len({x['src_ip'] for x in rq})} IPs ({sum(1 for x in rq if x.get('scheme')=='https')} over HTTPS)")
    print("\n Top paths:");        top(Counter(x["path"] for x in rq), 15)
    print("\n Top user agents:");  top(Counter(x.get("ua", "") for x in rq), 8)
    print("\n Bait (.env) fetched by:", len({x["src_ip"] for x in rq if x.get("bait_hit")}), "IPs")
    print("\n Web logins tried:");  top(Counter(f"{x['creds']['user']}:{x['creds']['pass']}" for x in rq if x.get("creds")), 10)

# ---- simulated internet + captured files (v2) ----
caps = [e for e in ev if e["type"] == "file_captured"]
print("\nFiles attackers dropped (sha256 -> path):")
for sha, group in Counter((e["sha256"], e["ftype"]) for e in caps).most_common(10):
    ex = next(e for e in caps if e["sha256"] == sha[0])
    print(f"  {sha[0][:16]}  {sha[1]:6} {ex['size']:>8}B  {ex['path']}  (x{len([c for c in caps if c['sha256']==sha[0]])})")
gw = path.parent / "gateway" / "gateway.jsonl"
if gw.exists():
    g = []
    for line in gw.read_text(errors="replace").splitlines():
        try: g.append(json.loads(line))
        except json.JSONDecodeError: pass
    sess_ips = {e.get("container_ip") for e in logins}
    g = [x for x in g if x.get("src_ip") in sess_ips]   # only traffic from attacker sessions
    print(f"\nGateway (what attackers tried to reach from inside): {len(g)} events")
    print("\n Domains looked up:");           top(Counter(x["name"] for x in g if x["type"] == "dns"), 12)
    print("\n HTTP(S) requests host+path:");  top(Counter(f"{x['host']}{x['path']}" for x in g if x["type"] == "http"), 12)
    print("\n Raw TCP destinations:");        top(Counter(f"{x['dst_ip']}:{x['dst_port']}" for x in g if x["type"] == "tcp_sink"), 10)
    print("\n Lateral movement (fake db-01/backup-01 logins):")
    top(Counter(f"{x['host']} {x.get('username')}:{x.get('password', x.get('key_type', '-'))}" for x in g if x["type"] in ("fake_ssh_auth", "fake_mysql_auth")), 10)
