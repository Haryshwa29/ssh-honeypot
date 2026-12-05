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
print("\nTop usernames:");             top(Counter(e["username"] for e in auth))
print("\nTop passwords:");             top(Counter(e["password"] for e in auth))
print("\nTop user:pass pairs:");       top(Counter(f"{e['username']}:{e['password']}" for e in auth))
print("\nSSH client versions:");       top(Counter(e["version"] for e in ev if e["type"] == "client_version"), 8)
print("\nTop commands:");              top(Counter(e["cmd"] for e in cmds), 15)
urls = Counter(u for e in cmds for u in re.findall(r"https?://[^\s'\";|]+", e["cmd"]))
print("\nURLs attackers tried to fetch (malware/C2 candidates):"); top(urls, 15)
ips = Counter(i for e in cmds for i in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b", e["cmd"]))
print("\nIPs mentioned inside commands:"); top(ips, 10)
print("\nTunnel/forward attempts:", sum(1 for e in ev if e["type"] == "channel_refused"))
