#!/usr/bin/env python3
"""
Docker-backed SSH Honeypot Manager (hardened for internet exposure)

- Manager IS the SSH server (Paramiko), so it can log credentials + commands.
- Spawns a locked-down Docker container per session on an INTERNAL network.
- Executes each entered command inside the container via `docker exec`.
- Per-session logs: metadata.json, session.jsonl, transcript.txt
- Global event log (one JSON line per event) at logs/events.jsonl for easy analysis.

Run:
  python3 src/manager.py

Environment variables (all optional):
  HONEYPOT_LISTEN_HOST        default 0.0.0.0
  HONEYPOT_LISTEN_PORT        default 2222
  HONEYPOT_IMAGE              default honeypot-ssh:latest
  HONEYPOT_DOCKER_NETWORK     default honeynet   (must be an --internal network)
  HONEYPOT_LOG_DIR            default logs
  HONEYPOT_MAX_SESSIONS       default 6    (global concurrent containers; sized for a 1 GB VM)
  HONEYPOT_MAX_CONNECTIONS    default 30   (concurrent TCP connections incl. ones still logging in)
  HONEYPOT_MEM_LIMIT          default 96m  (per session container)
  HONEYPOT_MIN_FREE_MB        default 150  (refuse new sessions when host MemAvailable is below this)
  HONEYPOT_GATEWAY_IP         default 10.20.0.2  (simulated-internet gateway container)
  HONEYPOT_HOSTNAME           default web-prod-01
  HONEYPOT_MAX_PER_IP         default 2    (concurrent sessions per source IP)
  HONEYPOT_SESSION_SECONDS    default 900  (hard cap per session)
  HONEYPOT_IDLE_SECONDS       default 120  (disconnect idle attackers)
  HONEYPOT_ACCEPT_PCT         default 4    (% of random username/password pairs that log in)
  HONEYPOT_WEAK_PCT           default 35   (% of well-known weak pairs like root/123456 that log in)
  HONEYPOT_TEST_CRED          default ""   (optional "user:pass" that always logs in, for your own testing)
  HONEYPOT_POOL_SIZE          default 2    (pre-warmed idle session containers; 0 disables the pool)
  HONEYPOT_POOL_MAX_AGE       default 600  (seconds before an unused warm container is replaced)
  HONEYPOT_AUTH_TIMEOUT       default 60   (seconds allowed to finish login)
  HONEYPOT_BAIT_CREDS         default "deploy:Br1ghtw4ve!2024" (comma list of user:pass that ALWAYS log in; the
                              web decoy's /.env leaks the same pair so scrapers get a believable lure chain)
  HONEYPOT_TELNET_PORT        default 0    (0 = off; set 23 to also run the Telnet decoy)
  HONEYPOT_TELNET_MAX_CONNECTIONS default 20 (Telnet connections, separate from the SSH cap)
  HONEYPOT_UPLOAD_MAX_BYTES   default 8388608 (largest attacker upload kept; the rest is read and discarded)
  HONEYPOT_UPLOAD_TIMEOUT     default 60   (seconds to wait for an upload to finish)
  HONEYPOT_UPLOAD_SESSION_SECONDS default 300 (a session that uploaded something is cut to this much more time)
  HONEYPOT_WATCH_INTERVAL     default 5    (seconds between process/socket snapshots after an upload)
"""

from __future__ import annotations

import codecs
import datetime as dt
import io
import json
import os
import random
import socket
import hashlib
import re
import subprocess
import tarfile
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Optional, Tuple

import paramiko


# =========================
# Config
# =========================
LISTEN_HOST = os.environ.get("HONEYPOT_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("HONEYPOT_LISTEN_PORT", "2222"))

DOCKER_IMAGE = os.environ.get("HONEYPOT_IMAGE", "honeypot-ssh:latest")
DOCKER_NETWORK = os.environ.get("HONEYPOT_DOCKER_NETWORK", "honeynet").strip()
LOG_DIR = Path(os.environ.get("HONEYPOT_LOG_DIR", "logs"))
LOG_ROOT = LOG_DIR / "sessions"
EVENT_LOG = LOG_DIR / "events.jsonl"

MEM_LIMIT = os.environ.get("HONEYPOT_MEM_LIMIT", "96m")
PIDS_LIMIT = int(os.environ.get("HONEYPOT_PIDS_LIMIT", "64"))
CPU_QUOTA = int(os.environ.get("HONEYPOT_CPU_QUOTA", "50000"))  # 50% of a CPU

EXEC_TIMEOUT = int(os.environ.get("HONEYPOT_EXEC_TIMEOUT", "30"))
MAX_SESSIONS = int(os.environ.get("HONEYPOT_MAX_SESSIONS", "6"))
MAX_CONNECTIONS = int(os.environ.get("HONEYPOT_MAX_CONNECTIONS", "30"))
MIN_FREE_MB = int(os.environ.get("HONEYPOT_MIN_FREE_MB", "150"))
GATEWAY_IP = os.environ.get("HONEYPOT_GATEWAY_IP", "10.20.0.2")
PERSONA_HOST = os.environ.get("HONEYPOT_HOSTNAME", "web-prod-01")
HOME_DIR = "/home/ubuntu"
CAPTURE_MAX_BYTES = 24 * 1024 * 1024
MAX_PER_IP = int(os.environ.get("HONEYPOT_MAX_PER_IP", "2"))
SESSION_SECONDS = int(os.environ.get("HONEYPOT_SESSION_SECONDS", "900"))
IDLE_SECONDS = int(os.environ.get("HONEYPOT_IDLE_SECONDS", "120"))
ACCEPT_PCT = float(os.environ.get("HONEYPOT_ACCEPT_PCT", "4"))
WEAK_PCT = float(os.environ.get("HONEYPOT_WEAK_PCT", "35"))
TEST_CRED = os.environ.get("HONEYPOT_TEST_CRED", "")
BAIT_CREDS = {tuple(x.split(":", 1)) for x in
              os.environ.get("HONEYPOT_BAIT_CREDS", "deploy:Br1ghtw4ve!2024").split(",") if ":" in x}
TELNET_PORT = int(os.environ.get("HONEYPOT_TELNET_PORT", "0"))
TELNET_MAX_CONNECTIONS = int(os.environ.get("HONEYPOT_TELNET_MAX_CONNECTIONS", "20"))
UPLOAD_MAX_BYTES = int(os.environ.get("HONEYPOT_UPLOAD_MAX_BYTES", str(8 * 1024 * 1024)))
UPLOAD_TIMEOUT = int(os.environ.get("HONEYPOT_UPLOAD_TIMEOUT", "60"))
UPLOAD_SESSION_SECONDS = int(os.environ.get("HONEYPOT_UPLOAD_SESSION_SECONDS", "300"))
WATCH_INTERVAL = int(os.environ.get("HONEYPOT_WATCH_INTERVAL", "5"))
POOL_SIZE = int(os.environ.get("HONEYPOT_POOL_SIZE", "2"))
POOL_MAX_AGE = int(os.environ.get("HONEYPOT_POOL_MAX_AGE", "600"))

# Which credentials work is decided by a salted hash of the pair, not by a counter.
# The same pair always gets the same answer (like a real box with a few weak accounts),
# a bot that reconnects between tries can't be spotted by "accepts on the 2nd try",
# and the salt changes on every restart so the accepted set is not guessable.
_AUTH_SALT = os.urandom(16)
WEAK_CREDS = {tuple(x.split(":", 1)) for x in (
    "root:root root:123456 root:password root:admin root:toor root:1234 root:12345 root:123 "
    "admin:admin admin:123456 admin:password admin:1234 ubuntu:ubuntu ubuntu:123456 "
    "user:user test:test oracle:oracle postgres:postgres pi:raspberry pi:raspberrypi ubnt:ubnt "
    "deploy:deploy git:git guest:guest support:support hadoop:hadoop jenkins:jenkins "
    "mysql:mysql ec2-user:ec2-user ftpuser:ftpuser"
).split()}


def auth_decision(username: str, password: str) -> bool:
    if TEST_CRED and f"{username}:{password}" == TEST_CRED:
        return True
    if (username, password) in BAIT_CREDS:
        return True
    if not password:
        return False
    weak = (username.lower(), password) in WEAK_CREDS
    h = hashlib.sha256(_AUTH_SALT + f"{username}\0{password}".encode("utf-8", "replace")).digest()
    roll = int.from_bytes(h[:4], "big") / 2**32 * 100
    return roll < (WEAK_PCT if weak else ACCEPT_PCT)
AUTH_TIMEOUT = int(os.environ.get("HONEYPOT_AUTH_TIMEOUT", "60"))  # seconds to finish login (humans type slowly)

MAX_OUTPUT_SENT = 64 * 1024     # bytes of command output sent back per command
MAX_OUTPUT_LOGGED = 4000        # chars of stdout/stderr stored in the log
MAX_LINE_LEN = 4096             # longest command line accepted

def motd(container_ip: str) -> str:
    now = dt.datetime.now(dt.timezone.utc)
    return ("Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-101-generic x86_64)\n\n"
            " * Documentation:  https://help.ubuntu.com\n"
            " * Management:     https://landscape.canonical.com\n"
            " * Support:        https://ubuntu.com/pro\n\n"
            f"  System information as of {now.strftime('%a %b %e %H:%M:%S UTC %Y')}\n\n"
            "  System load:  0.08              Processes:             143\n"
            "  Usage of /:   41.7% of 38.59GB  Users logged in:       0\n"
            f"  Memory usage: 23%               IPv4 address for eth0: {container_ip}\n"
            "  Swap usage:   0%\n\n"
            "Expanded Security Maintenance for Applications is not enabled.\n\n"
            "14 updates can be applied immediately.\n"
            "To see these additional updates run: apt list --upgradable\n\n"
            f"Last login: {(now - dt.timedelta(days=2, hours=3)).strftime('%a %b %e %H:%M:%S %Y')} from 10.20.0.1\n")
SSH_VERSION = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"

_slots = threading.BoundedSemaphore(MAX_SESSIONS)
_conn_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
_telnet_slots = threading.BoundedSemaphore(TELNET_MAX_CONNECTIONS)
_upload_slots = threading.BoundedSemaphore(2)   # uploads are held in RAM: at most 2 at a time
_ip_counts: dict = defaultdict(int)
_ip_lock = threading.Lock()
_event_lock = threading.Lock()


# =========================
# Utilities
# =========================
def utc_ts() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sh(args, timeout=20) -> subprocess.CompletedProcess:
    """Run a command (no shell=True), capture stdout/stderr."""
    return subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=timeout,
    )


def mem_available_mb() -> int:
    """Host MemAvailable in MB (used to shed load instead of getting OOM-killed on a 1 GB VM)."""
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except Exception:
        pass
    return 1 << 20


def safe_username(name: Optional[str]) -> str:
    n = re.sub(r"[^A-Za-z0-9._-]", "", name or "")[:32]
    return n or "ubuntu"


def ensure_host_key() -> paramiko.RSAKey:
    key_path = Path("host_key_rsa.pem")
    if key_path.exists():
        return paramiko.RSAKey(filename=str(key_path))
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(key_path))
    os.chmod(key_path, 0o600)
    return key


def mkdir_session(ip: str) -> Path:
    sess_id = f"sess-{uuid.uuid4().hex[:6]}"
    safe_ip = ip.replace(":", "_")
    folder = LOG_ROOT / f"{utc_ts().replace(':', '-')}_{safe_ip}_{sess_id}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def write_json(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False))


def append_jsonl(path: Path, obj) -> None:
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def append_text(path: Path, text: str) -> None:
    with path.open("a", encoding="utf-8") as f:
        f.write(text)


def event(src_ip: str, kind: str, **fields) -> None:
    """Append one line to the global event log (what analyze.py reads)."""
    rec = {"ts": utc_ts(), "src_ip": src_ip, "type": kind, **fields}
    with _event_lock:
        append_jsonl(EVENT_LOG, rec)


def clip(s: str, n: int = MAX_OUTPUT_LOGGED) -> str:
    return s if len(s) <= n else s[:n] + f"...[+{len(s) - n} chars]"


# =========================
# Docker control
# =========================
def docker_run_container() -> str:
    """Start a locked-down, read-only per-session container on the internal network."""
    cmd = [
        "docker", "run", "-d", "--rm",
        "--network", DOCKER_NETWORK,
        "--hostname", PERSONA_HOST,
        "--memory", MEM_LIMIT,
        "--memory-swap", MEM_LIMIT,
        "--oom-score-adj", "500",
        "--pids-limit", str(PIDS_LIMIT),
        "--cpu-quota", str(CPU_QUOTA),
        "--read-only",
        # NET_ADMIN only so the init step (as root) can set the default route; the attacker
        # runs as uid 1000 where no capability is effective, and no-new-privileges blocks setuid tricks.
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN",
        "--security-opt", "no-new-privileges",
        "--sysctl", "net.ipv4.ping_group_range=0 2147483647",
        "--ulimit", "nofile=256:256",
        "--ulimit", "fsize=20000000",
        "--user", "ubuntu",
        "--add-host", "db-01:10.20.0.11", "--add-host", "backup-01:10.20.0.12",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=24m",
        "--tmpfs", "/var/tmp:rw,nosuid,nodev,size=16m",
        "--tmpfs", "/run:rw,nosuid,nodev,size=4m",
        "--tmpfs", f"{HOME_DIR}:rw,nosuid,nodev,size=16m,uid=1000,gid=1000",
        "--shm-size", "16m",
        "--label", "honeypot=session",
        DOCKER_IMAGE, "sleep", str(SESSION_SECONDS + POOL_MAX_AGE + 60),
    ]
    cp = sh(cmd, timeout=30)
    if cp.returncode != 0:
        raise RuntimeError(f"docker run failed: {cp.stderr.strip()[:500]}")
    return cp.stdout.strip()


def docker_init(container_id: str) -> bool:
    """As root inside the container: default route + DNS -> gateway, seed the tmpfs home."""
    return sh(["docker", "exec", "-u", "root", container_id, "/opt/seed/init.sh", GATEWAY_IP], timeout=15).returncode == 0


def docker_ip(container_id: str) -> str:
    fmt = '{{(index .NetworkSettings.Networks "%s").IPAddress}}' % DOCKER_NETWORK
    cp = sh(["docker", "inspect", "--format", fmt, container_id], timeout=10)
    return cp.stdout.strip() or "10.20.0.10"


# =========================
# Warm container pool
# =========================
# Starting + seeding a container takes ~10 s on the 1 GB VM. Bots that log in give up after a few
# seconds of silence, so a freshly accepted login must be answered instantly: keep a couple of
# ready containers on the shelf and hand one out per login (slow on-demand path is the fallback).
_pool: list = []          # [(container_id, container_ip, created_ts)]
_pool_lock = threading.Lock()


def pool_take():
    """A ready (container_id, container_ip) from the pool, or None if empty."""
    now = time.time()
    with _pool_lock:
        while _pool:
            cid, ip, t = _pool.pop(0)
            if now - t <= POOL_MAX_AGE:
                return cid, ip
            threading.Thread(target=docker_kill, args=(cid,), daemon=True).start()
    return None


def pool_filler() -> None:
    while True:
        try:
            now = time.time()
            with _pool_lock:
                stale = [c for c in _pool if now - c[2] > POOL_MAX_AGE]
                for c in stale:
                    _pool.remove(c)
                need = POOL_SIZE - len(_pool)
            for c in stale:
                docker_kill(c[0])
            if need > 0 and mem_available_mb() >= MIN_FREE_MB + 100:
                cid = docker_run_container()
                if docker_init(cid):
                    with _pool_lock:
                        _pool.append((cid, docker_ip(cid), time.time()))
                    continue
                docker_kill(cid)
        except Exception as e:
            event("-", "pool_error", error=clip(str(e), 200))
        time.sleep(1)


def docker_exec_bytes(container_id: str, bash_cmd: str, timeout=EXEC_TIMEOUT, user: str = "ubuntu",
                      stdin_data: Optional[bytes] = None) -> Tuple[int, bytes]:
    """Run one command in the session container. Output is returned as raw bytes (stderr merged, like a
    terminal) so binary output such as `cat /bin/echo` reaches the attacker unmangled."""
    kw = {"input": stdin_data} if stdin_data is not None else {"stdin": subprocess.DEVNULL}
    cp = subprocess.run(["docker", "exec", "-i", "-e", f"HP_USER={user}", "-e", "TERM=xterm", container_id,
                         "bash", "-c", bash_cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        timeout=timeout, **kw)
    return cp.returncode, cp.stdout


def docker_exec(container_id: str, bash_cmd: str, timeout=EXEC_TIMEOUT, user: str = "ubuntu") -> Tuple[int, str, str]:
    rc, raw = docker_exec_bytes(container_id, bash_cmd, timeout=timeout, user=user)
    return rc, raw.decode("utf-8", "replace"), ""


def docker_write_file(container_id: str, cwd: str, path: str, data: bytes, user: str = "ubuntu",
                      append: bool = False) -> bool:
    """Put an attacker-uploaded file into the sandbox exactly as they asked (path is passed as an argument,
    never interpolated into a shell string)."""
    op = ">>" if append else ">"
    script = f'cd "$1" 2>/dev/null; cat {op} "$2"'
    cp = subprocess.run(["docker", "exec", "-i", "-e", f"HP_USER={user}", container_id, "bash", "-c", script, "_",
                         cwd, path], input=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    return cp.returncode == 0


def sniff_type(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"#!":
        return "script"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:2] == b"MZ":
        return "pe"
    return "data"


def capture_files(container_id: str, client_ip: str) -> int:
    """Copy out files the attacker created in writable dirs (malware, scripts, keys). Never executed."""
    script = ("find /tmp /var/tmp /dev/shm /home/ubuntu -xdev -type f -newer /dev/shm/.hp_start "
              "! -path /dev/shm/.hp_start -size -8300k -print0 2>/dev/null | head -z -n 25 | "
              f"tar -cf - --null -T - 2>/dev/null | head -c {CAPTURE_MAX_BYTES}")
    cp = subprocess.run(["docker", "exec", container_id, "bash", "-c", script], stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45)
    if not cp.stdout:
        return 0
    out_dir = LOG_DIR / "captured"
    out_dir.mkdir(parents=True, exist_ok=True)
    n = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(cp.stdout), mode="r:") as tf:
            for m in tf:
                if not m.isfile():
                    continue
                data = tf.extractfile(m).read()
                sha = hashlib.sha256(data).hexdigest()
                dest = out_dir / sha
                if not dest.exists():
                    dest.write_bytes(data)
                    dest.chmod(0o600)
                event(client_ip, "file_captured", path="/" + clip(m.name, 200), size=len(data),
                      sha256=sha, ftype=sniff_type(data))
                n += 1
    except Exception as e:  # truncated tar etc: keep what we got
        event(client_ip, "capture_error", error=clip(str(e), 200))
    return n


def docker_kill(container_id: str) -> None:
    try:
        sh(["docker", "kill", container_id], timeout=15)
    except Exception:
        pass


def check_network_is_internal() -> None:
    """Refuse to start if the honeynet is missing or NOT internal (outbound abuse risk)."""
    cp = sh(["docker", "network", "inspect", DOCKER_NETWORK, "--format", "{{.Internal}}"], timeout=15)
    if cp.returncode != 0:
        raise SystemExit(f"[!] Docker network '{DOCKER_NETWORK}' not found. Create it with:\n"
                         f"    docker network create --driver bridge --internal {DOCKER_NETWORK}")
    if cp.stdout.strip().lower() != "true":
        raise SystemExit(f"[!] Docker network '{DOCKER_NETWORK}' is NOT internal. Refusing to start: "
                         f"attackers would have outbound internet access.")


# =========================
# Attacker uploads: capture + (optionally) let them run in the sandbox
# =========================
# Bots often push a binary through the shell itself:  head -c 3716336 > /tmp/x   (then the raw bytes follow)
# or  cat > /tmp/x  /  ssh host 'cat > /tmp/x' < payload.  Each shell line used to run in its own `docker exec`
# with no stdin, so the bytes were lost and mis-read as commands. Now the bytes are read raw from the channel,
# stored by sha256 (so a sample survives no matter what happens in the sandbox) and written into the session
# container, where the bot's next commands (chmod +x, ./x) really run -- inside the locked-down container.
_PATH = r"""(?P<path>'[^']+'|"[^"]+"|[^\s;&|<>]+)"""
_TAIL = r"""\s*(?P<post>(?:(?:;|&&)\s*.*)?)$"""
UPLOAD_HEAD_RE = re.compile(r"^(?P<pre>.*?)(?<![\w-])head\s+-c\s*(?P<n>\d{1,10})\s*(?P<op>>>?)\s*" + _PATH + _TAIL, re.S)
UPLOAD_CAT_RE = re.compile(r"^(?P<pre>.*?)(?<![\w-])cat\s*(?P<op>>>?)\s*" + _PATH + _TAIL, re.S)
HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
SHELL_STDIN_RE = re.compile(r"^\s*(?:/usr/bin/|/bin/)?(?:ba)?sh(?:\s+-s)?\s*$")


def parse_upload(cmdline: str) -> Optional[dict]:
    """Recognise `[cd x &&] head -c N > file [; more]` and `[cd x &&] cat > file [; more]`."""
    kind = "head"
    m = UPLOAD_HEAD_RE.match(cmdline)
    if not m:
        kind = "cat"
        m = UPLOAD_CAT_RE.match(cmdline)
    if not m:
        return None
    pre = m.group("pre").strip()
    if pre and not pre.endswith((";", "&&")):
        return None
    path = m.group("path")
    if len(path) >= 2 and path[0] in "'\"" and path[-1] == path[0]:
        path = path[1:-1]
    if path.startswith("~/"):
        path = HOME_DIR + path[1:]
    if not path or "\0" in path or "\n" in path:
        return None
    return {"kind": kind, "n": int(m.group("n")) if kind == "head" else None, "path": path,
            "append": m.group("op") == ">>", "pre": pre.rstrip(";& ").strip(),
            "post": re.sub(r"^(?:;|&&)\s*", "", m.group("post").strip())}


def recv_upload(chan, expected: Optional[int], terminator: Optional[bytes] = None,
                timeout: int = UPLOAD_TIMEOUT, keep: int = UPLOAD_MAX_BYTES) -> Tuple[bytes, int]:
    """Read the raw bytes an attacker sends after `head -c N > f` (exactly N) or `cat > f` (until EOF/Ctrl-D).
    Returns (bytes kept, bytes seen). At most `keep` bytes are kept; the rest is read and thrown away so it is
    never mistaken for shell commands."""
    kept = bytearray()
    total = 0
    try:
        old = chan.gettimeout()
    except Exception:
        old = None
    set_binary = getattr(chan, "set_binary", None)
    if set_binary:
        set_binary(True)
    start = time.time()
    try:
        chan.settimeout(5)   # give up when the sender goes quiet
        while True:
            if expected is not None and total >= expected:
                break
            if time.time() - start > timeout + total // (512 * 1024):
                break
            want = 65536 if expected is None else min(65536, expected - total)
            try:
                d = chan.recv(want)
            except socket.timeout:
                break
            if not d:
                break
            done = False
            if terminator is not None and terminator in d:
                d = d.split(terminator, 1)[0]
                done = True
            room = keep - len(kept)
            if room > 0:
                kept += d[:room]
            total += len(d)
            if done:
                break
    finally:
        if set_binary:
            set_binary(False)
        try:
            chan.settimeout(old)
        except Exception:
            pass
    return bytes(kept), total


def store_sample(client_ip: str, data: bytes, path: str, via: str, expected: Optional[int], total: int) -> str:
    sha = hashlib.sha256(data).hexdigest()
    out_dir = LOG_DIR / "captured"
    out_dir.mkdir(parents=True, exist_ok=True)
    dest = out_dir / sha
    if not dest.exists():
        dest.write_bytes(data)
        dest.chmod(0o600)
    event(client_ip, "upload_received", path=clip(path, 200), size=len(data), total_seen=total, expected=expected,
          sha256=sha, ftype=sniff_type(data), via=via)
    return sha


def perform_upload(chan, up: dict, container_id: str, client_ip: str, user: str, cwd: str, jsonl_path: Path,
                   info, via: str) -> Optional[str]:
    got = _upload_slots.acquire(timeout=30)
    try:
        data, total = recv_upload(chan, up["n"], b"\x04" if up["kind"] == "cat" else None,
                                  keep=UPLOAD_MAX_BYTES if got else 0)
        if not got:   # too many uploads at once: the bytes were read and dropped
            event(client_ip, "upload_skipped", path=clip(up["path"], 200), total_seen=total, reason="busy")
            return None
        sha = store_sample(client_ip, data, up["path"], via, up["n"], total)
        written = docker_write_file(container_id, cwd, up["path"], data, user, up["append"])
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "upload", "path": clip(up["path"], 200), "size": len(data),
                                  "total_seen": total, "expected": up["n"], "sha256": sha, "written": written})
        start_watcher(info, container_id, client_ip, jsonl_path)
        return sha
    finally:
        if got:
            _upload_slots.release()


def _run_pre(pre: str, container_id: str, cwd: str, user: str) -> str:
    """The `cd /tmp &&` part in front of an upload: run it and return the directory it ends up in."""
    if not pre:
        return cwd
    try:
        rc, out, _ = docker_exec(container_id, f'cd "{cwd}" && {pre} && pwd', timeout=10, user=user)
    except subprocess.TimeoutExpired:
        return cwd
    return out.strip().splitlines()[-1] if rc == 0 and out.strip() else cwd


# =========================
# What does the malware DO once it runs?  (process + socket snapshots)
# =========================
SNAPSHOT_CMD = "/usr/bin/ps -eo pid,ppid,etimes,args --no-headers; echo '---'; /usr/bin/ss -tunH 2>/dev/null"
_SNAPSHOT_NOISE = ("ps -eo pid,ppid", "echo '---'", "sleep ")


def parse_snapshot(text: str):
    """-> ([(pid, ppid, etimes, args)], [socket line]) from SNAPSHOT_CMD output, minus our own helper processes."""
    procs, conns = [], []
    head, _, tail = text.partition("\n---\n")
    for line in head.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4 or not parts[0].isdigit():
            continue
        if any(n in parts[3] for n in _SNAPSHOT_NOISE):
            continue
        procs.append((int(parts[0]), int(parts[1]), parts[2], parts[3]))
    for line in tail.splitlines():
        line = " ".join(line.split())
        if line:
            conns.append(line)
    return procs, conns


def _watch(stop: threading.Event, container_id: str, client_ip: str, jsonl_path: Path) -> None:
    seen_pids: set = set()
    seen_conns: set = set()

    def snap():
        try:
            cp = subprocess.run(["docker", "exec", container_id, "bash", "-c", SNAPSHOT_CMD], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, text=True,
                                errors="replace")
        except Exception:
            return
        procs, conns = parse_snapshot(cp.stdout)
        for pid, ppid, et, args in procs:
            if pid in seen_pids:
                continue
            seen_pids.add(pid)
            event(client_ip, "proc_seen", pid=pid, ppid=ppid, age_s=et, cmd=clip(args, 300))
            append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "proc_seen", "pid": pid, "ppid": ppid, "cmd": clip(args, 300)})
        for c in conns:
            if c in seen_conns:
                continue
            seen_conns.add(c)
            event(client_ip, "conn_seen", conn=clip(c, 200))
            append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "conn_seen", "conn": clip(c, 200)})

    while True:
        stopped = stop.wait(WATCH_INTERVAL)
        snap()
        if stopped:
            return


def start_watcher(info, container_id: str, client_ip: str, jsonl_path: Path) -> None:
    if getattr(info, "watch_stop", None) is not None:
        return
    info.watch_stop = threading.Event()
    info.watch_thread = threading.Thread(target=_watch, args=(info.watch_stop, container_id, client_ip, jsonl_path),
                                         daemon=True)
    info.watch_thread.start()


def stop_watcher(info) -> None:
    """Take one last snapshot, then stop (called before the container is killed)."""
    if getattr(info, "watch_stop", None) is not None:
        info.watch_stop.set()
        if info.watch_thread is not None:
            info.watch_thread.join(timeout=15)


# =========================
# Paramiko Server
# =========================
class SessionInfo:
    """What the session code needs from a front end (the SSH server object or a Telnet login)."""
    def __init__(self, username: Optional[str] = None, has_pty: bool = True, exec_cmd: Optional[str] = None):
        self.username = username
        self.has_pty = has_pty
        self.exec_cmd = exec_cmd
        self.watch_stop = None
        self.watch_thread = None


class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str, session_dir: Path):
        self.client_ip = client_ip
        self.session_dir = session_dir
        self.event = threading.Event()
        self.username: Optional[str] = None
        self.attempts = 0
        self.exec_cmd: Optional[str] = None
        self.has_pty = False
        self.watch_stop = None
        self.watch_thread = None

    def check_auth_password(self, username, password):
        self.attempts += 1
        ok = auth_decision(username, password)
        self.username = username
        rec = {"ts": utc_ts(), "type": "auth_password", "src_ip": self.client_ip,
               "username": clip(username, 200), "password": clip(password, 200),
               "attempt": self.attempts, "accepted": ok}
        append_jsonl(self.session_dir / "session.jsonl", rec)
        event(self.client_ip, "auth_password", username=rec["username"],
              password=rec["password"], attempt=self.attempts, accepted=ok, proto="ssh")
        if not ok:
            time.sleep(random.uniform(0.4, 1.4))   # real sshd delays after a failed password
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        # Log port-forward / tunnel attempts (common for proxy abuse), refuse them.
        event(self.client_ip, "channel_refused", kind=kind)
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        self.has_pty = True
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_exec_request(self, channel, command):
        """`ssh host 'cmd'` one-liners: bots do this a lot. Log, run once, close."""
        try:
            cmd = command.decode("utf-8", errors="replace")
        except Exception:
            cmd = repr(command)
        event(self.client_ip, "exec_request", cmd=clip(cmd, 1000))
        append_jsonl(self.session_dir / "session.jsonl",
                     {"ts": utc_ts(), "type": "exec_request", "cmd": clip(cmd, 1000)})
        self.exec_cmd = cmd
        self.event.set()
        return True


# =========================
# Telnet front end (IoT-style bots mostly speak Telnet)
# =========================
class TelnetChannel:
    """Just enough of paramiko.Channel (recv/send/sendall/settimeout/close) over a Telnet socket:
    strips option negotiation, maps CR LF / CR NUL to a single newline, escapes 0xFF on the way out."""
    IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self._out = bytearray()
        self._st = 0
        self._cr = False
        self._binary = False

    def settimeout(self, t):
        self.sock.settimeout(t)

    def gettimeout(self):
        return self.sock.gettimeout()

    def set_binary(self, on: bool) -> None:
        self._binary = on

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def send_raw(self, data: bytes) -> None:
        self.sock.sendall(data)

    def sendall(self, data) -> None:
        if isinstance(data, str):
            data = data.encode("utf-8", "replace")
        self.sock.sendall(data.replace(b"\xff", b"\xff\xff"))

    def send(self, data) -> int:
        self.sendall(data)
        return len(data)

    def _feed(self, chunk: bytes) -> None:
        for b in chunk:
            st = self._st
            if st == 0:
                if b == self.IAC:
                    self._st = 1
                elif self._binary:
                    self._out.append(b)
                elif self._cr and b in (0, 10):
                    self._cr = False            # the CR already produced the newline
                else:
                    self._cr = False
                    if b == 13:
                        self._out.append(10)
                        self._cr = True
                    elif b != 0:
                        self._out.append(b)
            elif st == 1:
                if b == self.IAC:
                    self._out.append(255)
                    self._st = 0
                elif b in (self.DO, self.DONT, self.WILL, self.WONT):
                    self._st = 2
                elif b == self.SB:
                    self._st = 3
                else:
                    self._st = 0
            elif st == 2:
                self._st = 0
            elif st == 3:
                if b == self.IAC:
                    self._st = 4
            elif st == 4:
                self._st = 0 if b == self.SE else 3

    def recv(self, n: int) -> bytes:
        while not self._out:
            chunk = self.sock.recv(4096)
            if not chunk:
                return b""
            self._feed(chunk)
        d = bytes(self._out[:n])
        del self._out[:n]
        return d


# =========================
# Interactive line editor (echo + backspace)
# =========================
def recv_line(chan, transcript_path: Path, echo: bool = True) -> Optional[str]:
    dec = codecs.getincrementaldecoder("utf-8")("ignore")
    buf_chars = []
    while True:
        data = chan.recv(1)
        if not data:
            return None
        ch = dec.decode(data)
        if not ch:
            continue
        append_text(transcript_path, ch)

        if ch in ("\r", "\n"):
            if echo:
                chan.send("\r\n")
            return "".join(buf_chars)
        if ch in ("\x7f", "\b"):
            if buf_chars:
                buf_chars.pop()
                if echo:
                    chan.send("\b \b")
            continue
        if ch == "\x03":  # Ctrl+C: drop line
            if echo:
                chan.send("^C\r\n")
            return ""
        if ch == "\x04" and not buf_chars:  # Ctrl+D on empty line = logout
            return None
        if ord(ch) < 32:
            continue
        if len(buf_chars) >= MAX_LINE_LEN:
            continue
        buf_chars.append(ch)
        if echo:
            chan.send(ch)


def send_bytes(chan, data: bytes, pty: bool) -> None:
    """Send command output. With a terminal: \\n -> \\r\\n and make sure the next prompt starts on a new line.
    Without one (bots running `ssh host cmd`): exactly the bytes, like a real sshd."""
    if not data:
        return
    if len(data) > MAX_OUTPUT_SENT:
        data = data[:MAX_OUTPUT_SENT]
    if pty:
        data = data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        if not data.endswith(b"\n"):
            data += b"\r\n"
    chan.sendall(data)


def send_output(chan, text: str, pty: bool = True) -> None:
    send_bytes(chan, text.encode("utf-8", "replace"), pty)


def read_heredoc(chan, transcript_path: Path, delim: str, echo: bool, tabs: bool) -> str:
    """Collect the body of `cmd <<EOF ... EOF` so the whole thing runs as ONE command (a line-by-line shell
    would run each script line separately)."""
    lines, size = [], 0
    while len(lines) < 2000 and size < 256 * 1024:
        line = recv_line(chan, transcript_path, echo=echo)
        if line is None:
            break
        lines.append(line)
        size += len(line) + 1
        if (line.strip("\t") if tabs else line) == delim:
            break
    return "\n".join(lines)


# =========================
# Session handlers
# =========================
def run_session(chan, info, container_id, jsonl_path, transcript_path, client_ip, deadline, container_ip=""):
    cwd = HOME_DIR
    user = safe_username(info.username)
    sigil = "#" if user == "root" else "$"
    pty = info.has_pty

    def send_prompt():
        if not pty:
            return
        shown = "~" + cwd[len(HOME_DIR):] if cwd == HOME_DIR or cwd.startswith(HOME_DIR + "/") else cwd
        chan.send(f"{user}@{PERSONA_HOST}:{shown}{sigil} ")

    def execute(cmdline: str, shown_cmd: Optional[str] = None) -> None:
        start = time.time()
        try:
            rc, out = docker_exec_bytes(container_id, f'cd "{cwd}" && {cmdline}', timeout=EXEC_TIMEOUT, user=user)
        except subprocess.TimeoutExpired:
            event(client_ip, "command_timeout", cmd=clip(cmdline, 300))
            send_bytes(chan, b"[command timed out]", pty)
            return
        append_jsonl(jsonl_path, {
            "ts": utc_ts(), "type": "command_result", "cwd": cwd, "cmd": clip(shown_cmd or cmdline, 1000),
            "rc": rc, "duration_ms": int((time.time() - start) * 1000),
            "stdout": clip(out.decode("utf-8", "replace")), "stderr": "",
        })
        send_bytes(chan, out, pty)

    chan.settimeout(IDLE_SECONDS)
    if pty:   # a real sshd prints the MOTD and prompts only on a terminal
        chan.send("\r\n" + motd(container_ip).replace("\n", "\r\n") + "\r\n")
    send_prompt()

    while time.time() < deadline:
        try:
            line = recv_line(chan, transcript_path, echo=pty)
        except socket.timeout:
            event(client_ip, "idle_timeout")
            if pty:
                chan.send("\r\nConnection timed out.\r\n")
            return
        if line is None:
            return

        cmdline = line.strip()
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "command", "cwd": cwd, "cmd": cmdline})
        if cmdline:
            event(client_ip, "command", cmd=clip(cmdline, 1000))

        if cmdline in ("exit", "logout", "quit"):
            if pty:
                chan.send("logout\r\n")
            return
        if cmdline == "":
            send_prompt()
            continue

        # `cmd <<EOF` ... `EOF`: read the body, run it as one command
        hd = HEREDOC_RE.search(cmdline)
        if hd:
            body = read_heredoc(chan, transcript_path, hd.group(2), pty, "<<-" in hd.group(0))
            event(client_ip, "command_body", cmd=clip(body, 2000))
            execute(cmdline + "\n" + body, shown_cmd=cmdline + "\n" + body)
            send_prompt()
            continue

        # raw upload: `head -c N > file` / `cat > file` followed by the file's bytes
        up = parse_upload(cmdline)
        if up:
            cwd = _run_pre(up["pre"], container_id, cwd, user)
            perform_upload(chan, up, container_id, client_ip, user, cwd, jsonl_path, info, via="shell")
            deadline = min(deadline, time.time() + UPLOAD_SESSION_SECONDS)
            cmdline = up["post"]
            if not cmdline:
                send_prompt()
                continue

        if cmdline == "cd" or cmdline.startswith("cd "):
            target = cmdline[2:].strip() if cmdline != "cd" else ""
            if target in ("", "~"):
                cwd = HOME_DIR
                send_prompt()
                continue
            rc, out, err = docker_exec(
                container_id, f'cd "{cwd}" && cd {_shquote(target)} && pwd', timeout=10, user=user)
            if rc == 0 and out.strip():
                cwd = out.strip().splitlines()[-1]
            else:
                send_bytes(chan, f"-bash: cd: {target}: No such file or directory".encode(), pty)
            send_prompt()
            continue

        execute(cmdline)
        send_prompt()


def run_exec(chan, info, container_id, jsonl_path, client_ip):
    """`ssh host 'cmd'`: run once, answer like a real sshd -- raw output, then the exit status, then close.
    (Without the exit status, Go/Python SSH clients treat the command as failed and many bots give up.)"""
    user = safe_username(info.username)
    cwd = HOME_DIR
    cmd = info.exec_cmd or ""
    start = time.time()
    rc, out = 0, b""
    try:
        up = parse_upload(cmd)
        if up:
            cwd = _run_pre(up["pre"], container_id, cwd, user)
            perform_upload(chan, up, container_id, client_ip, user, cwd, jsonl_path, info, via="exec")
            cmd = up["post"]
        stdin_data = None
        if cmd and SHELL_STDIN_RE.match(cmd):      # `ssh host sh < script`: the script arrives on stdin
            stdin_data, _ = recv_upload(chan, None, None, timeout=10, keep=256 * 1024)
        if cmd:
            rc, out = docker_exec_bytes(container_id, f'cd "{cwd}" && {cmd}', timeout=EXEC_TIMEOUT, user=user,
                                        stdin_data=stdin_data)
    except subprocess.TimeoutExpired:
        rc, out = 124, b""
    text = out.decode("utf-8", "replace")
    append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "command_result", "exec": True, "cwd": cwd,
                              "cmd": clip(info.exec_cmd or "", 1000), "rc": rc,
                              "duration_ms": int((time.time() - start) * 1000), "stdout": clip(text), "stderr": ""})
    event(client_ip, "exec_result", cmd=clip(info.exec_cmd or "", 300), rc=rc, out=clip(text, 300))
    send_bytes(chan, out, info.has_pty)
    try:
        chan.send_exit_status(rc)
    except Exception:
        pass
    chan.close()


def _shquote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def serve_in_container(chan, info, client_ip, session_dir, meta, proto):
    """After login (SSH or Telnet): get a sandbox container, run the session in it, capture files, clean up."""
    jsonl_path = session_dir / "session.jsonl"
    transcript_path = session_dir / "transcript.txt"
    # Container slot + RAM guard: shed load politely instead of letting a 1 GB VM thrash.
    free_mb = mem_available_mb()
    if free_mb < MIN_FREE_MB or not _slots.acquire(blocking=False):
        event(client_ip, "overload_shed", free_mb=free_mb)
        try:
            chan.send("\r\nConnection closed by foreign host.\r\n" if proto == "telnet" else
                      "\r\nssh_exchange_identification: Connection closed by remote host\r\n")
        except OSError:
            pass
        return
    container_id = None
    try:
        warm = pool_take()
        if warm:
            container_id, container_ip = warm
        else:
            container_id = docker_run_container()
            if not docker_init(container_id):
                event(client_ip, "init_failed", container=container_id[:12])
            container_ip = docker_ip(container_id)
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "container_started", "container_id": container_id,
                                  "container_ip": container_ip})
        meta["container_ip"] = container_ip
        event(client_ip, "login", username=info.username, container=container_id[:12], container_ip=container_ip,
              pooled=bool(warm), proto=proto)
        try:
            if info.exec_cmd is not None:
                run_exec(chan, info, container_id, jsonl_path, client_ip)
            else:
                run_session(chan, info, container_id, jsonl_path, transcript_path, client_ip,
                            deadline=time.time() + SESSION_SECONDS, container_ip=container_ip)
        except (OSError, EOFError) as e:   # the bot hung up (many do, the moment the login is accepted)
            event(client_ip, "client_closed", error=clip(str(e), 100))
    finally:
        try:
            stop_watcher(info)
        except Exception as e:
            event(client_ip, "watch_error", error=clip(str(e), 200))
        if container_id:
            try:
                n = capture_files(container_id, client_ip)
                if n:
                    append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "files_captured", "count": n})
            except Exception as e:
                event(client_ip, "capture_error", error=clip(str(e), 200))
            docker_kill(container_id)
        _slots.release()


def _admit(client_ip: str, slots: threading.BoundedSemaphore, client_sock: socket.socket) -> bool:
    """Per-IP + global connection caps. Over the cap: drop silently."""
    with _ip_lock:
        if _ip_counts[client_ip] >= MAX_PER_IP:
            client_sock.close()
            return False
        _ip_counts[client_ip] += 1
    if not slots.acquire(blocking=False):
        with _ip_lock:
            _ip_counts[client_ip] -= 1
        client_sock.close()
        return False
    return True


def _release(client_ip: str, slots: threading.BoundedSemaphore) -> None:
    slots.release()
    with _ip_lock:
        _ip_counts[client_ip] -= 1


def handle_client(client_sock: socket.socket, client_addr, host_key: paramiko.PKey):
    client_ip = client_addr[0]
    if not _admit(client_ip, _conn_slots, client_sock):
        return

    transport = None
    session_dir = mkdir_session(client_ip)
    jsonl_path = session_dir / "session.jsonl"
    meta_path = session_dir / "metadata.json"
    meta = {"ts_start": utc_ts(), "src_ip": client_ip, "src_port": client_addr[1], "proto": "ssh",
            "docker_image": DOCKER_IMAGE, "docker_network": DOCKER_NETWORK,
            "session_dir": str(session_dir)}
    write_json(meta_path, meta)
    event(client_ip, "connect", src_port=client_addr[1], proto="ssh")

    try:
        client_sock.settimeout(30)
        transport = paramiko.Transport(client_sock)
        transport.local_version = SSH_VERSION
        transport.banner_timeout = 15
        transport.add_server_key(host_key)
        server = HoneypotServer(client_ip, session_dir)

        try:
            transport.start_server(server=server)
        except Exception as e:
            event(client_ip, "handshake_failed", error=clip(str(e), 200))
            return
        meta["client_version"] = transport.remote_version
        event(client_ip, "client_version", version=clip(transport.remote_version or "", 200))

        chan = transport.accept(AUTH_TIMEOUT)
        if chan is None:
            event(client_ip, "no_channel", username=server.username)
            return
        server.event.wait(10)
        serve_in_container(chan, server, client_ip, session_dir, meta, "ssh")
    except Exception as e:
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "error", "error": clip(str(e), 300)})
        event(client_ip, "error", error=clip(str(e), 200))
    finally:
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "session_end"})
        event(client_ip, "disconnect")
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            client_sock.close()
        except Exception:
            pass
        meta["ts_end"] = utc_ts()
        write_json(meta_path, meta)
        _release(client_ip, _conn_slots)


def telnet_login(chan: TelnetChannel, client_ip: str, session_dir: Path, transcript_path: Path) -> Optional[str]:
    """Classic getty-style prompt. Same credential rules as SSH. Returns the username, or None."""
    chan.send_raw(bytes([255, 251, 1, 255, 251, 3]))   # IAC WILL ECHO, IAC WILL SGA: server echoes, char-at-a-time
    chan.settimeout(AUTH_TIMEOUT)
    chan.send("\r\nUbuntu 22.04.4 LTS\r\n")
    attempts = 0
    for _ in range(8):
        chan.send(f"\r\n{PERSONA_HOST} login: ")
        user = recv_line(chan, transcript_path, echo=True)
        if user is None:
            return None
        user = user.strip()
        if not user:
            continue
        chan.send("Password: ")
        pw = recv_line(chan, transcript_path, echo=False)
        if pw is None:
            return None
        chan.send("\r\n")
        attempts += 1
        ok = auth_decision(user, pw)
        rec = {"ts": utc_ts(), "type": "auth_password", "src_ip": client_ip, "username": clip(user, 200),
               "password": clip(pw, 200), "attempt": attempts, "accepted": ok, "proto": "telnet"}
        append_jsonl(session_dir / "session.jsonl", rec)
        event(client_ip, "auth_password", username=rec["username"], password=rec["password"], attempt=attempts,
              accepted=ok, proto="telnet")
        if ok:
            return user
        time.sleep(random.uniform(0.8, 2.0))
        chan.send("Login incorrect\r\n")
        if attempts >= 3:
            return None
    return None


def handle_telnet_client(client_sock: socket.socket, client_addr):
    client_ip = client_addr[0]
    if not _admit(client_ip, _telnet_slots, client_sock):
        return
    chan = TelnetChannel(client_sock)
    session_dir = mkdir_session(client_ip)
    jsonl_path = session_dir / "session.jsonl"
    meta_path = session_dir / "metadata.json"
    meta = {"ts_start": utc_ts(), "src_ip": client_ip, "src_port": client_addr[1], "proto": "telnet",
            "docker_image": DOCKER_IMAGE, "docker_network": DOCKER_NETWORK, "session_dir": str(session_dir)}
    write_json(meta_path, meta)
    event(client_ip, "connect", src_port=client_addr[1], proto="telnet")
    try:
        client_sock.settimeout(AUTH_TIMEOUT)
        try:
            username = telnet_login(chan, client_ip, session_dir, session_dir / "transcript.txt")
        except (socket.timeout, OSError):
            username = None
        if username is None:
            event(client_ip, "no_channel", proto="telnet")
            return
        info = SessionInfo(username=username, has_pty=True)
        serve_in_container(chan, info, client_ip, session_dir, meta, "telnet")
    except Exception as e:
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "error", "error": clip(str(e), 300)})
        event(client_ip, "error", error=clip(str(e), 200))
    finally:
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "session_end"})
        event(client_ip, "disconnect")
        chan.close()
        meta["ts_end"] = utc_ts()
        write_json(meta_path, meta)
        _release(client_ip, _telnet_slots)


# =========================
# Main listener
# =========================
def start_listener(port: int, handler):
    """Bind now (so a failure is reported here and never takes the SSH honeypot down), serve in a daemon thread."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((LISTEN_HOST, port))
    except OSError as e:
        print(f"[!] cannot listen on port {port}: {e}", flush=True)
        event("-", "listener_failed", port=port, error=clip(str(e), 200))
        s.close()
        return None
    s.listen(100)
    s.settimeout(1.0)

    def loop():
        while True:
            try:
                client, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handler, args=(client, addr), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    return s


def main():
    threading.stack_size(512 * 1024)  # many small threads: keep per-thread memory low
    LOG_ROOT.mkdir(parents=True, exist_ok=True)
    check_network_is_internal()
    host_key = ensure_host_key()
    # A restart does not run the shutdown cleanup: remove orphaned session/pool containers first.
    for cid in sh(["docker", "ps", "-q", "--filter", "label=honeypot=session"], timeout=15).stdout.split():
        docker_kill(cid)
    if POOL_SIZE > 0:
        threading.Thread(target=pool_filler, daemon=True).start()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LISTEN_HOST, LISTEN_PORT))
    sock.listen(100)
    sock.settimeout(1.0)
    telnet_sock = start_listener(TELNET_PORT, handle_telnet_client) if TELNET_PORT else None

    print(f"[+] Honeypot listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    print(f"[+] Image={DOCKER_IMAGE} network={DOCKER_NETWORK} (internal verified)", flush=True)
    print(f"[+] Limits: {MAX_SESSIONS} sessions x {MEM_LIMIT}, {MAX_CONNECTIONS} connections, {MAX_PER_IP}/IP, "
          f"{SESSION_SECONDS}s cap, {IDLE_SECONDS}s idle, min free RAM {MIN_FREE_MB}MB", flush=True)
    if telnet_sock:
        print(f"[+] Telnet decoy listening on {LISTEN_HOST}:{TELNET_PORT} ({TELNET_MAX_CONNECTIONS} connections max)", flush=True)
    print(f"[+] Logs: {LOG_DIR.resolve()}  (events.jsonl + sessions/)", flush=True)

    try:
        while True:
            try:
                client, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_client, args=(client, addr, host_key), daemon=True).start()
    except KeyboardInterrupt:
        print("\n[!] Shutting down...")
    finally:
        sock.close()
        if telnet_sock:
            telnet_sock.close()
        # Kill any leftover session containers
        cp = sh(["docker", "ps", "-q", "--filter", "label=honeypot=session"], timeout=15)
        for cid in cp.stdout.split():
            docker_kill(cid)


if __name__ == "__main__":
    main()
