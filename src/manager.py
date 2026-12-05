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
  HONEYPOT_MAX_SESSIONS       default 10   (global concurrent containers)
  HONEYPOT_MAX_PER_IP         default 2    (concurrent sessions per source IP)
  HONEYPOT_SESSION_SECONDS    default 900  (hard cap per session)
  HONEYPOT_IDLE_SECONDS       default 120  (disconnect idle attackers)
  HONEYPOT_ACCEPT_AFTER       default 2    (accept login on Nth password attempt)
  HONEYPOT_AUTH_TIMEOUT       default 60   (seconds allowed to finish login)
"""

from __future__ import annotations

import datetime as dt
import json
import os
import socket
import subprocess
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

MEM_LIMIT = os.environ.get("HONEYPOT_MEM_LIMIT", "256m")
PIDS_LIMIT = int(os.environ.get("HONEYPOT_PIDS_LIMIT", "128"))
CPU_QUOTA = int(os.environ.get("HONEYPOT_CPU_QUOTA", "50000"))  # 50% of a CPU

EXEC_TIMEOUT = int(os.environ.get("HONEYPOT_EXEC_TIMEOUT", "30"))
MAX_SESSIONS = int(os.environ.get("HONEYPOT_MAX_SESSIONS", "10"))
MAX_PER_IP = int(os.environ.get("HONEYPOT_MAX_PER_IP", "2"))
SESSION_SECONDS = int(os.environ.get("HONEYPOT_SESSION_SECONDS", "900"))
IDLE_SECONDS = int(os.environ.get("HONEYPOT_IDLE_SECONDS", "120"))
ACCEPT_AFTER = int(os.environ.get("HONEYPOT_ACCEPT_AFTER", "2"))
AUTH_TIMEOUT = int(os.environ.get("HONEYPOT_AUTH_TIMEOUT", "60"))  # seconds to finish login (humans type slowly)

MAX_OUTPUT_SENT = 64 * 1024     # bytes of command output sent back per command
MAX_OUTPUT_LOGGED = 4000        # chars of stdout/stderr stored in the log
MAX_LINE_LEN = 4096             # longest command line accepted

BANNER = "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-101-generic x86_64)\r\n"
SSH_VERSION = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"

_slots = threading.BoundedSemaphore(MAX_SESSIONS)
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
        args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", timeout=timeout,
    )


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
    """Start a locked-down per-session container on the internal network."""
    cmd = [
        "docker", "run", "-d", "--rm",
        "--network", DOCKER_NETWORK,
        "--memory", MEM_LIMIT,
        "--memory-swap", MEM_LIMIT,
        "--pids-limit", str(PIDS_LIMIT),
        "--cpu-quota", str(CPU_QUOTA),
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--ulimit", "nofile=256:256",
        "--ulimit", "fsize=20000000",
        "--user", "honeypot",
        "--hostname", "srv01",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m",
        "--tmpfs", "/home/honeypot:rw,nosuid,nodev,size=64m,uid=1000,gid=1000",
        "--label", "honeypot=session",
        DOCKER_IMAGE, "sleep", str(SESSION_SECONDS + 60),
    ]
    cp = sh(cmd, timeout=30)
    if cp.returncode != 0:
        raise RuntimeError(f"docker run failed: {cp.stderr.strip()[:500]}")
    return cp.stdout.strip()


def docker_seed(container_id: str) -> None:
    """The home dir is a tmpfs (size-limited), so bait files must be created after start."""
    sh(["docker", "exec", container_id, "bash", "-c",
        'cd /home/honeypot && echo "TODO: rotate keys" > todo.txt && '
        'echo "backup script lives in /opt/backup" > notes.txt && '
        'printf "ls -la\\ncat /opt/backup/notes.txt\\nsudo apt update\\n" > .bash_history'],
       timeout=10)


def docker_exec(container_id: str, bash_cmd: str, timeout=EXEC_TIMEOUT) -> Tuple[int, str, str]:
    cp = sh(["docker", "exec", "-i", container_id, "bash", "-c", bash_cmd], timeout=timeout)
    return cp.returncode, cp.stdout, cp.stderr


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
# Paramiko Server
# =========================
class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str, session_dir: Path):
        self.client_ip = client_ip
        self.session_dir = session_dir
        self.event = threading.Event()
        self.username: Optional[str] = None
        self.attempts = 0
        self.exec_cmd: Optional[str] = None

    def check_auth_password(self, username, password):
        self.attempts += 1
        ok = self.attempts >= ACCEPT_AFTER
        self.username = username
        rec = {"ts": utc_ts(), "type": "auth_password", "src_ip": self.client_ip,
               "username": clip(username, 200), "password": clip(password, 200),
               "attempt": self.attempts, "accepted": ok}
        append_jsonl(self.session_dir / "session.jsonl", rec)
        event(self.client_ip, "auth_password", username=rec["username"],
              password=rec["password"], attempt=self.attempts, accepted=ok)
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
# Interactive line editor (echo + backspace)
# =========================
def recv_line(chan: paramiko.Channel, transcript_path: Path) -> Optional[str]:
    buf_chars = []
    while True:
        data = chan.recv(1)
        if not data:
            return None
        ch = data.decode("utf-8", errors="ignore")
        if not ch:
            continue
        append_text(transcript_path, ch)

        if ch in ("\r", "\n"):
            chan.send("\r\n")
            return "".join(buf_chars)
        if ch in ("\x7f", "\b"):
            if buf_chars:
                buf_chars.pop()
                chan.send("\b \b")
            continue
        if ch == "\x03":  # Ctrl+C: drop line
            chan.send("^C\r\n")
            return ""
        if ch == "\x04" and not buf_chars:  # Ctrl+D on empty line = logout
            return None
        if ord(ch) < 32:
            continue
        if len(buf_chars) >= MAX_LINE_LEN:
            continue
        buf_chars.append(ch)
        chan.send(ch)


def send_output(chan, text: str) -> None:
    if not text:
        return
    if len(text) > MAX_OUTPUT_SENT:
        text = text[:MAX_OUTPUT_SENT]
    chan.send(text.replace("\n", "\r\n"))
    if not text.endswith("\n"):
        chan.send("\r\n")


# =========================
# Session handler
# =========================
def run_session(chan, server, container_id, jsonl_path, transcript_path, client_ip, deadline):
    cwd = "/home/honeypot"
    prompt_host = "srv01"

    def send_prompt():
        chan.send(f"honeypot@{prompt_host}:{cwd}$ ")

    chan.settimeout(IDLE_SECONDS)
    chan.send("\r\n" + BANNER + "\r\n")
    send_prompt()

    while time.time() < deadline:
        try:
            line = recv_line(chan, transcript_path)
        except socket.timeout:
            event(client_ip, "idle_timeout")
            chan.send("\r\nConnection timed out.\r\n")
            return
        if line is None:
            return

        cmdline = line.strip()
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "command", "cwd": cwd, "cmd": cmdline})
        if cmdline:
            event(client_ip, "command", cmd=clip(cmdline, 1000))

        if cmdline in ("exit", "logout", "quit"):
            chan.send("logout\r\n")
            return
        if cmdline == "":
            send_prompt()
            continue

        if cmdline == "cd" or cmdline.startswith("cd "):
            target = cmdline[2:].strip() if cmdline != "cd" else ""
            if target in ("", "~"):
                cwd = "/home/honeypot"
                send_prompt()
                continue
            rc, out, err = docker_exec(
                container_id, f'cd "{cwd}" && cd {_shquote(target)} && pwd', timeout=10)
            if rc == 0 and out.strip():
                cwd = out.strip().splitlines()[-1]
            else:
                chan.send(f"bash: cd: {target}: No such file or directory\r\n")
            send_prompt()
            continue

        start = time.time()
        try:
            rc, out, err = docker_exec(container_id, f'cd "{cwd}" && {cmdline}', timeout=EXEC_TIMEOUT)
        except subprocess.TimeoutExpired:
            event(client_ip, "command_timeout", cmd=clip(cmdline, 300))
            chan.send("\r\n[command timed out]\r\n")
            send_prompt()
            continue
        dur_ms = int((time.time() - start) * 1000)

        append_jsonl(jsonl_path, {
            "ts": utc_ts(), "type": "command_result", "cwd": cwd, "cmd": cmdline,
            "rc": rc, "duration_ms": dur_ms,
            "stdout": clip(out), "stderr": clip(err),
        })
        send_output(chan, out)
        send_output(chan, err)
        send_prompt()


def _shquote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def handle_client(client_sock: socket.socket, client_addr, host_key: paramiko.PKey):
    client_ip = client_addr[0]

    # Connection caps (global + per-IP). Over the cap: drop silently.
    with _ip_lock:
        if _ip_counts[client_ip] >= MAX_PER_IP:
            client_sock.close()
            return
        _ip_counts[client_ip] += 1
    got_slot = _slots.acquire(blocking=False)
    if not got_slot:
        with _ip_lock:
            _ip_counts[client_ip] -= 1
        client_sock.close()
        return

    container_id = None
    transport = None
    session_dir = mkdir_session(client_ip)
    jsonl_path = session_dir / "session.jsonl"
    transcript_path = session_dir / "transcript.txt"
    meta_path = session_dir / "metadata.json"
    meta = {"ts_start": utc_ts(), "src_ip": client_ip, "src_port": client_addr[1],
            "docker_image": DOCKER_IMAGE, "docker_network": DOCKER_NETWORK,
            "session_dir": str(session_dir)}
    write_json(meta_path, meta)
    event(client_ip, "connect", src_port=client_addr[1])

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

        container_id = docker_run_container()
        docker_seed(container_id)
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "container_started", "container_id": container_id})
        event(client_ip, "login", username=server.username, container=container_id[:12])

        if server.exec_cmd is not None:
            try:
                rc, out, err = docker_exec(container_id, server.exec_cmd, timeout=EXEC_TIMEOUT)
                send_output(chan, out)
                send_output(chan, err)
            except subprocess.TimeoutExpired:
                pass
            return

        run_session(chan, server, container_id, jsonl_path, transcript_path,
                    client_ip, deadline=time.time() + SESSION_SECONDS)

    except Exception as e:
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "error", "error": clip(str(e), 300)})
        event(client_ip, "error", error=clip(str(e), 200))
    finally:
        append_jsonl(jsonl_path, {"ts": utc_ts(), "type": "session_end"})
        event(client_ip, "disconnect")
        if container_id:
            docker_kill(container_id)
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
        _slots.release()
        with _ip_lock:
            _ip_counts[client_ip] -= 1


# =========================
# Main listener
# =========================
def main():
    LOG_ROOT.mkdir(parents=True, exist_ok=True)
    check_network_is_internal()
    host_key = ensure_host_key()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((LISTEN_HOST, LISTEN_PORT))
    sock.listen(100)
    sock.settimeout(1.0)

    print(f"[+] Honeypot listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    print(f"[+] Image={DOCKER_IMAGE} network={DOCKER_NETWORK} (internal verified)", flush=True)
    print(f"[+] Limits: {MAX_SESSIONS} sessions, {MAX_PER_IP}/IP, {SESSION_SECONDS}s cap, {IDLE_SECONDS}s idle", flush=True)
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
        # Kill any leftover session containers
        cp = sh(["docker", "ps", "-q", "--filter", "label=honeypot=session"], timeout=15)
        for cid in cp.stdout.split():
            docker_kill(cid)


if __name__ == "__main__":
    main()
