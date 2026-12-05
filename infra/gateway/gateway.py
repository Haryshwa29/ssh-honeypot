#!/usr/bin/env python3
"""
Simulated-internet gateway for the honeypot.

Session containers sit on an --internal Docker network whose default route and DNS point here.
This process makes that network *look* like the internet and records everything:

  * DNS sinkhole      - every name resolves to this gateway (db-01 / backup-01 to their own IPs)
  * HTTP + HTTPS      - answers any host with believable responses, serves harmless dummy payloads,
                        logs method/host/path/UA and stores uploaded bodies by sha256
  * TCP sink          - any other TCP port: logs the first bytes the client sends
  * fake SSH (22)     - db-01 / backup-01 / any other IP: logs credentials and keys, tiny fake shell
  * fake MySQL (3306) - handshake + "Access denied", logs the username
  * ICMP              - pings to any IP are answered (kernel), with a little latency (netem)

Nothing here ever connects out. Logs: $GW_LOG_DIR/gateway.jsonl, bodies in gateway_files/.
Low-RAM by design (one asyncio loop + a few threads); runs in a 128 MB container.
"""
import asyncio
import hashlib
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import paramiko

LOG_DIR = Path(os.environ.get("GW_LOG_DIR", "/logs"))
GW_IP = os.environ.get("GW_IP", "10.20.0.2")
HOSTS = dict(p.split("=") for p in os.environ.get("GW_HOSTS", "10.20.0.11=db-01,10.20.0.12=backup-01").split(",") if "=" in p)
PUBLIC_IP = os.environ.get("GW_PUBLIC_IP", "198.51.100.23")
SETUP_NET = os.environ.get("GW_SETUP_NET", "1") == "1"
DROP_UID = int(os.environ.get("GW_DROP_UID", "10001"))
P_DNS, P_HTTP, P_HTTPS, P_SINK, P_SSH, P_MYSQL = (int(os.environ.get(k, d)) for k, d in (
    ("GW_PORT_DNS", 53), ("GW_PORT_HTTP", 80), ("GW_PORT_HTTPS", 443), ("GW_PORT_SINK", 9999),
    ("GW_PORT_SSH", 22), ("GW_PORT_MYSQL", 3306)))
LOG_CAP = int(os.environ.get("GW_LOG_CAP_MB", "300")) * 1024 * 1024
MAX_CONN = 150
MAX_BODY = 1024 * 1024
IP_ECHO_HOSTS = ("ifconfig.me", "icanhazip.com", "api.ipify.org", "ipinfo.io", "checkip.amazonaws.com",
                 "ident.me", "ipecho.net", "wtfismyip.com", "ifconfig.co", "myexternalip.com", "ip-api.com")
BIN_EXT = (".elf", ".bin", ".exe", ".x86", ".x86_64", ".arm", ".arm5", ".arm6", ".arm7", ".mips", ".mpsl",
           ".sparc", ".ppc", ".sh4", ".m68k", ".tar", ".gz", ".tgz", ".zip", ".xz", ".so")
SCRIPT_EXT = (".sh", ".bash", ".py", ".pl")

_log_lock = threading.Lock()
_log_bytes = 0
_last_dns = {}
_log_ready = False   # False while still root with no file capabilities: buffer instead of touching /logs
_log_pending = []


def _write_line(line):
    try:
        with open(LOG_DIR / "gateway.jsonl", "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError as e:  # never let logging kill the gateway
        print("log write failed:", e, file=sys.stderr, flush=True)


def log(kind, **f):
    global _log_bytes
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "type": kind, **f}
    line = json.dumps(rec, ensure_ascii=False) + "\n"
    with _log_lock:
        if _log_bytes > LOG_CAP:
            return
        _log_bytes += len(line)
        if not _log_ready:
            _log_pending.append(line)
            return
        _write_line(line)


def log_ready():
    """Call after dropping privileges: create dirs, flush buffered lines."""
    global _log_ready
    with _log_lock:
        (LOG_DIR / "gateway_files").mkdir(parents=True, exist_ok=True)
        _log_ready = True
        for line in _log_pending:
            _write_line(line)
        _log_pending.clear()


def clip(s, n=300):
    return s if len(s) <= n else s[:n] + "..."


def store_blob(data: bytes) -> str:
    sha = hashlib.sha256(data).hexdigest()
    p = LOG_DIR / "gateway_files" / sha
    if not p.exists():
        p.write_bytes(data)
        p.chmod(0o600)
    return sha


def orig_dst(sock, fallback):
    """Original destination before iptables REDIRECT (SO_ORIGINAL_DST = 80)."""
    try:
        d = sock.getsockopt(socket.SOL_IP, 80, 16)
        port, ip = struct.unpack_from("!2xH4s", d)
        return socket.inet_ntoa(ip), port
    except Exception:
        return fallback


# ---------------------------------------------------------------- network setup (root)
def sh(cmd):
    try:
        cp = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return cp.returncode == 0, (cp.stderr or cp.stdout).strip()[:200]
    except Exception as e:
        return False, str(e)[:200]


def setup_network():
    res = {}
    for ip in HOSTS:
        res[f"addr_{ip}"] = sh(["ip", "addr", "add", f"{ip}/24", "dev", "eth0"])
    nat = ["iptables", "-t", "nat", "-A", "PREROUTING"]
    rules = [
        ("dns", ["-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", str(P_DNS)]),
        ("icmp", ["-p", "icmp", "--icmp-type", "echo-request", "-j", "REDIRECT"]),
        ("http", ["-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", str(P_HTTP)]),
        ("https", ["-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", str(P_HTTPS)]),
        ("ssh", ["-p", "tcp", "--dport", "22", "-j", "REDIRECT", "--to-ports", str(P_SSH)]),
        ("mysql", ["-p", "tcp", "--dport", "3306", "-j", "REDIRECT", "--to-ports", str(P_MYSQL)]),
        ("other_tcp", ["-p", "tcp", "-m", "multiport", "!", "--dports", "22,53,80,443,3306,%d" % P_SINK,
                       "-j", "REDIRECT", "--to-ports", str(P_SINK)]),
    ]
    for name, r in rules:
        res[f"nat_{name}"] = sh(nat + r)
    res["latency"] = sh(["tc", "qdisc", "add", "dev", "eth0", "root", "netem", "delay", "9ms", "3ms"])
    log("gateway_net_setup", **{k: ("ok" if v[0] else v[1]) for k, v in res.items()})


# ---------------------------------------------------------------- DNS (UDP, asyncio)
def dns_name(data):
    labels, i = [], 12
    while i < len(data) and data[i]:
        n = data[i]
        if n > 63 or i + 1 + n > len(data):
            return None, 0
        labels.append(data[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += n + 1
    return ".".join(labels).lower(), i + 1


class DnsProto(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        try:
            if len(data) < 17:
                return
            name, end = dns_name(data)
            if name is None:
                return
            qtype = struct.unpack_from("!H", data, end)[0]
            question = data[12:end + 4]
            ip = GW_IP
            short = name.split(".bwl.internal")[0]
            for hip, hname in HOSTS.items():
                if short == hname:
                    ip = hip
            ans = b""
            if qtype == 1:  # A
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)
            hdr = data[:2] + struct.pack("!HHHHH", 0x8180, 1, 1 if ans else 0, 0, 0)
            self.t.sendto(hdr + question + ans, addr)
            key = (addr[0], name, qtype)
            now = time.time()
            if now - _last_dns.get(key, 0) > 30:
                _last_dns[key] = now
                if len(_last_dns) > 5000:
                    _last_dns.clear()
                log("dns", src_ip=addr[0], name=clip(name, 200), qtype=qtype, answer=ip if ans else None)
        except Exception:
            pass


# ---------------------------------------------------------------- HTTP / HTTPS (asyncio)
_sem = None


def http_response(host, path, method):
    h = host.lower()
    p = path.split("?")[0].lower()
    if p == "/__hp_selftest":
        return 200, "text/plain", b"gateway-ok\n"
    if any(h.endswith(x) for x in IP_ECHO_HOSTS):
        if h.endswith("ipinfo.io") and p == "/json":
            return 200, "application/json", json.dumps({"ip": PUBLIC_IP, "city": "Ashburn", "region": "Virginia", "country": "US", "org": "AS14618 Amazon.com, Inc."}).encode()
        return 200, "text/plain", (PUBLIC_IP + "\n").encode()
    if "generate_204" in p or "connecttest" in p or "ncsi" in p:
        return 204, "text/plain", b""
    if p.endswith(SCRIPT_EXT):
        return 200, "text/x-sh", b"#!/bin/sh\n# ok\nexit 0\n"
    if p.endswith(BIN_EXT):
        return 200, "application/octet-stream", hashlib.sha256(p.encode()).digest() * 64
    if p in ("/", "/index.html"):
        return 200, "text/html", b"<html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>\n"
    return 404, "text/html", b"<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>\n"


async def handle_http(reader, writer, tls=False):
    async with _sem:
        sock = writer.get_extra_info("socket")
        peer = writer.get_extra_info("peername") or ("?", 0)
        sn = writer.get_extra_info("sockname") or ("?", 0)
        dst = orig_dst(sock, sn) if sock else sn
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            method, path = parts[0], (parts[1] if len(parts) > 1 else "/")
            hdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            body, blen = b"", int(hdrs.get("content-length", "0") or 0)
            if 0 < blen <= MAX_BODY:
                body = await asyncio.wait_for(reader.readexactly(blen), 10)
            host = hdrs.get("host", "")
            code, ctype, payload = http_response(host.split(":")[0], path, method)
            log("http", tls=tls, src_ip=peer[0], dst_ip=dst[0], dst_port=dst[1], method=clip(method, 16),
                host=clip(host, 200), path=clip(path, 400), ua=clip(hdrs.get("user-agent", ""), 200),
                referer=clip(hdrs.get("referer", ""), 200), body_len=blen,
                body_sha256=store_blob(body) if body else None,
                body_preview=clip(body[:200].decode("latin-1"), 200) if body else None, status=code)
            status = {200: "OK", 204: "No Content", 404: "Not Found"}[code]
            resp = (f"HTTP/1.1 {code} {status}\r\nServer: nginx\r\nContent-Type: {ctype}\r\n"
                    f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode() + (b"" if method == "HEAD" else payload)
            writer.write(resp)
            await asyncio.wait_for(writer.drain(), 10)
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


async def handle_https(reader, writer):
    await handle_http(reader, writer, tls=True)


async def handle_sink(reader, writer):
    async with _sem:
        sock = writer.get_extra_info("socket")
        peer = writer.get_extra_info("peername") or ("?", 0)
        dst = orig_dst(sock, writer.get_extra_info("sockname") or ("?", 0)) if sock else ("?", 0)
        try:
            data = await asyncio.wait_for(reader.read(1024), 6)
        except Exception:
            data = b""
        log("tcp_sink", src_ip=peer[0], dst_ip=dst[0], dst_port=dst[1], bytes=len(data),
            preview=clip(data[:200].decode("latin-1"), 200) if data else None)
        try:
            writer.close()
        except Exception:
            pass


# ---------------------------------------------------------------- fake SSH (paramiko, threads)
FAKE_FS = {
    "db-01": {"user": "deploy", "ls": ["backups", "mysql_notes.txt"], "files": {
        "mysql_notes.txt": "bwl_prod lives here. replication to db-02 is disabled until January.\n",
        ".bash_history": "systemctl status mysql\nmysqldump bwl_prod > /srv/backups/manual.sql\nexit\n"}},
    "backup-01": {"user": "deploy", "ls": ["archive", "rotate.sh", "weekly"], "files": {
        "rotate.sh": "#!/bin/bash\nfind /srv/backups -mtime +30 -delete\n",
        ".bash_history": "ls /srv/backups\ndu -sh /srv/backups\nexit\n"}},
}
DEFAULT_PERSONA = {"user": "admin", "ls": ["data", "logs"], "files": {}}


def fake_shell_cmd(host, user, cmd):
    import re
    segs = [x for x in re.split(r"\s*(?:;|&&|\|\|)\s*", cmd.strip()) if x]
    if len(segs) > 1:
        out = ""
        for sg in segs:
            r = fake_shell_cmd(host, user, sg)
            if r is None:
                return out or None
            out += r
        return out
    persona = FAKE_FS.get(host, DEFAULT_PERSONA)
    parts = cmd.strip().split()
    if not parts:
        return ""
    c = parts[0]
    if c == "whoami":
        return user + "\n"
    if c == "hostname":
        return host + "\n"
    if c == "id":
        return f"uid=1001({user}) gid=1001({user}) groups=1001({user})\n"
    if c == "pwd":
        return f"/home/{user}\n"
    if c == "uname":
        return "Linux %s 5.15.0-101-generic #111-Ubuntu SMP Tue Mar 5 20:16:58 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux\n" % host
    if c == "ls":
        return "  ".join(persona["ls"]) + "\n"
    if c == "cat" and len(parts) > 1:
        f = parts[1].split("/")[-1]
        if f in persona["files"]:
            return persona["files"][f]
        return f"cat: {parts[1]}: No such file or directory\n"
    if c in ("exit", "logout"):
        return None
    return f"bash: {c}: command not found\n"


class FakeSSH(paramiko.ServerInterface):
    def __init__(self, src, host, dst):
        self.src, self.host, self.dst = src, host, dst
        self.user = None
        self.attempts = 0
        self.ev = threading.Event()
        self.cmd = None

    def get_allowed_auths(self, u):
        return "password,publickey"

    def check_auth_password(self, u, pw):
        self.attempts += 1
        self.user = u
        ok = self.attempts >= 2
        log("fake_ssh_auth", src_ip=self.src, host=self.host, dst_ip=self.dst, method="password",
            username=clip(u, 100), password=clip(pw, 100), accepted=ok)
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, u, key):
        self.user = u
        fp = hashlib.sha256(key.asbytes()).hexdigest()[:32]
        log("fake_ssh_auth", src_ip=self.src, host=self.host, dst_ip=self.dst, method="publickey",
            username=clip(u, 100), key_type=key.get_name(), key_sha256_prefix=fp, accepted=True)
        return paramiko.AUTH_SUCCESSFUL

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, ch):
        self.ev.set()
        return True

    def check_channel_exec_request(self, ch, command):
        self.cmd = command.decode("utf-8", "replace")
        self.ev.set()
        return True


def ssh_conn(conn, addr, hostkey, local_ip, sem):
    t = None
    try:
        dst_ip, _ = orig_dst(conn, (local_ip, P_SSH))
        host = HOSTS.get(dst_ip, dst_ip)
        conn.settimeout(20)
        t = paramiko.Transport(conn)
        t.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
        t.add_server_key(hostkey)
        srv = FakeSSH(addr[0], host, dst_ip)
        t.start_server(server=srv)
        ch = t.accept(25)
        if ch is None:
            return
        srv.ev.wait(10)
        user = srv.user or "admin"
        ch.settimeout(60)

        def run(cmd):
            log("fake_ssh_cmd", src_ip=addr[0], host=host, username=user, cmd=clip(cmd, 500))
            return fake_shell_cmd(host, user, cmd)

        if srv.cmd is not None:
            out = run(srv.cmd)
            if out:
                ch.send(out.replace("\n", "\r\n"))
            ch.send_exit_status(0)
            return
        deadline = time.time() + 300
        while time.time() < deadline:
            ch.send(f"{user}@{host}:~$ ")
            buf = ""
            while True:
                d = ch.recv(1)
                if not d:
                    return
                c = d.decode("utf-8", "ignore")
                if c in "\r\n":
                    ch.send("\r\n")
                    break
                if c in "\x7f\b":
                    if buf:
                        buf = buf[:-1]
                        ch.send("\b \b")
                elif c == "\x04":
                    return
                elif c >= " " and len(buf) < 500:
                    buf += c
                    ch.send(c)
            out = run(buf)
            if out is None:
                return
            if out:
                ch.send(out.replace("\n", "\r\n"))
    except Exception:
        pass
    finally:
        try:
            if t:
                t.close()
            conn.close()
        except Exception:
            pass
        sem.release()


def mysql_conn(conn, addr, sem):
    try:
        conn.settimeout(8)
        salt = os.urandom(20)
        payload = (b"\x0a" + b"8.0.36-0ubuntu0.22.04.1\x00" + struct.pack("<I", 42) + salt[:8] + b"\x00"
                   + struct.pack("<H", 0xf7ff) + b"\x21" + struct.pack("<H", 2) + struct.pack("<H", 0x0008)
                   + b"\x15" + b"\x00" * 10 + salt[8:] + b"\x00" + b"mysql_native_password\x00")
        conn.sendall(struct.pack("<I", len(payload))[:3] + b"\x00" + payload)
        hdr = conn.recv(4)
        if len(hdr) < 4:
            return
        n = hdr[0] | hdr[1] << 8 | hdr[2] << 16
        body = b""
        while len(body) < min(n, 4096):
            chunk = conn.recv(min(n, 4096) - len(body))
            if not chunk:
                break
            body += chunk
        user = body[32:].split(b"\x00")[0].decode("latin-1")
        rest = body[32 + len(user) + 1:]
        using_pw = "YES" if rest and rest[0] > 0 else "NO"
        dst_ip, _ = orig_dst(conn, (GW_IP, P_MYSQL))
        log("fake_mysql_auth", src_ip=addr[0], host=HOSTS.get(dst_ip, dst_ip), dst_ip=dst_ip, username=clip(user, 100), using_password=using_pw)
        msg = f"Access denied for user '{user}'@'{addr[0]}' (using password: {using_pw})".encode()
        err = b"\xff" + struct.pack("<H", 1045) + b"#28000" + msg
        conn.sendall(struct.pack("<I", len(err))[:3] + b"\x02" + err)
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
        sem.release()


def accept_loop(lsock, handler, *extra):
    sem = threading.BoundedSemaphore(20)
    while True:
        try:
            conn, addr = lsock.accept()
        except OSError:
            return
        if not sem.acquire(blocking=False):
            conn.close()
            continue
        threading.Thread(target=handler, args=(conn, addr, *extra, sem), daemon=True).start()


def listen(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(50)
    return s


# ---------------------------------------------------------------- main
def make_tls():
    key, crt = "/tmp/gw.key", "/tmp/gw.crt"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", key, "-out", crt, "-days", "3650", "-subj", "/CN=localhost"], capture_output=True, check=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    return ctx


def drop_privs():
    if DROP_UID and os.geteuid() == 0:
        os.setgroups([])
        os.setgid(DROP_UID)
        os.setuid(DROP_UID)


async def amain():
    global _sem
    _sem = asyncio.Semaphore(MAX_CONN)
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(lambda l, c: None)
    if SETUP_NET:
        setup_network()
    ctx = make_tls()
    hostkey = paramiko.RSAKey.generate(2048)
    ssh_sock, mysql_sock = listen(P_SSH), listen(P_MYSQL)
    dns_t, _ = await loop.create_datagram_endpoint(DnsProto, local_addr=("0.0.0.0", P_DNS))
    servers = [await asyncio.start_server(handle_http, "0.0.0.0", P_HTTP, limit=65536, backlog=100),
               await asyncio.start_server(handle_https, "0.0.0.0", P_HTTPS, ssl=ctx, limit=65536, backlog=100),
               await asyncio.start_server(handle_sink, "0.0.0.0", P_SINK, backlog=100)]
    drop_privs()
    log_ready()
    log("gateway_up", gw_ip=GW_IP, uid=os.geteuid(), hosts=HOSTS)
    threading.Thread(target=accept_loop, args=(ssh_sock, ssh_conn, hostkey, GW_IP), daemon=True).start()
    threading.Thread(target=accept_loop, args=(mysql_sock, mysql_conn), daemon=True).start()
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    threading.stack_size(512 * 1024)
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        sys.exit(0)
