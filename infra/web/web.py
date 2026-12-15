#!/usr/bin/env python3
"""
Web decoy for the honeypot: the public face of the fictional Brightwave Logistics (bwl).

Scanners look for exposed secrets and admin panels. This answers the usual probes with believable, entirely
fake content, and logs every request (method, path, headers, body, source IP) to $WEB_LOG_DIR/web.jsonl.

  /.env, /.git/config, /backup.sql, /actuator/env ...  fake secrets (the .env leaks the SAME bait SSH login the
                                                         honeypot always accepts, so a scraper has a path in)
  /login /admin /wp-login.php /phpmyadmin ...           login forms; every submitted credential is logged
  everything else                                       an nginx-style 404

Standard library only, runs as an unprivileged user in a read-only container with no route to the internet.
Nothing is ever executed or read from disk on behalf of a request: pages are built from the constants below.
"""
import hashlib
import json
import os
import random
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

LOG_FILE = Path(os.environ.get("WEB_LOG_DIR", "/logs")) / "web.jsonl"
LOG_CAP = int(os.environ.get("WEB_LOG_CAP_MB", "200")) * 1024 * 1024
BAIT_USER = os.environ.get("WEB_BAIT_USER", "deploy")
BAIT_PASS = os.environ.get("WEB_BAIT_PASS", "Br1ghtw4ve!2024")
HTTP_PORT = int(os.environ.get("WEB_HTTP_PORT", "8080"))
HTTPS_PORT = int(os.environ.get("WEB_HTTPS_PORT", "8443"))
CERT = os.environ.get("WEB_CERT", "/app/cert.pem")
KEY = os.environ.get("WEB_KEY", "/app/key.pem")
MAX_CONN = int(os.environ.get("WEB_MAX_CONN", "40"))
MAX_BODY = 64 * 1024
SERVER = "nginx/1.18.0 (Ubuntu)"

_log_lock = threading.Lock()
_log_bytes = 0


def log(kind: str, **f) -> None:
    global _log_bytes
    line = json.dumps({"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "type": kind, **f},
                      ensure_ascii=False) + "\n"
    with _log_lock:
        if _log_bytes > LOG_CAP:
            return
        _log_bytes += len(line)
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass


def clip(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + "..."


# ------------------------------------------------------------------ content (all fictional)
# Look-alike cloud keys are generated here (fixed seed, so they stay the same across restarts) rather than
# written into the repository, where secret scanners would flag them.
_R = random.Random("bwl-web-decoy")
_FAKE_KEY_ID = "AK" + "IA" + "".join(_R.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
_FAKE_KEY_SECRET = "".join(_R.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(40))
ENV_FILE = f"""APP_ENV=production
APP_DEBUG=false
APP_KEY=base64:Q2hhbmdlTWVQbGVhc2VfYndsLXByb2QtMjAyNA==
DB_HOST=db-01
DB_PORT=3306
DB_DATABASE=bwl_prod
DB_USERNAME=appuser
DB_PASSWORD=Wh1teHorse#Prod24
SECRET_KEY=3f9a1c7e5b2d4a8f9e0c6b1d7a3e5f20
AWS_ACCESS_KEY_ID={_FAKE_KEY_ID}
AWS_SECRET_ACCESS_KEY={_FAKE_KEY_SECRET}
S3_BUCKET=bwl-prod-exports
DEPLOY_HOST=web-prod-01
DEPLOY_USER={BAIT_USER}
DEPLOY_PASSWORD={BAIT_PASS}
"""

GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://git.bwl.internal/platform/fleet-portal.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
"""

SQL_DUMP = """-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
--
-- Host: db-01    Database: bwl_prod
-- ------------------------------------------------------
-- Server version\t8.0.36-0ubuntu0.22.04.1

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
DROP TABLE IF EXISTS `users`;
CREATE TABLE `users` (`id` int NOT NULL AUTO_INCREMENT, `email` varchar(120), `password_hash` varchar(80), PRIMARY KEY (`id`));
INSERT INTO `users` VALUES (1,'ops@bwl.example','$2b$12$kqXkq1m0Qw2n7sYQf3eXROr6vJp7mVQh0vZc4n1uYB0t0O7q8m1rW'),(2,'dispatch@bwl.example','$2b$12$P9yV0o8Nw1y5Zr3Hq2xTUe0kQmB7cLsD4fGj6hKp8nRtVuXyZaBcE');
"""

ACTUATOR_ENV = json.dumps({"activeProfiles": ["production"], "propertySources": [{"name": "systemEnvironment", "properties": {
    "DB_HOST": {"value": "db-01"}, "DB_USER": {"value": "appuser"}, "DB_PASSWORD": {"value": "******"}}}]})

HOME = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Brightwave Logistics | Fleet Portal</title>
<style>body{{font-family:Arial,sans-serif;margin:0;background:#f4f6f8;color:#223}}header{{background:#0b3d6e;color:#fff;padding:18px 40px}}
main{{max-width:760px;margin:40px auto;padding:0 20px}}a{{color:#0b3d6e}}.card{{background:#fff;padding:20px;margin:16px 0;border-radius:6px}}</style></head>
<body><header><h1>Brightwave Logistics</h1><small>Fleet &amp; Freight Portal</small></header><main>
<div class="card"><h2>Track a shipment</h2><form action="/api/v1/tracking" method="get"><input name="id" placeholder="Tracking number"> <button>Track</button></form></div>
<div class="card"><h2>Staff &amp; partners</h2><p><a href="/login">Partner login</a> &middot; <a href="/admin/">Admin</a> &middot; <a href="/api/v1/health">API status</a></p></div>
<p><small>&copy; 2024 Brightwave Logistics Ltd. Portal build 4.2.1</small></p></main></body></html>"""


def form_page(title: str, action: str, error: str = "", extra: str = "") -> str:
    err = f'<p style="color:#b00020">{error}</p>' if error else ""
    return (f'<!doctype html><html><head><meta charset="utf-8"><title>{title}</title></head><body style="font-family:Arial;'
            f'background:#f4f6f8"><div style="max-width:340px;margin:80px auto;background:#fff;padding:24px;border-radius:6px">'
            f'<h2>{title}</h2>{err}<form method="post" action="{action}"><p><input name="log" placeholder="Username" style="width:100%">'
            f'</p><p><input name="pwd" type="password" placeholder="Password" style="width:100%"></p>{extra}'
            f'<button>Sign in</button></form></div></body></html>')


NOT_FOUND = ("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
             "<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n")
FORBIDDEN = NOT_FOUND.replace("404 Not Found", "403 Forbidden")

LOGIN_PATHS = {"/login", "/login/", "/admin", "/admin/", "/admin/login", "/administrator", "/administrator/", "/wp-login.php",
               "/wp-admin", "/wp-admin/", "/phpmyadmin", "/phpmyadmin/", "/pma/", "/manager/html", "/user/login", "/signin"}
STATIC = {  # path -> (status, content type, body)
    "/": (200, "text/html", HOME), "/index.html": (200, "text/html", HOME),
    "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /admin/\nDisallow: /backup.sql\nDisallow: /.git/\n"),
    "/.env": (200, "text/plain", ENV_FILE), "/.env.bak": (200, "text/plain", ENV_FILE), "/.env.production": (200, "text/plain", ENV_FILE),
    "/config/.env": (200, "text/plain", ENV_FILE),
    "/.git/config": (200, "text/plain", GIT_CONFIG), "/.git/head": (200, "text/plain", "ref: refs/heads/main\n"),
    "/backup.sql": (200, "application/sql", SQL_DUMP), "/db.sql": (200, "application/sql", SQL_DUMP),
    "/dump.sql": (200, "application/sql", SQL_DUMP),
    "/actuator/env": (200, "application/json", ACTUATOR_ENV),
    "/api/v1/health": (200, "application/json", '{"status":"ok","version":"4.2.1","db":"up"}'),
    "/server-status": (403, "text/html", FORBIDDEN), "/phpinfo.php": (404, "text/html", NOT_FOUND),
}


def route(method: str, path: str, form: dict):
    """-> (status, content type, body, extra headers). Pure function of the request: no disk, no execution."""
    p = path.lower()
    if p in LOGIN_PATHS:
        if method == "POST":
            if form.get("log", [""])[0] == BAIT_USER and form.get("pwd", [""])[0] == BAIT_PASS:
                return 200, "text/html", form_page("Dashboard", "/", extra="<p>Signed in. Read-only mode.</p>"), {}
            return 200, "text/html", form_page("Sign in", path, error="Invalid username or password."), {}
        title = "Log In" if "wp-login" in p else "Partner sign in"
        return 200, "text/html", form_page(title, path), {}
    if p in STATIC:
        st, ct, body = STATIC[p]
        return st, ct, body, {}
    if p.startswith("/api/v1/tracking"):
        return 200, "application/json", '{"error":"not_found","message":"No shipment matches that id"}', {}
    return 404, "text/html", NOT_FOUND, {}


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 10
    scheme = "http"

    def version_string(self):
        return SERVER

    def log_message(self, *a):  # silence default stderr logging; we write our own JSON
        pass

    def _handle(self):
        parts = urlsplit(self.path)
        body = b""
        try:
            n = min(int(self.headers.get("Content-Length") or 0), MAX_BODY)
            if n > 0:
                body = self.rfile.read(n)
        except (ValueError, OSError):
            pass
        form = {}
        if body and "urlencoded" in (self.headers.get("Content-Type") or ""):
            try:
                form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
            except Exception:
                form = {}
        status, ctype, text, extra = route(self.command, parts.path, form)
        payload = text.encode("utf-8")
        log("request", src_ip=self.client_address[0], scheme=self.scheme, method=self.command, path=clip(parts.path, 300),
            query=clip(parts.query, 300), host=clip(self.headers.get("Host", ""), 100),
            ua=clip(self.headers.get("User-Agent", ""), 200), status=status,
            headers={k: clip(v, 150) for k, v in list(self.headers.items())[:25]},
            body=clip(body.decode("utf-8", "replace"), 1500) if body else "", body_len=len(body),
            body_sha256=hashlib.sha256(body).hexdigest() if body else "",
            bait_hit=parts.path.lower() in ("/.env", "/.env.bak", "/.env.production", "/config/.env"),
            creds=({"user": form.get("log", [""])[0][:100], "pass": form.get("pwd", [""])[0][:100]} if "pwd" in form else None))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)
        self.close_connection = True

    do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _handle

    def do_CONNECT(self):   # proxy probes: log the target, refuse
        log("request", src_ip=self.client_address[0], scheme=self.scheme, method="CONNECT", path=clip(self.path, 200),
            ua=clip(self.headers.get("User-Agent", ""), 200), status=405)
        self.send_error(405)
        self.close_connection = True


class TLSHandler(Handler):
    scheme = "https"


class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    ctx = None

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._slots = threading.BoundedSemaphore(MAX_CONN)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):   # over the cap: drop, like a saturated server
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def finish_request(self, request, client_address):
        if self.ctx is None:
            return super().finish_request(request, client_address)
        try:
            request.settimeout(10)
            tls = self.ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError) as e:
            log("tls_failed", src_ip=client_address[0], error=clip(str(e), 120))
            return
        try:
            self.RequestHandlerClass(tls, client_address, self)
        finally:
            try:
                tls.close()
            except OSError:
                pass


def make_servers():
    http = BoundedServer(("0.0.0.0", HTTP_PORT), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    try:                                          # old scanners still speak TLS 1.0/1.1 and weak ciphers
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        pass
    https = BoundedServer(("0.0.0.0", HTTPS_PORT), TLSHandler)
    https.ctx = ctx
    return http, https


def main():
    threading.stack_size(512 * 1024)
    http, https = make_servers()
    log("started", http=HTTP_PORT, https=HTTPS_PORT)
    threading.Thread(target=https.serve_forever, daemon=True).start()
    try:
        http.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
