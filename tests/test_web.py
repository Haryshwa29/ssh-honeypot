"""Tests for the web decoy (infra/web/web.py): content, logging, limits, TLS. Run: python3 -m pytest tests -q"""
import http.client
import importlib.util
import json
import os
import shutil
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("web")
    if not shutil.which("openssl"):
        pytest.skip("openssl missing")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", str(tmp / "k.pem"),
                    "-out", str(tmp / "c.pem"), "-subj", "/CN=test"], check=True, capture_output=True)
    os.environ.update({"WEB_LOG_DIR": str(tmp), "WEB_CERT": str(tmp / "c.pem"), "WEB_KEY": str(tmp / "k.pem"),
                       "WEB_HTTP_PORT": "18080", "WEB_HTTPS_PORT": "18443", "WEB_MAX_CONN": "5"})
    spec = importlib.util.spec_from_file_location("webdecoy", ROOT / "infra" / "web" / "web.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    http, https = mod.make_servers()
    threading.Thread(target=http.serve_forever, daemon=True).start()
    threading.Thread(target=https.serve_forever, daemon=True).start()
    time.sleep(0.2)
    yield mod, tmp
    http.shutdown(); https.shutdown()


def get(path, method="GET", body=None, headers=None, port=18080):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse(); data = r.read(); c.close()
    return r, data


def logs(tmp):
    return [json.loads(l) for l in (tmp / "web.jsonl").read_text().splitlines()]


def test_env_leaks_bait_and_matches_persona(web):
    mod, tmp = web
    r, data = get("/.env", headers={"User-Agent": "zgrab/0.x"})
    text = data.decode()
    assert r.status == 200 and r.getheader("Server") == "nginx/1.18.0 (Ubuntu)"
    assert "DB_HOST=db-01" in text and "DEPLOY_USER=deploy" in text and "DEPLOY_PASSWORD=Br1ghtw4ve!2024" in text
    assert "AKIA" in text                                      # generated at runtime, not stored in the repo
    entry = logs(tmp)[-1]
    assert entry["bait_hit"] is True and entry["ua"] == "zgrab/0.x" and entry["src_ip"] == "127.0.0.1"


def test_repo_has_no_cloud_key_literals():
    assert "AKIA" not in (ROOT / "infra" / "web" / "web.py").read_text().replace('"AK" + "IA"', "")


def test_unknown_paths_are_nginx_404(web):
    r, data = get("/wp-content/plugins/x/shell.php")
    assert r.status == 404 and b"nginx" in data


def test_login_forms_log_credentials_and_reject(web):
    mod, tmp = web
    r, data = get("/wp-login.php", "POST", "log=admin&pwd=hunter2",
                  {"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status == 200 and b"Invalid username or password" in data
    e = logs(tmp)[-1]
    assert e["creds"] == {"user": "admin", "pass": "hunter2"} and e["method"] == "POST"


def test_bait_login_gets_dashboard(web):
    r, data = get("/admin/", "POST", "log=deploy&pwd=Br1ghtw4ve!2024", {"Content-Type": "application/x-www-form-urlencoded"})
    assert b"Dashboard" in data


def test_big_body_is_capped_and_head_has_no_body(web):
    mod, tmp = web
    r, _ = get("/", "POST", b"A" * 200000, {"Content-Type": "application/octet-stream"})
    assert r.status in (200, 404)
    assert logs(tmp)[-1]["body_len"] == 64 * 1024
    r, data = get("/", "HEAD")
    assert r.status == 200 and data == b"" and int(r.getheader("Content-Length")) > 100


def test_connect_is_refused_and_logged(web):
    mod, tmp = web
    r, _ = get("example.com:443", "CONNECT")
    assert r.status == 405 and logs(tmp)[-1]["method"] == "CONNECT"


def test_https_works_and_old_clients_do_not_crash_server(web):
    mod, tmp = web
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    c = http.client.HTTPSConnection("127.0.0.1", 18443, timeout=5, context=ctx)
    c.request("GET", "/.git/config"); r = c.getresponse(); data = r.read()
    assert r.status == 200 and b"fleet-portal" in data and logs(tmp)[-1]["scheme"] == "https"
    import socket
    s = socket.create_connection(("127.0.0.1", 18443), timeout=3); s.sendall(b"GET / HTTP/1.1\r\n\r\n"); s.close()  # plaintext to TLS port
    time.sleep(0.3)
    r, _ = get("/", port=18080)
    assert r.status == 200
    assert any(e["type"] == "tls_failed" for e in logs(tmp))


def test_connection_cap_drops_instead_of_piling_up(web):
    import socket
    held = []
    for _ in range(5):                                         # MAX_CONN=5 slow clients
        s = socket.create_connection(("127.0.0.1", 18080)); s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n"); held.append(s)
    time.sleep(0.3)
    s = socket.create_connection(("127.0.0.1", 18080), timeout=3); s.sendall(b"GET / HTTP/1.1\r\n\r\n")
    got = b""
    try:
        got = s.recv(100)
    except OSError:
        pass
    assert got == b""                                          # sixth connection dropped
    for h in held: h.close()
    time.sleep(0.5)
    r, _ = get("/")                                            # slots are released again
    assert r.status == 200
