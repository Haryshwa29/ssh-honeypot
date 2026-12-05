#!/usr/bin/env python3
"""Build-time generator for the web-prod-01 persona: logs, git history, fake DB dump, configs.
Everything here is fictional (Brightwave Logistics). Run at image build; PERSONA_ROOT lets you test it locally."""
import gzip, os, random, subprocess, textwrap, hashlib, datetime as dt
from pathlib import Path

ROOT = Path(os.environ.get("PERSONA_ROOT", "/"))
R = random.Random(20241114)
NOW = dt.datetime(2024, 12, 4, 6, 30)

def w(path, text, mode=0o644, owner=None):
    p = ROOT / str(path).lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    p.chmod(mode)
    return p

def ts(d, fmt): return d.strftime(fmt)

def rip():
    return ".".join(str(R.choice([45, 91, 103, 112, 141, 159, 178, 185, 193, 218]) if i == 0 else R.randint(1, 254)) for i in range(4))

# ---------- logs ----------
users = ["root", "admin", "ubuntu", "test", "oracle", "postgres", "user", "ftpuser", "git", "pi", "deploy", "guest"]
auth = []
t = NOW - dt.timedelta(days=14)
while t < NOW:
    t += dt.timedelta(seconds=R.randint(40, 1500))
    ip = rip(); u = R.choice(users)
    stamp = ts(t, "%b %e %H:%M:%S")
    pid = R.randint(10000, 40000)
    if R.random() < 0.08:
        auth.append(f"{stamp} web-prod-01 sshd[{pid}]: Accepted publickey for deploy from 10.20.0.1 port {R.randint(30000,60000)} ssh2: ED25519 SHA256:{hashlib.sha256(str(pid).encode()).hexdigest()[:43]}")
        auth.append(f"{stamp} web-prod-01 sshd[{pid}]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)")
    else:
        auth.append(f"{stamp} web-prod-01 sshd[{pid}]: Failed password for {'invalid user ' if u not in ('root','deploy','ubuntu') else ''}{u} from {ip} port {R.randint(30000,65000)} ssh2")
        if R.random() < 0.3:
            auth.append(f"{stamp} web-prod-01 sshd[{pid}]: Connection closed by authenticating user {u} {ip} port {R.randint(30000,65000)} [preauth]")
w("/var/log/auth.log", "\n".join(auth) + "\n")

paths = ["/", "/login", "/api/v1/orders", "/api/v1/tracking?id=%d", "/static/app.js", "/static/style.css", "/healthz", "/favicon.ico", "/api/v1/rates", "/about", "/contact"]
agents = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
          "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
          "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
          "python-requests/2.31.0", "Googlebot/2.1 (+http://www.google.com/bot.html)", "curl/7.81.0"]
acc = []
t = NOW - dt.timedelta(days=3)
while t < NOW:
    t += dt.timedelta(seconds=R.randint(2, 90))
    p = R.choice(paths); p = p % R.randint(1000, 9999) if "%d" in p else p
    code = R.choices([200, 304, 404, 500, 302], [80, 8, 6, 1, 5])[0]
    acc.append(f'{rip()} - - [{ts(t, "%d/%b/%Y:%H:%M:%S +0000")}] "{R.choice(["GET","GET","GET","POST"])} {p} HTTP/1.1" {code} {R.randint(180, 52000)} "-" "{R.choice(agents)}"')
w("/var/log/nginx/access.log", "\n".join(acc) + "\n")
w("/var/log/nginx/error.log", "\n".join(
    f'{ts(NOW - dt.timedelta(hours=h), "%Y/%m/%d %H:%M:%S")} [error] 811#811: *{R.randint(1000,99999)} connect() failed (111: Connection refused) while connecting to upstream, client: {rip()}, server: bwl.internal, request: "GET /api/v1/orders HTTP/1.1", upstream: "http://127.0.0.1:5000/api/v1/orders"'
    for h in sorted(R.sample(range(1, 70), 12), reverse=True)) + "\n")
w("/var/log/syslog", "\n".join(
    f"{ts(NOW - dt.timedelta(minutes=m), '%b %e %H:%M:%S')} web-prod-01 {R.choice(['CRON[%d]: (deploy) CMD (curl -fsS -m 10 http://127.0.0.1:5000/healthz > /dev/null)' % R.randint(2000,30000), 'systemd[1]: Started Session %d of User deploy.' % R.randint(100,900), 'systemd-resolved[612]: Using degraded feature set UDP instead of UDP+EDNS0 for DNS server 10.20.0.2.'])}"
    for m in sorted(R.sample(range(1, 900), 120), reverse=True)) + "\n")
w("/var/log/backup.log", "\n".join(
    f"{ts(NOW - dt.timedelta(days=d), '%Y-%m-%d')} 02:00:03 dump bwl_prod ok, {R.randint(180,260)}MB; scp deploy@backup-01 ok" for d in range(14, 0, -1)) + "\n")
w("/opt/app/logs/app.log", "\n".join(
    f"{ts(NOW - dt.timedelta(minutes=m*7), '%Y-%m-%d %H:%M:%S')},{R.randint(100,999)} {R.choice(['INFO','INFO','INFO','WARNING'])} {R.choice(['order created id=%d' % R.randint(40000,49999), 'tracking lookup id=%d' % R.randint(1000,9999), 'db pool: 8/10 connections in use', 'slow query (1.2s): SELECT * FROM shipments WHERE status=%s'])}"
    for m in range(150, 0, -1)) + "\n")

# ---------- app + git history ----------
app = ROOT / "opt/app"
(app / "static").mkdir(parents=True, exist_ok=True)
w("/opt/app/requirements.txt", "flask==3.0.3\ngunicorn==22.0.0\npymysql==1.1.1\nrequests==2.32.3\n")
w("/opt/app/app.py", textwrap.dedent('''\
    from flask import Flask, jsonify, request
    import pymysql, config

    app = Flask(__name__)

    def db():
        return pymysql.connect(host=config.DB_HOST, user=config.DB_USER,
                               password=config.DB_PASSWORD, database=config.DB_NAME)

    @app.route("/healthz")
    def healthz():
        return "ok"

    @app.route("/api/v1/tracking")
    def tracking():
        tid = request.args.get("id", "")
        with db().cursor() as cur:
            cur.execute("SELECT status, eta FROM shipments WHERE tracking_id=%s", (tid,))
            row = cur.fetchone()
        return jsonify(status=row[0], eta=str(row[1])) if row else (jsonify(error="not found"), 404)
    '''))
w("/opt/app/config.py", textwrap.dedent('''\
    import os
    from dotenv import load_dotenv
    load_dotenv()
    DB_HOST = os.environ["DB_HOST"]
    DB_USER = os.environ["DB_USER"]
    DB_PASSWORD = os.environ["DB_PASSWORD"]
    DB_NAME = os.environ.get("DB_NAME", "bwl_prod")
    SECRET_KEY = os.environ["SECRET_KEY"]
    '''))
FAKE_KEY_ID = "AK" + "IA" + "".join(R.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
FAKE_KEY_SECRET = "".join(R.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") for _ in range(40))
w("/opt/app/.env", textwrap.dedent(f'''\
    DB_HOST=db-01
    DB_USER=appuser
    DB_PASSWORD=Wh1teHorse#Prod24
    DB_NAME=bwl_prod
    SECRET_KEY=3f9a1c7e5b2d4a8f9e0c6b1d7a3e5f20
    AWS_ACCESS_KEY_ID={FAKE_KEY_ID}
    AWS_SECRET_ACCESS_KEY={FAKE_KEY_SECRET}
    S3_BUCKET=bwl-prod-exports
    '''), 0o644)
env = {"GIT_AUTHOR_NAME": "Marcus Chen", "GIT_AUTHOR_EMAIL": "marcus.chen@bwl.internal",
       "GIT_COMMITTER_NAME": "Marcus Chen", "GIT_COMMITTER_EMAIL": "marcus.chen@bwl.internal",
       "PATH": os.environ.get("PATH", "")}
def git(*a, when=None):
    e = dict(env)
    if when: e["GIT_AUTHOR_DATE"] = e["GIT_COMMITTER_DATE"] = when
    subprocess.run(["git", "-C", str(app), *a], env=e, check=True, capture_output=True)
if not (app / ".git").exists():
    git("init", "-q"); git("config", "user.name", "Marcus Chen"); git("config", "user.email", "marcus.chen@bwl.internal")
    env_backup = (app / ".env").read_text()
    (app / ".gitignore").write_text(".env\nvenv/\n__pycache__/\n")
    old = env_backup.replace("Wh1teHorse#Prod24", "Br1ghtw4ve_2023!")
    (app / ".env").write_text(old)
    git("add", "-A", "-f"); git("commit", "-qm", "initial import of tracking app", when="2024-03-11T10:02:00")
    git("rm", "-q", "--cached", ".env"); git("commit", "-qm", "stop tracking .env", when="2024-03-12T09:15:00")
    (app / ".env").write_text(env_backup)
    with open(app / "app.py", "a") as f:
        f.write('\n@app.route("/api/v1/rates")\ndef rates():\n    return jsonify(base=4.20, per_kg=0.85)\n')
    git("add", "-A"); git("commit", "-qm", "add rates endpoint, bump flask", when="2024-08-02T16:40:00")
    git("commit", "-q", "--allow-empty", "-m", "rotate db password after October incident", when="2024-10-24T11:05:00")

# ---------- backup dir ----------
w("/opt/backup/backup.sh", textwrap.dedent('''\
    #!/bin/bash
    # nightly dump of bwl_prod -> backup-01
    set -e
    D=$(date +%F)
    mysqldump --defaults-file=/home/ubuntu/.my.cnf bwl_prod | gzip > /opt/backup/db_dump_$D.sql.gz
    scp -i /opt/backup/.deploy_key /opt/backup/db_dump_$D.sql.gz deploy@backup-01:/srv/backups/
    find /opt/backup -name 'db_dump_*.sql.gz' -mtime +7 -delete
    '''), 0o755)
w("/opt/backup/README", "Nightly DB backups. Key for backup-01 is .deploy_key (Marcus: replace with a vault-issued key).\n")
if not (ROOT / "opt/backup/.deploy_key").exists():
    try:
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "deploy@web-prod-01", "-f", str(ROOT / "opt/backup/.deploy_key")], check=True)
        (ROOT / "opt/backup/.deploy_key").chmod(0o644)
    except FileNotFoundError:
        print("ssh-keygen missing (ok only for local tests)")

first = ["James","Maria","Chen","Priya","Omar","Elena","Tom","Aisha","Luca","Sofia","Raj","Hannah","Diego","Mei","Noah","Fatima","Erik","Lena","Ravi","Zoe"]
last = ["Smith","Garcia","Wang","Patel","Haddad","Rossi","Miller","Khan","Novak","Silva","Kumar","Nguyen","Brown","Ito","Cohen"]
def bcrypt(): return "$2b$12$" + "".join(R.choice("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(53))
rows = ["-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)", "-- Host: db-01    Database: bwl_prod", "",
        "CREATE TABLE `users` (`id` int NOT NULL AUTO_INCREMENT, `email` varchar(120), `name` varchar(80), `password_hash` varchar(80), `created_at` datetime, PRIMARY KEY (`id`));", ""]
for i in range(1, 181):
    n = f"{R.choice(first)} {R.choice(last)}"
    rows.append(f"INSERT INTO `users` VALUES ({i},'{n.lower().replace(' ', '.')}{R.randint(1,99)}@example.com','{n}','{bcrypt()}','2024-{R.randint(1,11):02d}-{R.randint(1,28):02d} 10:{R.randint(10,59)}:00');")
rows.append("")
rows.append("CREATE TABLE `shipments` (`id` int, `tracking_id` varchar(20), `status` varchar(20), `eta` date);")
for i in range(1, 80):
    rows.append(f"INSERT INTO `shipments` VALUES ({i},'BWL{R.randint(100000,999999)}','{R.choice(['in_transit','delivered','delayed'])}','2024-12-{R.randint(1,28):02d}');")
p = ROOT / "opt/backup/db_dump_2024-11-14.sql.gz"
with gzip.open(p, "wt") as f: f.write("\n".join(rows) + "\n")
p.chmod(0o644)

# ---------- system-ish config ----------
w("/etc/nginx/nginx.conf", "user www-data;\nworker_processes auto;\npid /run/nginx.pid;\nevents { worker_connections 768; }\nhttp {\n    include /etc/nginx/mime.types;\n    access_log /var/log/nginx/access.log;\n    error_log /var/log/nginx/error.log;\n    include /etc/nginx/sites-enabled/*;\n}\n")
w("/etc/nginx/sites-enabled/bwl", "server {\n    listen 80;\n    listen 443 ssl;\n    server_name web-prod-01.bwl.internal tracking.bwl.internal;\n    ssl_certificate /etc/ssl/certs/bwl.pem;\n    ssl_certificate_key /etc/ssl/private/bwl.key;\n    location / { proxy_pass http://127.0.0.1:5000; }\n    location /static/ { root /opt/app; }\n}\n")
w("/var/www/html/index.html", "<!doctype html><html><head><title>Brightwave Logistics</title></head><body><h1>Brightwave Logistics</h1><p>Track your shipment at /api/v1/tracking?id=...</p></body></html>\n")
w("/etc/cron.d/backup", "0 2 * * * deploy /opt/backup/backup.sh >> /var/log/backup.log 2>&1\n")
w("/etc/motd", "")

# ---------- things only reachable "with sudo" (see /usr/local/bin/sudo) ----------
def sh6(pw, salt): return subprocess.run(["openssl", "passwd", "-6", "-salt", salt, pw], capture_output=True, text=True).stdout.strip()
shadow = "\n".join([
    f"root:{sh6('Tr0ub4dor&3x','Qm1xZ2Aa')}:19983:0:99999:7:::", "daemon:*:19700:0:99999:7:::", "www-data:*:19700:0:99999:7:::",
    f"ubuntu:{sh6('ubuntu-2024!','Zk9pLw0c')}:19990:0:99999:7:::", f"deploy:{sh6('d3pl0y_bwl','Hh7sNq2d')}:19995:0:99999:7:::",
    f"marcus:{sh6('Summer2024!','Tt5rBv8e')}:19998:0:99999:7:::", "sshd:*:19700:0:99999:7:::"]) + "\n"
w("/opt/seed/shadow", shadow)
(ROOT / "opt/seed/root/.ssh").mkdir(parents=True, exist_ok=True)
w("/opt/seed/root/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx0Zb3P8b8vC4m2T1pQ9v0r5kYxq7WnC2a9JdZk3H1L marcus@bwl-laptop\n")

# permissions: logs readable (adm group), app owned by deploy
if os.geteuid() == 0 and str(ROOT) == "/":
    subprocess.run("chown -R deploy:deploy /opt/app /opt/backup; chmod 640 /var/log/auth.log; chown root:adm /var/log/auth.log /var/log/syslog /var/log/nginx/*.log; chmod 640 /var/log/syslog; "
                   "chmod 644 /var/log/nginx/*.log; chmod 700 /opt/seed/root 2>/dev/null; chmod 644 /opt/seed/shadow", shell=True)
print("persona generated")
