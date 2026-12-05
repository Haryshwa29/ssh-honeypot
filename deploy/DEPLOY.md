# Deploying the SSH honeypot to the cloud

## What you need
- A cloud VM **dedicated to this** (Ubuntu 22.04/24.04, 1-2 vCPU, 2 GB RAM, ~20 GB disk). Free tiers (Oracle Always Free, AWS/GCP micro) are fine for a start.
- No credentials, SSH keys, or other projects on it. Treat it as disposable.

## Steps
1. **Create the VM**, then set the cloud firewall / security group:
   - TCP **22** and TCP **22022** inbound from **your IP only** (needed while you set up)
   - Nothing else inbound yet. **After** setup finishes, change the TCP 22 rule to `0.0.0.0/0` (that is what exposes the honeypot); keep 22022 limited to your IP.
2. SSH in (still on port 22 at this point), copy the project over (`scp -r` or `git clone`), and run:
   `sudo bash deploy/setup_vm.sh`
   It moves the real sshd to 22022 and **waits for you to confirm** you can log in there before it frees port 22.
3. Check it: `systemctl status honeypot`, then from another machine `ssh anything@<vm-ip>` (first password is rejected, the second is accepted by design).
4. Wait. Public SSH ports get scanned within minutes to hours.
5. Read results: `python3 deploy/analyze.py` (top IPs, credentials, commands, URLs attackers tried to download).
   Raw data: `/var/lib/ssh-honeypot/logs/events.jsonl` and `sessions/*/`.

## v2: realistic server + simulated internet
Each login lands on `web-prod-01`, a fake app server for a fictional company: nginx/app configs, a git repo whose history leaks an old DB password, `.env` with fake credentials, shell history that points at `db-01` and `backup-01`, a fake DB dump, months of plausible logs. Fake `uname`, `ps`, `free`, `df`, `ss`, `systemctl`, `crontab` and `sudo` keep it consistent.

The session network's default route and DNS point to a **gateway container** (`hp-gateway`) that plays the internet: any hostname or IP answers (HTTP/HTTPS/ping/DNS), `wget`/`curl` payloads download harmless dummies, `db-01`/`backup-01` run fake SSH and MySQL that log credentials. Nothing ever leaves the VM. Files attackers create in `/tmp`, `/var/tmp`, `/dev/shm` or their home are copied out by sha256 into `logs/captured/` (never executed).

**Upgrading an already-deployed VM** (run on the server, admin SSH on 22022):
```
git clone -b persona-v2 https://github.com/Haryshwa29/ssh-honeypot.git ~/hp-new
sudo rsync -a --exclude venv --exclude logs --exclude host_key_rsa.pem ~/hp-new/ /opt/ssh-honeypot/
sudo bash /opt/ssh-honeypot/deploy/upgrade.sh
```
`upgrade.sh` adds a 1 GB swap file, builds both images, recreates `honeynet` on 10.20.0.0/24, starts the gateway, runs `deploy/test_isolation.sh` (must say `RESULT: PASS`), then restarts the service.

**RAM budget (1 GB VM):** max 6 session containers x 96 MB hard cap (most use ~5-10 MB), gateway 128 MB cap (~50 MB used), manager ~40 MB. New logins are refused when host `MemAvailable` drops under 150 MB (`overload_shed` event), connection count is capped at 30, containers are the first OOM victims (`oom-score-adj 500`), and a swap file is a safety net.

## Safety design (why it is contained)
- Each session = throwaway container: all capabilities dropped (NET_ADMIN only for a root init step; the attacker is uid 1000 with no effective caps), read-only rootfs, 96 MB RAM, 64 PIDs, 50% CPU, small tmpfs dirs, killed after 15 min.
- Containers sit on a Docker `--internal` network: **no outbound internet**. The manager refuses to start if the network isn't internal.
- Caps: 6 sessions total, 2 per source IP, idle timeout 2 min. Port-forwarding/tunnel requests are refused (and logged).
- systemd sandboxing for the manager; real admin SSH is key-only on a different port.
- Known limit: the manager user is in the `docker` group (root-equivalent on that VM). That is why the VM must be disposable and hold nothing valuable. Docker escapes are rare but real.

## Things to do / know
- Set a **billing alert**, and a cloud snapshot of the VM before you start.
- Copy logs off the VM regularly (`rsync -az -e "ssh -p 22022" user@vm:/var/lib/ssh-honeypot/logs/ ./logs/`). Logs contain attacker-supplied text; view them as text, never execute anything from them.
- `wget`/`curl` payload downloads succeed against the gateway with harmless dummy files, so bots continue to their next step, and the URLs/domains are logged in `logs/gateway/gateway.jsonl`.
- Check your cloud provider's acceptable-use policy about running honeypots (most allow it). Don't expose it from your home network.
- Later ideas: GeoIP enrichment (MaxMind GeoLite2), a dashboard, daily emailed `analyze.py` summary.
