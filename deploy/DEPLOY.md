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

## Safety design (why it is contained)
- Each session = throwaway container: all capabilities dropped, non-root user, 256 MB RAM, 128 PIDs, 50% CPU, 64 MB tmpfs, killed after 15 min.
- Containers sit on a Docker `--internal` network: **no outbound internet**. The manager refuses to start if the network isn't internal.
- Caps: 10 sessions total, 2 per source IP, idle timeout 2 min. Port-forwarding/tunnel requests are refused (and logged).
- systemd sandboxing for the manager; real admin SSH is key-only on a different port.
- Known limit: the manager user is in the `docker` group (root-equivalent on that VM). That is why the VM must be disposable and hold nothing valuable. Docker escapes are rare but real.

## Things to do / know
- Set a **billing alert**, and a cloud snapshot of the VM before you start.
- Copy logs off the VM regularly (`rsync -az -e "ssh -p 22022" user@vm:/var/lib/ssh-honeypot/logs/ ./logs/`). Logs contain attacker-supplied text; view them as text, never execute anything from them.
- Because there's no outbound access, `wget`/`curl` payload downloads fail, but the URLs are still logged, which is the useful intel.
- Check your cloud provider's acceptable-use policy about running honeypots (most allow it). Don't expose it from your home network.
- Later ideas: GeoIP enrichment (MaxMind GeoLite2), a dashboard, daily emailed `analyze.py` summary.
