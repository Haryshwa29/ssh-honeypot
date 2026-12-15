# How the honeypot works

This page explains the project twice: once in plain English, and once with the technical details underneath. Read as far down as you like. Each section starts simple and gets more technical.

![Animated explainer: bot meets the fake computer, malware capture, glass cage, bait website](assets/honeypot_explained.gif)

## In one sentence

A honeypot is a **decoy computer left on the internet on purpose**, so that when automated attack programs ("bots") break in, we can quietly watch what they do.

## The analogy

Imagine a house that looks lived in, with the front door slightly ajar. Burglars walk in, but the house is actually a **film set inside a glass-walled room**. Nothing in it is real, nothing inside can reach the outside world, and cameras record everything. At the end of each visit the whole room is thrown away and a clean one is built.

That is this project: the house is a fake company server, the glass room is a Docker container, and the cameras are the logs.

## The parts

| Part | Plain English | Technical detail |
| --- | --- | --- |
| **Front door** | The program that answers when a bot knocks. It decides who gets in. | Python SSH server built on Paramiko (`src/manager.py`). Listens on port 22 (SSH) and 23 (Telnet). The real admin SSH was moved to 22022 and is locked to one IP. |
| **Fake website** | A made-up company website that leaks a "forgotten" password file, because scanners look for exactly that. | Separate hardened container (`infra/web`) on ports 80 and 443. Serves a fake `.env`, `.git/config`, login pages. Every request is logged. The leaked login is a bait credential for the SSH door. |
| **Glass room** | A brand new, disposable fake computer for every bot that gets in. | One Docker container per session: read-only filesystem, no special privileges, 96 MB RAM, 64 processes, limited CPU. Destroyed when the session ends. |
| **Fake company** | What the bot sees inside: a believable server for a made-up logistics company, with config files, old logs and hints pointing to other machines. | Persona `web-prod-01` for the fictional "Brightwave Logistics". All data is invented, including the credentials and cloud keys. |
| **Fake internet** | When the bot tries to download something or phone home, it gets an answer, but only from us. | Gateway container: sinks DNS, answers HTTP/HTTPS, accepts raw TCP, and runs fake SSH and MySQL servers for the pretend neighbors `db-01` and `backup-01`. |
| **Evidence locker** | Everything the bot does is written down in a place the bot cannot reach. | The manager runs outside the containers and writes JSON logs. Uploaded files are stored by their SHA-256 hash. A watcher records processes and network connections started inside the container. |

## What happens to a bot, step by step

1. **It knocks.** A bot finds the open port and starts guessing passwords. Most guesses are refused, a few common weak ones work, and the bait login always works. Letting only some guesses succeed makes the trap look like a real, slightly careless server.
2. **It gets a room.** A fresh container is started (a small pool is kept warm so the bot does not wait).
3. **It looks around.** It runs commands such as "what system is this?" The answers come from the fake company.
4. **It tries to bring tools.** It may download a program (it gets a harmless stand-in from the fake internet) or upload its own.
5. **We keep a perfect copy.** Any uploaded file is saved byte for byte and fingerprinted before anything else happens.
6. **We let it run, inside the glass.** The program executes inside the container, with no internet, while we record what it starts and who it tries to contact.
7. **The room is destroyed.** The logs stay.

## Why it is safe

- **No way out.** Session containers sit on an internal Docker network with no route to the internet. The manager refuses to start if that is not the case.
- **No powers.** Containers run read-only with all special privileges removed and tight memory, process and CPU limits.
- **Disposable.** Every session gets a new container, and sessions have time limits (sessions that upload a file are cut after five minutes).
- **Evidence is out of reach.** Logging happens in the manager, outside the container, so an attacker cannot edit or erase it.
- **Isolated website.** The web decoy lives in its own container on its own network with outbound traffic disabled, so parsing hostile web requests never happens in the privileged manager process.
- **A disposable machine.** The whole thing runs on a cloud VM that holds nothing valuable and can be rebuilt from a snapshot.

## Honest notes

- **Running real malware is the main risk.** Container escapes are rare and unlikely here, but not impossible. That is why the VM is disposable and snapshotted, and why nothing sensitive lives on it.
- **The manager is powerful.** It must be able to start containers, which makes its user effectively an administrator of the VM. Strong isolation of the VM, not just the containers, is part of the design.
- **Most traffic is scanning, not attacking.** In the first runs, about four in five connections never finished a handshake. They were port checks. Few bots reached a shell, and fewer ran anything.
- **A bug cost us a sample.** In the first deployment a real 3.7 MB malware upload was saved as an empty file, because each typed command ran in its own process with no input stream. Uploads are now captured byte for byte (see `tests/test_manager.py`, which replays that session).
- **Results are still coming in.** The newest features (Telnet, the fake website, malware execution) went live on 15 December 2026. This page describes the design, not findings.

## For technical readers

**Where things listen**

| Port | Who answers | Purpose |
| --- | --- | --- |
| 22 | `manager.py` (systemd, `CAP_NET_BIND_SERVICE`) | SSH honeypot |
| 23 | `manager.py` | Telnet honeypot (set `HONEYPOT_TELNET_PORT`; 0 disables) |
| 80, 443 | `hp-web` container (docker-proxy) | Web decoy, self-signed TLS |
| 22022 | real `sshd` | Administration, key-only, firewall-limited |

**Networks**

- `honeynet` (10.20.0.0/24): Docker `--internal`. Session containers and the gateway live here.
- `webnet` (10.30.0.0/24): bridge with `enable_ip_masquerade=false`, so inbound published ports work but nothing can reach out.

**Session container hardening**: `--read-only`, `--cap-drop ALL` (with `NET_ADMIN` only for the root init step), `no-new-privileges`, `--memory 96m`, `--pids-limit 64`, CPU quota, tmpfs for `/tmp`, `/var/tmp`, home, user `ubuntu` (uid 1000).

**Uploads and execution**: stdin data is read raw (no text decoding), capped at 8 MiB, stored as `captured/<sha256>` with an `upload_received` event (type, size, hash). The program then runs in the container. A watcher polls `ps` and `ss` and logs `proc_seen` and `conn_seen` events.

**Bot compatibility**: exec requests return raw output and a proper exit status, there is no MOTD, prompt or CRLF translation without a PTY, and a `busybox` look-alike answers common botnet probes.

**Logs** (`/var/lib/ssh-honeypot/logs/`)

| File | Contents |
| --- | --- |
| `events.jsonl` | connections, auth attempts, logins, commands, uploads, process and socket sightings |
| `sessions/<id>/` | per-session transcripts |
| `captured/<sha256>` | files attackers created or uploaded |
| `gateway/gateway.jsonl` | what sessions tried to reach (DNS, HTTP, TCP, fake SSH/MySQL) |
| `web/web.jsonl` | every request to the web decoy |

Run `python3 deploy/analyze.py` for a summary. Deployment and safety details: [`deploy/DEPLOY.md`](../deploy/DEPLOY.md).

## Glossary

- **Bot**: an automated program that scans the internet for weak targets.
- **Honeypot**: a decoy system designed to be attacked so the attacks can be studied.
- **Container (Docker)**: a lightweight, sealed mini-computer that can be created and destroyed in seconds.
- **Malware**: software written to do harm. Here, whatever a bot uploads.
- **Sandbox**: a restricted space where untrusted code can run without touching anything real.
- **Hash (SHA-256)**: a fingerprint of a file. Two identical files have the same fingerprint.
- **Bait credential**: a username and password placed on purpose to lure a bot toward the trap.
