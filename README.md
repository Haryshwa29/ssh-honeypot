# SSH Honeypot

**A decoy server that invites hacker bots in, then quietly watches everything they do.**

![Animated four-layer map of the honeypot: the internet, the front doors, the sealed cage with a throwaway fake computer, and the evidence logs. A dot follows three kinds of visitor, with a plain-English note and a technical note at each step](docs/assets/architecture.gif)

*Four layers, from the open internet down to the evidence room. Each step has a plain-English note and a technical note.*

## What is this?

A *honeypot* is a computer left on the internet on purpose to be attacked. Automated attack programs ("bots") scan the internet around the clock, looking for weak servers. This project pretends to be one: a slightly careless company server.

When a bot gets in, it lands inside a **disposable fake computer with no way out to the internet**. Every move it makes is recorded somewhere it cannot reach, and any malware it uploads is saved and studied. When the visit ends, the fake computer is destroyed.

## What it catches

- **Password-guessing bots** on SSH (port 22) and Telnet (port 23)
- **Website scanners** hunting for leaked secrets, on a fake company site (ports 80 and 443)
- **Malware**: uploaded programs are saved byte for byte, run inside the sealed cage, and watched

## Follow one bot, step by step

![Animated flowchart of one bot session, from connecting to the room being destroyed, with a plain-English note and a technical note at every step](docs/assets/flowchart.gif)

## The parts, in plain English

| Part | In plain English | Technical |
| --- | --- | --- |
| **Python manager** | The front door and bouncer. Decides who gets in and writes everything down. | Paramiko SSH and Telnet server, `src/manager.py` |
| **Session cage** | A brand new fake computer for every bot, thrown away afterwards. | One locked-down Docker container per session, on an internal network |
| **Gateway** | A pretend internet, so downloads seem to work but nothing leaves. | DNS, HTTP and fake SSH/MySQL servers in a container, `infra/gateway` |
| **Web decoy** | A fake company website with a "forgotten" secrets file as bait. | Hardened container on its own network, `infra/web` |
| **Logs on host** | The security camera. Outside the cage, so a bot cannot erase it. | JSON logs, uploaded files stored by SHA-256 hash |

New to this? The full walkthrough, with a glossary, is in [How it works](docs/how-it-works.md).

## Is it safe?

- The cage has **no route to the internet**, and the manager refuses to start if that is not true.
- Cages are read-only, have no special privileges, and have tight memory and CPU limits.
- Each cage is destroyed after its session. Sessions have time limits.
- It runs on a **disposable cloud VM** that holds nothing valuable, with a snapshot taken before each big change.

One honest caveat: real malware now runs inside the cage so its behavior can be studied. Escaping a container is rare, but never impossible, which is why the machine itself is disposable.

## What it has seen so far

Early results from the live deployment: most traffic is scanning, not attacking, and few bots get as far as typing a command. Details are in [docs/results-first-hours.md](docs/results-first-hours.md). Telnet, the fake website and malware execution went live on 15 December 2026, so results from them are still coming in.

## Quick start

**On your own machine (to try it):**

```bash
git clone https://github.com/Haryshwa29/ssh-honeypot.git && cd ssh-honeypot
./infra/build_image.sh
docker network create --driver bridge --internal honeynet
pip install paramiko
python3 src/manager.py
```

Then connect from another terminal: `ssh -p 2222 user@127.0.0.1`

Settings come from `HONEYPOT_*` environment variables, listed at the top of `src/manager.py`.

**On the internet (real deployment):** follow [deploy/DEPLOY.md](deploy/DEPLOY.md). It covers the VM setup, firewall rules, the isolation self-test, and `deploy/analyze.py` for reading the results.

## Project layout

```
src/      the Python manager (SSH and Telnet front door)
infra/    session image, gateway (fake internet), web decoy
deploy/   VM setup, upgrade and self-test scripts, log analysis
docs/     how it works, results, diagrams
tests/    unit tests (python3 -m pytest tests -q)
```

## Disclaimer

For education and research only. Deploy responsibly, on a machine you can afford to lose, and only where you have the legal right to do so. See [CONTRIBUTING.md](CONTRIBUTING.md) to help.
