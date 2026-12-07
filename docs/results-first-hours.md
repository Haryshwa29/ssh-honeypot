# Results: first hours in the wild

A snapshot of what reached a freshly exposed honeypot (`web-prod-01`, AWS Lightsail, 1 GB RAM) after port 22 was opened to the internet. My own test sessions are excluded. Source IPs are shown as counts only.

**Window:** 2026-12-06, 16:21 to 23:01 UTC (about 6.5 hours)

## At a glance

| Metric | Value |
|---|---|
| First outside connection after opening port 22 | within minutes |
| Connections | 24 |
| Unique source IPs | 14 |
| Source IPs that tried to log in | 1 |
| Login attempts | 5 |
| Usernames tried | 1 (`root`) |
| Distinct passwords tried | 5 |
| Interactive shells obtained | 0 |
| Commands run by attackers | 0 |
| Sessions shed because of low RAM | 0 |
| Host RAM available at the end | about 486 MB of 909 MB |

## What the login attempts looked like

Every attempt used the username `root`, with a password named after an operating system or a server package:

`ubuntu`, `debian`, `centos`, `linux`, `nginx`

The client identified itself as `SSH-2.0-Go`, which is typical of a custom brute-force tool written in Go. Each attempt came from a separate connection by the same source IP, so the tool reconnected after every guess.

## Reading the numbers

- **Most traffic is reconnaissance.** 13 of the 14 source IPs connected and did not attempt a login. That is typical of internet-wide scanners checking which hosts answer on port 22.
- **No shells yet, as designed.** Login success depends on a hash of the username and password: about 4% of random pairs get in, and about 35% of well-known weak pairs such as `root`/`123456` do. None of the five guesses were on the weak list, so none succeeded. The rate can be changed with `HONEYPOT_ACCEPT_PCT`.
- **Resource use stays low.** No connections were rejected for lack of memory.

## Method

Counts come from `deploy/analyze.py` run on the manager's `events.jsonl` after removing the owner's own address. The numbers cover only this window and a single server, so they show what kind of traffic arrives, not how common it is.
