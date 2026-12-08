# nmap-port-scanner

A small Python wrapper around Nmap that scans common, custom or single ports over TCP, UDP or both, keeps **only open ports**, rates each one by protocol risk, and writes an **Excel workbook** and a **log file**.

> **Use only on systems you own or have written permission to test.** The tool refuses to run without the `--authorized` flag as a reminder.

## Features

| Need | How |
|---|---|
| Common ports | `--common` (curated list in `port_scanner/ports.py`) or `--top N` (Nmap's most common) |
| Custom ports | `--ports 22,80,8000-8100` |
| Single port | `--port 443` |
| TCP / UDP / both | `-p tcp` (default), `-p udp`, `-p both` |
| Open ports only | Nmap `--open`, plus the parser keeps only state `open` |
| Excel output | `results/scan_<time>.xlsx` with an "Open Ports" sheet (colour-coded severity) and a "Summary" sheet |
| Log output | `results/scan_<time>.log`, one header line plus one line per open port |
| Severity by protocol | Critical / High / Medium / Low / Info, with reason and recommendation |

## Install

```bash
sudo apt install nmap          # or: brew install nmap
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Examples

```bash
# common TCP ports on one host
python -m port_scanner 192.168.1.10 --common --authorized

# custom ports, TCP and UDP (UDP needs sudo)
sudo python -m port_scanner 192.168.1.10 --ports 22,53,161,8000-8100 -p both --authorized

# a single port across a subnet, with service detection
python -m port_scanner 10.0.0.0/24 --port 3389 --service-detect --authorized

# targets from a file, skip ping (hosts that block ICMP)
python -m port_scanner -f targets.txt --top 100 --skip-discovery --authorized
```

Run `python -m port_scanner -h` for all options.

## How severity is rated

Severity comes from **what the service is**, not the port number alone. The tool checks `(port, protocol)` first, then the service Nmap identified (use `--service-detect` so a database on a non-standard port is still rated correctly), and falls back to Low ("review this").

| Severity | Typical examples | Why |
|---|---|---|
| Critical | Telnet 23, Docker API 2375 | Clear-text credentials or unauthenticated host takeover |
| High | FTP, SMB 445, RDP 3389, VNC, databases, Redis, Elasticsearch, SNMP (UDP), TFTP (UDP) | Common ransomware and data-theft paths; weak or no auth |
| Medium | HTTP 80, SMTP, POP3/IMAP, LDAP, NTP (UDP), Syslog (UDP) | Clear text or abusable if misconfigured |
| Low | SSH 22, DNS 53, unrecognised services | Encrypted or low risk, but still worth reviewing |
| Info | HTTPS 443, SMTPS, IMAPS | Encrypted; review TLS and the application |

These are **exposure ratings, not vulnerability findings**. An open port is a prompt to review it. Edit `port_scanner/severity.py` to match your own policy.

## Output

Excel "Open Ports" sheet columns: Host, Hostname, Port, Protocol, Service, Version, Severity, Why it matters, Recommendation, sorted by severity. A "Summary" sheet counts findings by severity and host.

Log lines look like:

```
2026-12-08 04:37:46 | SCAN | Targets=127.0.0.1 | Mode=custom (22,8765) | Protocols=tcp | Open ports found=2
2026-12-08 04:37:46 | OPEN | 127.0.0.1 | 8765/tcp | http | - | Medium | HTTP traffic is not encrypted.
```

The log contains no closed or filtered ports.

## Limitations

- **UDP**: Nmap reports a UDP port as `open` only when the service replies. Silent UDP services show as `open|filtered`, which this tool deliberately excludes because they are not confirmed open. A "no open ports" UDP result is therefore not proof that nothing is listening.
- UDP scans and SYN scans (`-sS`) need root. Without root, TCP falls back to connect scans (`-sT`).
- Severity is a rule-based guide. Confirm findings before acting on them.

## Safety design

- Nmap runs through `subprocess` with an argument list (no shell).
- Targets and port lists are validated; values starting with `-` are rejected to prevent option injection.
- Scanning requires `--authorized`.

## Tests

```bash
pytest
```

The tests cover open-port filtering, severity rules, input validation and command building. I also ran live scans against a local listener to check the TCP, Excel and log paths.

## Ideas to extend

- NSE script integration (`--script vuln`) for deeper checks
- Diff mode that compares today's scan with last week's
- Push high/critical findings to Jira (see `ai-vuln-triage-agent`)

MIT licensed.
