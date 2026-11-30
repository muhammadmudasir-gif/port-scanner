# Port Scanner

A small, **safe** TCP connect port scanner in Python, plus a live results explorer that explains what each open port means and how to harden it.

**Live demo:** https://muhammadmudasir-gif.github.io/port-scanner/

Project 2 of an 8-project beginner cybersecurity series.

## Authorization comes first

Only scan systems you own or have **written permission** to test. Scanning other people's systems can be illegal.

To make that the default, the tool **refuses any target that is not loopback or a private (RFC 1918) address**. To scan anything else you must pass `--i-have-permission`, which is your statement that you are authorized.

## Run it

Python 3.8+, standard library only.

```bash
python portscan.py 127.0.0.1 -p 1-1024
python portscan.py 192.168.1.10 -p 22,80,443 --banner
python portscan.py 192.168.1.10 -p 1-65535 --json > scan.json
```

| Option | Meaning |
|---|---|
| `-p, --ports` | `22,80,443` or `1-1024` (default `1-1024`) |
| `-t, --timeout` | Seconds per connection (default 0.6) |
| `-w, --workers` | Parallel threads (default 100) |
| `--banner` | Read a service banner (HTTP gets a `HEAD` request) |
| `--json` | Machine-readable output |
| `--i-have-permission` | Confirm authorization for a non-private target |

Exit codes: `0` ok, `2` bad input (port out of range, unresolvable host), `3` refused for safety.

## The live demo

A browser cannot open raw TCP sockets, so the web page does not pretend to scan. It reads the scanner's `--json` output (a real example is in `samples/example_scan.json`) and produces an exposure report: per-port risk, why it matters, and the fix.

## Test it

```bash
python -m unittest discover -s tests -v
```

The tests use real listening sockets on loopback (no mocks), and `tests/ui.test.js` loads the actual demo page.

## How it works

For each port it calls `connect_ex()`; a return of `0` means the TCP handshake completed, so the port is open. A thread pool scans ports in parallel. This is a full-connect scan, which is reliable but noisy and visible in logs, unlike a half-open SYN scan.

## Author

Mudasir, BS Computer Science, IIUI. [Portfolio](https://muhammadmudasir-gif.github.io/)
