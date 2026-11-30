#!/usr/bin/env python3
"""Port Scanner: a small, safe TCP connect scanner.

SAFETY: only scan systems you own or have written permission to test.
By default this tool refuses any target that is not loopback or a private
(RFC 1918) address. Scanning anything else requires --i-have-permission.

Usage:
    python portscan.py 127.0.0.1 -p 1-1024
    python portscan.py 192.168.1.10 -p 22,80,443 --banner
    python portscan.py scanme.nmap.org -p 22,80 --i-have-permission
"""
import argparse
import concurrent.futures
import ipaddress
import json
import socket
import sys
import time

COMMON_SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 80: "http", 110: "pop3", 123: "ntp", 135: "msrpc", 139: "netbios",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
    587: "submission", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis",
    8000: "http-alt", 8080: "http-proxy", 8443: "https-alt", 27017: "mongodb",
}
RISKY = {
    21: "FTP sends credentials in clear text", 23: "Telnet is unencrypted, use SSH",
    135: "MSRPC exposure", 139: "NetBIOS exposure", 445: "SMB is a common ransomware target",
    1433: "Database exposed", 3306: "Database exposed", 3389: "RDP is heavily brute-forced",
    5432: "Database exposed", 5900: "VNC is often weakly protected", 6379: "Redis often has no auth",
    27017: "MongoDB often has no auth",
}
MAX_PORTS = 65535


class ScanError(ValueError):
    pass


def parse_ports(spec):
    """'22,80,100-110' -> sorted unique list. Raises ScanError on bad input."""
    if not spec or not spec.strip():
        raise ScanError("No ports given")
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ScanError("Empty port entry")
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                lo, hi = int(a), int(b)
                if lo > hi:
                    raise ScanError(f"Range is backwards: {part}")
                rng = range(lo, hi + 1)
            else:
                rng = [int(part)]
        except ValueError:
            raise ScanError(f"Not a valid port or range: '{part}'")
        for p in rng:
            if not 1 <= p <= MAX_PORTS:
                raise ScanError(f"Port out of range (1-65535): {p}")
            ports.add(p)
    return sorted(ports)


def resolve(target):
    try:
        infos = socket.getaddrinfo(target, None, socket.AF_INET)
    except socket.gaierror:
        raise ScanError(f"Could not resolve host: {target}")
    return infos[0][4][0]


def is_safe_target(ip):
    a = ipaddress.ip_address(ip)
    return a.is_loopback or a.is_private or a.is_link_local


def check_authorization(ip, has_permission):
    """Return None if OK, else a refusal message."""
    if is_safe_target(ip) or has_permission:
        return None
    return (f"Refusing to scan {ip}: it is not a loopback/private address. "
            "Only scan systems you own or have written permission to test. "
            "If you do, re-run with --i-have-permission.")


def scan_port(ip, port, timeout=0.6, grab_banner=False):
    """Return dict for an open port, or None if closed/filtered."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if s.connect_ex((ip, port)) != 0:
            return None
        banner = ""
        if grab_banner:
            try:
                if port in (80, 8000, 8080, 8443):
                    s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                s.settimeout(0.8)
                banner = s.recv(120).decode("utf-8", "replace").strip().splitlines()[0][:100]
            except (socket.timeout, OSError, IndexError):
                banner = ""
        return {"port": port, "service": COMMON_SERVICES.get(port, "unknown"),
                "banner": banner, "note": RISKY.get(port, "")}
    except OSError:
        return None
    finally:
        s.close()


def scan(ip, ports, timeout=0.6, workers=100, grab_banner=False):
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(workers, 500))) as ex:
        futs = [ex.submit(scan_port, ip, p, timeout, grab_banner) for p in ports]
        for f in concurrent.futures.as_completed(futs):
            r = f.result()
            if r:
                results.append(r)
    return sorted(results, key=lambda r: r["port"])


def main(argv=None):
    ap = argparse.ArgumentParser(description="Safe TCP connect port scanner (authorized targets only).")
    ap.add_argument("target", help="Hostname or IPv4 address")
    ap.add_argument("-p", "--ports", default="1-1024", help="e.g. 22,80,443 or 1-1024 (default 1-1024)")
    ap.add_argument("-t", "--timeout", type=float, default=0.6)
    ap.add_argument("-w", "--workers", type=int, default=100)
    ap.add_argument("--banner", action="store_true", help="Try to read a service banner")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--i-have-permission", action="store_true",
                    help="Confirm you are authorized to scan a non-private target")
    args = ap.parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        ip = resolve(args.target)
    except ScanError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    refusal = check_authorization(ip, args.i_have_permission)
    if refusal:
        print(refusal, file=sys.stderr)
        return 3
    start = time.time()
    found = scan(ip, ports, args.timeout, args.workers, args.banner)
    took = time.time() - start
    if args.json:
        print(json.dumps({"target": args.target, "ip": ip, "scanned": len(ports),
                          "seconds": round(took, 2), "open": found}, indent=2))
    else:
        print(f"Scan of {args.target} ({ip}): {len(ports)} ports in {took:.2f}s")
        if not found:
            print("No open ports found.")
        else:
            print(f"{'PORT':<8}{'SERVICE':<14}NOTES")
            for r in found:
                extra = r["note"] or r["banner"]
                print(f"{r['port']:<8}{r['service']:<14}{extra}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
