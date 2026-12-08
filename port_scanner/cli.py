import argparse
import sys
from collections import Counter
from datetime import datetime

from .reports import write_reports
from .scanner import run_scan, validate_ports, validate_targets
from .severity import LEVELS

DESCRIPTION = """Nmap port scanner that reports ONLY open ports, rates each by protocol risk,
and writes an Excel workbook and a log file. Scan only systems you own or have written
permission to test."""


def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog="port_scanner", description=DESCRIPTION)
    ap.add_argument("targets", nargs="*", help="IPs, hostnames or CIDR ranges (e.g. 192.168.1.10 10.0.0.0/24)")
    ap.add_argument("-f", "--targets-file", help="file with one target per line")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--common", action="store_true", help="scan a curated list of common ports")
    g.add_argument("--top", type=int, metavar="N", help="scan nmap's N most common ports")
    g.add_argument("--ports", metavar="LIST", help="custom ports, e.g. 22,80,8000-8100")
    g.add_argument("--port", type=int, metavar="PORT", help="a single port")
    ap.add_argument("-p", "--protocol", choices=["tcp", "udp", "both"], default="tcp")
    ap.add_argument("--service-detect", action="store_true", help="identify services/versions (-sV); better ratings on non-standard ports")
    ap.add_argument("--skip-discovery", action="store_true", help="treat hosts as up (-Pn); use when ping is blocked")
    ap.add_argument("-T", "--timing", type=int, choices=range(0, 6), default=4, help="nmap timing 0-5 (default 4)")
    ap.add_argument("-o", "--outdir", default="results")
    ap.add_argument("--authorized", action="store_true", help="confirm you have permission to scan these targets (required)")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if not args.authorized:
        print("Refusing to scan: add --authorized to confirm you have permission to test these targets.", file=sys.stderr)
        return 2
    try:
        targets = list(args.targets)
        if args.targets_file:
            with open(args.targets_file) as fh:
                targets += fh.read().splitlines()
        targets = validate_targets(targets)
        if args.common:
            mode, value = "common", None
        elif args.top:
            mode, value = "top", args.top
        elif args.ports:
            mode, value = "custom", validate_ports(args.ports)
        else:
            mode, value = "single", validate_ports(str(args.port))
        protocols = ["tcp", "udp"] if args.protocol == "both" else [args.protocol]
        started = datetime.now()
        findings = run_scan(targets, protocols, mode, value, service_detect=args.service_detect,
                            timing=args.timing, skip_discovery=args.skip_discovery)
    except (ValueError, RuntimeError, PermissionError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    meta = {"Targets": ", ".join(targets), "Mode": mode if value is None else f"{mode} ({value})",
            "Protocols": "/".join(protocols), "Started": started.strftime("%Y-%m-%d %H:%M:%S"),
            "Open ports found": len(findings)}
    xlsx, log = write_reports(findings, args.outdir, meta)
    counts = Counter(f.severity for f in findings)
    print(f"{len(findings)} open port(s): " + ", ".join(f"{counts[l]} {l}" for l in LEVELS if counts[l]) if findings else "No open ports found.")
    print(f"Excel: {xlsx}\nLog:   {log}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
