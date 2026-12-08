"""Runs nmap and parses its XML output. Only ports in state 'open' are returned."""
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from .ports import COMMON_TCP, COMMON_UDP
from .severity import rate

PORT_SPEC = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
TARGET_SPEC = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$")


@dataclass
class OpenPort:
    host: str
    hostname: str
    port: int
    protocol: str
    service: str
    version: str
    severity: str
    reason: str
    recommendation: str


def validate_ports(spec: str) -> str:
    spec = spec.replace(" ", "")
    if not PORT_SPEC.match(spec):
        raise ValueError(f"Invalid port list: {spec!r}. Use e.g. 22,80,8000-8100")
    for part in spec.split(","):
        nums = [int(n) for n in part.split("-")]
        if any(n < 1 or n > 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
            raise ValueError(f"Port out of range or reversed: {part}")
    return spec


def validate_targets(targets: list) -> list:
    clean = []
    for t in targets:
        t = t.strip()
        if not t or t.startswith("#"):
            continue
        if not TARGET_SPEC.match(t):  # blocks values starting with '-' (option injection)
            raise ValueError(f"Invalid target: {t!r}")
        clean.append(t)
    if not clean:
        raise ValueError("No valid targets given")
    return clean


def port_args(protocol: str, mode: str, value) -> list:
    """Build the nmap port arguments for one protocol."""
    if mode == "common":
        ports = COMMON_TCP if protocol == "tcp" else COMMON_UDP
        return ["-p", ",".join(map(str, ports))]
    if mode == "top":
        return ["--top-ports", str(int(value))]
    return ["-p", validate_ports(str(value))]  # custom list or single port


def build_command(targets, protocol, mode, value, service_detect=False, timing=4, skip_discovery=False):
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    scan_type = "-sU" if protocol == "udp" else ("-sS" if is_root else "-sT")
    cmd = ["nmap", scan_type, "--open", "-n", f"-T{int(timing)}", "-oX", "-"]
    if skip_discovery:
        cmd.append("-Pn")
    if service_detect:
        cmd.append("-sV")
        if protocol == "udp":
            cmd += ["--version-intensity", "0"]
    cmd += port_args(protocol, mode, value)
    cmd += targets
    return cmd


def parse_xml(xml_text: str, protocol_hint: str = "") -> list:
    results = []
    root = ET.fromstring(xml_text)
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else "unknown"
        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else ""
        for p in host.findall("ports/port"):
            state = p.find("state")
            if state is None or state.get("state") != "open":  # drops open|filtered, closed, filtered
                continue
            proto = p.get("protocol", protocol_hint)
            port = int(p.get("portid"))
            svc = p.find("service")
            name = svc.get("name", "") if svc is not None else ""
            version = " ".join(filter(None, [svc.get("product", ""), svc.get("version", "")])) if svc is not None else ""
            r = rate(port, proto, name)
            results.append(OpenPort(ip, hostname, port, proto, name, version, r.severity, r.reason, r.recommendation))
    return results


def run_scan(targets, protocols, mode, value, **kw) -> list:
    if shutil.which("nmap") is None:
        raise RuntimeError("nmap not found. Install it first (e.g. apt install nmap, brew install nmap).")
    findings = []
    for proto in protocols:
        if proto == "udp" and hasattr(os, "geteuid") and os.geteuid() != 0:
            raise PermissionError("UDP scans need root/administrator. Re-run with sudo.")
        cmd = build_command(targets, proto, mode, value, **kw)
        proc = subprocess.run(cmd, capture_output=True, text=True)  # list args, no shell
        if proc.returncode != 0 and not proc.stdout:
            raise RuntimeError(f"nmap failed: {proc.stderr.strip()}")
        findings += parse_xml(proc.stdout, proto)
    return findings
