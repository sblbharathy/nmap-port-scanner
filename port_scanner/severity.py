"""Protocol-based severity rating for open ports.

Rating logic: an OPEN port is rated by what the service behind it is and how it is
usually abused, not by the port number alone. We look up (port, protocol) first, then the
nmap-detected service name (so a database on a non-standard port is still rated), then
fall back to a low-severity "review" rating.

Severity levels: Critical > High > Medium > Low > Info.
These are exposure ratings, not vulnerability findings: an open port is a prompt to
review, not proof of compromise.
"""
from dataclasses import dataclass

LEVELS = ["Critical", "High", "Medium", "Low", "Info"]


@dataclass(frozen=True)
class Rating:
    severity: str
    reason: str
    recommendation: str


# (port, protocol) -> Rating
BY_PORT = {
    (23, "tcp"): Rating("Critical", "Telnet sends credentials and data in clear text.", "Disable Telnet; use SSH."),
    (2375, "tcp"): Rating("Critical", "Docker API without TLS allows full host takeover.", "Close it; use the TLS-protected API on 2376 or a local socket."),
    (21, "tcp"): Rating("High", "FTP is clear text and often allows anonymous access.", "Replace with SFTP/FTPS; block from the internet."),
    (69, "udp"): Rating("High", "TFTP has no authentication.", "Disable or restrict to a management network."),
    (135, "tcp"): Rating("High", "Windows RPC endpoint mapper exposes service details.", "Block at the perimeter."),
    (137, "udp"): Rating("High", "NetBIOS name service leaks host information.", "Block at the perimeter."),
    (138, "udp"): Rating("High", "NetBIOS datagram service.", "Block at the perimeter."),
    (139, "tcp"): Rating("High", "NetBIOS session service (legacy SMB).", "Block at the perimeter."),
    (445, "tcp"): Rating("High", "SMB is a frequent ransomware and worm path.", "Block from untrusted networks; patch; disable SMBv1."),
    (161, "udp"): Rating("High", "SNMP often uses default community strings and leaks configuration.", "Use SNMPv3; restrict by source IP."),
    (1900, "udp"): Rating("High", "SSDP/UPnP can be abused for amplification and exposes devices.", "Disable UPnP on exposed hosts."),
    (11211, "udp"): Rating("High", "Memcached over UDP is abused for large amplification attacks.", "Disable UDP; bind to localhost."),
    (11211, "tcp"): Rating("High", "Memcached has no authentication by default.", "Bind to localhost or a private network."),
    (3389, "tcp"): Rating("High", "RDP exposed to the network is a top ransomware entry point.", "Put behind VPN/gateway; enforce NLA and MFA."),
    (5900, "tcp"): Rating("High", "VNC often has weak or no authentication.", "Tunnel over SSH/VPN; require strong passwords."),
    (5985, "tcp"): Rating("High", "WinRM over HTTP allows remote management.", "Restrict by source; prefer HTTPS (5986)."),
    (5986, "tcp"): Rating("Medium", "WinRM over HTTPS allows remote management.", "Restrict by source IP; require strong auth."),
    (1433, "tcp"): Rating("High", "Database exposed to the network.", "Restrict to application servers."),
    (1521, "tcp"): Rating("High", "Oracle listener exposed to the network.", "Restrict to application servers."),
    (3306, "tcp"): Rating("High", "MySQL/MariaDB exposed to the network.", "Restrict to application servers."),
    (5432, "tcp"): Rating("High", "PostgreSQL exposed to the network.", "Restrict to application servers."),
    (6379, "tcp"): Rating("High", "Redis has no authentication by default and allows code execution paths.", "Bind to localhost; require auth."),
    (27017, "tcp"): Rating("High", "MongoDB exposed to the network.", "Require auth; restrict by source."),
    (9200, "tcp"): Rating("High", "Elasticsearch API often exposed without authentication.", "Enable security; restrict by source."),
    (2049, "tcp"): Rating("High", "NFS can expose file systems.", "Restrict exports by host; block at the perimeter."),
    (2379, "tcp"): Rating("High", "etcd stores cluster secrets.", "Require client certificates; restrict access."),
    (10250, "tcp"): Rating("High", "Kubelet API can allow command execution.", "Disable anonymous auth; restrict access."),
    (111, "tcp"): Rating("Medium", "RPC portmapper reveals services.", "Block at the perimeter."),
    (123, "udp"): Rating("Medium", "NTP can be abused for amplification.", "Disable monlist; restrict queries."),
    (389, "tcp"): Rating("Medium", "LDAP is clear text unless protected.", "Use LDAPS or StartTLS."),
    (514, "udp"): Rating("Medium", "Syslog over UDP is unauthenticated and spoofable.", "Restrict to log collectors."),
    (520, "udp"): Rating("Medium", "RIP routing updates can be spoofed.", "Use authenticated routing protocols."),
    (500, "udp"): Rating("Medium", "IKE/IPsec endpoint; confirm it is intended.", "Restrict to known peers."),
    (80, "tcp"): Rating("Medium", "HTTP traffic is not encrypted.", "Redirect to HTTPS; add HSTS."),
    (8080, "tcp"): Rating("Medium", "Alternate HTTP port, often admin or dev interfaces.", "Confirm it is intended; require auth and TLS."),
    (25, "tcp"): Rating("Medium", "SMTP can be abused as an open relay.", "Disable open relay; require TLS."),
    (110, "tcp"): Rating("Medium", "POP3 sends credentials in clear text.", "Use POP3S (995)."),
    (143, "tcp"): Rating("Medium", "IMAP sends credentials in clear text.", "Use IMAPS (993)."),
    (6443, "tcp"): Rating("Medium", "Kubernetes API server.", "Restrict by source; require strong auth."),
    (22, "tcp"): Rating("Low", "SSH is encrypted but a common brute-force target.", "Use keys, disable root login, restrict by source."),
    (53, "tcp"): Rating("Low", "DNS service exposed.", "Restrict recursion; confirm it is intended."),
    (53, "udp"): Rating("Low", "DNS service exposed.", "Restrict recursion; confirm it is intended."),
    (443, "tcp"): Rating("Info", "HTTPS is encrypted. Review TLS configuration and the application.", "Keep TLS current; scan the web app."),
    (8443, "tcp"): Rating("Info", "Alternate HTTPS port.", "Confirm it is intended; review TLS."),
    (465, "tcp"): Rating("Info", "SMTPS (encrypted).", "Keep TLS current."),
    (587, "tcp"): Rating("Info", "SMTP submission with STARTTLS.", "Require authentication and TLS."),
    (636, "tcp"): Rating("Info", "LDAPS (encrypted).", "Keep TLS current."),
    (993, "tcp"): Rating("Info", "IMAPS (encrypted).", "Keep TLS current."),
    (995, "tcp"): Rating("Info", "POP3S (encrypted).", "Keep TLS current."),
}

# nmap service name -> Rating (used when the port is non-standard but -sV identified the protocol)
BY_SERVICE = {
    "telnet": BY_PORT[(23, "tcp")],
    "ftp": BY_PORT[(21, "tcp")],
    "tftp": BY_PORT[(69, "udp")],
    "microsoft-ds": BY_PORT[(445, "tcp")],
    "netbios-ssn": BY_PORT[(139, "tcp")],
    "ms-wbt-server": BY_PORT[(3389, "tcp")],
    "vnc": BY_PORT[(5900, "tcp")],
    "ms-sql-s": BY_PORT[(1433, "tcp")],
    "mysql": BY_PORT[(3306, "tcp")],
    "postgresql": BY_PORT[(5432, "tcp")],
    "oracle": BY_PORT[(1521, "tcp")],
    "mongodb": BY_PORT[(27017, "tcp")],
    "redis": BY_PORT[(6379, "tcp")],
    "memcached": BY_PORT[(11211, "tcp")],
    "snmp": BY_PORT[(161, "udp")],
    "nfs": BY_PORT[(2049, "tcp")],
    "docker": BY_PORT[(2375, "tcp")],
    "http": BY_PORT[(80, "tcp")],
    "http-proxy": BY_PORT[(8080, "tcp")],
    "ssh": BY_PORT[(22, "tcp")],
    "https": BY_PORT[(443, "tcp")],
    "ssl/http": BY_PORT[(443, "tcp")],
    "smtp": BY_PORT[(25, "tcp")],
    "pop3": BY_PORT[(110, "tcp")],
    "imap": BY_PORT[(143, "tcp")],
    "ldap": BY_PORT[(389, "tcp")],
}

DEFAULT = Rating("Low", "Open port with an unrecognised service.", "Identify the service; close it if not needed.")


def rate(port: int, protocol: str, service: str = "") -> Rating:
    protocol = protocol.lower()
    if (port, protocol) in BY_PORT:
        return BY_PORT[(port, protocol)]
    service = (service or "").lower()
    if service in BY_SERVICE:
        base = BY_SERVICE[service]
        return Rating(base.severity, f"{base.reason} (identified as '{service}' on a non-standard port)", base.recommendation)
    return DEFAULT


def sort_key(severity: str) -> int:
    return LEVELS.index(severity) if severity in LEVELS else len(LEVELS)
