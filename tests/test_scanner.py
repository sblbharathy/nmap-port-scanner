import pytest

from port_scanner.scanner import build_command, parse_xml, validate_ports, validate_targets
from port_scanner.severity import rate

XML = """<nmaprun><host><status state="up"/><address addr="10.0.0.5"/>
<hostnames><hostname name="srv.local"/></hostnames><ports>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="80"><state state="closed"/><service name="http"/></port>
<port protocol="udp" portid="161"><state state="open|filtered"/><service name="snmp"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port>
<port protocol="tcp" portid="9999"><state state="open"/><service name="mysql"/></port>
</ports></host>
<host><status state="down"/><address addr="10.0.0.6"/></host></nmaprun>"""


def test_only_open_ports_are_returned():
    ports = [(f.port, f.protocol) for f in parse_xml(XML)]
    assert ports == [(23, "tcp"), (443, "tcp"), (9999, "tcp")]  # no closed, no open|filtered, no down host


def test_severity_by_protocol():
    assert rate(23, "tcp").severity == "Critical"
    assert rate(3389, "tcp").severity == "High"
    assert rate(443, "tcp").severity == "Info"
    assert rate(161, "udp").severity == "High"


def test_non_standard_port_rated_by_service():
    found = {f.port: f for f in parse_xml(XML)}
    assert found[9999].severity == "High"  # mysql detected on port 9999


def test_unknown_service_defaults_low():
    assert rate(54321, "tcp", "").severity == "Low"


def test_port_validation():
    assert validate_ports("22,80,8000-8100") == "22,80,8000-8100"
    for bad in ["0", "70000", "80-20", "abc", "22;rm -rf /"]:
        with pytest.raises(ValueError):
            validate_ports(bad)


def test_target_validation_blocks_option_injection():
    assert validate_targets(["10.0.0.0/24", "example.com"]) == ["10.0.0.0/24", "example.com"]
    with pytest.raises(ValueError):
        validate_targets(["--script=evil"])


def test_command_has_open_filter_and_no_shell_metachar():
    cmd = build_command(["127.0.0.1"], "tcp", "custom", "22,80")
    assert "--open" in cmd and "-oX" in cmd and cmd[-1] == "127.0.0.1"
    assert cmd[cmd.index("-p") + 1] == "22,80"
