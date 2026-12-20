"""Server / IP scans: target rules, OpenVAS result parsing, GMP client, nmap multi-host parsing, API."""
import ipaddress
import socket
import threading

import pytest

from app import hostscan
from app.security import ValidationError
from app.worker import infra, openvas


def fake_resolver(table):
    def resolve(host):
        if host not in table:
            raise OSError("not found")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in table[host]]
    return resolve


# ---------------------------------------------------------------- targets


def test_parse_targets_normalises_and_rejects_urls():
    assert hostscan.parse_targets("203.0.113.10, Server.Example.com\n10.0.1.0/28  2001:db8::1") == \
        ["203.0.113.10", "server.example.com", "10.0.1.0/28", "2001:db8::1"]
    assert hostscan.parse_targets("1.2.3.4 1.2.3.4") == ["1.2.3.4"]
    for bad in ("https://example.com", "example.com/path", "10.0.0.0/16", "not_a_host!", "", "x" * 300):
        with pytest.raises(ValidationError):
            hostscan.parse_targets(bad)
    with pytest.raises(ValidationError, match="At most"):
        hostscan.parse_targets(" ".join(f"1.2.3.{i}" for i in range(40)))


def test_public_targets_allowed_private_needs_allow_list():
    r = fake_resolver({"srv.example.com": ["93.184.216.34"], "inner.example.com": ["10.0.1.5"]})
    out = hostscan.resolve_targets(["srv.example.com", "8.8.8.8"], [], resolver=r)
    assert [(a["target"], a["ip"], a["private"]) for a in out] == \
        [("srv.example.com", "93.184.216.34", False), ("8.8.8.8", "8.8.8.8", False)]
    with pytest.raises(ValidationError, match="Settings"):
        hostscan.resolve_targets(["inner.example.com"], [], resolver=r)  # DNS name pointing inside
    with pytest.raises(ValidationError, match="Settings"):
        hostscan.resolve_targets(["10.0.1.5"], ["10.0.2.0/24"], resolver=r)
    ok = hostscan.resolve_targets(["10.0.1.0/30"], ["10.0.1.0/24"], resolver=r)
    assert [a["ip"] for a in ok] == ["10.0.1.1", "10.0.1.2"] and all(a["private"] for a in ok)


@pytest.mark.parametrize("target", ["127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "::1", "fe80::1",
                                    "240.0.0.1"])
def test_never_scanned_even_if_allowed(target):
    with pytest.raises(ValidationError):
        hostscan.resolve_targets([target], ["10.0.0.0/8", "169.254.0.0/16"], resolver=fake_resolver({}))


def test_scanner_own_network_blocked():
    own = [ipaddress.ip_network("172.18.0.0/16")]
    with pytest.raises(ValidationError, match="own internal network"):
        hostscan.resolve_targets(["172.18.0.3"], ["172.16.0.0/12"], own, resolver=fake_resolver({}))


def test_address_cap():
    many = ["8.8.8.0/26", "1.1.1.0/28"]
    with pytest.raises(ValidationError, match="Too many"):
        hostscan.resolve_targets(many, [], resolver=fake_resolver({}))


def test_parse_ranges():
    assert hostscan.parse_ranges("10.0.1.7/24\n172.31.0.0/16, 10.0.1.0/24") == ["10.0.1.0/24", "172.31.0.0/16"]
    assert hostscan.parse_ranges(["100.64.0.0/10"]) == ["100.64.0.0/10"]
    for bad in ("8.8.8.0/24", "0.0.0.0/0", "127.0.0.0/8", "169.254.0.0/16", "10.0.0.0/7", "nonsense"):
        with pytest.raises(ValidationError):
            hostscan.parse_ranges(bad)


def test_own_networks_from_route_table(tmp_path):
    f = tmp_path / "route"
    f.write_text("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
                 "eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
                 "eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n"
                 "eth1\t0014A8C0\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0\n")
    assert [str(n) for n in hostscan.own_networks(str(f))] == ["172.18.0.0/16", "192.168.16.0/20"]
    assert hostscan.own_networks(str(tmp_path / "missing")) == []


# ---------------------------------------------------------------- nmap multi-host


NMAP_XML = """<nmaprun>
<host><address addr="203.0.113.10" addrtype="ipv4"/><ports>
 <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
 <port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" product="nginx"/></port>
 <port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>
 <port protocol="tcp" portid="25"><state state="filtered"/><service name="smtp"/></port>
</ports></host>
<host><address addr="10.0.1.5" addrtype="ipv4"/><ports>
 <port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port>
</ports></host>
</nmaprun>"""


def test_nmap_by_ip_and_tls_detection():
    inv = infra._by_ip(NMAP_XML)
    assert [p["port"] for p in inv["203.0.113.10"]] == [22, 443, 6379]
    assert [p["port"] for p in inv["10.0.1.5"]] == [5432]
    assert [p["port"] for p in inv["203.0.113.10"] if infra.is_tls_port(p)] == [443]


def test_private_exposure_wording_and_severity():
    inv = infra._by_ip(NMAP_XML)
    pub = infra.port_findings("203.0.113.10", "203.0.113.10", inv["203.0.113.10"], set())
    priv = infra.port_findings("10.0.1.5", "10.0.1.5", inv["10.0.1.5"], set(), private=True)
    assert any("open to the internet" in f["title"] and f["severity"] == "High" for f in pub)  # redis
    assert priv[0]["title"] == "PostgreSQL port 5432 is open to the internal network"
    assert priv[0]["severity"] == "Medium"


# ---------------------------------------------------------------- OpenVAS


REPORT = """<get_reports_response status="200"><report id="r1"><report id="r1"><results>
<result id="a"><name>OpenSSH Multiple Vulnerabilities</name>
 <host>203.0.113.10<hostname>srv.example.com</hostname></host><port>22/tcp</port>
 <nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>OpenSSH &lt; 9.3p2 Multiple Vulnerabilities</name>
  <tags>cvss_base_vector=AV:N/AC:L|summary=OpenSSH is prone to multiple vulnerabilities.|insight=Double free.|impact=Remote code execution.|affected=OpenSSH before 9.3p2.</tags>
  <solution type="VendorFix">Update to version 9.3p2 or later.</solution>
  <refs><ref type="cve" id="CVE-2023-38408"/><ref type="url" id="https://x"/><ref type="cve" id="CVE-2023-25136"/></refs>
  <severities score="9.8"><severity type="cvss_base_v3"><value>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</value><score>9.8</score></severity></severities>
 </nvt>
 <severity>9.8</severity><qod><value>80</value></qod><description>Installed version: 8.9p1
Fixed version: 9.3p2</description></result>
<result id="b"><name>TCP timestamps</name><host>203.0.113.10</host><port>general/tcp</port>
 <nvt oid="1.3.6.1.4.1.25623.1.0.2"><name>TCP Timestamps Information Disclosure</name><tags>summary=Uptime can be computed.</tags>
 <solution type="Mitigation">Disable TCP timestamps.</solution></nvt>
 <severity>2.6</severity><qod><value>80</value></qod><description>It was detected that the host implements RFC1323.</description></result>
<result id="c"><name>Guess</name><host>203.0.113.10</host><port>80/tcp</port><nvt oid="3"><name>Unreliable</name></nvt>
 <severity>7.5</severity><qod><value>30</value></qod></result>
<result id="d"><name>Log</name><host>203.0.113.10</host><port>80/tcp</port><nvt oid="4"><name>OS detection</name></nvt>
 <severity>0.0</severity><qod><value>80</value></qod></result>
</results></report></report></get_reports_response>"""


def test_parse_results_filters_qod_and_log():
    import xml.etree.ElementTree as ET
    res = openvas.parse_results(ET.fromstring(REPORT))
    assert [r["oid"] for r in res] == ["1.3.6.1.4.1.25623.1.0.1", "1.3.6.1.4.1.25623.1.0.2"]
    first = res[0]
    assert first["host"] == "203.0.113.10" and first["hostname"] == "srv.example.com" and first["port"] == "22/tcp"
    assert first["cves"] == ["CVE-2023-25136", "CVE-2023-38408"] and first["score"] == 9.8
    assert first["vector"].startswith("CVSS:3.1/") and first["tags"]["impact"] == "Remote code execution."


def test_to_findings():
    import xml.etree.ElementTree as ET
    f = openvas.to_findings(openvas.parse_results(ET.fromstring(REPORT)), {"203.0.113.10": "srv.example.com"})
    assert f[0]["severity"] == "Critical" and f[0]["cvss_score"] == 9.8
    assert f[0]["file_path"] == "203.0.113.10 (srv.example.com):22/tcp"
    assert "CVE-2023-38408" in f[0]["description"] and "Update to version 9.3p2" in f[0]["recommendation"]
    assert f[0]["check"] == "openvas" and f[0]["rule_id"] == "openvas.1.3.6.1.4.1.25623.1.0.1"
    assert f[1]["severity"] == "Low" and f[1]["file_path"] == "203.0.113.10 (srv.example.com)"


def test_gmp_client_reads_split_responses(tmp_path):
    path = str(tmp_path / "gvmd.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)
    got = []

    def serve():
        conn, _ = srv.accept()
        got.append(conn.recv(4096).decode())
        for part in (b'<authenticate_response status="200" status_text="OK"><role>Admin</role>',
                     b"</authenticate_response>"):
            conn.sendall(part)
        got.append(conn.recv(4096).decode())
        conn.sendall(b'<get_configs_response status="200"><config id="x"><nvt_count>12</nvt_count></config>'
                     b'</get_configs_response>')
        conn.close()

    t = threading.Thread(target=serve)
    t.start()
    with openvas.GMP(path, timeout=5) as g:
        g.authenticate("admin", "p<&>w")
        with pytest.raises(openvas.OpenVASError, match="still loading"):
            openvas.ready(g)
    t.join(5)
    srv.close()
    assert "<password>p&lt;&amp;&gt;w</password>" in got[0]


def test_gmp_connect_error(tmp_path):
    with pytest.raises(openvas.OpenVASError, match="Cannot connect"):
        openvas.GMP(str(tmp_path / "none.sock"))


def _nmap_xml(ip, ports, extra=None):
    rows = "".join(f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="{svc}"/></port>'
                   for n, svc in ports)
    if extra:
        rows = f'<extraports state="{extra}" count="1000"/>' + rows
    return (f'<nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            f'<ports>{rows}</ports></host></nmaprun>')


def test_full_port_scan_two_phases(tmp_path):
    calls = []

    def run_tool(cmd, out_dir, home, timeout):
        calls.append(cmd)
        xml = cmd[cmd.index("-oX") + 1]
        if "-p-" in cmd:
            open(xml, "w").write(_nmap_xml("8.8.8.8", [(22, "ssh"), (31337, "")]))
        else:
            open(xml, "w").write(_nmap_xml("8.8.8.8", [(22, "ssh"), (31337, "http")]))

    addrs = [{"target": "8.8.8.8", "ip": "8.8.8.8", "private": False}]
    _, detail, notes, inv = infra.run_host_ports(addrs, str(tmp_path), str(tmp_path), lambda: 3600, run_tool, full=True)
    assert len(calls) == 2
    assert "-p-" in calls[0] and "-sV" not in calls[0]
    assert calls[1][calls[1].index("-p") + 1] == "22,31337" and "-sV" in calls[1]
    assert {p["port"] for p in inv["8.8.8.8"]} == {22, 31337}
    assert "all 65,535" in detail and "31337" in notes[0]


def test_full_port_scan_nothing_open_skips_version_scan(tmp_path):
    calls = []

    def run_tool(cmd, out_dir, home, timeout):
        calls.append(cmd)
        open(cmd[cmd.index("-oX") + 1], "w").write(_nmap_xml("8.8.8.8", [], extra="closed"))

    addrs = [{"target": "8.8.8.8", "ip": "8.8.8.8", "private": False}]
    _, detail, notes, inv = infra.run_host_ports(addrs, str(tmp_path), str(tmp_path), lambda: 3600, run_tool, full=True)
    assert len(calls) == 1 and inv == {} and "none found" in notes[0]


def test_silent_host_is_not_reported_as_clean(tmp_path):
    def run_tool(cmd, out_dir, home, timeout):
        xml = cmd[cmd.index("-oX") + 1]
        if "8.8.4.4" in cmd:  # one host answers, the other drops everything
            open(xml, "w").write(_nmap_xml("8.8.8.8", [(443, "https")]) .replace("</nmaprun>", "")
                                 + _nmap_xml("8.8.4.4", [], extra="filtered").replace("<nmaprun>", ""))

    addrs = [{"target": "8.8.8.8", "ip": "8.8.8.8", "private": False},
             {"target": "8.8.4.4", "ip": "8.8.4.4", "private": False}]
    _, detail, notes, _ = infra.run_host_ports(addrs, str(tmp_path), str(tmp_path), lambda: 3600, run_tool)
    assert "1 did not respond" in detail
    assert "none found" not in notes[1] and "NOT a clean result" in notes[1]
    with pytest.raises(RuntimeError, match="no response on any port"):
        infra.run_host_ports(addrs[1:], str(tmp_path), str(tmp_path), lambda: 3600,
                             lambda c, *a: open(c[c.index("-oX") + 1], "w").write(_nmap_xml("8.8.4.4", [], extra="filtered")))


def test_internet_reachable():
    class Conn:
        def close(self):
            pass

    def down(addr, timeout):
        raise OSError("timed out")

    seen = []

    def second_ok(addr, timeout):
        seen.append(addr)
        if len(seen) < 2:
            raise OSError("unreachable")
        return Conn()

    assert hostscan.internet_reachable(connect=down) is False
    assert hostscan.internet_reachable(connect=second_ok) is True and len(seen) == 2


def test_default_port_scan_single_phase(tmp_path):
    calls = []

    def run_tool(cmd, out_dir, home, timeout):
        calls.append(cmd)
        open(cmd[cmd.index("-oX") + 1], "w").write(_nmap_xml("8.8.8.8", [(443, "https")]))

    addrs = [{"target": "8.8.8.8", "ip": "8.8.8.8", "private": False}]
    _, detail, _, _ = infra.run_host_ports(addrs, str(tmp_path), str(tmp_path), lambda: 3600, run_tool)
    assert len(calls) == 1 and calls[0][calls[0].index("-p") + 1] == infra.PORT_SPEC
    assert "~1,300" in detail


def _closed_xml(ip, open_ports, closed_ports, filtered=65000, extra_closed_spec=None, extra_closed_count=0):
    rows = "".join(f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="http"/></port>' for n in open_ports)
    rows += "".join(f'<port protocol="tcp" portid="{n}"><state state="closed"/></port>' for n in closed_ports)
    ext = f'<extraports state="filtered" count="{filtered}"/>'
    if extra_closed_count:
        ext += (f'<extraports state="closed" count="{extra_closed_count}"><extrareasons reason="conn-refused" '
                f'count="{extra_closed_count}" proto="tcp" ports="{extra_closed_spec}"/></extraports>')
    return (f'<nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            f'<ports>{ext}{rows}</ports></host></nmaprun>')


def test_port_ranges_and_closed_parsing():
    assert infra.port_ranges([8089, 80, 8080, 8081, 8082, 8083]) == "80, 8080-8083, 8089"
    c = infra._closed(_closed_xml("1.2.3.4", [80], [8080, 8081, 8089], extra_closed_spec="9000-9002",
                                  extra_closed_count=3))
    assert c["1.2.3.4"] == {"ports": [8080, 8081, 8089, 9000, 9001, 9002], "count": 6}
    assert infra._closed(_closed_xml("1.2.3.4", [80], [])) == {}


def test_firewall_allowed_unused_ports_reported(tmp_path):
    closed = [8080, 8081, 8082, 8083, 8084, 8085, 8086, 8087, 8089]

    def run_tool(cmd, out_dir, home, timeout):
        xml = cmd[cmd.index("-oX") + 1]
        if "-p-" in cmd:
            open(xml, "w").write(_closed_xml("8.8.8.8", [80, 9200], closed))
        else:
            open(xml, "w").write(_closed_xml("8.8.8.8", [80, 9200], []))

    addrs = [{"target": "8.8.8.8", "ip": "8.8.8.8", "private": False}]
    found, _, notes, _ = infra.run_host_ports(addrs, str(tmp_path), str(tmp_path), lambda: 3600, run_tool, full=True)
    fw = [f for f in found if f["rule_id"] == "ports.firewall-allows-unused"]
    assert len(fw) == 1 and fw[0]["severity"] == "Low"
    assert "9 port(s) allowed through the firewall" in fw[0]["title"]
    assert "8080-8087, 8089" in fw[0]["description"]
    assert any("Allowed through the firewall" in n and "8080-8087, 8089" in n for n in notes)
    # private addresses: closed ports inside a network are normal, no finding
    addrs[0]["private"] = True
    found, _, _, _ = infra.run_host_ports(addrs, str(tmp_path), str(tmp_path), lambda: 3600, run_tool, full=True)
    assert not [f for f in found if f["rule_id"] == "ports.firewall-allows-unused"]


def test_no_firewall_at_all():
    f = infra.closed_port_finding("8.8.8.8", "8.8.8.8", {"ports": [], "count": 1290})
    assert f["title"].startswith("No firewall filtering: 1290")


def test_scan_scope():
    from app.scope import scan_scope
    s = scan_scope("host", {"host_ports": True, "openvas": False}, {"full_ports": False})
    text = " ".join(s)
    assert "about 1,300 common TCP ports" in text and "full port scan" in text and "scheduled re-scan" in text
    assert "all 65,535" in " ".join(scan_scope("host", {"host_ports": True}, {"full_ports": True}))
    assert "Git history" in " ".join(scan_scope("zip", {}, {}))
    for t in ("git", "url", "image"):
        assert len(scan_scope(t, {}, {})) >= 2
