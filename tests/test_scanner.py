"""Offline tests for scanner.py. Run with:  python -m unittest"""

import threading
import unittest
from unittest import mock

import scanner
from scanner import Host, ScanProfile, Service, Severity


def nmap_host(ports, mac="", vendor="", hostname=""):
    """Build a dict shaped like python-nmap's per-host data."""
    data = {
        "hostnames": [{"name": hostname, "type": "PTR"}],
        "addresses": {"ipv4": "x"},
        "vendor": {},
        "status": {"state": "up"},
        "tcp": {p: {"state": "open", "name": n, "product": "", "version": "", "extrainfo": ""}
                for p, n in ports.items()},
    }
    if mac:
        data["addresses"]["mac"] = mac
        data["vendor"][mac] = vendor
    return data


def make_host(ports, **kwargs):
    host = Host(ip=kwargs.pop("ip", "192.168.1.50"), **kwargs)
    host.services = [Service(p, "tcp", "open", n) for p, n in ports.items()]
    return host


class ParseTests(unittest.TestCase):
    def test_parse_host(self):
        host = scanner.parse_host("192.168.1.5", nmap_host(
            {22: "ssh", 80: "http"}, mac="AA:BB", vendor="Apple", hostname="macbook.lan"))
        self.assertEqual(host.hostname, "macbook.lan")
        self.assertEqual(host.vendor, "Apple")
        self.assertEqual([s.port for s in host.services], [22, 80])


class NetworkTests(unittest.TestCase):
    def test_small_network_unchanged(self):
        self.assertEqual(scanner.limit_network("192.168.1.0/24", "192.168.1.5"),
                         ("192.168.1.0/24", None))

    def test_large_network_shrunk(self):
        net, warning = scanner.limit_network("10.112.0.0/18", "10.112.0.177")
        self.assertEqual(net, "10.112.0.0/24")
        self.assertIsNotNone(warning)


class RuleTests(unittest.TestCase):
    def titles(self, host):
        return {f.title: f.severity for f in scanner.analyze_host(host)}

    def test_telnet_is_high(self):
        self.assertEqual(self.titles(make_host({23: "telnet"}))["Telnet remote access is turned on"],
                         Severity.HIGH)

    def test_upnp_only_flagged_on_router(self):
        self.assertEqual(self.titles(make_host({1900: "upnp"})), {})
        self.assertIn("Router uses UPnP", self.titles(make_host({1900: "upnp"}, is_gateway=True)))

    def test_router_http_without_https(self):
        self.assertIn("Router settings page is not encrypted",
                      self.titles(make_host({80: "http"}, is_gateway=True)))
        self.assertNotIn("Router settings page is not encrypted",
                         self.titles(make_host({80: "http", 443: "https"}, is_gateway=True)))

    def test_closed_ports_ignored(self):
        host = make_host({})
        host.services = [Service(23, "tcp", "closed", "telnet")]
        self.assertEqual(scanner.analyze_host(host), [])

    def test_duplicate_rule_reported_once(self):
        findings = scanner.analyze_host(make_host({139: "netbios-ssn", 445: "microsoft-ds"}))
        self.assertEqual(len(findings), 1)


class DeviceTypeTests(unittest.TestCase):
    def test_guesses(self):
        self.assertEqual(scanner.guess_device_type(make_host({9100: "jetdirect"})), "Printer")
        self.assertEqual(scanner.guess_device_type(make_host({}, is_gateway=True)), "Router")
        self.assertEqual(scanner.guess_device_type(make_host({}, vendor="Sonos, Inc.")), "Speaker")
        self.assertEqual(scanner.guess_device_type(make_host({})), "Unknown device")


class ScoreTests(unittest.TestCase):
    def test_score_and_grade(self):
        result = scanner.ScanResult("n", "Quick", "t")
        self.assertEqual((result.score, result.grade), (100, "A"))
        result.findings = [scanner.Finding(Severity.HIGH, "t", "e", "r", "1.1.1.1")] * 2
        self.assertEqual((result.score, result.grade), (64, "C"))
        self.assertIn('"grade": "C"', result.to_json())


class FakePortScanner:
    """Stands in for nmap.PortScanner so tests never touch the network."""
    network = {
        "192.168.1.1": nmap_host({80: "http", 1900: "upnp"}),
        "192.168.1.20": nmap_host({23: "telnet"}),
    }

    def __init__(self):
        self.results = {}

    def scan(self, hosts, arguments):
        if "-sn" in arguments:
            self.results = {ip: {"hostnames": [], "addresses": {}} for ip in self.network}
        else:
            self.results = {hosts: self.network[hosts]}

    def all_hosts(self):
        return list(self.results)

    def __getitem__(self, ip):
        data = self.results[ip]
        return type("H", (dict,), {"state": lambda self: "up"})(data)


@mock.patch.object(scanner.nmap, "PortScanner", FakePortScanner)
@mock.patch.object(scanner, "get_local_ip", return_value="192.168.1.10")
@mock.patch.object(scanner, "get_default_gateway", return_value="192.168.1.1")
class FullScanTests(unittest.TestCase):
    def test_scan(self, *_):
        progress = []
        result = scanner.NetworkScanner().scan(
            "192.168.1.0/24", ScanProfile.QUICK, lambda f, m: progress.append(f))
        self.assertEqual([h.ip for h in result.hosts], ["192.168.1.1", "192.168.1.20"])
        self.assertTrue(result.hosts[0].is_gateway)
        self.assertEqual(result.findings[0].severity, Severity.HIGH)
        self.assertEqual(progress[-1], 1.0)
        self.assertFalse(result.cancelled)

    def test_cancel(self, *_):
        cancel = threading.Event()
        cancel.set()
        result = scanner.NetworkScanner().scan("192.168.1.0/24", ScanProfile.QUICK,
                                               cancel_event=cancel)
        self.assertTrue(result.cancelled)
        self.assertTrue(all(not h.services for h in result.hosts))


if __name__ == "__main__":
    unittest.main()


class VersionTests(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(scanner.parse_version("8.4p1 Debian 5+deb11u3"), (8, 4))
        self.assertEqual(scanner.parse_version("4.13.13-Debian"), (4, 13, 13))
        self.assertIsNone(scanner.parse_version(""))

    def test_severity_by_distance(self):
        sev = scanner.outdated_severity
        self.assertIsNone(sev((10, 2), (10, 2)))
        self.assertIsNone(sev((10, 3), (10, 2)))
        self.assertEqual(sev((8, 4), (10, 2)), Severity.HIGH)
        self.assertEqual(sev((2, 1), (2, 3, 9)), Severity.MEDIUM)
        self.assertEqual(sev((2, 4, 54), (2, 4, 65)), Severity.LOW)

    def test_outdated_finding_has_from_and_to(self):
        host = Host(ip="10.0.0.5")
        svc = Service(22, "tcp", "open", "ssh", "OpenSSH", "8.4p1 Debian")
        f = scanner.check_outdated(svc, host, {"openssh": "10.2"})
        self.assertEqual((f.product, f.current_version, f.latest_version), ("OpenSSH", "8.4", "10.2"))
        self.assertIsNone(scanner.check_outdated(
            Service(22, "tcp", "open", "ssh", "OpenSSH", "10.2p1"), host, {"openssh": "10.2"}))
        self.assertIsNone(scanner.check_outdated(
            Service(80, "tcp", "open", "http", "Unknown thing", "1.0"), host, {"openssh": "10.2"}))


class DryRunTests(unittest.TestCase):
    def scan(self, path=scanner.DEFAULT_DEMO_FILE, cancel=None):
        return scanner.DryRunScanner(path, seconds_per_device=0).scan(cancel_event=cancel)

    def test_demo_file(self):
        result = self.scan()
        self.assertEqual(result.network, "192.168.1.0/24")
        self.assertEqual(len(result.hosts), 10)
        by_ip = {h.ip: h for h in result.hosts}
        self.assertTrue(by_ip["192.168.1.1"].is_gateway)
        self.assertEqual(by_ip["192.168.1.52"].device_type, "Raspberry Pi")

        outdated = {f.host_ip for f in result.findings if f.latest_version}
        self.assertEqual(outdated, {"192.168.1.1", "192.168.1.52"})
        severities = {f.severity for f in result.findings if f.latest_version}
        self.assertEqual(severities, {Severity.HIGH, Severity.MEDIUM, Severity.LOW})
        clean = [h.ip for h in result.hosts if not result.findings_for(h.ip)]
        self.assertGreaterEqual(len(clean), 3)
        self.assertIn("Demo mode", result.warnings[0])

    def test_file_is_reread_each_scan(self):
        import tempfile, pathlib
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "scan.xml"
            text = scanner.DEFAULT_DEMO_FILE.read_text()
            path.write_text(text)
            self.assertEqual(len(self.scan(path).hosts), 10)
            first_host = text.index("<host ")
            path.write_text(text[:first_host] + text[text.index("</host>") + 7:])
            self.assertEqual(len(self.scan(path).hosts), 9)

    def test_missing_and_bad_files(self):
        with self.assertRaisesRegex(scanner.ScannerError, "Couldn't open"):
            self.scan("/nonexistent/scan.xml")
        with self.assertRaisesRegex(scanner.ScannerError, "valid nmap XML"):
            scanner.parse_nmap_xml("<nmaprun><host>")

    def test_cancel(self):
        cancel = threading.Event()
        cancel.set()
        result = self.scan(cancel=cancel)
        self.assertTrue(result.cancelled)
        self.assertEqual(result.findings, [])
