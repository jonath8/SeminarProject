"""
Network scanning engine.

This module has no GUI code in it. The GUI (gui.py) and the LLM helper
(llm.py) should both talk to it through:

    scanner = NetworkScanner()
    result = scanner.scan(profile=ScanProfile.STANDARD,
                          progress=my_callback,
                          cancel_event=my_threading_event)
    result.findings      # plain-English issues, sorted by severity
    result.to_json()     # structured data to hand to an LLM / save to disk

Notes for the GUI:
  * scan() blocks, so run it in a background thread.
  * The progress callback is called from worker threads. GUI toolkits
    (Tkinter, Qt) must hop back to the main thread before touching widgets.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from enum import Enum
from typing import Callable, Optional

import nmap
import psutil


class ScannerError(RuntimeError):
    """An error with a message that is safe to show to a non-technical user."""


# --------------------------------------------------------------------------
# Scan profiles
# --------------------------------------------------------------------------

class ScanProfile(Enum):
    # (label, description, nmap port-scan arguments, per-host timeout)
    QUICK = (
        "Quick",
        "Checks the 100 most common services. Takes about a minute.",
        "-sV --version-light -T4 --top-ports 100",
        "90s",
    )
    STANDARD = (
        "Standard",
        "Checks the 1,000 most common services. Takes a few minutes.",
        "-sV -T4 --top-ports 1000",
        "240s",
    )
    THOROUGH = (
        "Thorough",
        "Checks every possible port. Can take 15 minutes or more.",
        "-sV -T4 -p-",
        "900s",
    )

    def __init__(self, label, description, nmap_args, host_timeout):
        self.label = label
        self.description = description
        self.nmap_args = nmap_args
        self.host_timeout = host_timeout


# --------------------------------------------------------------------------
# Result data
# --------------------------------------------------------------------------

class Severity(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ["high", "medium", "low", "info"].index(self.value)


@dataclass
class Service:
    port: int
    protocol: str
    state: str
    name: str = ""
    product: str = ""
    version: str = ""
    extra_info: str = ""

    @property
    def description(self) -> str:
        """Human friendly 'OpenSSH 9.6' style label."""
        text = " ".join(p for p in (self.product, self.version) if p)
        return text or self.name or "unknown service"


@dataclass
class Finding:
    severity: Severity
    title: str
    explanation: str
    recommendation: str
    host_ip: str
    port: Optional[int] = None
    service: str = ""   # e.g. "ssh (OpenSSH 9.6)", for the technical details view
    # Filled in for outdated-software findings, e.g. "OpenSSH", "8.4", "10.2".
    product: str = ""
    current_version: str = ""
    latest_version: str = ""


@dataclass
class Host:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_guess: str = ""
    device_type: str = "Unknown device"
    is_gateway: bool = False
    is_this_device: bool = False
    services: list[Service] = field(default_factory=list)
    scan_error: str = ""

    @property
    def display_name(self) -> str:
        if self.is_this_device:
            return f"This computer ({self.hostname or self.ip})"
        if self.is_gateway:
            return f"Your router ({self.ip})"
        return self.hostname or (f"{self.vendor} device" if self.vendor else self.ip)

    @property
    def open_services(self) -> list[Service]:
        return [s for s in self.services if s.state == "open"]


@dataclass
class ScanResult:
    network: str
    profile: str
    started_at: str
    finished_at: str = ""
    hosts: list[Host] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    cancelled: bool = False

    @property
    def score(self) -> int:
        """0-100 security score, higher is better.

        Each issue removes a percentage of the remaining score, so the score
        drops quickly for serious issues but a typical home network with a
        handful of small ones doesn't bottom out at zero.
        """
        keep = {Severity.HIGH: 0.80, Severity.MEDIUM: 0.93, Severity.LOW: 0.98, Severity.INFO: 1.0}
        score = 100.0
        for finding in self.findings:
            score *= keep[finding.severity]
        return round(score)

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def findings_for(self, ip: str) -> list[Finding]:
        return [f for f in self.findings if f.host_ip == ip]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["score"] = self.score
        data["grade"] = self.grade
        return data

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, default=str)


# Progress callback: (fraction_done 0.0-1.0, message for the user)
ProgressCallback = Callable[[float, str], None]


# --------------------------------------------------------------------------
# Local network detection
# --------------------------------------------------------------------------

# Networks larger than this (e.g. a university /16) would take hours to scan,
# so we fall back to the /24 around this computer.
MAX_HOSTS = 1024


def get_local_ip() -> str:
    """IP address of the interface used to reach the internet."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            # UDP connect sends no packets; it only picks a route.
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError as exc:
        raise ScannerError(
            "This computer doesn't seem to be connected to a network. "
            "Connect to Wi-Fi or Ethernet and try again."
        ) from exc


def get_subnet(ip: Optional[str] = None) -> str:
    """The local network (CIDR notation) that this computer is on."""
    ip = ip or get_local_ip()
    for addrs in psutil.net_if_addrs().values():
        for addr in addrs:
            if addr.family == socket.AF_INET and addr.address == ip and addr.netmask:
                return str(ipaddress.ip_network(f"{ip}/{addr.netmask}", strict=False))
    raise ScannerError("Could not work out which network this computer is on.")


def limit_network(network: str, ip: str, max_hosts: int = MAX_HOSTS) -> tuple[str, Optional[str]]:
    """Shrink very large networks to the /24 containing `ip`.

    Returns (network, warning or None).
    """
    net = ipaddress.ip_network(network, strict=False)
    if net.num_addresses <= max_hosts:
        return str(net), None
    small = ipaddress.ip_network(f"{ip}/24", strict=False)
    return str(small), (
        f"Your network ({net}) is very large, so only the {small.num_addresses} "
        f"addresses closest to this computer ({small}) were scanned."
    )


def get_default_gateway() -> Optional[str]:
    """Best-effort lookup of the router's IP address. Returns None on failure."""
    system = platform.system()
    commands = {
        "Darwin": (["route", "-n", "get", "default"], r"gateway:\s*(\d+\.\d+\.\d+\.\d+)"),
        "Linux": (["ip", "route", "show", "default"], r"default via (\d+\.\d+\.\d+\.\d+)"),
        "Windows": (["route", "print", "-4", "0.0.0.0"], r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)"),
    }
    if system not in commands:
        return None
    cmd, pattern = commands[system]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(pattern, out)
    return match.group(1) if match else None


def is_admin() -> bool:
    """Root/admin lets nmap read MAC addresses and guess operating systems."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# --------------------------------------------------------------------------
# Security rules
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Rule:
    severity: Severity
    title: str
    explanation: str
    recommendation: str
    ports: frozenset = frozenset()
    names: frozenset = frozenset()
    gateway_only: bool = False

    def matches(self, service: Service, host: Host) -> bool:
        if self.gateway_only and not host.is_gateway:
            return False
        return service.port in self.ports or service.name in self.names


def _rule(severity, title, explanation, recommendation, ports=(), names=(), gateway_only=False):
    return Rule(severity, title, explanation, recommendation,
                frozenset(ports), frozenset(names), gateway_only)


RULES: list[Rule] = [
    _rule(Severity.HIGH, "Telnet remote access is turned on",
          "Telnet lets people log in to this device remotely, but it sends passwords "
          "without any encryption. Anyone on the network can read them.",
          "Turn off Telnet in the device's settings. If you need remote access, use SSH instead.",
          ports=(23, 2323), names=("telnet",)),
    _rule(Severity.HIGH, "Screen sharing (VNC) is open",
          "VNC lets someone see and control this device's screen. It is often protected "
          "by weak passwords or none at all.",
          "Turn off screen sharing when you aren't using it, and set a strong password.",
          ports=(5900, 5901), names=("vnc",)),
    _rule(Severity.HIGH, "A database is reachable over the network",
          "A database server on this device accepts connections from the network. "
          "Databases often hold sensitive data and are a common target.",
          "Configure the database to only accept connections from this device (localhost), "
          "or protect it with a strong password.",
          ports=(3306, 5432, 6379, 27017, 9200, 1433),
          names=("mysql", "postgresql", "redis", "mongodb", "ms-sql-s")),
    _rule(Severity.MEDIUM, "Unencrypted file transfer (FTP) is turned on",
          "FTP sends files and passwords without encryption.",
          "Turn off FTP, or switch to a secure alternative such as SFTP.",
          ports=(21,), names=("ftp",)),
    _rule(Severity.MEDIUM, "Remote Desktop is open",
          "Remote Desktop lets someone log in to this computer from elsewhere. It is a "
          "frequent target for password-guessing attacks.",
          "Turn off Remote Desktop if you don't use it. Otherwise make sure the account "
          "has a strong password.",
          ports=(3389,), names=("ms-wbt-server",)),
    _rule(Severity.MEDIUM, "Camera video stream is reachable",
          "This device offers a video stream (RTSP), which is common on security cameras. "
          "Some cameras allow viewing without a password.",
          "Check that the camera requires a password and update its firmware.",
          ports=(554, 8554), names=("rtsp",)),
    _rule(Severity.MEDIUM, "Router uses UPnP",
          "UPnP lets apps and devices on your network open holes in your router's firewall "
          "automatically, without asking you. Malware can abuse this.",
          "Turn off UPnP in your router's settings unless a game console or app needs it.",
          ports=(1900, 5000), names=("upnp",), gateway_only=True),
    _rule(Severity.MEDIUM, "Router remote management (TR-069) is open",
          "Your router accepts remote management connections, usually from your internet "
          "provider. Flaws in this service have been used to take over routers.",
          "Make sure your router's firmware is up to date. Ask your provider if it can be turned off.",
          ports=(7547,), gateway_only=True),
    _rule(Severity.LOW, "File sharing (SMB) is turned on",
          "This device shares files or printers using SMB. That's normal for shared folders, "
          "but older versions have had serious security flaws.",
          "If you don't share files from this device, turn sharing off. Otherwise keep the "
          "device updated and require a password.",
          ports=(445, 139), names=("microsoft-ds", "netbios-ssn")),
    _rule(Severity.LOW, "SSH remote login is turned on",
          "SSH lets someone log in to this device remotely. It is encrypted, but weak "
          "passwords can still be guessed.",
          "If you don't use remote login, turn it off. Otherwise use a strong password or SSH keys.",
          ports=(22,), names=("ssh",)),
    _rule(Severity.LOW, "Printer accepts jobs from anyone on the network",
          "Anyone on your network can send print jobs to this printer.",
          "This is normal at home. Keep the printer's firmware up to date.",
          ports=(9100, 515), names=("jetdirect", "printer")),
]


# --------------------------------------------------------------------------
# Outdated software
# --------------------------------------------------------------------------

LATEST_VERSIONS_FILE = Path(__file__).parent / "data" / "latest_versions.json"


def load_latest_versions(path: Path = LATEST_VERSIONS_FILE) -> dict[str, str]:
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}
    return {k.lower(): v for k, v in data.items() if not k.startswith("_")}


LATEST_VERSIONS = load_latest_versions()


def parse_version(text: str) -> Optional[tuple[int, ...]]:
    """'8.4p1 Debian 5+deb11u3' -> (8, 4). None if there is no version number."""
    match = re.match(r"\s*(\d+(?:\.\d+)*)", text or "")
    return tuple(int(p) for p in match.group(1).split(".")) if match else None


def _pad(a: tuple[int, ...], b: tuple[int, ...]):
    width = max(len(a), len(b))
    return a + (0,) * (width - len(a)), b + (0,) * (width - len(b))


def outdated_severity(current: tuple[int, ...], latest: tuple[int, ...]) -> Optional[Severity]:
    """How far behind `current` is. None if it is up to date.

    A whole major version behind is high risk, two or more minor versions is
    medium, and anything smaller (patch releases) is low.
    """
    current, latest = _pad(current, latest)
    if current >= latest:
        return None
    if current[0] < latest[0]:
        return Severity.HIGH
    if len(current) > 1 and latest[1] - current[1] >= 2:
        return Severity.MEDIUM
    return Severity.LOW


def check_outdated(service: Service, host: Host,
                   latest_versions: Optional[dict[str, str]] = None) -> Optional[Finding]:
    latest_versions = LATEST_VERSIONS if latest_versions is None else latest_versions
    product = service.product.lower()
    current = parse_version(service.version)
    if not product or current is None:
        return None
    for key, latest_text in latest_versions.items():
        if not product.startswith(key):
            continue
        latest = parse_version(latest_text)
        severity = outdated_severity(current, latest) if latest else None
        if severity is None:
            return None
        shown_current = ".".join(map(str, current))
        name = service.product
        return Finding(
            severity,
            f"Outdated software: {name} {shown_current}",
            f"This device runs {name} version {shown_current}, but version {latest_text} "
            "is available. Older versions can have known security holes that attackers "
            "look for. (Some Linux systems fix security holes without changing the version "
            "number, so check for updates to be sure.)",
            f"Update {name} from {shown_current} to {latest_text} or newer, usually by "
            "installing the device's latest software or firmware update.",
            host.ip, service.port, _service_label(service),
            product=name, current_version=shown_current, latest_version=latest_text)
    return None


def _service_label(service: Service) -> str:
    detail = " ".join(p for p in (service.product, service.version) if p)
    return f"{service.name} ({detail})" if detail else service.name


def analyze_host(host: Host) -> list[Finding]:
    """Turn a host's open services into plain-English findings."""
    findings: list[Finding] = []
    seen_titles: set[str] = set()
    open_ports = {s.port for s in host.open_services}

    for service in host.open_services:
        for rule in RULES:
            if rule.matches(service, host) and rule.title not in seen_titles:
                seen_titles.add(rule.title)
                findings.append(Finding(rule.severity, rule.title, rule.explanation,
                                        rule.recommendation, host.ip, service.port,
                                        _service_label(service)))

    # Router admin page without HTTPS.
    if host.is_gateway and 80 in open_ports and 443 not in open_ports:
        findings.append(Finding(
            Severity.MEDIUM, "Router settings page is not encrypted",
            "Your router's settings page uses plain HTTP, so the admin password is sent "
            "without encryption when you log in.",
            "Check your router's settings for an HTTPS option, and make sure the admin "
            "password is not the factory default.",
            host.ip, 80))
    elif host.is_gateway and open_ports & {80, 443, 8080, 8443}:
        findings.append(Finding(
            Severity.INFO, "Router settings page found",
            "Your router has a settings page that can be opened from your network.",
            "Make sure the router's admin password has been changed from the factory default.",
            host.ip, min(open_ports & {80, 443, 8080, 8443})))

    for service in host.open_services:
        outdated = check_outdated(service, host)
        if outdated and outdated.title not in seen_titles:
            seen_titles.add(outdated.title)
            findings.append(outdated)

    if len(open_ports) >= 15:
        findings.append(Finding(
            Severity.LOW, "Many services are open",
            f"This device has {len(open_ports)} open network services. Each one is a "
            "possible way in for an attacker.",
            "Turn off any apps or features on this device that you don't use.",
            host.ip))

    return findings


# --------------------------------------------------------------------------
# Device type guessing
# --------------------------------------------------------------------------

_VENDOR_HINTS = [
    (("apple",), "Apple device"),
    (("hp", "hewlett", "canon", "epson", "brother", "lexmark", "xerox"), "Printer"),
    (("sonos",), "Speaker"),
    (("roku", "vizio", "lg electronics", "samsung electronics"), "Smart TV / media device"),
    (("google", "nest"), "Google / Nest device"),
    (("amazon",), "Amazon device"),
    (("raspberry",), "Raspberry Pi"),
    (("synology", "qnap", "western digital"), "Network storage (NAS)"),
    (("hikvision", "dahua", "wyze", "arlo", "ring"), "Camera"),
    (("nintendo", "sony interactive", "microsoft"), "Game console / PC"),
    (("espressif", "tuya", "shelly"), "Smart home device"),
]


def guess_device_type(host: Host) -> str:
    if host.is_this_device:
        return "This computer"
    if host.is_gateway:
        return "Router"
    ports = {s.port for s in host.open_services}
    if ports & {631, 9100, 515}:
        return "Printer"
    if ports & {554, 8554}:
        return "Camera"
    if ports & {8008, 8009}:
        return "Chromecast / smart TV"
    if ports & {5000, 7000} and "apple" in host.vendor.lower():
        return "Apple TV / AirPlay device"
    vendor = host.vendor.lower()
    for keywords, label in _VENDOR_HINTS:
        if any(k in vendor for k in keywords):
            return label
    if ports & {135, 139, 445, 3389}:
        return "Windows computer"
    os_guess = host.os_guess.lower()
    for keyword, label in (("windows", "Windows computer"), ("mac os", "Mac"),
                           ("ios", "iPhone / iPad"), ("android", "Android device"),
                           ("linux", "Linux device")):
        if keyword in os_guess:
            return label
    return "Unknown device"


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

def parse_host(ip: str, data: dict) -> Host:
    """Convert python-nmap's per-host dict into a Host."""
    host = Host(ip=ip)
    for entry in data.get("hostnames", []):
        if entry.get("name"):
            host.hostname = entry["name"]
            break
    host.mac = data.get("addresses", {}).get("mac", "")
    if host.mac:
        host.vendor = data.get("vendor", {}).get(host.mac, "")
    if data.get("osmatch"):
        host.os_guess = data["osmatch"][0].get("name", "")
    for proto in ("tcp", "udp"):
        for port, info in sorted(data.get(proto, {}).items()):
            host.services.append(Service(
                port=int(port), protocol=proto, state=info.get("state", ""),
                name=info.get("name", ""), product=info.get("product", ""),
                version=info.get("version", ""), extra_info=info.get("extrainfo", "")))
    return host


def _merge(base: Host, detail: Host) -> Host:
    """Fill in details from a port scan without losing discovery info."""
    base.hostname = base.hostname or detail.hostname
    base.mac = base.mac or detail.mac
    base.vendor = base.vendor or detail.vendor
    base.os_guess = detail.os_guess or base.os_guess
    base.services = detail.services
    return base


def finish_result(result: ScanResult, hosts: list[Host], cancel_event: threading.Event,
                  report: ProgressCallback) -> ScanResult:
    """Guess device types, look for problems and sort everything."""
    for host in hosts:
        host.device_type = guess_device_type(host)
        result.findings.extend(analyze_host(host))
    result.hosts = sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip))
    result.findings.sort(key=lambda f: (f.severity.rank, ipaddress.ip_address(f.host_ip)))
    result.cancelled = cancel_event.is_set()
    result.finished_at = datetime.now().isoformat(timespec="seconds")
    report(1.0, "Scan cancelled." if result.cancelled else "Scan complete.")
    return result


class NetworkScanner:
    def __init__(self, max_workers: int = 4):
        self.max_workers = max_workers
        try:
            nmap.PortScanner()  # raises if the nmap program isn't installed
        except nmap.PortScannerError as exc:
            raise ScannerError(
                "Nmap is not installed. Install it from https://nmap.org/download "
                "(or 'brew install nmap' on a Mac) and try again."
            ) from exc
        self.admin = is_admin()

    def discover_hosts(self, network: str) -> dict[str, Host]:
        """Find which addresses on the network have a device on them."""
        nm = nmap.PortScanner()
        nm.scan(hosts=network, arguments="-sn -T4")
        return {ip: parse_host(ip, nm[ip]) for ip in nm.all_hosts()
                if nm[ip].state() == "up"}

    def scan_host(self, ip: str, profile: ScanProfile) -> Host:
        """Check which services one device is running."""
        args = f"{profile.nmap_args} -Pn --host-timeout {profile.host_timeout}"
        if self.admin:
            args += " -O --osscan-limit"
        nm = nmap.PortScanner()
        nm.scan(hosts=ip, arguments=args)
        if ip not in nm.all_hosts():
            return Host(ip=ip, scan_error="The device stopped responding during the scan.")
        return parse_host(ip, nm[ip])

    def scan(self, network: Optional[str] = None,
             profile: ScanProfile = ScanProfile.STANDARD,
             progress: Optional[ProgressCallback] = None,
             cancel_event: Optional[threading.Event] = None) -> ScanResult:
        """Scan a network. Blocks until finished; run it in a background thread for a GUI."""
        report = progress or (lambda fraction, message: None)
        cancel_event = cancel_event or threading.Event()

        local_ip = get_local_ip()
        warnings: list[str] = []
        if network is None:
            network, warning = limit_network(get_subnet(local_ip), local_ip)
            if warning:
                warnings.append(warning)
        if not self.admin:
            warnings.append(
                "The scan ran without administrator rights, so device manufacturers "
                "and operating systems could not be identified.")

        result = ScanResult(network=network, profile=profile.label,
                            started_at=datetime.now().isoformat(timespec="seconds"),
                            warnings=warnings)
        gateway = get_default_gateway()

        report(0.0, f"Looking for devices on {network}...")
        try:
            hosts = self.discover_hosts(network)
        except nmap.PortScannerError as exc:
            raise ScannerError(f"The scan could not start: {exc}") from exc

        for ip, host in hosts.items():
            host.is_this_device = ip == local_ip
            host.is_gateway = ip == gateway

        total = len(hosts)
        report(0.1, f"Found {total} device{'s' if total != 1 else ''}. Checking each one...")

        done = 0
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futures = {pool.submit(self._scan_unless_cancelled, ip, profile, cancel_event): ip
                       for ip in hosts}
            for future in as_completed(futures):
                ip = futures[future]
                host = hosts[ip]
                try:
                    detail = future.result()
                    if detail is not None:
                        _merge(host, detail)
                        host.scan_error = detail.scan_error
                except Exception as exc:  # one bad host shouldn't end the scan
                    host.scan_error = f"Could not scan this device: {exc}"
                done += 1
                if not cancel_event.is_set():
                    report(0.1 + 0.9 * done / max(total, 1),
                           f"Checked {done} of {total}: {host.display_name}")

        return finish_result(result, list(hosts.values()), cancel_event, report)

    def _scan_unless_cancelled(self, ip, profile, cancel_event) -> Optional[Host]:
        if cancel_event.is_set():
            return None
        return self.scan_host(ip, profile)


# --------------------------------------------------------------------------
# Dry run (demo mode): analyze a saved nmap scan instead of a live network
# --------------------------------------------------------------------------

DEFAULT_DEMO_FILE = Path(__file__).parent / "sample_data" / "demo_network.xml"


def parse_nmap_xml(text: str) -> tuple[str, list[Host]]:
    """Read nmap's XML output (nmap -oX). Returns (network, hosts that were up)."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ScannerError(f"The scan file isn't valid nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ScannerError("The scan file isn't an nmap XML file.")

    targets = [a for a in root.get("args", "").split() if "/" in a and a[0].isdigit()]
    network = targets[-1] if targets else "saved scan"

    hosts = []
    for node in root.iter("host"):
        status = node.find("status")
        if status is not None and status.get("state") != "up":
            continue
        host = Host(ip="")
        for addr in node.findall("address"):
            if addr.get("addrtype") == "ipv4":
                host.ip = addr.get("addr", "")
            elif addr.get("addrtype") == "mac":
                host.mac = addr.get("addr", "")
                host.vendor = addr.get("vendor", "")
        if not host.ip:
            continue
        name = node.find("hostnames/hostname")
        if name is not None:
            host.hostname = name.get("name", "")
        osmatch = node.find("os/osmatch")
        if osmatch is not None:
            host.os_guess = osmatch.get("name", "")
        for port in node.findall("ports/port"):
            state = port.find("state")
            svc = port.find("service")
            svc = svc.attrib if svc is not None else {}
            host.services.append(Service(
                port=int(port.get("portid", 0)), protocol=port.get("protocol", "tcp"),
                state=state.get("state", "") if state is not None else "",
                name=svc.get("name", ""), product=svc.get("product", ""),
                version=svc.get("version", ""), extra_info=svc.get("extrainfo", "")))
        hosts.append(host)
    return network, hosts


class DryRunScanner:
    """Same interface as NetworkScanner, but reads a saved nmap XML file.

    Use it to demo the app without scanning a network you aren't allowed to
    scan. The file is re-read on every scan, so you can edit it between runs.
    The router is assumed to be the first address on the network (e.g. .1).
    """

    def __init__(self, path: str | Path = DEFAULT_DEMO_FILE, seconds_per_device: float = 0.6):
        self.path = Path(path)
        self.seconds_per_device = seconds_per_device
        self.admin = True

    def scan(self, network: Optional[str] = None,
             profile: ScanProfile = ScanProfile.STANDARD,
             progress: Optional[ProgressCallback] = None,
             cancel_event: Optional[threading.Event] = None) -> ScanResult:
        report = progress or (lambda fraction, message: None)
        cancel_event = cancel_event or threading.Event()
        try:
            text = self.path.read_text()
        except OSError as exc:
            raise ScannerError(f"Couldn't open the demo scan file {self.path}: {exc.strerror}") from exc
        file_network, hosts = parse_nmap_xml(text)
        network = network or file_network

        result = ScanResult(network=network, profile=f"{profile.label} (demo)",
                            started_at=datetime.now().isoformat(timespec="seconds"),
                            warnings=[f"Demo mode: these results come from the saved scan "
                                      f"'{self.path.name}', not from a live network."])
        try:
            gateway = str(next(ipaddress.ip_network(network, strict=False).hosts()))
        except ValueError:
            gateway = None

        report(0.0, f"Looking for devices on {network}...")
        self._pause(1.5, cancel_event)
        report(0.1, f"Found {len(hosts)} devices. Checking each one...")

        for done, host in enumerate(hosts, start=1):
            host.is_gateway = host.ip == gateway
            if cancel_event.is_set():
                host.services = []  # never reached, like an interrupted live scan
                continue
            self._pause(1, cancel_event)
            report(0.1 + 0.9 * done / len(hosts), f"Checked {done} of {len(hosts)}: {host.display_name}")

        return finish_result(result, hosts, cancel_event, report)

    def _pause(self, devices: float, cancel_event: threading.Event):
        cancel_event.wait(self.seconds_per_device * devices)


# --------------------------------------------------------------------------
# Command-line interface (handy for testing without the GUI)
# --------------------------------------------------------------------------

def print_report(result: ScanResult) -> None:
    print(f"\nNetwork {result.network}  |  {result.profile} scan  |  "
          f"Score {result.score}/100 (grade {result.grade})")
    for warning in result.warnings:
        print(f"  note: {warning}")
    print(f"\n{len(result.hosts)} device(s) found:")
    for host in result.hosts:
        extra = ", ".join(p for p in (host.vendor, host.mac) if p)
        print(f"  {host.ip:<16} {host.device_type:<24} {host.display_name}"
              + (f"  [{extra}]" if extra else ""))
        for s in host.open_services:
            print(f"      {s.port}/{s.protocol:<4} {s.name:<14} {s.description}")
        if host.scan_error:
            print(f"      ! {host.scan_error}")
    print(f"\n{len(result.findings)} finding(s):")
    for f in result.findings:
        print(f"  [{f.severity.value.upper():<6}] {f.title} ({f.host_ip}"
              + (f", port {f.port})" if f.port else ")"))
        print(f"           What to do: {f.recommendation}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan your home network for security issues.")
    parser.add_argument("target", nargs="?", help="network or IP to scan (default: your local network)")
    parser.add_argument("-p", "--profile", choices=[p.name.lower() for p in ScanProfile],
                        default="standard")
    parser.add_argument("-o", "--output", help="save full results as JSON to this file")
    parser.add_argument("--dry-run", nargs="?", const=str(DEFAULT_DEMO_FILE), metavar="XML_FILE",
                        help="don't scan; analyze a saved nmap XML scan instead "
                             "(default: the bundled demo network)")
    args = parser.parse_args()

    def show(fraction: float, message: str) -> None:
        print(f"[{fraction:4.0%}] {message}")

    try:
        engine = DryRunScanner(args.dry_run) if args.dry_run else NetworkScanner()
        result = engine.scan(args.target, ScanProfile[args.profile.upper()], show)
    except ScannerError as exc:
        raise SystemExit(f"Error: {exc}")
    except KeyboardInterrupt:
        raise SystemExit("\nScan interrupted.")

    print_report(result)
    if args.output:
        with open(args.output, "w") as fh:
            fh.write(result.to_json())
        print(f"\nSaved results to {args.output}")


if __name__ == "__main__":
    main()
