"""
Desktop GUI for the network scanner.

    venv/bin/python gui.py          # normal use
    venv/bin/python gui.py --demo   # sample results, no real scan (for demos/testing)

Layout: a sidebar with the "Scan Now" button, progress and the overall score,
and a list of devices. Click a device to see its issues; click an issue to see
what it means, what to do about it, and the technical details.
"""

from __future__ import annotations

import sys
import threading

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QApplication, QFrame, QHBoxLayout, QLabel, QMainWindow, QProgressBar,
    QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)

import llm
import scanner
from scanner import Finding, Host, ScanProfile, ScanResult, Severity

# --------------------------------------------------------------------------
# Look and feel
# --------------------------------------------------------------------------

COLORS = {
    "bg": "#f5f6f8", "panel": "#ffffff", "border": "#e3e6eb", "text": "#1f2933",
    "muted": "#6b7280", "accent": "#2563eb", "accent_dark": "#1d4ed8",
    Severity.HIGH: "#dc2626", Severity.MEDIUM: "#ea580c",
    Severity.LOW: "#ca8a04", Severity.INFO: "#2563eb", "ok": "#16a34a",
}

SEVERITY_LABEL = {
    Severity.HIGH: "High risk", Severity.MEDIUM: "Medium risk",
    Severity.LOW: "Low risk", Severity.INFO: "Tip",
}

STYLE = f"""
QWidget {{ color: {COLORS['text']}; font-size: 14px; }}
QMainWindow, #content {{ background: {COLORS['bg']}; }}
#sidebar {{ background: {COLORS['panel']}; border-right: 1px solid {COLORS['border']}; }}
#appTitle {{ font-size: 20px; font-weight: 600; }}
#muted {{ color: {COLORS['muted']}; }}
#sectionTitle {{ font-size: 18px; font-weight: 600; }}
#scanButton {{
    background: {COLORS['accent']}; color: white; border: none; border-radius: 10px;
    font-size: 16px; font-weight: 600; padding: 14px;
}}
#scanButton:hover {{ background: {COLORS['accent_dark']}; }}
#scanButton[scanning="true"] {{ background: #e5e7eb; color: {COLORS['text']}; }}
QProgressBar {{ border: none; background: #e5e7eb; border-radius: 3px; max-height: 6px; }}
QProgressBar::chunk {{ background: {COLORS['accent']}; border-radius: 3px; }}
#card {{ background: {COLORS['panel']}; border: 1px solid {COLORS['border']}; border-radius: 10px; }}
#cardHeader:hover, #findingHeader:hover {{ background: #f3f4f6; border-radius: 8px; }}
#deviceName {{ font-size: 15px; font-weight: 600; }}
#findingTitle {{ font-weight: 500; }}
#detailBox {{ background: #f9fafb; border-radius: 8px; }}
#detailHeading {{ font-weight: 600; font-size: 13px; }}
#helpButton {{
    background: white; color: {COLORS['accent']}; border: 1px solid {COLORS['accent']};
    border-radius: 8px; padding: 7px 14px; font-weight: 600;
}}
#helpButton:hover {{ background: {COLORS['accent']}; color: white; }}
#helpButton:disabled {{ color: {COLORS['muted']}; border-color: {COLORS['border']}; background: white; }}
#helpText {{ background: white; border: 1px solid {COLORS['border']}; border-radius: 8px; padding: 10px 14px; }}
#techBox {{ font-family: Menlo, Consolas, monospace; font-size: 12px; color: {COLORS['muted']}; }}
#scoreBox {{ background: {COLORS['bg']}; border-radius: 10px; }}
#grade {{ font-size: 44px; font-weight: 700; }}
QScrollArea {{ border: none; background: transparent; }}
#arrow {{ color: {COLORS['muted']}; font-size: 16px; }}
QScrollBar:vertical {{ background: transparent; width: 8px; margin: 0; }}
QScrollBar::handle:vertical {{ background: #cbd2d9; border-radius: 4px; min-height: 30px; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ height: 0; background: none; }}
"""


def label(text: str = "", name: str = "", wrap: bool = False) -> QLabel:
    widget = QLabel(text)
    if name:
        widget.setObjectName(name)
    widget.setWordWrap(wrap)
    if wrap:
        widget.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return widget


def tint(hex_color: str, alpha: float = 0.12) -> str:
    """Translucent version of a #rrggbb color for badge backgrounds."""
    r, g, b = (int(hex_color[i:i + 2], 16) for i in (1, 3, 5))
    return f"rgba({r}, {g}, {b}, {int(alpha * 255)})"


def badge(text: str, color: str) -> QLabel:
    widget = QLabel(text)
    widget.setStyleSheet(
        f"background: {tint(color)}; color: {color}; border-radius: 10px;"
        "padding: 3px 10px; font-size: 12px; font-weight: 600;")
    widget.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
    return widget


class ClickableFrame(QFrame):
    clicked = Signal()

    def __init__(self, name: str):
        super().__init__()
        self.setObjectName(name)
        self.setCursor(Qt.PointingHandCursor)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit()
        super().mouseReleaseEvent(event)


# --------------------------------------------------------------------------
# Device list widgets
# --------------------------------------------------------------------------

def issue_count(findings: list[Finding]) -> int:
    """Tips (INFO) are shown but not counted as problems."""
    return sum(1 for f in findings if f.severity != Severity.INFO)


class FixHelper(QWidget):
    """'Show me how to fix this' button that streams step-by-step help from the local LLM."""
    text_arrived = Signal(str)
    done = Signal()
    failed = Signal(str)

    def __init__(self, finding: Finding, host: Host):
        super().__init__()
        self.finding, self.host = finding, host
        self.answer = ""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 6, 0, 0)
        layout.setSpacing(8)

        self.button = QPushButton("Show me how to fix this, step by step")
        self.button.setObjectName("helpButton")
        self.button.setCursor(Qt.PointingHandCursor)
        self.button.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        self.button.clicked.connect(self.start)
        layout.addWidget(self.button)

        self.output = label("", "helpText", wrap=True)
        self.output.setTextFormat(Qt.MarkdownText)
        self.output.hide()
        layout.addWidget(self.output)

        self.text_arrived.connect(self._on_text)
        self.done.connect(self._on_done)
        self.failed.connect(self._on_failed)

    def start(self):
        self.answer = ""
        self.button.setEnabled(False)
        self.button.setText("Writing instructions...")
        self.output.setText("*Thinking... the first answer can take up to a minute "
                            "while the AI model loads.*")
        self.output.show()
        # A plain daemon thread so closing the window never waits on the model.
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):  # background thread: only emit signals from here
        try:
            llm.explain_finding(self.finding, self.host, on_text=self.text_arrived.emit)
            self.done.emit()
        except llm.LLMError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:
            self.failed.emit(f"Something went wrong getting help: {exc}")

    def _show(self, text: str):
        self.output.setText(text)
        # Qt doesn't re-measure wrapped text in nested layouts on its own, so ask
        # every parent to recalculate; otherwise the answer gets cut off.
        widget = self.output
        while widget is not None:
            if widget.layout() is not None:
                widget.layout().invalidate()
            widget.updateGeometry()
            widget = widget.parentWidget()

    def _on_text(self, text: str):
        self.answer += text
        self._show(self.answer)

    def _on_done(self):
        self._show(self.answer + "\n\n*Written by an AI model. Double-check "
                            "with your device's manual if something doesn't match.*")
        self.button.setText("Ask again")
        self.button.setEnabled(True)

    def _on_failed(self, message: str):
        self._show(message)
        self.button.setText("Try again")
        self.button.setEnabled(True)


class FindingRow(QWidget):
    """One issue. Click to show the explanation, advice and technical details."""

    def __init__(self, finding: Finding, host: Host):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        header = ClickableFrame("findingHeader")
        row = QHBoxLayout(header)
        row.setContentsMargins(10, 8, 10, 8)
        self.arrow = label("▸", "arrow")
        self.arrow.setFixedWidth(14)
        color = COLORS[finding.severity]
        dot = label("●")
        dot.setStyleSheet(f"color: {color}; font-size: 12px;")
        row.addWidget(self.arrow)
        row.addWidget(dot)
        row.addWidget(label(finding.title, "findingTitle"), 1)
        row.addWidget(badge(SEVERITY_LABEL[finding.severity], color))
        layout.addWidget(header)

        self.details = QFrame()
        self.details.setObjectName("detailBox")
        box = QVBoxLayout(self.details)
        box.setContentsMargins(16, 12, 16, 12)
        box.setSpacing(6)
        box.addWidget(label("What this means", "detailHeading"))
        box.addWidget(label(finding.explanation, wrap=True))
        box.addSpacing(4)
        box.addWidget(label("What to do", "detailHeading"))
        box.addWidget(label(finding.recommendation, wrap=True))
        box.addWidget(FixHelper(finding, host))
        box.addSpacing(4)
        box.addWidget(label("Technical details", "detailHeading"))
        box.addWidget(label(self._technical(finding, host), "techBox", wrap=True))
        self.details.hide()
        layout.addWidget(self.details)

        header.clicked.connect(self.toggle)

    @staticmethod
    def _technical(finding: Finding, host: Host) -> str:
        lines = [f"Device: {host.ip}" + (f" ({host.hostname})" if host.hostname else "")]
        if finding.port:
            lines.append(f"Port: {finding.port}/tcp")
        if finding.service:
            lines.append(f"Service: {finding.service}")
        if host.mac:
            lines.append(f"MAC address: {host.mac}" + (f" ({host.vendor})" if host.vendor else ""))
        if host.os_guess:
            lines.append(f"Operating system guess: {host.os_guess}")
        return "\n".join(lines)

    def toggle(self):
        visible = not self.details.isVisible()
        self.details.setVisible(visible)
        self.arrow.setText("▾" if visible else "▸")


class DeviceCard(QFrame):
    """One device on the network. Click to show its issues."""

    def __init__(self, host: Host, findings: list[Finding]):
        super().__init__()
        self.setObjectName("card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(6, 6, 6, 6)
        layout.setSpacing(2)

        header = ClickableFrame("cardHeader")
        row = QHBoxLayout(header)
        row.setContentsMargins(12, 10, 12, 10)
        self.arrow = label("▸", "arrow")
        self.arrow.setFixedWidth(14)
        names = QVBoxLayout()
        names.setSpacing(2)
        names.addWidget(label(host.display_name, "deviceName"))
        names.addWidget(label(f"{host.device_type}  ·  {host.ip}", "muted"))
        row.addWidget(self.arrow)
        row.addLayout(names, 1)
        row.addWidget(self._count_badge(findings))
        layout.addWidget(header)

        self.body = QWidget()
        body = QVBoxLayout(self.body)
        body.setContentsMargins(24, 4, 8, 8)
        body.setSpacing(4)
        for finding in findings:
            body.addWidget(FindingRow(finding, host))
        if host.scan_error:
            body.addWidget(label(f"⚠ {host.scan_error}", "muted", wrap=True))
        if not findings and not host.scan_error:
            body.addWidget(label("Nothing to worry about was found on this device.", "muted"))
        body.addWidget(label(self._services_summary(host), "techBox", wrap=True))
        self.body.hide()
        layout.addWidget(self.body)

        header.clicked.connect(self.toggle)

    @staticmethod
    def _count_badge(findings: list[Finding]) -> QLabel:
        count = issue_count(findings)
        if count == 0:
            return badge("No issues", COLORS["ok"])
        worst = min(findings, key=lambda f: f.severity.rank).severity
        return badge(f"{count} issue{'s' if count != 1 else ''}", COLORS[worst])

    @staticmethod
    def _services_summary(host: Host) -> str:
        services = host.open_services
        if not services:
            return "Open services: none"
        return "Open services: " + ", ".join(f"{s.port} ({s.name or '?'})" for s in services)

    def toggle(self):
        visible = not self.body.isVisible()
        self.body.setVisible(visible)
        self.arrow.setText("▾" if visible else "▸")


# --------------------------------------------------------------------------
# Background scanning
# --------------------------------------------------------------------------

class ScanWorker(QObject):
    """Runs the scan off the GUI thread. Signals are delivered on the GUI thread."""
    progress = Signal(float, str)
    finished = Signal(object)
    failed = Signal(str)

    def __init__(self, profile: ScanProfile, cancel_event: threading.Event):
        super().__init__()
        self.profile = profile
        self.cancel_event = cancel_event

    def run(self):
        try:
            result = scanner.NetworkScanner().scan(
                profile=self.profile, progress=self.progress.emit,
                cancel_event=self.cancel_event)
            self.finished.emit(result)
        except scanner.ScannerError as exc:
            self.failed.emit(str(exc))
        except Exception as exc:
            self.failed.emit(f"Something went wrong during the scan: {exc}")


# --------------------------------------------------------------------------
# Main window
# --------------------------------------------------------------------------

class MainWindow(QMainWindow):
    def __init__(self, profile: ScanProfile = ScanProfile.STANDARD):
        super().__init__()
        self.profile = profile
        self.thread: QThread | None = None
        self.worker: ScanWorker | None = None
        self.cancel_event = threading.Event()

        self.setWindowTitle("Network Check")
        self.resize(1000, 680)
        self.setMinimumSize(760, 480)

        root = QWidget()
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_sidebar())
        layout.addWidget(self._build_content(), 1)
        self.setCentralWidget(root)
        self.show_message("Press Scan Now to check the devices on your network.")

    # ---- layout -----------------------------------------------------------

    def _build_sidebar(self) -> QWidget:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(270)
        col = QVBoxLayout(sidebar)
        col.setContentsMargins(24, 28, 24, 24)
        col.setSpacing(14)

        col.addWidget(label("Network Check", "appTitle"))
        col.addWidget(label("Find out what's on your network and how to make it safer.",
                            "muted", wrap=True))
        col.addSpacing(10)

        self.scan_button = QPushButton("Scan Now")
        self.scan_button.setObjectName("scanButton")
        self.scan_button.setCursor(Qt.PointingHandCursor)
        self.scan_button.clicked.connect(self.on_scan_clicked)
        col.addWidget(self.scan_button)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        self.progress.setTextVisible(False)
        self.progress.hide()
        col.addWidget(self.progress)
        self.status = label("", "muted", wrap=True)
        col.addWidget(self.status)

        self.score_box = QFrame()
        self.score_box.setObjectName("scoreBox")
        score = QVBoxLayout(self.score_box)
        score.setContentsMargins(18, 14, 18, 14)
        score.addWidget(label("Network grade", "muted"))
        self.grade_label = label("", "grade")
        score.addWidget(self.grade_label)
        self.score_summary = label("", "muted", wrap=True)
        score.addWidget(self.score_summary)
        self.score_box.hide()
        col.addWidget(self.score_box)

        col.addStretch(1)
        self.notes = label("", "muted", wrap=True)
        self.notes.setStyleSheet("font-size: 12px;")
        col.addWidget(self.notes)
        return sidebar

    def _build_content(self) -> QWidget:
        content = QWidget()
        content.setObjectName("content")
        col = QVBoxLayout(content)
        col.setContentsMargins(28, 28, 28, 0)
        col.setSpacing(4)
        self.list_title = label("Devices on your network", "sectionTitle")
        col.addWidget(self.list_title)
        self.list_subtitle = label("", "muted")
        col.addWidget(self.list_subtitle)
        col.addSpacing(10)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        holder = QWidget()
        holder.setObjectName("content")
        self.device_list = QVBoxLayout(holder)
        self.device_list.setContentsMargins(0, 0, 8, 28)
        self.device_list.setSpacing(10)
        self.device_list.addStretch(1)
        scroll.setWidget(holder)
        col.addWidget(scroll, 1)
        return content

    # ---- device list ------------------------------------------------------

    def clear_devices(self):
        while self.device_list.count() > 1:  # keep the trailing stretch
            item = self.device_list.takeAt(0)
            if item.widget():
                item.widget().hide()
                item.widget().deleteLater()

    def show_message(self, text: str):
        self.clear_devices()
        message = label(text, "muted", wrap=True)
        message.setAlignment(Qt.AlignCenter)
        message.setContentsMargins(0, 60, 0, 0)
        self.device_list.insertWidget(0, message)
        self.list_subtitle.setText("")

    def show_result(self, result: ScanResult):
        self.clear_devices()

        def sort_key(host: Host):
            findings = result.findings_for(host.ip)
            worst = min((f.severity.rank for f in findings), default=9)
            return (worst, -issue_count(findings), not host.is_gateway)

        hosts = sorted(result.hosts, key=sort_key)
        for i, host in enumerate(hosts):
            self.device_list.insertWidget(i, DeviceCard(host, result.findings_for(host.ip)))

        issues = issue_count(result.findings)
        self.list_subtitle.setText(
            f"{len(hosts)} device{'s' if len(hosts) != 1 else ''} found · "
            f"{issues} issue{'s' if issues != 1 else ''} to look at"
            + (" · scan was stopped early" if result.cancelled else ""))

        self.grade_label.setText(result.grade)
        grade_color = {"A": COLORS["ok"], "B": COLORS["ok"], "C": COLORS[Severity.LOW],
                       "D": COLORS[Severity.MEDIUM]}.get(result.grade, COLORS[Severity.HIGH])
        self.grade_label.setStyleSheet(f"color: {grade_color};")
        high = sum(1 for f in result.findings if f.severity == Severity.HIGH)
        self.score_summary.setText(
            f"Score {result.score} out of 100."
            + (f" {high} high-risk {'issues need' if high != 1 else 'issue needs'} attention."
               if high else ""))
        self.score_box.show()
        self.notes.setText("\n\n".join(result.warnings))

    # ---- scanning ---------------------------------------------------------

    def on_scan_clicked(self):
        if self.thread is not None:
            self.cancel_event.set()
            self.scan_button.setEnabled(False)
            self.scan_button.setText("Stopping...")
            self.status.setText("Finishing the devices already being checked...")
            return
        self.start_scan()

    def start_scan(self):
        self.cancel_event = threading.Event()
        self.thread = QThread(self)
        self.worker = ScanWorker(self.profile, self.cancel_event)
        self.worker.moveToThread(self.thread)
        self.thread.started.connect(self.worker.run)
        self.worker.progress.connect(self.on_progress)
        self.worker.finished.connect(self.on_finished)
        self.worker.failed.connect(self.on_failed)
        self.worker.finished.connect(self.thread.quit)
        self.worker.failed.connect(self.thread.quit)
        self.thread.finished.connect(self.on_thread_done)

        self.set_scanning(True)
        self.score_box.hide()
        self.notes.setText("")
        self.show_message("Scanning your network. This can take a few minutes...")
        self.thread.start()

    def set_scanning(self, scanning: bool):
        self.scan_button.setText("Cancel" if scanning else "Scan Again")
        self.scan_button.setEnabled(True)
        self.scan_button.setProperty("scanning", scanning)
        self.scan_button.style().unpolish(self.scan_button)
        self.scan_button.style().polish(self.scan_button)
        self.progress.setVisible(scanning)
        self.progress.setValue(0)

    def on_progress(self, fraction: float, message: str):
        self.progress.setValue(int(fraction * 1000))
        if not self.cancel_event.is_set():
            self.status.setText(message)

    def on_finished(self, result: ScanResult):
        self.status.setText("Scan stopped." if result.cancelled else "Scan complete.")
        self.show_result(result)

    def on_failed(self, message: str):
        self.status.setText("")
        self.show_message(message)

    def on_thread_done(self):
        self.worker.deleteLater()
        self.thread.deleteLater()
        self.worker = self.thread = None
        self.set_scanning(False)

    def closeEvent(self, event):
        if self.thread is not None:
            self.cancel_event.set()
            self.thread.quit()
            self.thread.wait(3000)
        super().closeEvent(event)


# --------------------------------------------------------------------------
# Demo data (lets you try the GUI without scanning a real network)
# --------------------------------------------------------------------------

def demo_result() -> ScanResult:
    def host(ip, ports, **kwargs):
        h = Host(ip=ip, **kwargs)
        h.services = [scanner.Service(p, "tcp", "open", n, prod, ver)
                      for p, (n, prod, ver) in ports.items()]
        h.device_type = scanner.guess_device_type(h)
        return h

    hosts = [
        host("192.168.1.1", {80: ("http", "lighttpd", "1.4.59"), 1900: ("upnp", "MiniUPnP", "2.1"),
                             53: ("domain", "dnsmasq", "2.85")},
             is_gateway=True, mac="F4:92:BF:11:22:33", vendor="Netgear"),
        host("192.168.1.10", {22: ("ssh", "OpenSSH", "9.6")}, hostname="jonathans-macbook.lan",
             is_this_device=True, vendor="Apple"),
        host("192.168.1.23", {23: ("telnet", "BusyBox telnetd", ""), 554: ("rtsp", "", ""),
                              80: ("http", "GoAhead WebServer", "")},
             mac="2C:AA:8E:44:55:66", vendor="Wyze Labs"),
        host("192.168.1.31", {631: ("ipp", "CUPS", "2.4"), 9100: ("jetdirect", "", "")},
             hostname="HP-LaserJet.lan", mac="3C:52:82:77:88:99", vendor="HP"),
        host("192.168.1.44", {445: ("microsoft-ds", "Microsoft Windows SMB", ""),
                              3389: ("ms-wbt-server", "Microsoft Terminal Services", "")},
             hostname="family-pc.lan"),
        host("192.168.1.52", {}, mac="B8:27:EB:12:34:56", vendor="Sonos, Inc."),
    ]
    for h in hosts:
        h.device_type = scanner.guess_device_type(h)
    result = ScanResult(network="192.168.1.0/24", profile="Standard",
                        started_at="", finished_at="", hosts=hosts)
    for h in hosts:
        result.findings.extend(scanner.analyze_host(h))
    result.findings.sort(key=lambda f: f.severity.rank)
    result.warnings.append("This is sample data. No real scan was run.")
    return result


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")  # consistent look on macOS, Windows and Linux
    app.setStyleSheet(STYLE)
    window = MainWindow()
    if "--demo" in sys.argv:
        window.show_result(demo_result())
        window.status.setText("Showing sample results.")
        window.scan_button.setText("Scan Now")
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
