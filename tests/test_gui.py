"""GUI tests. They run offscreen and use the fake nmap from test_scanner."""

import os
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QCoreApplication, QElapsedTimer  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

import gui  # noqa: E402
import scanner  # noqa: E402
from tests.test_scanner import FakePortScanner  # noqa: E402

app = QApplication.instance() or QApplication([])


def wait_for(condition, timeout_ms=5000):
    timer = QElapsedTimer()
    timer.start()
    while not condition() and timer.elapsed() < timeout_ms:
        QCoreApplication.processEvents()
    return condition()


def cards(window):
    layout = window.device_list
    return [layout.itemAt(i).widget() for i in range(layout.count())
            if isinstance(layout.itemAt(i).widget(), gui.DeviceCard)]


@mock.patch.object(scanner.nmap, "PortScanner", FakePortScanner)
@mock.patch.object(scanner, "get_local_ip", return_value="192.168.1.10")
@mock.patch.object(scanner, "get_subnet", return_value="192.168.1.0/24")
@mock.patch.object(scanner, "get_default_gateway", return_value="192.168.1.1")
class ScanFlowTests(unittest.TestCase):
    def test_scan_shows_devices_and_issues(self, *_):
        window = gui.MainWindow(scanner.ScanProfile.QUICK)
        window.scan_button.click()
        self.assertEqual(window.scan_button.text(), "Cancel")
        self.assertTrue(wait_for(lambda: window.thread is None))

        found = cards(window)
        self.assertEqual(len(found), 2)
        self.assertEqual(window.scan_button.text(), "Scan Again")
        self.assertTrue(window.score_box.isVisibleTo(window))
        # Telnet device (high risk) is sorted to the top.
        self.assertIn("192.168.1.20", found[0].findChildren(gui.QLabel)[1].text())

        # Opening a device, then an issue, reveals the details.
        found[0].toggle()
        row = found[0].findChildren(gui.FindingRow)[0]
        self.assertFalse(row.details.isVisibleTo(window))
        row.toggle()
        self.assertTrue(row.details.isVisibleTo(window))

    def test_cancel(self, *_):
        window = gui.MainWindow(scanner.ScanProfile.QUICK)
        window.scan_button.click()
        window.scan_button.click()  # Cancel
        self.assertTrue(wait_for(lambda: window.thread is None))
        self.assertEqual(window.scan_button.text(), "Scan Again")

    def test_error_is_shown(self, *_):
        window = gui.MainWindow()
        with mock.patch.object(scanner.NetworkScanner, "scan",
                               side_effect=scanner.ScannerError("Nmap is not installed.")):
            window.scan_button.click()
            self.assertTrue(wait_for(lambda: window.thread is None))
        texts = [w.text() for w in window.findChildren(gui.QLabel) if w.isVisibleTo(window)]
        self.assertIn("Nmap is not installed.", texts)


class DryRunGuiTests(unittest.TestCase):
    def test_demo_scan_from_file(self):
        window = gui.MainWindow(scanner.ScanProfile.QUICK, demo_file=scanner.DEFAULT_DEMO_FILE)
        with mock.patch.object(scanner.DryRunScanner, "__init__",
                               lambda self, path: (setattr(self, "path", path),
                                                   setattr(self, "seconds_per_device", 0))[0]):
            window.scan_button.click()
            self.assertTrue(wait_for(lambda: window.thread is None))
        self.assertEqual(len(cards(window)), 10)
        texts = " ".join(w.text() for w in window.findChildren(gui.QLabel))
        self.assertIn("Demo mode", texts)
        self.assertIn("Outdated software: OpenSSH 8.4", texts)


if __name__ == "__main__":
    unittest.main()
