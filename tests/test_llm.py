"""LLM tests. A tiny fake Ollama server runs in-process, so no model is needed."""

import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import llm  # noqa: E402
import scanner  # noqa: E402
from scanner import Finding, Host, Severity  # noqa: E402

HOST = Host(ip="192.168.1.1", vendor="Netgear", is_gateway=True, device_type="Router")
FINDING = Finding(Severity.MEDIUM, "Router uses UPnP", "UPnP opens holes.",
                  "Turn off UPnP.", HOST.ip, 1900, "upnp (MiniUPnP 2.1)")


class FakeOllama(BaseHTTPRequestHandler):
    models = ["llama3.2:latest"]
    reply = ["1. Open ", "your router page.\n", "2. Turn off UPnP."]
    requests: list = []

    def do_GET(self):
        self._json({"models": [{"name": m} for m in self.models]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeOllama.requests.append(body)
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.end_headers()
        for piece in self.reply:
            self.wfile.write(json.dumps({"message": {"content": piece}, "done": False}).encode() + b"\n")
        self.wfile.write(json.dumps({"message": {"content": ""}, "done": True}).encode() + b"\n")

    def _json(self, data):
        payload = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class FakeServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FakeOllama)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        patcher = mock.patch.object(llm, "OLLAMA_URL", self.url)
        patcher.start()
        self.addCleanup(patcher.stop)
        FakeOllama.models = ["llama3.2:latest"]
        FakeOllama.requests = []


class PromptTests(unittest.TestCase):
    def test_prompt_has_current_state_and_goal(self):
        prompt = llm.build_prompt(FINDING, HOST)
        self.assertIn("Device: Router", prompt)
        self.assertIn("Manufacturer: Netgear", prompt)
        self.assertIn("'upnp (MiniUPnP 2.1)' is reachable on network port 1900", prompt)
        self.assertIn("Goal: Turn off UPnP.", prompt)
        self.assertIn("step-by-step", prompt)


class ExplainTests(FakeServerTest):
    def test_streams_answer(self):
        pieces = []
        answer = llm.explain_finding(FINDING, HOST, on_text=pieces.append)
        self.assertEqual(answer, "1. Open your router page.\n2. Turn off UPnP.")
        self.assertEqual(len(pieces), 3)
        sent = FakeOllama.requests[0]
        self.assertEqual(sent["model"], llm.MODEL)
        self.assertEqual(sent["messages"][0]["content"], llm.SYSTEM_PROMPT)

    def test_model_not_downloaded(self):
        FakeOllama.models = ["mistral:latest"]
        with self.assertRaisesRegex(llm.LLMError, "isn't downloaded"):
            llm.explain_finding(FINDING, HOST)

    def test_ollama_not_running(self):
        with mock.patch.object(llm, "OLLAMA_URL", "http://127.0.0.1:9"):
            with self.assertRaisesRegex(llm.LLMError, "isn't running"):
                llm.check_ready()


class GuiHelpTests(FakeServerTest):
    def test_button_shows_streamed_steps(self):
        from tests.test_gui import app, wait_for  # noqa: F401  (creates the QApplication)
        import gui
        helper = gui.FixHelper(FINDING, HOST)
        helper.button.click()
        self.assertTrue(wait_for(lambda: helper.button.isEnabled()))
        self.assertIn("Turn off UPnP", helper.output.text())
        self.assertEqual(helper.button.text(), "Ask again")

    def test_button_shows_setup_help_when_missing(self):
        from tests.test_gui import wait_for
        import gui
        with mock.patch.object(llm, "OLLAMA_URL", "http://127.0.0.1:9"):
            helper = gui.FixHelper(FINDING, HOST)
            helper.button.click()
            self.assertTrue(wait_for(lambda: helper.button.isEnabled()))
        self.assertIn("ollama pull", helper.output.text())
        self.assertEqual(helper.button.text(), "Try again")


if __name__ == "__main__":
    unittest.main()


class VersionPromptTests(unittest.TestCase):
    def test_update_from_x_to_y(self):
        f = Finding(Severity.HIGH, "Outdated software: OpenSSH 8.4", "old", "update", "10.0.0.5",
                    22, "ssh (OpenSSH 8.4p1)", product="OpenSSH",
                    current_version="8.4", latest_version="10.2")
        prompt = llm.build_prompt(f, Host(ip="10.0.0.5", device_type="Raspberry Pi"))
        self.assertIn("update this Raspberry Pi from OpenSSH 8.4 to 10.2", prompt)
