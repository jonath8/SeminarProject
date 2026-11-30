"""
Plain-English, step-by-step fix instructions from a free local LLM.

Uses Ollama (https://ollama.com), which runs open models such as Llama 3.2
on this computer. It is free, needs no API key, and scan results never
leave the machine.

One-time setup:
    brew install ollama          (or download from ollama.com)
    ollama serve                 (or open the Ollama app)
    ollama pull llama3.2         (about 2 GB)

Settings (optional environment variables):
    OLLAMA_HOST       default http://localhost:11434
    NETCHECK_MODEL    default llama3.2
"""

from __future__ import annotations

import json
import os
import threading
import urllib.error
import urllib.request
from typing import Callable, Optional

from scanner import Finding, Host

OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
if not OLLAMA_URL.startswith("http"):
    OLLAMA_URL = "http://" + OLLAMA_URL
MODEL = os.environ.get("NETCHECK_MODEL", "llama3.2")

SETUP_HELP = (
    "To turn on step-by-step help, install the free Ollama app from ollama.com, "
    f"open it, then run this command in Terminal:  ollama pull {MODEL}"
)

SYSTEM_PROMPT = """\
You help people with no technical background make their home network safer.
You will be told about one problem a network scan found on one device.

Write step-by-step instructions to fix it:
- Start with one short sentence saying what you are going to do and why it matters.
- Then a numbered list of short, concrete steps, one action per step.
- Use everyday words. If you must use a technical term, explain it in a few words.
- Menus differ between brands and models. Describe where a setting is usually found,
  and never invent exact menu names you are not sure of.
- Tell them how to check that the fix worked.
- If a step could cut off internet access or lock them out, warn them before that step.
- Never tell them to repeat steps in a loop. If something might not work, say what
  that most likely means and what to do instead.
- Only include commands you are certain are correct. Prefer settings screens and
  apps over typed commands for anyone who isn't already using a terminal.
- End with one line on where to get help if they get stuck (for example the
  manufacturer's support website or manual).
- Keep it under 250 words. Use Markdown for the numbered list. No other headings.
"""


class LLMError(RuntimeError):
    """An error whose message is safe to show to a non-technical user."""


def build_prompt(finding: Finding, host: Host) -> str:
    """Describe the current state (x) and the safe state (y) for the model."""
    device = host.device_type if host.device_type != "Unknown device" else "device"
    lines = [f"Device: {device}"]
    if host.vendor:
        lines.append(f"Manufacturer: {host.vendor}")
    if host.os_guess:
        lines.append(f"Operating system (best guess): {host.os_guess}")
    if host.is_gateway:
        lines.append("This device is the home Wi-Fi router.")
    if host.is_this_device:
        lines.append("This is the computer the person is using right now.")
    lines += [
        "",
        f"Problem found: {finding.title}",
        f"Why it matters: {finding.explanation}",
    ]
    if finding.latest_version:
        lines += [
            f"Current situation: the device runs {finding.product} version "
            f"{finding.current_version} (network port {finding.port}).",
            f"Goal: update {finding.product} from version {finding.current_version} "
            f"to version {finding.latest_version} or newer.",
            "",
            f"Give me step-by-step instructions on how to update this {device} from "
            f"{finding.product} {finding.current_version} to {finding.latest_version}. "
            "On devices like routers, cameras and printers this usually means a firmware "
            "update; on computers it usually means installing system updates.",
            "Important: normal updates often can't reach the newest version when the "
            "device's operating system or firmware is several years old. Explain that if "
            "the version is still old after updating, the operating system itself needs "
            "upgrading to a newer release (or the device may no longer get updates and "
            "should be replaced), and suggest getting help for that step.",
        ]
    else:
        lines += [
            "Current situation: " + (
                f"the service '{finding.service}' is reachable on network port {finding.port}."
                if finding.service and finding.port else
                f"network port {finding.port} is open." if finding.port else
                "see the problem above."),
            f"Goal: {finding.recommendation}",
            "",
            "Give me step-by-step instructions to get from the current situation to the goal.",
        ]
    return "\n".join(lines)


def _request(path: str, body: Optional[dict] = None, timeout: float = 5):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{OLLAMA_URL}{path}", data=data,
                                 headers={"Content-Type": "application/json"})
    return urllib.request.urlopen(req, timeout=timeout)


def check_ready() -> None:
    """Raise LLMError with setup instructions if Ollama or the model is missing."""
    try:
        with _request("/api/tags") as resp:
            models = [m.get("name", "") for m in json.load(resp).get("models", [])]
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise LLMError("The AI helper isn't running. " + SETUP_HELP) from exc
    wanted = MODEL if ":" in MODEL else MODEL + ":latest"
    if not any(m in (MODEL, wanted) for m in models):
        raise LLMError(f"The AI model '{MODEL}' isn't downloaded yet. " + SETUP_HELP)


def explain_finding(finding: Finding, host: Host,
                    on_text: Optional[Callable[[str], None]] = None,
                    cancel_event: Optional[threading.Event] = None) -> str:
    """Ask the local model for fix instructions.

    Blocks until done, so call it from a background thread. `on_text` gets
    each new piece of text as it is written, for a live-typing effect.
    Returns the whole answer.
    """
    check_ready()
    body = {
        "model": MODEL,
        "stream": True,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_prompt(finding, host)},
        ],
        "options": {"temperature": 0.3},
    }
    parts: list[str] = []
    try:
        # Small models on a laptop can take a while to load, so allow a long read.
        with _request("/api/chat", body, timeout=180) as resp:
            for line in resp:
                if cancel_event is not None and cancel_event.is_set():
                    break
                if not line.strip():
                    continue
                chunk = json.loads(line)
                if chunk.get("error"):
                    raise LLMError(f"The AI helper had a problem: {chunk['error']}")
                text = chunk.get("message", {}).get("content", "")
                if text:
                    parts.append(text)
                    if on_text:
                        on_text(text)
                if chunk.get("done"):
                    break
    except urllib.error.HTTPError as exc:
        raise LLMError(f"The AI helper returned an error ({exc.code}). " + SETUP_HELP) from exc
    except (urllib.error.URLError, OSError) as exc:
        raise LLMError("Lost connection to the AI helper. Is Ollama still running?") from exc
    except ValueError as exc:
        raise LLMError("The AI helper sent a reply that couldn't be read.") from exc

    answer = "".join(parts).strip()
    if not answer and not (cancel_event and cancel_event.is_set()):
        raise LLMError("The AI helper didn't return any instructions. Please try again.")
    return answer


if __name__ == "__main__":
    # Quick manual test:  venv/bin/python llm.py
    import scanner
    demo_host = Host(ip="192.168.1.1", vendor="Netgear", is_gateway=True, device_type="Router")
    demo = scanner.Finding(scanner.Severity.MEDIUM, "Router uses UPnP",
                           "UPnP lets devices open holes in the router's firewall.",
                           "Turn off UPnP in your router's settings.",
                           demo_host.ip, 1900, "upnp (MiniUPnP 2.1)")
    try:
        explain_finding(demo, demo_host, on_text=lambda t: print(t, end="", flush=True))
        print()
    except LLMError as err:
        raise SystemExit(str(err))
