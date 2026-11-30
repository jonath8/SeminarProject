# Network Check

A home network security scanner for people who aren't technical.

Press **Scan Now** and Network Check finds every device on your network. It checks what each device is running and lists problems in plain English, with a letter grade for the whole network. For any problem, a free AI model running on your own computer can write step-by-step instructions to fix it. That includes updating outdated software from version *x* to version *y*.

![Network Check showing a demo network](docs/screenshot.png)

> **Only scan networks you own or have permission to scan.** Scanning other people's networks, including school or work networks, can break their rules or the law. To show the app off anywhere else, use [demo mode](#demo-mode-dry-run). It never touches the network.

---

## Features

- **One-button scan.** Finds devices on your local network and checks which services each one runs, using [nmap](https://nmap.org).
- **Plain-English results.** Each device appears as a card showing how many issues it has. Click a device to see its issues, then click an issue for:
  - *What this means*
  - *What to do*
  - *Technical details*: port, service and version, MAC address and operating system guess
- **Outdated software detection.** Compares software versions, such as OpenSSH, Samba, dnsmasq and nginx, against a list of the newest releases.
- **Risky service checks.** Flags things like Telnet, open databases, VNC, UPnP on the router, unencrypted router admin pages and exposed camera streams.
- **Network grade.** An A–F grade and a 0–100 score.
- **AI fix instructions.** Uses [Ollama](https://ollama.com) to run Llama 3.2 locally. It's free, needs no account or API key, and scan results never leave your computer.
- **Demo mode.** Reads a realistic saved scan from a file instead of scanning. It's safe for classrooms and presentations.
- **Command-line version.** Prints the same report in the terminal and can save the results as JSON.

---

## Requirements

| Requirement | Notes |
|---|---|
| Python 3.10 or newer | Developed and tested on Python 3.14 on macOS. |
| nmap | Needed for real scans only. Demo mode works without it. |
| Ollama + the `llama3.2` model | Optional. Needed only for the AI fix instructions. About 2 GB of disk space. |

The app is developed and tested on macOS. The code includes support for Linux and Windows, but it hasn't been tested on them.

---

## Setup

There is no compile step. "Building" the project means installing its dependencies into a Python virtual environment.

### 1. Get the code

```bash
git clone https://github.com/jonath8/SeminarProject.git
cd SeminarProject
```

### 2. Install nmap

| System | Command |
|---|---|
| macOS (Homebrew) | `brew install nmap` |
| Ubuntu / Debian | `sudo apt install nmap` |
| Windows | Download the installer from [nmap.org/download](https://nmap.org/download). It includes Npcap, which nmap needs. |

Check it worked:

```bash
nmap --version
```

### 3. Create a virtual environment and install the Python packages

```bash
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

This installs:

| Package | Used for |
|---|---|
| `python-nmap` | Running nmap from Python |
| `psutil` | Finding which network this computer is on |
| `PySide6` | The desktop interface (Qt) |

### 4. Set up Ollama for the AI instructions (optional)

The rest of the app works without this step. Without it, the "Show me how to fix this" button explains how to set it up.

1. **Install Ollama.** Download it from [ollama.com/download](https://ollama.com/download), or on a Mac run `brew install ollama`.
2. **Start Ollama.** Open the Ollama app. On a Mac, a llama icon appears in the menu bar at the top of the screen. It has no window and runs in the background. If you installed Ollama with Homebrew and don't have the app, run `ollama serve` in a terminal and leave it open instead.
3. **Download the model.** This is about 2 GB and only needs doing once:

   ```bash
   ollama pull llama3.2
   ```

4. **Check it's ready:**

   ```bash
   ollama list                      # should list llama3.2:latest
   venv/bin/python llm.py           # prints sample fix instructions for a router
   ```

**Keeping Ollama running.** Ollama stops if you choose *Quit Ollama* from the llama icon. It may also stop after a restart. To start it automatically, open System Settings, then General, then Login Items, and check that Ollama is under "Open at Login". Add it with the **+** button if it isn't.

**Speed.** On an 8 GB MacBook Air with an M1 chip, the first answer takes a few extra seconds while the model loads. Each answer then takes about 10–15 seconds to finish writing. Before presenting, click the button once to load the model.

---

## Running the app

### Demo mode (dry run)

Demo mode doesn't scan anything. Each time you press **Scan Now**, it reads a saved scan from [sample_data/demo_network.xml](sample_data/demo_network.xml) and plays out a short simulated scan. The results then go through the same analysis as a real scan.

```bash
venv/bin/python gui.py --demo
```

A blue **Demo mode** label under the app title shows that no real network is being scanned. `--dry-run` works the same as `--demo`.

The bundled demo network has 10 devices:

| Status | Devices |
|---|---|
| Up to date | MacBook, iPhone, home server, Sonos speaker, Nest thermostat |
| Needs updates | Router with old firmware, and an old Raspberry Pi media box. The media box has a high-risk OpenSSH version and medium- and low-risk Samba and Apache versions. |
| Other issues | Camera with an open video stream, printer, and a Windows PC with file sharing on |

You can edit the file between scans, or use your own nmap XML file:

```bash
venv/bin/python gui.py --demo path/to/scan.xml
```

To make your own file, run nmap with XML output on a network you're allowed to scan:

```bash
nmap -sV -O -T4 --top-ports 1000 -oX my_scan.xml 192.168.1.0/24
```

In demo mode, the router is assumed to be the first address on the network, for example `192.168.1.1`.

### Real scan

```bash
venv/bin/python gui.py
```

Press **Scan Now**. The button changes to **Cancel** while scanning. Cancelling finishes the devices already being checked, then stops.

The app scans the network this computer is connected to. Networks bigger than 1,024 addresses, such as campus networks, are narrowed to the 256 addresses around this computer, and the app shows a note saying so. A real scan uses the **Standard** level, which checks the 1,000 most common ports and takes a few minutes.

**Administrator rights.** Without them, nmap can't read MAC addresses or guess operating systems. Device manufacturers then show as unknown and device-type guesses are weaker. The app shows a note when this happens. To scan with full detail on macOS or Linux:

```bash
sudo venv/bin/python gui.py
```

### Command line

`scanner.py` runs the same scanner without the interface and prints a report:

```bash
venv/bin/python scanner.py --dry-run                        # demo network
venv/bin/python scanner.py                                  # real scan of your network
venv/bin/python scanner.py 192.168.1.0/24 -p quick          # choose the target and scan level
venv/bin/python scanner.py --dry-run -o results.json        # also save the results as JSON
```

| Scan level (`-p`) | What it checks | Typical time |
|---|---|---|
| `quick` | 100 most common ports | About a minute |
| `standard` (default) | 1,000 most common ports | A few minutes |
| `thorough` | All 65,535 ports | 15 minutes or more |

---

## How it works

1. **Find the network.** Works out this computer's IP address, the network it's on and the router's address.
2. **Discover devices.** Runs an nmap ping scan (`nmap -sn`) to find which addresses have a device.
3. **Check each device.** Runs an nmap service and version scan (`nmap -sV`) on up to four devices at once. If running as administrator, it also guesses the operating system (`-O`).
4. **Analyze.** For each device, it:
   - guesses the device type from its ports, manufacturer and operating system;
   - checks its services against the security rules;
   - compares software versions against the newest-version list.
5. **Score.** Each issue removes a share of the remaining score. A high-risk issue keeps 80% of the score, a medium-risk issue 93% and a low-risk issue 98%. Grades: A is 90 or more, B 75, C 60, D 40, and F is below 40.
6. **Explain.** On request, the issue is sent to the local Llama model with a prompt asking for numbered, plain-language steps for a non-technical person.

**How far behind counts as how risky:**

| How far behind | Example | Risk |
|---|---|---|
| A whole major version | OpenSSH 8.4 when 10.2 is out | High |
| Two or more minor versions | Samba 4.13 when 4.23 is out | Medium |
| Smaller gaps, such as patch releases | Apache 2.4.54 when 2.4.65 is out | Low |

**Security rules:**

| Risk | Rules |
|---|---|
| High | Telnet; VNC screen sharing; a database open to the network (MySQL, PostgreSQL, Redis, MongoDB and others) |
| Medium | FTP; Remote Desktop; camera video streams (RTSP); UPnP on the router; TR-069 remote management on the router; router admin page without HTTPS |
| Low | SMB file sharing; SSH remote login; printers that accept network print jobs; devices with 15 or more open services |
| Tip | Router admin page found |

---

## Configuration

| What | Where | Default |
|---|---|---|
| AI model | Environment variable `NETCHECK_MODEL` | `llama3.2` |
| Ollama address | Environment variable `OLLAMA_HOST` | `http://localhost:11434` |
| Newest software versions | [data/latest_versions.json](data/latest_versions.json) | Last reviewed 2026-11-30 |
| Demo network | [sample_data/demo_network.xml](sample_data/demo_network.xml) | 10-device home network |

**Using a different model.** A bigger model gives more accurate instructions but is slower and needs more memory. For example:

```bash
ollama pull llama3.1:8b
NETCHECK_MODEL=llama3.1:8b venv/bin/python gui.py --demo
```

**Keeping the version list current.** [data/latest_versions.json](data/latest_versions.json) maps a product name, as nmap reports it in lowercase, to its newest version. The entries were written by hand and are not checked automatically, so review them against each project's website before relying on the results. Products that aren't in the list are never reported as outdated.

---

## Project structure

```
SeminarProject/
├── gui.py                       Desktop app (PySide6): Scan Now button, device cards, AI help button
├── scanner.py                   Scanning engine and command-line tool: nmap, rules, version checks, scoring, demo mode
├── llm.py                       AI fix instructions through the local Ollama server
├── data/
│   └── latest_versions.json     Newest known version of common network software
├── sample_data/
│   └── demo_network.xml         Made-up home network scan used by demo mode
├── docs/
│   └── screenshot.png           Screenshot used in this README
├── tests/
│   ├── test_scanner.py          Parsing, rules, version checks, scoring, demo mode
│   ├── test_gui.py              Scan flow, cancelling, errors, demo mode in the interface
│   └── test_llm.py              Prompts, streaming, missing-Ollama messages
└── requirements.txt
```

`scanner.py` has no interface code, so other front ends can use it directly:

```python
import scanner

result = scanner.DryRunScanner().scan()     # or scanner.NetworkScanner().scan()
print(result.grade, result.score)
for finding in result.findings:
    print(finding.severity.value, finding.title)
print(result.to_json())
```

---

## Running the tests

```bash
venv/bin/python -m unittest -v
```

The tests need neither nmap nor Ollama, and they never touch the network. They use a fake nmap and an in-process fake Ollama server. The interface tests run without opening a window.

---

## Known limitations

- **AI instructions can be wrong.** Llama 3.2 is a small model. It sometimes gets commands or menu names wrong, so every answer carries a note to double-check with the device's manual.
- **Version numbers aren't the whole story.** Some Linux distributions fix security holes without changing the version number, so an "outdated" finding on Linux can be a false alarm. The finding explains this.
- **Only TCP is scanned.** UDP services, such as SNMP, aren't checked.
- **Cancelling isn't instant.** Devices already being checked finish first.
- **Device types are guesses** based on ports, manufacturer and operating system.
