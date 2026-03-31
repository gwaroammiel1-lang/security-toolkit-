# Security Toolkit 🔒

A Python-based network security toolkit built for learning offensive and defensive cybersecurity concepts.

![Python](https://img.shields.io/badge/Python-3.9+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

## Overview

This project demonstrates practical cybersecurity skills through hands-on implementation. It progresses from basic reconnaissance tools to defensive monitoring systems.

### Current Phase: Port Scanner (Complete ✓)

A multi-threaded TCP connect scanner with:
- Fast parallel port scanning (50+ threads)
- Service banner grabbing
- JSON report generation
- Clean CLI interface

## Quick Start

```bash
# Clone and setup
git clone https://github.com/YOUR_USERNAME/security-toolkit.git
cd security-toolkit
pip install -r requirements.txt

# Run a scan
python3 -m src.port_scanner scanme.nmap.org

# Scan specific ports
python3 -m src.port_scanner 192.168.1.1 -p 22,80,443,3306

# Scan a range with output
python3 -m src.port_scanner target.com -p 1-1000 -o results.json
```

## Demo

```
$ python3 -m src.port_scanner scanme.nmap.org -p 20-100

==================================================
PORT SCANNER - Security Toolkit
==================================================
Target: scanme.nmap.org
Ports: 81 | Threads: 50 | Timeout: 2.0s
==================================================

[*] Scanning 81 ports with 50 threads...

==================================================
SCAN COMPLETE
==================================================
Open: 2 | Closed: 0 | Filtered: 79 | Total: 81
==================================================

Open ports on scanme.nmap.org:
Port       Service         Banner
------------------------------------------------------------
22         SSH             SSH-2.0-OpenSSH_6.6.1p1
80         HTTP            HTTP/1.1 200 OK...

[*] Report saved to reports/scan_20260331_114346.json
```

## Project Structure

```
security-toolkit/
├── src/
│   ├── __init__.py
│   └── port_scanner.py      # TCP connect scanner
├── tests/                   # Unit tests (Phase 2+)
├── docs/                    # Documentation
├── reports/                 # Scan outputs (gitignored)
├── example_scan.py          # Demo script
├── requirements.txt
└── README.md
```

## What I Learned

**Networking:**
- TCP three-way handshake (SYN → SYN-ACK → ACK)
- Socket programming in Python
- Port states: open, closed, filtered
- Service banner detection

**Python:**
- Multi-threading with ThreadPoolExecutor
- Command-line interfaces with argparse
- Working with JSON data
- Clean code organization

**Security Concepts:**
- How port scanners like nmap work internally
- Network reconnaissance methodology
- Why some ports are "filtered" vs "closed"

## Roadmap

- [x] **Phase 1:** TCP Port Scanner (Complete)
- [ ] **Phase 2:** Network Mapper (ping sweep, host discovery)
- [ ] **Phase 3:** Vulnerability Checker
- [ ] **Phase 4:** Simple IDS (Intrusion Detection)
- [ ] **Phase 5:** Web Dashboard

## Requirements

- Python 3.9+
- No external dependencies for core functionality
- Optional: `rich` for pretty output (`pip install rich`)

## Legal Notice

This tool is for **educational purposes only**. Only scan systems you own or have explicit written permission to test. Unauthorized port scanning may violate laws and terms of service.

## Why I Built This

I created this project to:
- Learn how network security tools work from the ground up
- Build practical skills for a cybersecurity career
- Demonstrate initiative and coding ability

## License

MIT License - See [LICENSE](LICENSE) file

---

**Built with curiosity** 🔍
