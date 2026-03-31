# Security Toolkit

A Python-based network security toolkit for learning offensive and defensive security concepts.

## Overview

This project is designed to teach cybersecurity fundamentals through hands-on implementation:
- **Phase 1**: Port Scanner (TCP connect scanning)
- **Phase 2**: Network Mapper (host discovery)
- **Phase 3**: Vulnerability Checker
- **Phase 4**: Simple IDS
- **Phase 5**: Web Dashboard

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run port scanner
python -m src.port_scanner scanme.nmap.org --ports 22,80,443
```

## Project Structure

```
security-toolkit/
├── src/           # Source code
├── tests/         # Unit tests
├── docs/          # Documentation
├── reports/       # Scan outputs
├── requirements.txt
└── README.md
```

## Legal Notice

This tool is for educational purposes only. Only scan systems you own or have explicit permission to test.

## License

MIT
