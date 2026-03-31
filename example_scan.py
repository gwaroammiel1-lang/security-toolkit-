#!/usr/bin/env python3
"""
Example usage of the port scanner.

This demonstrates how to use the PortScanner class programmatically.
We'll scan scanme.nmap.org which is a safe test target.
"""

from src.port_scanner import PortScanner

def main():
    # Create scanner instance
    scanner = PortScanner(timeout=3.0)

    # Target - scanme.nmap.org is a public test server
    target = "scanme.nmap.org"

    # Ports to scan (common web ports)
    ports = [22, 80, 443, 8080, 25, 53]

    print("=" * 60)
    print("SECURITY TOOLKIT - Port Scanner Demo")
    print("=" * 60)

    # Run scan
    results = scanner.scan_range(target, ports)

    # Display summary
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)

    open_ports = [r for r in results if r['status'] == 'open']

    if open_ports:
        print(f"\nOpen ports found: {len(open_ports)}")
        for r in open_ports:
            print(f"  - Port {r['port']:5d}: {r['service']}")
    else:
        print("\nNo open ports detected (host may be down or blocking scans)")

    print(f"\nFull results saved. Check the reports/ directory.")

if __name__ == "__main__":
    main()
