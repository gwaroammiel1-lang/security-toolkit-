"""
TCP Port Scanner - Phase 1 Enhanced

This module implements a basic TCP connect scan. It demonstrates:
- How TCP connections work (3-way handshake)
- Socket programming in Python
- Port scanning methodology
- Timeout handling
- Multi-threading for performance

Educational purposes only. Only scan systems you own or have permission to test.
"""

import socket
import sys
import threading
from datetime import datetime
from typing import List, Tuple, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from queue import Queue

# Optional Rich imports for pretty output
try:
    from rich.console import Console
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.panel import Panel
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


class PortScanner:
    """
    A TCP connect port scanner with threading support.

    TCP Connect Scan:
    - Attempts to complete the 3-way handshake (SYN → SYN-ACK → ACK)
    - If connection succeeds: port is OPEN
    - If connection refused: port is CLOSED
    - If timeout: port is FILTERED (firewall may be blocking)
    """

    def __init__(self, timeout: float = 2.0, threads: int = 50, verbose: bool = True):
        """
        Initialize scanner.

        Args:
            timeout: Seconds to wait for connection (default 2.0)
            threads: Number of concurrent threads (default 50)
            verbose: Show progress output
        """
        self.timeout = timeout
        self.threads = threads
        self.verbose = verbose
        self.results = []
        self.console = Console() if RICH_AVAILABLE else None

    def scan_port(self, target: str, port: int) -> Tuple[int, str, str]:
        """
        Scan a single port on a target host.

        Args:
            target: IP address or hostname
            port: Port number to scan

        Returns:
            Tuple of (port, status, banner)
            status: "open", "closed", "filtered", or "error"
            banner: Service banner if available, else ""
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)

        try:
            result = sock.connect_ex((target, port))

            if result == 0:
                status = "open"
                banner = self._grab_banner(sock, port)
            else:
                status = "closed" if result == 111 else "filtered"
                banner = ""

        except socket.timeout:
            status = "filtered"
            banner = ""
        except socket.gaierror:
            status = "error"
            banner = "Hostname resolution failed"
        except Exception as e:
            status = "error"
            banner = str(e)
        finally:
            sock.close()

        return port, status, banner

    def _grab_banner(self, sock: socket.socket, port: int) -> str:
        """Attempt to retrieve service banner."""
        try:
            sock.settimeout(2)

            # For HTTP/HTTPS, send a basic request
            if port in [80, 8080, 443, 8000, 8081]:
                try:
                    sock.send(b"GET / HTTP/1.0\r\n\r\n")
                except:
                    pass

            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            return banner[:200]
        except:
            return ""

    def scan_range(self, target: str, ports: List[int]) -> List[dict]:
        """
        Scan multiple ports on a target using threading.

        Args:
            target: IP or hostname
            ports: List of port numbers

        Returns:
            List of result dictionaries
        """
        self._last_target = target
        results = []
        open_ports = []

        if self.verbose:
            if RICH_AVAILABLE:
                self.console.print(Panel.fit(
                    f"[bold cyan]Port Scanner[/bold cyan]\n"
                    f"Target: [yellow]{target}[/yellow]\n"
                    f"Ports: {len(ports)} | Threads: {self.threads} | Timeout: {self.timeout}s",
                    title="Security Toolkit",
                    border_style="cyan"
                ))
            else:
                print(f"\n{'='*50}")
                print(f"PORT SCANNER - Security Toolkit")
                print(f"{'='*50}")
                print(f"Target: {target}")
                print(f"Ports: {len(ports)} | Threads: {self.threads} | Timeout: {self.timeout}s")
                print(f"{'='*50}\n")

        if RICH_AVAILABLE and self.verbose:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=self.console
            ) as progress:
                task = progress.add_task(f"[cyan]Scanning {len(ports)} ports...", total=len(ports))
                self._run_scan(target, ports, results, open_ports, progress, task)
        else:
            if self.verbose:
                print(f"[*] Scanning {len(ports)} ports with {self.threads} threads...")
            self._run_scan(target, ports, results, open_ports, None, None)

        # Sort results by port number
        results.sort(key=lambda x: x['port'])

        if self.verbose:
            self._display_results(target, results, open_ports)

        self.results = results
        return results

    def _run_scan(self, target, ports, results, open_ports, progress, task):
        """Internal scan execution."""
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            future_to_port = {
                executor.submit(self.scan_port, target, port): port
                for port in ports
            }

            for future in as_completed(future_to_port):
                port, status, banner = future.result()

                result = {
                    'port': port,
                    'status': status,
                    'banner': banner,
                    'service': self._get_service_name(port)
                }
                results.append(result)

                if status == "open":
                    open_ports.append(result)

                if progress and task:
                    progress.advance(task)

    def _display_results(self, target: str, results: List[dict], open_ports: List[dict]):
        """Display scan results in a nice table."""
        total = len(results)
        open_count = len([r for r in results if r['status'] == 'open'])
        closed_count = len([r for r in results if r['status'] == 'closed'])
        filtered_count = len([r for r in results if r['status'] == 'filtered'])

        if RICH_AVAILABLE:
            self.console.print()
            self.console.print(Panel(
                f"[green]Open:[/green] {open_count} | "
                f"[red]Closed:[/red] {closed_count} | "
                f"[yellow]Filtered:[/yellow] {filtered_count} | "
                f"[dim]Total:[/dim] {total}",
                title="Scan Complete",
                border_style="green"
            ))

            if open_ports:
                table = Table(
                    title=f"Open Ports on {target}",
                    box=box.ROUNDED,
                    show_header=True
                )
                table.add_column("Port", justify="right", style="cyan")
                table.add_column("Service", style="green")
                table.add_column("Banner", style="dim")

                for r in open_ports:
                    banner_display = r['banner'][:60] + "..." if len(r['banner']) > 60 else r['banner']
                    if not banner_display:
                        banner_display = "[dim]No banner[/dim]"
                    table.add_row(
                        str(r['port']),
                        r['service'],
                        banner_display
                    )

                self.console.print(table)
            else:
                self.console.print("[yellow]No open ports found[/yellow]")
        else:
            # Fallback to plain text output
            print(f"\n{'='*50}")
            print(f"SCAN COMPLETE")
            print(f"{'='*50}")
            print(f"Open: {open_count} | Closed: {closed_count} | Filtered: {filtered_count} | Total: {total}")
            print(f"{'='*50}")

            if open_ports:
                print(f"\nOpen ports on {target}:")
                print(f"{'Port':<10} {'Service':<15} Banner")
                print("-" * 60)
                for r in open_ports:
                    banner_display = r['banner'][:50] if r['banner'] else "No banner"
                    print(f"{r['port']:<10} {r['service']:<15} {banner_display}")
            else:
                print("\nNo open ports found")

    def _get_service_name(self, port: int) -> str:
        """Get common service name for well-known port."""
        common_ports = {
            20: "FTP-Data",
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            119: "NNTP",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            993: "IMAPS",
            995: "POP3S",
            1433: "MSSQL",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            6379: "Redis",
            8080: "HTTP-Alt",
            8443: "HTTPS-Alt",
            9200: "Elasticsearch",
            27017: "MongoDB",
        }
        return common_ports.get(port, "Unknown")

    def save_report(self, filename: str = None):
        """Save scan results to JSON file."""
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"scan_report_{timestamp}.json"

        filepath = f"reports/{filename}"

        report = {
            'scan_time': datetime.now().isoformat(),
            'target': getattr(self, '_last_target', 'unknown'),
            'scanner_config': {
                'timeout': self.timeout,
                'threads': self.threads
            },
            'results': self.results
        }

        with open(filepath, 'w') as f:
            json.dump(report, f, indent=2)

        if RICH_AVAILABLE and self.console:
            self.console.print(f"[dim]Report saved to {filepath}[/dim]")
        else:
            print(f"[*] Report saved to {filepath}")


def main():
    """CLI entry point."""
    import argparse

    parser = argparse.ArgumentParser(
        description="TCP Port Scanner - Educational Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m src.port_scanner scanme.nmap.org
  python -m src.port_scanner 192.168.1.1 -p 22,80,443
  python -m src.port_scanner 10.0.0.1 -p 1-1000 -t 50
  python -m src.port_scanner example.com -p 1-65535 -T 100
        """
    )
    parser.add_argument('target', help='Target IP or hostname')
    parser.add_argument('--ports', '-p',
                       help='Ports to scan (comma-separated or range, default: common ports)',
                       default='22,80,443,445,3306,3389,5432,8080')
    parser.add_argument('--timeout', '-t', type=float, default=2.0,
                       help='Connection timeout in seconds (default: 2)')
    parser.add_argument('--threads', '-T', type=int, default=50,
                       help='Number of concurrent threads (default: 50)')
    parser.add_argument('--output', '-o', help='Save results to JSON file')
    parser.add_argument('--quiet', '-q', action='store_true',
                       help='Suppress output')

    args = parser.parse_args()

    # Parse ports
    ports = []
    for part in args.ports.split(','):
        if '-' in part:
            start, end = map(int, part.split('-'))
            # Limit range to prevent accidental large scans
            if end - start > 10000:
                print(f"Error: Port range too large (>10000). Use multiple smaller ranges.")
                sys.exit(1)
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))

    # Create scanner and run
    scanner = PortScanner(
        timeout=args.timeout,
        threads=args.threads,
        verbose=not args.quiet
    )

    try:
        scanner.scan_range(args.target, ports)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(0)

    if args.output:
        scanner.save_report(args.output)


if __name__ == "__main__":
    main()
