#!/usr/bin/env python3
"""
Simple Network & Vulnerability Scanner (Task 2 Mini Project)
Based on Aleksa Tamburkovski's Python Network & Vulnerability Scanner tutorial.

Core features:
  1. Port scanning (socket)
  2. Banner grabbing & basic outdated/risky service checks (socket)
  3. Optional OS & vulnerability scan via python-nmap (if installed)
  4. Simple text vulnerability report generation (scan_report.txt)

For educational use and authorized testing only.
"""

from __future__ import annotations

import socket
from datetime import datetime
from pathlib import Path

# Optional dependency: python-nmap (and nmap binary on PATH)
try:
    import nmap  # type: ignore

    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False

# Simple risk notes for commonly exposed ports
RISKY_PORTS = {
    21: "FTP (unencrypted credentials; consider SFTP/FTPS)",
    22: "SSH (ensure key-based auth and strong config)",
    23: "Telnet (insecure plaintext protocol; disable if unused)",
    80: "HTTP (unencrypted web traffic; prefer HTTPS)",
    139: "NetBIOS (common SMB/Windows attack surface)",
    445: "SMB (frequently targeted; keep patched and restricted)",
    3306: "MySQL (avoid exposing database directly to public networks)",
    3389: "RDP (common brute-force target; restrict access / use VPN)",
}

# Simple substring checks to flag clearly outdated service banners
OUTDATED_SIGNATURES = {
    "openssh_5.": "Very old OpenSSH 5.x detected — upgrade recommended",
    "openssh_6.": "Outdated OpenSSH 6.x detected — upgrade recommended",
    "openssh_7.0": "Older OpenSSH 7.0 detected — check for updates",
    "openssh_7.1": "Older OpenSSH 7.1 detected — check for updates",
    "openssh_7.2": "Older OpenSSH 7.2 detected — check for updates",
    "apache/2.2": "Outdated Apache 2.2 (end-of-life) — upgrade to 2.4+",
    "apache/2.4.49": "Apache 2.4.49 vulnerable to path traversal (CVE-2021-41773)",
    "apache/2.4.50": "Apache 2.4.50 vulnerable to path traversal (CVE-2021-42013)",
    "vsftpd 2.3.4": "Critical: vsftpd 2.3.4 has known backdoor (CVE-2011-2523)",
    "proftpd 1.3.3": "Outdated ProFTPD 1.3.3 — check known CVEs",
    "iis/6.0": "Outdated Microsoft IIS 6.0 (end-of-life)",
    "iis/7.0": "Outdated Microsoft IIS 7.0 (end-of-life)",
    "php/5.": "Outdated PHP 5.x (end-of-life) — upgrade to PHP 8.x",
    "php/7.": "Outdated PHP 7.x (end-of-life) — upgrade to PHP 8.x",
}


def port_scan(target: str, start_port: int, end_port: int, timeout: float = 0.5) -> list[int]:
    """Scan TCP ports in [start_port, end_port] and return open ports."""
    print(f"\n[*] Scanning {target} for open ports ({start_port}-{end_port})...")
    open_ports: list[int] = []

    for port in range(start_port, end_port + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((target, port)) == 0:
                open_ports.append(port)
        except socket.gaierror:
            print(f"[!] Could not resolve host: {target}")
            return []
        except OSError:
            pass
        finally:
            sock.close()

    return open_ports


def banner_grab(target: str, port: int, timeout: float = 1.5) -> str | None:
    """Attempt to read a service banner from an open TCP port."""
    print(f"[*] Grabbing banner for {target}:{port}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target, port))
        # Send a minimal HTTP probe for web ports so they reply with headers
        if port in (80, 8080, 8000):
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {target}\r\n\r\n".encode("utf-8"))
        data = sock.recv(1024).decode("utf-8", errors="ignore").strip()
        if not data:
            return None
        return data.splitlines()[0][:120]
    except OSError:
        return None
    finally:
        sock.close()


def check_banner_findings(port: int, banner: str | None) -> list[str]:
    """Return simple vulnerability notes from port number and service banner."""
    findings: list[str] = []

    if port in RISKY_PORTS:
        findings.append(f"Port {port}: {RISKY_PORTS[port]}")

    if banner:
        lower_banner = banner.lower()
        for sig, note in OUTDATED_SIGNATURES.items():
            if sig in lower_banner:
                findings.append(f"Port {port} [{banner}]: {note}")

    return findings


def vulnerability_scan(target: str) -> dict | None:
    """Run an optional Nmap OS/version/vuln scan if python-nmap is available."""
    if not HAS_NMAP:
        print("\n[i] python-nmap not installed — skipping deep Nmap OS/vuln scan.")
        print("    (Install with: pip install python-nmap  +  system nmap binary)")
        return None

    print(f"\n[*] Running Nmap OS & vulnerability scan on {target}...")
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=target, arguments="-O -sV --script=vuln")
        if target in nm.all_hosts():
            return dict(nm[target])
        return None
    except Exception as exc:
        print(f"[!] Nmap scan error: {exc}")
        return None


def save_report(
    target: str,
    start_port: int,
    end_port: int,
    open_ports: list[int],
    banners: dict[int, str | None],
    findings: list[str],
    vuln_info: dict | None,
    duration: str,
    output_path: Path = Path("scan_report.txt"),
) -> Path:
    """Write a simple plain-text vulnerability report."""
    lines = [
        "=== Simple Vulnerability Scan Report ===",
        f"Target:        {target}",
        f"Port Range:    {start_port}-{end_port}",
        f"Generated At:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"Duration:      {duration}",
        "",
        "--- Open Ports & Banners ---",
    ]

    if open_ports:
        for port in open_ports:
            banner = banners.get(port) or "No banner retrieved"
            lines.append(f"  Port {port:<5} | {banner}")
    else:
        lines.append("  No open ports found.")

    lines.append("")
    lines.append("--- Findings & Recommendations ---")
    if findings:
        for item in findings:
            lines.append(f"  - {item}")
    else:
        lines.append("  No common risky ports or outdated banners matched.")

    if vuln_info:
        lines.append("")
        lines.append("--- Nmap Details ---")
        if "hostnames" in vuln_info:
            lines.append(f"  Hostnames: {vuln_info['hostnames']}")
        if "osmatch" in vuln_info and vuln_info["osmatch"]:
            best_os = vuln_info["osmatch"][0]
            lines.append(
                f"  OS Guess:  {best_os.get('name', 'Unknown')} "
                f"(accuracy: {best_os.get('accuracy', '?')}%)"
            )

    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def network_scan(target: str, start_port: int, end_port: int) -> None:
    """Run the full scan pipeline: ports -> banners -> optional Nmap -> report."""
    start_time = datetime.now()
    print(f"\nStarting scan for {target} ({start_port}-{end_port})")

    open_ports = port_scan(target, start_port, end_port)
    banners: dict[int, str | None] = {}
    findings: list[str] = []

    if open_ports:
        print(f"[+] Open ports found: {open_ports}")
        for port in open_ports:
            banner = banner_grab(target, port)
            banners[port] = banner
            if banner:
                print(f"    [+] Port {port} banner: {banner}")
            else:
                print(f"    [-] No banner found for port {port}")
            findings.extend(check_banner_findings(port, banner))
    else:
        print("[-] No open ports found.")

    vuln_info = vulnerability_scan(target)

    if vuln_info:
        if "hostnames" in vuln_info:
            print(f"[+] Hostnames: {vuln_info['hostnames']}")
        if "osmatch" in vuln_info and vuln_info["osmatch"]:
            best_os = vuln_info["osmatch"][0]
            print(
                f"[+] OS Match: {best_os.get('name', 'Unknown')} "
                f"({best_os.get('accuracy', '?')}%)"
            )

    duration = str(datetime.now() - start_time).split(".")[0]
    report_path = save_report(
        target, start_port, end_port, open_ports, banners, findings, vuln_info, duration
    )

    print("\n--- Summary ---")
    print(f"Findings flagged: {len(findings)}")
    for item in findings:
        print(f"  - {item}")
    print(f"Report saved to:  {report_path.resolve()}")
    print(f"Scan completed in {duration}")


if __name__ == "__main__":
    print("Simple Network & Vulnerability Scanner")
    print("--------------------------------------")
    print("Note: Only scan systems you own or have permission to test.\n")

    target_ip = input("Enter target IP or hostname (e.g. 127.0.0.1): ").strip()
    if not target_ip:
        print("No target provided.")
        raise SystemExit(1)

    try:
        p_start = int(input("Enter starting port (e.g. 1): ").strip())
        p_end = int(input("Enter ending port (e.g. 100): ").strip())
    except ValueError:
        print("Ports must be valid numbers.")
        raise SystemExit(1)

    if not (1 <= p_start <= 65535 and 1 <= p_end <= 65535 and p_start <= p_end):
        print("Please enter a valid port range between 1 and 65535.")
        raise SystemExit(1)

    network_scan(target_ip, p_start, p_end)
