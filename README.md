# Simple Network & Vulnerability Scanner

A lightweight Python script for Task 2 (Vulnerability Scanner Mini Project), inspired by Aleksa Tamburkovski's Python Network & Vulnerability Scanner tutorial.

> **Disclaimer:** For educational use and authorized testing on systems you own or have permission to scan.

## Features

- **Port Scanning (`socket`)**: Scans a user-specified TCP port range and lists open ports.
- **Banner Grabbing (`socket`)**: Connects to open ports (sending a minimal `HEAD` probe on common HTTP ports) to read service banners.
- **Basic Risk & Outdated Version Checks**: Flags commonly exposed risky ports and matches banners against known outdated software signatures (e.g., older OpenSSH, Apache, PHP, IIS, and vsftpd).
- **Optional Nmap Scan (`python-nmap`)**: Runs OS/service/vuln checks when `python-nmap` and the `nmap` binary are installed; skips gracefully otherwise.
- **Simple Report Generation**: Outputs a summary in the terminal and saves results to `scan_report.txt`.

## Usage

```bash
python3 vuln_scanner.py
```

Enter the target IP/hostname, starting port, and ending port when prompted.

### Optional Dependency

To enable the Nmap OS/version/vuln step:

```bash
pip install python-nmap
```

(Requires the `nmap` system binary to be installed and available on your `PATH`.)
