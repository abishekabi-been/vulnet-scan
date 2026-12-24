# Simple Network & Vulnerability Scanner

A lightweight Python script for Task 2 (Vulnerability Scanner Mini Project), inspired by Aleksa Tamburkovski's Python Network & Vulnerability Scanner tutorial.

> **Disclaimer:** For educational use and authorized testing on systems you own or have permission to scan.

## Features

- **Port Scanning (`socket`)**: Scans a user-specified TCP port range and lists open ports.
- **Banner Grabbing (`socket`)**: Connects to open ports (sending a minimal `HEAD` probe on common HTTP ports) to read service banners.
- **Basic Risk & Outdated Version Checks**: Flags commonly exposed risky ports and matches banners against known outdated software signatures (e.g., older OpenSSH, Apache, PHP, IIS, and vsftpd).
- **Optional Nmap Scan (`python-nmap`)**: Runs OS/service/vuln checks when `python-nmap` and the `nmap` binary are installed; skips gracefully otherwise.
- **Simple Report Generation**: Outputs a summary in the terminal and saves results to `scan_report.txt`.

## Prerequisites

- **Python 3.10+** (uses standard library modules `socket`, `datetime`, and `pathlib` — no third-party packages are required for basic scanning).
- **Git** (optional, to clone the repository).
- **Optional for deep OS/vulnerability scanning**:
  - The `nmap` system binary installed and available on your `PATH`.
  - The `python-nmap` Python package.

## Step-by-Step Installation

### 1. Clone the Repository

```bash
git clone https://github.com/abishekabi-been/vulnet-scan
cd vulnet-scan
```

*(Alternatively, click **Code -> Download ZIP** on GitHub, extract the archive, and open a terminal inside the extracted folder.)*

### 2. Verify Python Installation

Check that Python 3.10 or newer is installed:

```bash
python3 --version
```

*(On Windows, you may need to use `python --version` or `py --version`.)*

### 3. Optional: Install Nmap & `python-nmap` (for Deep Vulnerability Scanning)

If you want to run the optional Nmap OS detection, service version, and vulnerability script scan:

1. **Install the `nmap` system binary**:
   - **Ubuntu / Debian**:
     ```bash
     sudo apt update && sudo apt install -y nmap
     ```
   - **macOS (Homebrew)**:
     ```bash
     brew install nmap
     ```
   - **Windows**: Download and run the official Nmap Windows installer from the Nmap website and make sure Nmap is added to your system `PATH`.

   Verify the installation:
   ```bash
   nmap --version
   ```

2. **Install the `python-nmap` wrapper** (recommended inside a virtual environment):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # On Windows: .venv\Scripts\activate
   pip install python-nmap
   ```

*(If you skip this step, `vuln_scanner.py` still runs all socket-based port scanning, banner grabbing, risk checks, and report generation.)*

## Usage

### 1. Run the Scanner

```bash
python3 vuln_scanner.py
```

*(On Windows: `python vuln_scanner.py`.)*

### 2. Enter Scan Parameters

When prompted, enter:
1. **Target IP or hostname** — e.g., `127.0.0.1` (for testing your own machine) or another host you own or have permission to scan.
2. **Starting port** — a number between `1` and `65535` (e.g., `1`).
3. **Ending port** — a number between `1` and `65535`, greater than or equal to the starting port (e.g., `100`).

### 3. Review the Output & Report

- The terminal prints open ports, grabbed banners, any flagged risks/outdated software, optional Nmap results, and a summary.
- A plain-text report is saved in the current directory as **`scan_report.txt`**.

### Note on Permissions for Nmap OS Detection

Nmap's OS detection flag (`-O`) typically requires elevated privileges on Linux/macOS (`sudo python3 vuln_scanner.py`) or running the terminal as Administrator on Windows.

## Troubleshooting

- **`python3: command not found`**: Try `python vuln_scanner.py` or install Python 3.10+.
- **`python-nmap not installed — skipping deep Nmap OS/vuln scan`**: Either use the default socket-only mode or complete Step 3 above.
- **`Nmap scan error: nmap program was not found in path`**: Ensure the `nmap` system binary is installed and restart your terminal after updating `PATH`.
