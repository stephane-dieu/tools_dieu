
# Secure Ping Tester

A command‑line tool to test the reachability of an IP address using ICMP ping.  
Built with security and reliability in mind – no shell injection, input validation, and a built‑in timeout.

## Features

- ✅ Validates IPv4 and IPv6 addresses before pinging  
- ✅ Uses `subprocess.run()` – no shell, no command injection  
- ✅ 3‑second timeout prevents hanging
- ✅ Colour‑coded output (green `[+] UP` / red `[-] DOWN`)
- ✅ Handles errors gracefully (invalid IP, timeout, missing ping command)  
- ✅ Cross‑platform (tested on Linux, macOS, Windows WSL)

## Requirements

- Python 3.6 or higher
- `ping` command available in system PATH (standard on all OSes)

## Installation

## Clone or download the script
   ```bash

## make it executable:

   chmod +x ping_tester.py

## usage

run the script and enter an ip address when prompted:

   python3 ???.py
