#!/usr/bin/env python3

import subprocess
import ipaddress
import sys

def ping_ip(ip):
    try:
        result = subprocess.run(["ping", "-c", "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=12)
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False

def main():
    ip = input("please input the IP address: ").strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
         print(f"\033[91m[-] '{ip}' is not a valid IP address.\033[0m")
         sys.exit(1)

    print(f"pinging {ip}...", end="", flush=True)
    if ping_ip(ip):
        print("\033[92m[+] UP\033[0m")
    else:
        print("\033[91m[-] DOWN\033[0m")


if __name__ == "__main__":
    main()
