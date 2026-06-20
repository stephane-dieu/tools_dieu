#!/usr/bin/env python3

import os

def ping_net(host):

    cmd = f"ping -c 1 {host}"
    cmd2 = f"nmap -sS {host}"
    print(f"[DEBUG] Executing: {cmd}")
    res = os.system(cmd)
    if res == 0:
        print(f"[+] {host} is up")
        ns = os.system(cmd2)

    else:
        print(f"[-] {host} is down")


if __name__ == "__main__":
    ip = input("please input the ip address: ")
    ping_net(ip)
