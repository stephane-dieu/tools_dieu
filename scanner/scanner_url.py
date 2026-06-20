#!/usr/bin/env python3


def scanner(filename, keywords):
    with open(filename, "r") as file:
        content = file.read()
        for keyword in keywords:
            if keyword in content:
                print(f"[!] Found keyword: {keyword}")