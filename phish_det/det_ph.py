#!/usr/bin/env python3

import re
import sys
import urllib.parse
from urllib.request import urlopen, Request
import json
import ssl
import socket
from datetime import datetime


USE_WHOIS = True
USE_GOOGLE_SAFE_BROWSING = True
GOOGLE_API_KEY = "type_google_key_here"

SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'secure', 'account', 'update', 'confirm', 'banking', 'paypal', 'ebay', 'amazon', 'apple', 'microsoft', 'gmail', 'outlook', 'verify-payment', 'security'
]

URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'adf.ly', 'short.link', 'cutt.ly', 'tr.im', 'v.gd', 'cli.gs'
]

def is_url_shortener(url):
    parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc.lower()
    for shortener in URL_SHORTENERS:
        if shortener in domain:
            return True
    return False

def has_suspicious_keywords(url):
    url_lower = url.lower()
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in url_lower:
            return True
    return False

def count_special_characters(url):
    dots = url.count('.')
    hyphens = url.count('-')
    at_sym = url.count('@')
    return dots + hyphens + at_sym

def is_https(url):
    return url.startswith('https://')

def get_domain_from_url(url):
    parsed = urllib.parse.urlparse(url)
    domain = parsed.netloc
    if ':' in domain:
        domain= domain.split(':')[0]
    return domain

def check_domain_age(domain):
    if not USE_WHOIS:
        return None
    try:
        import whois
        w = whois.whois(domain)
        creation = w.creation_date
        if creation:
            if isinstance(creation, list):
                creation = creation[0]
                age_days = (datetime.now() - creation).days
                return age_days
    except Exception:
        pass
    return None

def google_safe_browsing_check(url, api_key):
    if not api_key:
        return None
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + api_key
    body = {
        "clientId": {
            "clientId": "phishing-detector", 
            "clientVersion": "1.0"
        }, 
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    req = Request(endpoint, data=json.dumps(body).encode(), headers={'content-type': 'application/json'})
    try:
        response = urlopen(req, timeout=5)
        data = json.loads(response.read().decode())
        if 'matches' in data:
            return True
    except Exception:
        pass
    return False

def simple_heuristic_score(url):
    score = 0
    flags = []

    if len(url) > 75:
        score += 15
        flags.append("very long URL (>75 chars)")
    elif len(url) > 50:
        score += 8
        flags.append("Long URL (50-75 chars)")

    if has_suspicious_keywords(url):
        score += 25
        flags.append("contains suspecious keywords (login, verify, etc.)")

    if is_url_shortener(url):
        score += 30
        flags.append("Uses URL shortener - hides real destination")

    special_count = count_special_characters(url)
    if special_count > 8:
        score += 15
        flags.append(f"Excessive special characters ({special_count})")
    elif special_count > 5:
        score += 8

    if not is_https(url):
        score += 20
        flags.append("no HTTPS - sensitive data can be intercepted")
    else:
        score -= 5

    domain = get_domain_from_url(url)
    age_days = check_domain_age(domain)
    if age_days is not None:
        if age_days < 30:
            score += 25
            flags.append(f"Domain is very new ({age_days} days old)")
        elif age_days < 90:
            score += 15
            flags.append(f"Domain is relatively new ({age_days} days old)")

    ip_pattern = r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    if re.search(ip_pattern, url):
        score += 40
        flags.append("URL contains raw IP address (typical of phishing)")

    score = min(score, 100)
    return score, flags

def analyse_url(url):
    print(f"\n[] analysing: {url}\n")

    score, flags = simple_heuristic_score(url)
    print("heuristic analysis:")
    if flags:
        for f in flags:
            print(f"!! {f}")
    else:
        print(" no obvious redflags from heuristics")

    print(f"\n risk score: {score}/100")


    if USE_GOOGLE_SAFE_BROWSING and GOOGLE_API_KEY:
        print("\n checking google safe browsing...")
        is_malicious = google_safe_browsing_check(url, GOOGLE_API_KEY)
        if is_malicious:
            print("Google safe browsing FLAGGED this URL as malicious!")
            score = 100
        else:
            print("not listed in google safe browsing")
    elif USE_GOOGLE_SAFE_BROWSING and not GOOGLE_API_KEY:
        print("\n !!! google safe browsing is enabled but no API key provided. skipping.")

    print("\n" + "="*50)
    if score >= 70:
        print("hHIGH RISK - this looks like a phishing or scam link. DO NOT open it")
    elif score >= 40:
        print("MEDIUM RISK - BE cautious, open only if you are absolutely sure")
    else:
        print("LOW risk - link appears legitimate, but always stay vigilant")

    print("="*50)

    if __name__ == "__main__":
        if len(sys.argv) > 1:
            url = sys.argv[1]
        else:
            url = input("enter url for checking: ").strip()

        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url

        analyse_url(url)          
