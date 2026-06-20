#!/usr/bin/env python3

import requests
from bs4 import beautifulsoup


def scrap(url):
    res = requests.get(url)
    soup = beautifulsoup(response.content, 'html.parser')
    for link in soup.find_all('a'):
        print(link.get('href'))

        