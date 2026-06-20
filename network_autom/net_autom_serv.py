#!/usr/bin/env python3

import os
import socket

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.bind(("0.0.0.0", 9999))
server.listen(5)
print("Listening on port 9999 ...")

while True:
  client, addr = server.accept()
  data = client.recv(1024).decode().strip()
  print(f"Received from {addr}: {data}")

  os.system(f"ping -c 1 {data}")

  client.send(b"ping attempted\n")
  client.close()
