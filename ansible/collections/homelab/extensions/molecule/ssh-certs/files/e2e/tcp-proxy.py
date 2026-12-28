#!/usr/bin/python3 -I
"""ProxyCommand for ssh-certs verify_e2e.yml: relay stdin/stdout to HOST PORT.

The scenario's test sshd instances listen on loopback ports, but the client must use a
host's connection name exactly as written (a trailing dot, an IP address of another
network). With this ProxyCommand ssh never resolves or connects to the name: it checks
the host key and certificate against that name, which is what the test is about.

Usage: tcp-proxy.py HOST PORT
"""

import os
import select
import socket
import sys


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: tcp-proxy.py HOST PORT", file=sys.stderr)
        return 2
    sock = socket.create_connection((argv[0], int(argv[1])), timeout=10)
    sock.settimeout(None)
    while True:
        readable, _, _ = select.select([0, sock], [], [])
        if 0 in readable:
            data = os.read(0, 65536)
            if not data:
                return 0
            sock.sendall(data)
        if sock in readable:
            data = sock.recv(65536)
            if not data:
                return 0
            os.write(1, data)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
