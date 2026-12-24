#!/usr/bin/env python3
"""Send hostile syslog traffic to 127.0.0.1:1514.

Usage: syslog_flood.py MARKER

1. 5,000 valid RFC 3164 messages in just under 10 s, half over UDP and half over TCP, each
   from a host name of its own.
2. 5,000 UDP packets and 100 TCP connections that are not syslog.
"""

import socket
import sys
import time

RECEIVER = ("127.0.0.1", 1514)
MESSAGES = 5000
DURATION = 9.5
GARBAGE = b"\xff\xfe\x00\x01 not syslog"


def main(marker):
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.create_connection(RECEIVER)
    start = time.monotonic()
    for number in range(MESSAGES):
        message = f"<30>Dec 23 12:00:00 forged-{number} {marker} flood-{number}\n".encode()
        if number % 2:
            tcp.sendall(message)
        else:
            udp.sendto(message, RECEIVER)
        time.sleep(max(0, start + DURATION * number / MESSAGES - time.monotonic()))
    elapsed = time.monotonic() - start
    if elapsed > 10:
        sys.exit(f"the flood took {elapsed:.1f} s, the test needs at most 10 s")

    # Paced, or the kernel drops most packets before Alloy sees them.
    for _ in range(MESSAGES):
        udp.sendto(GARBAGE, RECEIVER)
        time.sleep(0.0005)
    for _ in range(100):
        with socket.create_connection(RECEIVER) as connection:
            connection.sendall(GARBAGE + b"\n")


if __name__ == "__main__":
    main(sys.argv[1])
