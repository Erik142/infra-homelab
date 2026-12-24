#!/usr/bin/env python3
"""Stand-in for the Grafana Cloud push endpoints in the molecule scenarios.

Accepts Loki pushes and Prometheus remote_write (both snappy-compressed protobuf) on
127.0.0.1:3199, and appends one JSON object per log entry or sample to LOG:

  {"kind": "log", "labels": {...}, "line": "...", "user": "...", "password_sha256": "..."}
  {"kind": "sample", "labels": {...}, "value": 1.0, "timestamp": 1.0, "user": "...", "password_sha256": "..."}

A test can make it reject pushes: while STATUS holds a status code such as 401 or 429,
every push gets that answer and nothing is logged. "429 syslog" limits that to pushes with
an entry whose job label is syslog. Otherwise the answer is 204.

The password is stored as a hash, so a test can search the disk for a leaked token
without finding this log. Standard library only: the test image has no snappy or
protobuf package. Decoded fields: loki push.proto and prometheus remote.proto (v1).
"""

import ast
import base64
import hashlib
import json
import re
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOG = "/var/log/push-standin.jsonl"
STATUS = Path("/run/push-standin.status")
ADDRESS = ("127.0.0.1", 3199)
LABEL = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*")')
LOG_LOCK = threading.Lock()


def read_varint(data, pos):
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7


def snappy_decompress(data):
    """Decode the snappy block format (literals and back-references)."""
    size, pos = read_varint(data, 0)
    out = bytearray()
    while pos < len(data):
        tag = data[pos]
        pos += 1
        kind, length = tag & 3, (tag >> 2) + 1
        if kind == 0:
            if length > 60:
                width = length - 60
                length = int.from_bytes(data[pos : pos + width], "little") + 1
                pos += width
            out += data[pos : pos + length]
            pos += length
            continue
        if kind == 1:
            length = ((tag >> 2) & 7) + 4
            offset = (tag >> 5) << 8 | data[pos]
            pos += 1
        else:
            width = 2 if kind == 2 else 4
            offset = int.from_bytes(data[pos : pos + width], "little")
            pos += width
        # Byte by byte: a back-reference may overlap the bytes it produces.
        for _ in range(length):
            out.append(out[-offset])
    if len(out) != size:
        raise ValueError(f"snappy: expected {size} bytes, got {len(out)}")
    return bytes(out)


def fields(data):
    """Yield (field number, raw value) for each field of a protobuf message."""
    pos = 0
    while pos < len(data):
        key, pos = read_varint(data, pos)
        wire = key & 7
        if wire == 0:
            value, pos = read_varint(data, pos)
        else:
            if wire == 2:
                size, pos = read_varint(data, pos)
            else:
                size = {1: 8, 5: 4}[wire]
            value = data[pos : pos + size]
            pos += size
        yield key >> 3, value


def loki_records(body):
    for _, stream in fields(body):
        parts = list(fields(stream))
        text = next(value for number, value in parts if number == 1).decode()
        labels = {name: ast.literal_eval(value) for name, value in LABEL.findall(text)}
        for number, entry in parts:
            if number == 2:
                line = dict(fields(entry)).get(2, b"").decode(errors="replace")
                yield {"kind": "log", "labels": labels, "line": line}


def prometheus_records(body):
    for number, series in fields(body):
        if number != 1:
            continue
        parts = list(fields(series))
        pairs = [dict(fields(value)) for number, value in parts if number == 1]
        labels = {pair[1].decode(): pair.get(2, b"").decode() for pair in pairs}
        for number, sample in parts:
            if number == 2:
                parsed = dict(fields(sample))
                value = struct.unpack("<d", parsed.get(1, bytes(8)))[0]
                yield {"kind": "sample", "labels": labels, "value": value, "timestamp": parsed[2] / 1000}


DECODERS = {"/loki/api/v1/push": loki_records, "/api/prom/push": prometheus_records}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        records = list(DECODERS[self.path](snappy_decompress(body)))
        if STATUS.exists():
            status, _, job = STATUS.read_text().partition(" ")
            if not job or any(record["labels"].get("job") == job for record in records):
                self.send_response(int(status))
                self.end_headers()
                return
        credentials = self.headers.get("Authorization", "").removeprefix("Basic ")
        user, _, password = base64.b64decode(credentials).decode().partition(":")
        sender = {"user": user, "password_sha256": hashlib.sha256(password.encode()).hexdigest()}
        lines = "".join(json.dumps(record | sender) + "\n" for record in records)
        with LOG_LOCK, open(LOG, "a") as log:
            log.write(lines)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(ADDRESS, Handler).serve_forever()
