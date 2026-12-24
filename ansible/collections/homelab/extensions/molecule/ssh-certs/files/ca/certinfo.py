#!/usr/bin/python3 -I
"""Print an OpenSSH certificate as JSON (ssh-keygen -L), for the ssh-certs verify plays.

Usage: certinfo.py CERT.pub
Output: {"type": "user"|"host", "key_type", "key_id", "serial", "valid_seconds",
         "principals": [...], "critical_options": {...}, "extensions": [...], "ca_fingerprint"}
"""

import json
import re
import subprocess
import sys
from datetime import datetime


def main(path: str) -> int:
    text = subprocess.run(["ssh-keygen", "-L", "-f", path], capture_output=True, text=True,
                          timeout=30, check=True).stdout
    info: dict = {"principals": [], "critical_options": {}, "extensions": []}
    block = None
    for raw in text.splitlines():
        line = raw.strip()
        if match := re.match(r"Type: (\S+) (user|host) certificate$", line):
            info["key_type"], info["type"] = match.group(1), match.group(2)
        elif match := re.match(r'Key ID: "(.*)"$', line):
            info["key_id"] = match.group(1)
        elif match := re.match(r"Serial: (\d+)$", line):
            info["serial"] = match.group(1)
        elif match := re.match(r"Signing CA: \S+ (SHA256:\S+)", line):
            info["ca_fingerprint"] = match.group(1)
        elif match := re.match(r"Valid: from (\S+) to (\S+)$", line):
            start, end = (datetime.fromisoformat(v) for v in match.groups())
            info["valid_seconds"] = int((end - start).total_seconds())
        elif line.startswith(("Principals:", "Critical Options:", "Extensions:")):
            # "Critical Options: (none)" comes on one line; entries follow on their own.
            block = line.split(":", 1)[0] + ":"
        elif line and line != "(none)" and block == "Principals:":
            info["principals"].append(line)
        elif line and line != "(none)" and block == "Critical Options:":
            key, _, value = line.partition(" ")
            info["critical_options"][key] = value
        elif line and line != "(none)" and block == "Extensions:":
            info["extensions"].append(line)
    print(json.dumps(info))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
