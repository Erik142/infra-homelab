#!/usr/bin/env python3
"""Write one journal entry per case of the alloy tests.

Usage: alloy_entries.py MARKER

Every line reads "MARKER CASE". The entries come from real units, because journald sets
_SYSTEMD_UNIT and _SYSTEMD_USER_UNIT itself. The last case, "end", is written after all
others: once it has arrived, an entry that is missing was filtered and is not late.
"""

import os
import subprocess
import sys

ID = "0123456789abcdef" * 4
JOURNAL = "/run/systemd/journal/socket"
SEND = f"""
import socket, sys, time
client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
client.sendto("\\n".join(sys.argv[1:]).encode() + b"\\n", "{JOURNAL}")
time.sleep(0.5)  # journald reads the sender's unit from its live process
"""


def run_in_unit(unit, command, *options):
    environment = os.environ | {"XDG_RUNTIME_DIR": "/run/user/0"}
    argv = ["systemd-run", "--quiet", f"--unit={unit}", *options, *command]
    subprocess.run(argv, check=True, env=environment)


def write_line(marker, case, unit, *options, priority="info"):
    script = 'echo "$0"; sleep 0.5'
    command = ["systemd-cat", f"--priority={priority}", "sh", "-c", script, f"{marker} {case}"]
    run_in_unit(unit, command, *options)


def write_fields(marker, case, unit, **journal_fields):
    pairs = [f"{name}={value}" for name, value in journal_fields.items()]
    command = [sys.executable, "-c", SEND, f"MESSAGE={marker} {case}", *pairs]
    run_in_unit(unit, command, "--wait")


def main(marker):
    subprocess.run(["systemctl", "start", "user@0.service"], check=True)

    write_line(marker, "info", "molecule-kept.service", "--wait")
    write_line(marker, "debug", "molecule-kept.service", "--wait", priority="debug")
    write_line(marker, "dropped", "molecule-dropped.service", "--wait")
    write_line(marker, "dropped-user", "molecule-dropped-user.service", "--user", "--wait")
    write_line(marker, "user", "molecule-user.service", "--user", "--wait")

    write_line(marker, "libpod", f"libpod-{ID}.scope", "--scope")
    write_line(marker, "conmon", f"libpod-conmon-{ID}.scope", "--scope")
    write_line(marker, "healthcheck", f"{ID}-1f2e.service", "--wait")
    write_line(marker, "session", "session-c99.scope", "--scope")
    write_line(marker, "named-healthcheck", f"libpod-healthcheck-{ID}-1f2e.service", "--wait")
    write_line(marker, "run", "run-p2589-i4657.scope", "--scope")

    container = {"PRIORITY": 6, "CONTAINER_ID": ID[:12], "CONTAINER_ID_FULL": ID, "REQUEST_ID": "r-1"}
    job = "FORGEJO-ACTIONS-TASK-42_WORKFLOW-ci_JOB-lint"
    write_fields(marker, "job", "molecule-kept.service", CONTAINER_NAME=job, **container)
    write_fields(marker, "caddy", "caddy.service", CONTAINER_NAME="caddy", **container)

    write_fields(marker, "no-priority", "molecule-kept.service")
    write_fields(marker, "invalid-priority", "molecule-kept.service", PRIORITY=9)

    write_line(marker, "end", "molecule-kept.service", "--wait")


if __name__ == "__main__":
    main(sys.argv[1])
