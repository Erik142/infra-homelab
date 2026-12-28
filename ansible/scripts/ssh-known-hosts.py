#!/usr/bin/env python3
"""Print the @cert-authority known_hosts lines for the managed hosts (FR-37).

One line per host CA key (active, then standby). Each line's host patterns are every
connection name of the four hosts exactly as written in the shared contract
(inventories/shared/ssh_ca.yml), trailing-dot names and IP addresses included, plus
each host's connection_names_extra.

Each --revoked-host-ca-key KEY (a retired host CA public key) adds a `@revoked * <type>
<base64>` line before them, the same line the semaphore role renders for
semaphore_ssh_ca_revoked_host_ca_keys.

Paste the output into ~/.ssh/known_hosts on the workstation. Exits 1 without printing
anything when a host CA key is still empty (before the key ceremony) or a revoked value
is not a public key.

Usage: scripts/ssh-known-hosts.py [--contract PATH] [--revoked-host-ca-key KEY ...]
(stdlib + PyYAML)
"""

import argparse
import re
import sys
from pathlib import Path

import yaml

DEFAULT_CONTRACT = Path(__file__).resolve().parent.parent / "inventories" / "shared" / "ssh_ca.yml"
HOSTS = ["nas", "ops", "ci", "edge"]
KEYS = ["ssh_ca_host_ca_key_active", "ssh_ca_host_ca_key_standby"]
PUBKEY = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)) (AAAA[0-9A-Za-z+/=]+)(?: .*)?$")
# A known_hosts pattern list is comma-separated; these would break or widen it.
BAD_PATTERN = re.compile(r"[\s,*?!\[\]]")


def connection_names(contract: dict) -> list[str]:
    names: list[str] = []
    for host in HOSTS:
        entry = contract["ssh_ca_hosts"][host]
        for name in list(entry["connection_names"]) + list(entry.get("connection_names_extra") or []):
            if BAD_PATTERN.search(name) or not name:
                raise ValueError(f"{host}: invalid connection name {name!r}")
            if name not in names:
                names.append(name)
    return names


def revoked_lines(keys: list[str]) -> list[str]:
    out = []
    for key in keys:
        match = PUBKEY.match(key.strip())
        if not match:
            raise ValueError("a revoked host CA key is not an OpenSSH public key (ssh-ed25519 AAAA...)")
        out.append(f"@revoked * {match.group(1)} {match.group(2)}")
    return out


def lines(contract: dict, revoked: list[str] | None = None) -> list[str]:
    patterns = ",".join(connection_names(contract))
    out = revoked_lines(revoked or [])
    for var in KEYS:
        key = (contract.get(var) or "").strip()
        match = PUBKEY.match(key)
        if not match:
            raise ValueError(f"{var} is empty or not an OpenSSH public key (set it after the key ceremony)")
        out.append(f"@cert-authority {patterns} {match.group(1)} {match.group(2)} {var.removeprefix('ssh_ca_')}")
    return out


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--contract", type=Path, default=DEFAULT_CONTRACT)
    parser.add_argument("--revoked-host-ca-key", action="append", default=[], metavar="KEY",
                        help="retired host CA public key line to revoke everywhere; repeatable")
    args = parser.parse_args(argv)
    contract = yaml.safe_load(args.contract.read_text()) or {}
    try:
        result = lines(contract, args.revoked_host_ca_key)
    except (KeyError, ValueError) as err:
        print(f"ssh-known-hosts: {err}", file=sys.stderr)
        return 1
    print("\n".join(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
