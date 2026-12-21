"""Tests for the per-host break-glass keys and retirement flags (T-04).

Each host's inventories/<host>/group_vars/all/break_glass.yml holds one break-glass
public key and the retirement flag (reqs/ssh-certificates-step-ca.md FR-31..34,
BR-01). The keys are empty until the offline key ceremony (P0); the role then fails
every run on that host (FR-32), so P0 must fill all four before the branch merges.

  REQUIRE_BREAK_GLASS=1   also require a key on every host (set from P0 on)

Run: python3 -m unittest discover -s scripts/tests   (from ansible/; stdlib + PyYAML)
"""

import base64
import os
import re
import struct
import unittest
from pathlib import Path

import yaml

ANSIBLE = Path(__file__).resolve().parents[2]
HOSTS = ["nas", "ops", "ci", "edge"]
KEY_VAR = "ssh_authorized_keys_break_glass_key"
FLAG_VAR = "ssh_authorized_keys_retire_static_keys"
NOTIFY_VAR = "security_ssh_login_notify_break_glass_keys"
# The role's check (roles/ssh_authorized_keys/vars/main.yml): a bare Ed25519 line,
# no authorized_keys options, comment optional.
ROLE_PATTERN = re.compile(r"^ssh-ed25519 (AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43})(?: \S.*)?$")
BODY = re.compile(r"(?:ssh-\S+|ecdsa-sha2-\S+|sk-\S+)\s+(\S+)")


def break_glass_file(host: str) -> Path:
    return ANSIBLE / "inventories" / host / "group_vars" / "all" / "break_glass.yml"


def break_glass(host: str) -> dict:
    return yaml.safe_load(break_glass_file(host).read_text()) or {}


def static_vars(host: str) -> dict:
    return yaml.safe_load((ANSIBLE / "inventories" / host / "group_vars" / "all" / "vars.yml").read_text()) or {}


def ed25519_blob_ok(body: str) -> bool:
    """True when `body` decodes to exactly string "ssh-ed25519" + a 32-byte key."""
    try:
        blob = base64.b64decode(body, validate=True)
    except ValueError:
        return False
    fields = []
    rest = blob
    while rest:
        if len(rest) < 4:
            return False
        (n,) = struct.unpack(">I", rest[:4])
        fields.append(rest[4 : 4 + n])
        if len(rest) < 4 + n:
            return False
        rest = rest[4 + n :]
    return len(fields) == 2 and fields[0] == b"ssh-ed25519" and len(fields[1]) == 32


class BreakGlassInventory(unittest.TestCase):
    def test_every_host_has_a_break_glass_file(self):
        for host in HOSTS:
            with self.subTest(host=host):
                data = break_glass(host)
                self.assertIn(KEY_VAR, data)
                self.assertIsInstance(data[KEY_VAR], str)
                self.assertIsInstance(data.get(FLAG_VAR), bool, f"{host}: {FLAG_VAR} must be a boolean")

    def test_login_notify_list_follows_the_key(self):
        """T-03's mail list is derived from the key, never pasted (FR-36)."""
        for host in HOSTS:
            with self.subTest(host=host):
                value = break_glass(host).get(NOTIFY_VAR)
                self.assertIsInstance(value, str)
                self.assertIn(KEY_VAR, value)
                self.assertNotIn("AAAA", value)

    def test_break_glass_key_unique(self):
        """FR-31: non-empty keys are valid Ed25519 lines and distinct across hosts."""
        seen: dict[str, str] = {}
        for host in HOSTS:
            key = break_glass(host)[KEY_VAR].strip()
            if not key:
                if os.environ.get("REQUIRE_BREAK_GLASS") == "1":
                    self.fail(f"{host}: {KEY_VAR} is empty (REQUIRE_BREAK_GLASS=1)")
                continue
            with self.subTest(host=host):
                match = ROLE_PATTERN.match(key)
                self.assertIsNotNone(match, f"{host}: not a bare 'ssh-ed25519 <key> [comment]' line")
                body = match.group(1)
                self.assertTrue(ed25519_blob_ok(body), f"{host}: key body is not an Ed25519 public key")
                self.assertNotIn(body, seen, f"{host}: same break-glass key as {seen.get(body)}")
                seen[body] = host

    def test_break_glass_key_is_not_a_static_key(self):
        """A break-glass key in the static or revoked list would be removed on retirement."""
        static_bodies = set()
        for host in HOSTS:
            data = static_vars(host)
            for line in data.get("ssh_authorized_keys_list", []) + data.get("ssh_authorized_keys_revoked", []):
                match = BODY.search(line)
                if match:
                    static_bodies.add(match.group(1))
        for host in HOSTS:
            key = break_glass(host)[KEY_VAR].strip()
            if not key:
                continue
            with self.subTest(host=host):
                body = key.split()[1]
                self.assertNotIn(body, static_bodies, f"{host}: break-glass key is also a static key")

    def test_one_definition_per_variable(self):
        """The key and flag live only in break_glass.yml (one definition per variable)."""
        for host in HOSTS:
            data = static_vars(host)
            with self.subTest(host=host):
                for name in (KEY_VAR, FLAG_VAR, NOTIFY_VAR):
                    self.assertNotIn(name, data)

    def test_role_uses_the_same_pattern(self):
        role_vars = ANSIBLE / "collections/homelab/roles/ssh_authorized_keys/vars/main.yml"
        role_regex = yaml.safe_load(role_vars.read_text())["ssh_authorized_keys_break_glass_regex"]
        self.assertEqual(role_regex, ROLE_PATTERN.pattern.replace("(AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43})", "AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}"))

    def test_role_pattern_rejects_bad_lines(self):
        """The pattern the role and this test share refuses options, RSA and short bodies."""
        good = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJSKdeHoK+WkyBI69OSZqn0sVqZPPDRs082S/IVoOeSu bg@nas"
        self.assertIsNotNone(ROLE_PATTERN.match(good))
        self.assertTrue(ed25519_blob_ok(good.split()[1]))
        for bad in (
            'from="10.0.0.0/8" ' + good,
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 bg@nas",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJSKdeHoK bg@nas",
            "",
        ):
            with self.subTest(line=bad):
                self.assertIsNone(ROLE_PATTERN.match(bad))


if __name__ == "__main__":
    unittest.main()
