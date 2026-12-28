"""Tests for the shared SSH CA contract and the T-02 walking skeleton.

The contract (inventories/shared/ssh_ca.yml, symlinked into every host's
group_vars/all) is the one place that names the CA public keys, the CA URL and
fingerprint, and each host's connection names and source lists
(reqs/ssh-certificates-step-ca.md BR-04, BR-05, BR-11, FR-37, FR-48).

Run: python3 -m unittest discover -s scripts/tests   (from ansible/; stdlib + PyYAML,
plus ssh-keygen for the known_hosts tests)
"""

import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ANSIBLE = Path(__file__).resolve().parents[2]
REPO = ANSIBLE.parent
CONTRACT = ANSIBLE / "inventories" / "shared" / "ssh_ca.yml"
KNOWN_HOSTS = ANSIBLE / "scripts" / "ssh-known-hosts.py"
HOSTS = ["nas", "ops", "ci", "edge"]
COLLECTION = ANSIBLE / "collections" / "homelab"
MOLECULE = COLLECTION / "extensions" / "molecule"
KEY_VARS = [
    "ssh_ca_user_ca_key_active",
    "ssh_ca_user_ca_key_standby",
    "ssh_ca_host_ca_key_active",
    "ssh_ca_host_ca_key_standby",
]

# BR-05, as written in the spec (trailing dot included).
BR05 = {
    "nas": ["nas.de.int.wahlberger.dev"],
    "ops": ["ops.de.wahlberger.dev", "ops.de.int.wahlberger.dev", "10.243.25.185"],
    "ci": ["ci.de.wahlberger.dev", "10.243.73.1"],
    "edge": [
        "edge.de.wahlberger.dev",
        "edge.de.int.wahlberger.dev",
        "edge.de.int.wahlberger.dev.",
        "10.243.203.116",
    ],
}
# BR-11 rows without the Mac's ZeroTier address (that one is a separate contract value).
BR11 = {
    "nas": ["10.10.0.0/16"],
    "ops": ["10.243.163.88/32", "10.10.0.0/16"],
    "ci": ["10.243.163.88/32", "10.10.0.0/16"],
    "edge": ["10.243.163.88/32", "10.10.0.0/16"],
}
ZEROTIER = ipaddress.ip_network("10.243.0.0/16")
SEMAPHORE_KEY_COMMENT = "semaphore-automation@ops.de.wahlberger.dev"
FROM_OPTION = re.compile(r'from="([^"]+)"')


def contract() -> dict:
    return yaml.safe_load(CONTRACT.read_text()) or {}


def group_vars(host: str) -> dict:
    """Merge every *.yml in the host's group_vars/all except the vault files."""
    merged: dict = {}
    for path in sorted((ANSIBLE / "inventories" / host / "group_vars" / "all").glob("*.yml")):
        if path.name.startswith("vault"):
            continue
        merged.update(yaml.safe_load(path.read_text()) or {})
    return merged


def semaphore_from_list(host: str) -> list[str]:
    """The from= list of the Semaphore automation key in the host's inventory (BR-04).

    Looks in the authorized and the revoked list: retiring static keys (FR-34) moves
    the key, but the list it carried stays the reference.
    """
    gv = group_vars(host)
    lines = list(gv.get("ssh_authorized_keys_list") or []) + list(gv.get("ssh_authorized_keys_revoked") or [])
    for line in lines:
        if SEMAPHORE_KEY_COMMENT in line:
            match = FROM_OPTION.search(line)
            if not match:
                raise AssertionError(f"{host}: Semaphore key has no from= option")
            return match.group(1).split(",")
    raise AssertionError(f"{host}: no Semaphore automation key in ssh_authorized_keys_list/_revoked")


def inventory_names(host: str) -> list[str]:
    """inventory_hostname and ansible_host of the host's production inventory."""
    data = yaml.safe_load((ANSIBLE / "inventories" / host / "hosts.yml").read_text())
    hosts = data["all"]["children"][host]["hosts"]
    names = []
    for name, hostvars in hosts.items():
        names.append(name)
        if hostvars and hostvars.get("ansible_host"):
            names.append(hostvars["ansible_host"])
    return names


def repo_files() -> list[Path]:
    """Tracked and untracked-but-not-ignored regular files (symlinks skipped)."""
    out = subprocess.run(
        ["git", "-C", str(REPO), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True,
        capture_output=True,
        timeout=60,
    ).stdout.decode()
    files = []
    for rel in filter(None, out.split("\0")):
        path = REPO / rel
        if path.is_symlink() or not path.is_file():
            continue
        files.append(path)
    return files


def key_occurrences(files: list[Path], key: str) -> list[Path]:
    """Files whose text contains the base64 body of an OpenSSH public key."""
    body = key.split()[1]
    hits = []
    for path in files:
        try:
            if body in path.read_text(errors="ignore"):
                hits.append(path)
        except OSError:
            continue
    return hits


def throwaway_key(directory: Path, name: str) -> str:
    path = directory / name
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(path)],
        check=True,
        timeout=60,
    )
    return (directory / f"{name}.pub").read_text().strip()


class ContractValues(unittest.TestCase):
    def test_contract_lists_the_four_hosts(self):
        self.assertEqual(sorted(contract()["ssh_ca_hosts"]), sorted(HOSTS))

    def test_connection_names_match_br05(self):
        hosts = contract()["ssh_ca_hosts"]
        for host in HOSTS:
            with self.subTest(host=host):
                self.assertEqual(hosts[host]["connection_names"], BR05[host])
                extra = hosts[host].get("connection_names_extra")
                self.assertIsInstance(extra, list, "connection_names_extra must be a list (default [])")

    def test_connection_names_cover_the_inventory_names(self):
        hosts = contract()["ssh_ca_hosts"]
        for host in HOSTS:
            names = hosts[host]["connection_names"] + hosts[host]["connection_names_extra"]
            for name in inventory_names(host):
                with self.subTest(host=host, name=name):
                    self.assertIn(name, names)

    def test_semaphore_sources_equal_the_current_from_lists(self):
        hosts = contract()["ssh_ca_hosts"]
        for host in HOSTS:
            with self.subTest(host=host):
                self.assertEqual(hosts[host]["semaphore_sources"], semaphore_from_list(host))

    def test_semaphore_source_list_is_the_union(self):
        data = contract()
        union = []
        for host in HOSTS:
            for source in data["ssh_ca_hosts"][host]["semaphore_sources"]:
                if source not in union:
                    union.append(source)
        self.assertEqual(sorted(data["ssh_ca_semaphore_sources"]), sorted(union))

    def test_owner_rows_match_br11(self):
        hosts = contract()["ssh_ca_hosts"]
        for host in HOSTS:
            with self.subTest(host=host):
                self.assertEqual(hosts[host]["owner_sources"], BR11[host])

    def test_owner_rows_have_no_public_address_or_zerotier_range(self):
        data = contract()
        rows = [(h, s) for h in HOSTS for s in data["ssh_ca_hosts"][h]["owner_sources"]]
        mac = data.get("ssh_ca_owner_mac_zerotier_address") or ""
        if mac:
            rows.append(("mac", f"{mac}/32"))
        for host, source in rows:
            with self.subTest(host=host, source=source):
                net = ipaddress.ip_network(source, strict=True)
                self.assertFalse(net.is_global, "owner sources must not be public")
                self.assertTrue(net.is_private)
                self.assertFalse(net.supernet_of(ZEROTIER), "10.243.0.0/16 (or wider) is forbidden")
                if net.subnet_of(ZEROTIER):
                    self.assertEqual(net.prefixlen, 32, "ZeroTier owner sources must be single addresses")

    def test_mac_zerotier_address_is_empty_or_a_member_address(self):
        data = contract()
        mac = data.get("ssh_ca_owner_mac_zerotier_address")
        self.assertIsInstance(mac, str)
        if not mac:
            return
        addr = ipaddress.ip_address(mac)
        self.assertIn(addr, ZEROTIER)
        taken = {"10.243.163.88"} | {
            n for h in HOSTS for n in data["ssh_ca_hosts"][h]["connection_names"] if n[0].isdigit()
        }
        self.assertNotIn(mac, taken, "the Mac's address must not be a host's or the MikroTik's")

    def test_ca_url_and_fingerprint_format(self):
        data = contract()
        self.assertRegex(data["ssh_ca_url"], r"^https://nas\.de\.int\.wahlberger\.dev:\d+$")
        self.assertRegex(data["ssh_ca_root_fingerprint"], r"^([0-9a-f]{64})?$")

    def test_ca_keys_are_empty_or_distinct_openssh_keys(self):
        data = contract()
        keys = [data[name] for name in KEY_VARS]
        for name, key in zip(KEY_VARS, keys):
            with self.subTest(name=name):
                self.assertIsInstance(key, str)
                if key:
                    self.assertRegex(key, r"^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)) AAAA[0-9A-Za-z+/=]+( .*)?$")
        set_keys = [k.split()[1] for k in keys if k]
        self.assertEqual(len(set_keys), len(set(set_keys)), "the four CA keys must be distinct")


class SingleSource(unittest.TestCase):
    def test_group_vars_link_to_the_shared_contract(self):
        for host in HOSTS:
            link = ANSIBLE / "inventories" / host / "group_vars" / "all" / "ssh_ca.yml"
            with self.subTest(host=host):
                self.assertTrue(link.is_symlink(), f"{link} must be a symlink")
                self.assertTrue(os.readlink(link).startswith("../"), "use a relative link")
                self.assertEqual(link.resolve(), CONTRACT.resolve())

    def test_ca_pubkeys_single_source(self):
        """FR-48: the CA keys are defined in one file, and their values appear only there."""
        definition = re.compile(r"^\s*(" + "|".join(KEY_VARS) + r")\s*:", re.MULTILINE)
        files = repo_files()
        defining = sorted(
            str(p.relative_to(REPO)) for p in files if p.suffix in {".yml", ".yaml"} and definition.search(p.read_text(errors="ignore"))
        )
        self.assertEqual(defining, [str(CONTRACT.relative_to(REPO))])
        data = contract()
        for name in KEY_VARS:
            if data[name]:
                with self.subTest(name=name):
                    hits = key_occurrences(files, data[name])
                    self.assertEqual([str(h.relative_to(REPO)) for h in hits], [str(CONTRACT.relative_to(REPO))])

    def test_single_source_check_detects_a_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            key = throwaway_key(tmp, "ca")
            (tmp / "a.yml").write_text(f"k: {key}\n")
            (tmp / "b.j2").write_text(f"TrustedUserCAKeys {key}\n")
            (tmp / "c.yml").write_text("k: other\n")
            hits = key_occurrences([tmp / "a.yml", tmp / "b.j2", tmp / "c.yml"], key)
            self.assertEqual([h.name for h in hits], ["a.yml", "b.j2"])


class KnownHosts(unittest.TestCase):
    def run_script(self, contract_path: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(KNOWN_HOSTS), "--contract", str(contract_path)],
            capture_output=True,
            text=True,
            timeout=60,
        )

    @unittest.skipUnless(shutil.which("ssh-keygen"), "needs ssh-keygen")
    def test_known_hosts_lines_cover_every_connection_name(self):
        """FR-37: active and standby @cert-authority lines match every BR-05 name as written."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            data = contract()
            data["ssh_ca_host_ca_key_active"] = throwaway_key(tmp, "host-active")
            data["ssh_ca_host_ca_key_standby"] = throwaway_key(tmp, "host-standby")
            data["ssh_ca_hosts"]["ci"]["connection_names_extra"] = ["ci-extra.example."]
            path = tmp / "contract.yml"
            path.write_text(yaml.safe_dump(data))
            result = self.run_script(path)
            self.assertEqual(result.returncode, 0, result.stderr)
            lines = [l for l in result.stdout.splitlines() if l and not l.startswith("#")]
            self.assertEqual(len(lines), 2)
            for line, key in zip(lines, [data["ssh_ca_host_ca_key_active"], data["ssh_ca_host_ca_key_standby"]]):
                marker, patterns, keytype, body = line.split()[:4]
                self.assertEqual(marker, "@cert-authority")
                self.assertEqual(f"{keytype} {body}", " ".join(key.split()[:2]))
            known = tmp / "known_hosts"
            known.write_text(result.stdout)
            names = [n for h in HOSTS for n in BR05[h]] + ["ci-extra.example."]
            for name in names:
                with self.subTest(name=name):
                    found = subprocess.run(["ssh-keygen", "-F", name, "-f", str(known)], capture_output=True, text=True, timeout=60)
                    self.assertEqual(found.returncode, 0, f"{name} not matched")
                    self.assertEqual(found.stdout.count(" CA\n"), 2, f"{name}: needs active and standby")
            for other in ["evil.example", "10.243.203.117", "nas.de.int.wahlberger.dev.evil"]:
                with self.subTest(other=other):
                    found = subprocess.run(["ssh-keygen", "-F", other, "-f", str(known)], capture_output=True, timeout=60)
                    self.assertEqual(found.returncode, 1, f"{other} must not match")

    def test_known_hosts_refuses_missing_host_ca_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = contract()
            data["ssh_ca_host_ca_key_active"] = ""
            path = Path(tmp) / "contract.yml"
            path.write_text(yaml.safe_dump(data))
            result = self.run_script(path)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ssh_ca_host_ca_key_active", result.stderr)
            self.assertEqual(result.stdout, "")


def top_level_lines(script: Path) -> list[str]:
    """Lines of a POSIX shell script that are not inside an if/fi block."""
    depth, out = 0, []
    for raw in script.read_text().splitlines():
        line = raw.strip()
        if re.match(r"^if\b", line):
            depth += 1
        if depth == 0 and line and not line.startswith("#"):
            out.append(line)
        if re.match(r"^fi\b", line):
            depth -= 1
    return out


class Scripts(unittest.TestCase):
    INSTALL = re.compile(r"ansible-galaxy collection install .*collections/homelab\b.*--force")

    def test_scripts_reinstall_the_homelab_collection(self):
        for name in ["lint.sh", "molecule.sh"]:
            with self.subTest(script=name):
                lines = top_level_lines(ANSIBLE / "scripts" / name)
                self.assertTrue(
                    any(self.INSTALL.search(l) for l in lines),
                    f"{name} must reinstall collections/homelab on every run (not only when missing)",
                )

    def test_lint_runs_the_unit_tests(self):
        lines = top_level_lines(ANSIBLE / "scripts" / "lint.sh")
        self.assertIn("python3 -m unittest discover -s scripts/tests", lines)

    def test_ci_matrix_has_ssh_certs_and_builds_its_image(self):
        ci = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
        job = ci["jobs"]["molecule"]
        # Every part verify.yml knows has its own leg: a missing one would never run in CI.
        legs = {e["part"] for e in job["strategy"]["matrix"]["include"] if e["scenario"] == "ssh-certs"}
        verify = MOLECULE / "ssh-certs"
        text_parts = (verify / "verify.yml").read_text() + (verify / "verify_trust.yml").read_text() + (verify / "verify_e2e.yml").read_text()
        parts = set(re.findall(r"'([a-z0-9]+)'", " ".join(re.findall(r"SSH_CERTS_PART'\) in \[(.*)\]", text_parts))))
        self.assertEqual(legs, parts)
        text = yaml.safe_dump(job["steps"])
        self.assertIn("homelab-molecule:ssh-certs", text)
        self.assertIn("molecule/ssh-certs/build", text)


class Skeleton(unittest.TestCase):
    NEW_ROLES = ["step_ca", "ssh_certificates", "semaphore_ssh_cert"]

    def test_second_converge_no_changes(self):
        """NFR-05: the scenario's sequence runs idempotence after converge."""
        config = yaml.safe_load((MOLECULE / "ssh-certs" / "molecule.yml").read_text())
        sequence = config["scenario"]["test_sequence"]
        self.assertIn("${SSH_CERTS_SECOND_STEP:-idempotence}", sequence)
        sequence = [s.replace("${SSH_CERTS_SECOND_STEP:-idempotence}", "idempotence") for s in sequence]
        # CI skips it on all but one leg; that one leg must exist.
        ci = yaml.safe_load((MOLECULE.parents[3].parent / ".github" / "workflows" / "ci.yml").read_text())
        seconds = [e["second"] for e in ci["jobs"]["molecule"]["strategy"]["matrix"]["include"]]
        self.assertEqual(seconds.count("idempotence"), 1)
        self.assertLess(sequence.index("converge"), sequence.index("idempotence"))
        self.assertLess(sequence.index("idempotence"), sequence.index("verify"))

    def test_new_roles_are_covered_by_ssh_certs(self):
        coverage = yaml.safe_load((MOLECULE / "coverage.yml").read_text())["roles"]
        for role in self.NEW_ROLES:
            with self.subTest(role=role):
                self.assertEqual(coverage[role].get("scenario"), "ssh-certs")

    def test_new_roles_are_self_contained(self):
        for role in self.NEW_ROLES:
            for rel in ["defaults/main.yml", "tasks/main.yml", "meta/main.yml", "meta/argument_specs.yml", "README.md"]:
                with self.subTest(role=role, file=rel):
                    self.assertTrue((COLLECTION / "roles" / role / rel).is_file())

    def playbook_roles(self, host: str) -> list[tuple[str, list[str]]]:
        play = yaml.safe_load((COLLECTION / "playbooks" / f"{host}.yml").read_text())[0]
        return [(r["role"].removeprefix("wahlberger.homelab."), r.get("tags", [])) for r in play["roles"]]

    def test_playbooks_carry_the_new_roles_and_tags(self):
        expected = {
            "nas": ["ssh_certificates", "step_ca"],
            "ops": ["ssh_certificates", "semaphore_ssh_cert"],
            "ci": ["ssh_certificates"],
            "edge": ["ssh_certificates"],
        }
        for host, roles in expected.items():
            entries = self.playbook_roles(host)
            names = [name for name, _ in entries]
            for role in self.NEW_ROLES:
                with self.subTest(host=host, role=role):
                    if role in roles:
                        self.assertEqual(names.count(role), 1)
                        self.assertEqual(dict(entries)[role], [role])
                    else:
                        self.assertNotIn(role, names)
            with self.subTest(host=host, order="ssh_certificates after security"):
                self.assertGreater(names.index("ssh_certificates"), names.index("security"))
        ops = [name for name, _ in self.playbook_roles("ops")]
        self.assertLess(ops.index("semaphore_ssh_cert"), ops.index("semaphore"))

    def test_bootstrap_tag_is_never_by_default(self):
        """FR-19/FR-27: the bootstrap runs only with --tags ssh_host_cert_bootstrap."""
        tasks = yaml.safe_load((COLLECTION / "roles" / "ssh_certificates" / "tasks" / "main.yml").read_text())
        tagged = [t for t in tasks if "ssh_host_cert_bootstrap" in (t.get("tags") or [])]
        self.assertEqual(len(tagged), 1)
        self.assertIn("never", tagged[0]["tags"])


if __name__ == "__main__":
    unittest.main()
