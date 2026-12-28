"""Static tests for the semaphore_ssh_cert role (T-09) and its issuance script.

reqs/ssh-certificates-step-ca.md FR-10, FR-13..17, BR-09. The running issuance (real CA,
publication under 100 cycles, permissions, expiry cleanup, failure path) is tested in the
molecule scenario ssh-certs (verify_semaphore.yml); the role with only its inputs and a
stub CA in the base scenario. These tests check what the repo alone shows, and the
script's pure helpers.

Run: python3 -m unittest discover -s scripts/tests   (from ansible/; stdlib and PyYAML)
"""

import importlib.util
import os
import re
import stat
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

import yaml

ANSIBLE = Path(__file__).resolve().parents[2]
ROLES = ANSIBLE / "collections" / "homelab" / "roles"
ROLE = ROLES / "semaphore_ssh_cert"
SCRIPT = ROLE / "files" / "semaphore-ssh-cert-issue.py"
INVENTORIES = ANSIBLE / "inventories"
HOSTS = ["nas", "ops", "ci", "edge"]
VAULT_VAR = "vault_semaphore_ssh_cert_provisioner_password"
# FR-17: CA URL, root fingerprint, provisioner name and password, output dir, source list.
INPUTS = {
    "semaphore_ssh_cert_enabled",
    "semaphore_ssh_cert_ca_url",
    "semaphore_ssh_cert_ca_fingerprint",
    "semaphore_ssh_cert_provisioner",
    "semaphore_ssh_cert_provisioner_password",
    "semaphore_ssh_cert_output_dir",
    "semaphore_ssh_cert_source_list",
}


def load(path: Path):
    return yaml.safe_load(path.read_text()) or {}


def role_text() -> str:
    files = (p for p in sorted(ROLE.rglob("*")) if p.is_file() and "__pycache__" not in p.parts)
    return "\n".join(p.read_text() for p in files)


def load_script():
    spec = importlib.util.spec_from_file_location("semaphore_ssh_cert_issue", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ssh_keygen_listing(*, key_type="ssh-ed25519-cert-v01@openssh.com", kind="user", key_id="semaphore",
                       principals=("semaphore",), options=("source-address 10.0.0.1/32",),
                       valid="from 2026-12-20T10:00:00 to 2026-12-20T11:01:00") -> str:
    """ssh-keygen -L output in the shape OpenSSH 10 prints it."""
    lines = [
        "/run/semaphore-ssh-cert/gen-x/id_ed25519-cert.pub:",
        f"        Type: {key_type} {kind} certificate",
        "        Public key: ED25519-CERT SHA256:abc",
        "        Signing CA: ED25519 SHA256:def (using ssh-ed25519)",
        f'        Key ID: "{key_id}"',
        "        Serial: 42",
        f"        Valid: {valid}",
        "        Principals: " + ("" if principals else "(none)"),
        *[f"                {p}" for p in principals],
        "        Critical Options: " + ("" if options else "(none)"),
        *[f"                {o}" for o in options],
        "        Extensions: ",
        "                permit-pty",
    ]
    return "\n".join(lines) + "\n"


class RoleInputsOnly(unittest.TestCase):
    """test_issuance_role_inputs_only, static half (FR-17); the converge half is in base."""

    def test_defaults_are_exactly_the_inputs(self):
        self.assertEqual(set(load(ROLE / "defaults" / "main.yml")), INPUTS)

    def test_argument_specs_are_exactly_the_inputs(self):
        options = load(ROLE / "meta" / "argument_specs.yml")["argument_specs"]["main"]["options"]
        self.assertEqual(set(options), INPUTS)
        self.assertTrue(options["semaphore_ssh_cert_provisioner_password"]["no_log"])

    def test_role_reads_no_ca_role_variable(self):
        self.assertIsNone(re.search(r"\bstep_ca_\w+", role_text()))

    def test_role_has_no_dependencies(self):
        self.assertEqual(load(ROLE / "meta" / "main.yml")["dependencies"], [])


class IssuanceUnit(unittest.TestCase):
    """FR-10 (Ed25519 every 15 min), FR-16 (failure mail), hush lists (oneshot)."""

    def test_issuance_requests_ed25519_explicitly(self):
        text = SCRIPT.read_text()
        self.assertIn('"--kty", "OKP", "--crv", "Ed25519"', text)

    def test_service_is_a_oneshot_with_the_immediate_failure_hook(self):
        text = (ROLE / "templates" / "semaphore-ssh-cert.service.j2").read_text()
        self.assertIn("\nType=oneshot\n", text)
        self.assertIn("\nOnFailure=notify-failure-immediate@%n.service\n", text)

    def test_timer_runs_at_start_and_every_15_minutes(self):
        text = (ROLE / "templates" / "semaphore-ssh-cert.timer.j2").read_text()
        self.assertIn("\nOnActiveSec=0\n", text)
        self.assertIn("\nOnUnitActiveSec=15min\n", text)

    def test_issuance_units_are_not_in_any_hush_recovery_list(self):
        for host in HOSTS:
            units = load(INVENTORIES / host / "group_vars" / "all" / "hush_recovery.yml").get("hush_recovery_units", [])
            with self.subTest(host=host):
                self.assertEqual([u for u in units if "semaphore-ssh-cert" in u], [])


class ProvisionerPasswordPlacement(unittest.TestCase):
    """BR-09: the Semaphore provisioner password is in ops' Vault only."""

    def test_only_ops_references_the_vault_variable(self):
        for host in HOSTS:
            gv = INVENTORIES / host / "group_vars" / "all"
            refs = sorted(p.name for p in gv.glob("*.yml") if p.name != "vault.yml" and VAULT_VAR in p.read_text())
            with self.subTest(host=host):
                self.assertEqual(refs, ["semaphore_ssh_cert.yml"] if host == "ops" else [])

    def test_ops_vault_example_lists_it_empty(self):
        example = load(INVENTORIES / "ops" / "group_vars" / "all" / "vault.yml.example")
        self.assertEqual(example[VAULT_VAR], "")

    def test_tasks_writing_the_password_are_no_log(self):
        for path in sorted((ROLE / "tasks").glob("*.yml")):
            for task in load(path):
                if "semaphore_ssh_cert_provisioner_password" in yaml.safe_dump(task.get("ansible.builtin.copy", {})):
                    with self.subTest(task=task["name"]):
                        self.assertTrue(task.get("no_log"))


class ScriptHelpers(unittest.TestCase):
    """Pure helpers of the issuance script: the checks before publication."""

    @classmethod
    def setUpClass(cls):
        cls.script = load_script()

    def test_source_list_normalised_like_the_certificate(self):
        got = self.script.normalise_sources(["62.238.112.178", "172.29.30.0/24", "2001:db8::1"])
        self.assertEqual(got, {"62.238.112.178/32", "172.29.30.0/24", "2001:db8::1/128"})

    def test_parse_listing_reads_every_checked_field(self):
        cert = self.script.parse_listing(ssh_keygen_listing())
        self.assertEqual(cert.key_type, "ssh-ed25519-cert-v01@openssh.com")
        self.assertEqual(cert.kind, "user")
        self.assertEqual(cert.key_id, "semaphore")
        self.assertEqual(cert.principals, ["semaphore"])
        self.assertEqual(cert.options, {"source-address": "10.0.0.1/32"})
        self.assertEqual(cert.valid_to, datetime(2026, 12, 20, 11, 1))

    def test_parse_listing_reads_forever_as_never_expiring(self):
        cert = self.script.parse_listing(ssh_keygen_listing(valid="forever"))
        self.assertIsNone(cert.valid_to)

    def test_check_accepts_the_expected_certificate(self):
        cert = self.script.parse_listing(ssh_keygen_listing())
        self.script.check_certificate(cert, "semaphore", {"10.0.0.1/32"}, now=datetime(2026, 12, 20, 10, 30))

    def test_check_refuses_each_wrong_field(self):
        now = datetime(2026, 12, 20, 10, 30)
        cases = {
            "type": ssh_keygen_listing(key_type="ecdsa-sha2-nistp256-cert-v01@openssh.com"),
            "host": ssh_keygen_listing(kind="host"),
            "key ID": ssh_keygen_listing(key_id="owner"),
            "principals": ssh_keygen_listing(principals=("semaphore", "owner")),
            "source-address": ssh_keygen_listing(options=("source-address 10.0.0.2/32",)),
            "critical options": ssh_keygen_listing(options=("source-address 10.0.0.1/32", "force-command /bin/true")),
            "expired": ssh_keygen_listing(valid="from 2026-12-20T09:00:00 to 2026-12-20T10:00:00"),
        }
        for reason, listing in cases.items():
            with self.subTest(reason=reason):
                with self.assertRaises(self.script.IssuanceError) as err:
                    self.script.check_certificate(self.script.parse_listing(listing), "semaphore", {"10.0.0.1/32"}, now=now)
                self.assertIn(reason, str(err.exception))

    def test_source_address_order_does_not_matter(self):
        cert = self.script.parse_listing(ssh_keygen_listing(options=("source-address 10.0.0.2/32,10.0.0.1/32",)))
        self.script.check_certificate(cert, "semaphore", {"10.0.0.1/32", "10.0.0.2/32"}, now=datetime(2026, 12, 20, 10, 30))


class Publication(unittest.TestCase):
    """FR-14 and the L2 finding: a root-owned output directory, the key alone owned by the
    container user, and no write that follows a symlink. Runs as the current user: the key
    owner is this user's uid, everything else keeps the creating user (root on ops)."""

    @classmethod
    def setUpClass(cls):
        cls.script = load_script()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = Path(tmp.name) / "out"
        self.out.mkdir(mode=0o711)
        self.out.chmod(0o711)
        self.build = self.out / ".tmp-gen-test"
        self.build.mkdir(mode=0o700)
        for name in ("id_ed25519", "id_ed25519.pub", "id_ed25519-cert.pub"):
            (self.build / name).write_text(name + "\n")
            (self.build / name).chmod(0o600)
        self.now = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)

    @staticmethod
    def mode(path: Path) -> int:
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_generation_is_0711_key_0400_for_its_owner_public_files_and_fragment_0444(self):
        generation = self.script.publish(self.out, self.build, self.now, os.getuid())
        self.assertEqual(self.mode(generation), 0o711)
        self.assertEqual(self.mode(generation / "id_ed25519"), 0o400)
        self.assertEqual(os.lstat(generation / "id_ed25519").st_uid, os.getuid())
        self.assertEqual(self.mode(generation / "id_ed25519.pub"), 0o444)
        self.assertEqual(self.mode(generation / "id_ed25519-cert.pub"), 0o444)
        fragment = self.out / "ssh_config"
        self.assertEqual(self.mode(fragment), 0o444)
        self.assertIn(f"IdentityFile {generation}/id_ed25519\n", fragment.read_text())
        self.assertIn(f"CertificateFile {generation}/id_ed25519-cert.pub\n", fragment.read_text())

    def test_publication_never_writes_through_a_planted_symlink(self):
        victim = self.out.parent / "victim"
        victim.write_text("untouched\n")
        (self.out / ".ssh_config.new").symlink_to(victim)
        self.script.publish(self.out, self.build, self.now, os.getuid())
        self.assertEqual(victim.read_text(), "untouched\n")
        self.assertFalse((self.out / "ssh_config").is_symlink())

    def test_publication_never_chmods_through_a_symlinked_key(self):
        victim = self.out.parent / "victim"
        victim.write_text("untouched\n")
        victim.chmod(0o600)
        (self.build / "id_ed25519").unlink()
        (self.build / "id_ed25519").symlink_to(victim)
        with self.assertRaises(OSError):
            self.script.publish(self.out, self.build, self.now, os.getuid())
        self.assertEqual(self.mode(victim), 0o600)

    def test_output_dir_must_be_a_real_directory_of_its_owner_not_writable_by_others(self):
        self.script.check_output_dir(self.out, owner=os.getuid())
        link = self.out.parent / "link"
        link.symlink_to(self.out)
        bad = {
            "symlink": (link, os.getuid()),
            "missing": (self.out.parent / "missing", os.getuid()),
            "owner": (self.out, os.getuid() + 1),
        }
        for reason, (path, owner) in bad.items():
            with self.subTest(reason=reason), self.assertRaises(self.script.IssuanceError):
                self.script.check_output_dir(path, owner=owner)
        self.out.chmod(0o733)
        with self.assertRaises(self.script.IssuanceError):
            self.script.check_output_dir(self.out, owner=os.getuid())

    def test_config_carries_the_key_owner(self):
        self.assertIn("key_uid", self.script.CONFIG_KEYS)


class OutputDirectory(unittest.TestCase):
    """The issuance role creates the output directory (tmpfiles and at deploy) before the
    timer's first run, and removes it with every published key when disabled."""

    def tasks(self, name: str) -> list[dict]:
        return load(ROLE / "tasks" / name)

    @staticmethod
    def index(tasks: list[dict], predicate) -> int:
        return next(i for i, t in enumerate(tasks) if predicate(t))

    def test_tmpfiles_entry_is_root_owned_0711(self):
        text = (ROLE / "templates" / "semaphore-ssh-cert.tmpfiles.j2").read_text()
        lines = [line.split() for line in text.splitlines() if line and not line.startswith("#")]
        self.assertEqual(lines, [["d", "{{", "semaphore_ssh_cert_output_dir", "}}", "0711", "root", "root", "-"]])

    def test_directory_and_tmpfiles_come_before_the_timer_starts(self):
        tasks = self.tasks("enabled.yml")
        timer = self.index(tasks, lambda t: t.get("ansible.builtin.systemd", {}).get("state") == "started")
        directory = self.index(tasks, lambda t: t.get("ansible.builtin.file", {}).get("path") == "{{ semaphore_ssh_cert_output_dir }}")
        tmpfiles = self.index(tasks, lambda t: "tmpfiles" in str(t.get("ansible.builtin.template", {}).get("dest", "")))
        self.assertLess(directory, timer)
        self.assertLess(tmpfiles, timer)
        args = tasks[directory]["ansible.builtin.file"]
        self.assertEqual((args["state"], args["owner"], args["group"], args["mode"]), ("directory", "root", "root", "0711"))

    def test_unit_tolerates_a_missing_output_dir(self):
        text = (ROLE / "templates" / "semaphore-ssh-cert.service.j2").read_text()
        self.assertIn("\nReadWritePaths=-{{ semaphore_ssh_cert_output_dir }}\n", text)

    def test_disabled_removes_the_published_keys_after_stopping_the_timer(self):
        tasks = self.tasks("disabled.yml")
        stop = self.index(tasks, lambda t: t.get("ansible.builtin.systemd", {}).get("state") == "stopped")
        remove = self.index(tasks, lambda t: "{{ semaphore_ssh_cert_output_dir }}" in t.get("loop", []))
        self.assertLess(stop, remove)
        self.assertIn("{{ semaphore_ssh_cert_tmpfiles }}", tasks[remove]["loop"])
        self.assertEqual(load(ROLE / "vars" / "main.yml")["semaphore_ssh_cert_tmpfiles"],
                         "/etc/tmpfiles.d/semaphore-ssh-cert.conf")

    def test_key_owner_is_the_semaphore_container_user(self):
        fixed = load(ROLE / "vars" / "main.yml")["semaphore_ssh_cert_key_uid"]
        ops = load(INVENTORIES / "ops" / "group_vars" / "all" / "vars.yml")["semaphore_uid"]
        self.assertEqual(fixed, ops)


if __name__ == "__main__":
    unittest.main()
