"""Static tests for the host bootstrap provisioner password (T-08).

reqs/ssh-certificates-step-ca.md FR-57, NFR-06. Semaphore holds the Vault password of
every inventory, so the bootstrap password must not reach a run through any inventory
file: it comes from a 1Password lookup on the controller, only on a workstation run
that issues a certificate. These tests check what can be read from the repo alone; the
running bootstrap (password never in the output, certificate issued) is tested in the
molecule scenario ssh-certs (verify_hostcert.yml).

Not checkable here: the contents of the encrypted vault.yml files. By repo convention
they hold vault_* names only, each listed in vault.yml.example (scripts/molecule-inventory.py
enforces the listing); the rollout check of FR-57 covers the rest.

Run: python3 -m unittest discover -s scripts/tests   (from ansible/; stdlib and PyYAML)
"""

import re
import unittest
from pathlib import Path

import yaml

ANSIBLE = Path(__file__).resolve().parents[2]
ROLE = ANSIBLE / "collections" / "homelab" / "roles" / "ssh_certificates"
INVENTORIES = ANSIBLE / "inventories"
CONTRACT = INVENTORIES / "shared" / "ssh_ca.yml"
# The test override (molecule only), the value the role resolves it to (a lazy role var
# whose `op read` lookup runs on every reference) and the fact it is resolved into once.
LOOKUP_VAR = "ssh_certificates_bootstrap_secret"
FACT_VAR = "ssh_certificates_bs_password"
PASSWORD_VARS = ("ssh_certificates_bootstrap_password", LOOKUP_VAR, FACT_VAR)
REF_VAR = "ssh_ca_host_bootstrap_password_ref"


def load(path: Path):
    return yaml.safe_load(path.read_text()) or {}


def role_tasks() -> list[tuple[str, dict]]:
    """Every task of the role (blocks flattened), with the file it is in."""
    found = []

    def walk(tasks, name):
        for task in tasks or []:
            found.append((name, task))
            for key in ("block", "rescue", "always"):
                walk(task.get(key), name)

    for path in sorted((ROLE / "tasks").glob("*.yml")):
        walk(load(path), path.name)
    return found


def mentions(value, names) -> bool:
    text = yaml.safe_dump(value)
    return any(name in text for name in names)


class BootstrapPasswordNotSemaphoreReadable(unittest.TestCase):
    """test_bootstrap_password_not_semaphore_readable (FR-57)."""

    def test_no_inventory_file_defines_or_references_the_password(self):
        files = [p for p in INVENTORIES.rglob("*") if p.is_file() and p.suffix in {".yml", ".yaml", ".example"}]
        self.assertTrue(files)
        for path in files:
            if path.name == "vault.yml":
                continue  # encrypted; see the module docstring
            text = path.read_text()
            with self.subTest(file=str(path.relative_to(ANSIBLE))):
                for name in PASSWORD_VARS:
                    self.assertNotIn(name, text)
                # No Vault variable for it either (vault_*bootstrap*password*).
                self.assertIsNone(re.search(r"vault_\w*bootstrap\w*", text))

    def test_vault_files_stay_encrypted(self):
        for path in INVENTORIES.rglob("vault.yml"):
            with self.subTest(file=str(path.relative_to(ANSIBLE))):
                self.assertTrue(path.read_text().startswith("$ANSIBLE_VAULT;"))

    def test_role_defaults_hold_no_password(self):
        defaults = load(ROLE / "defaults" / "main.yml")
        for name in PASSWORD_VARS:
            self.assertNotIn(name, defaults)
        self.assertFalse(mentions(defaults, ["vault_"]))

    def test_password_comes_from_a_1password_lookup_of_the_contract_reference(self):
        """Lazy (role vars), so it is read only when a certificate is issued."""
        role_vars = load(ROLE / "vars" / "main.yml")
        secret = role_vars["ssh_certificates_bootstrap_secret"]
        self.assertIn("lookup('ansible.builtin.pipe', 'op read --no-newline '", secret)
        self.assertIn("ssh_certificates_bootstrap_password_ref | quote", secret)
        self.assertNotIn("vault_", secret)
        defaults = load(ROLE / "defaults" / "main.yml")
        self.assertIn(REF_VAR, defaults["ssh_certificates_bootstrap_password_ref"])

    def test_contract_reference_is_empty_or_a_1password_reference(self):
        ref = load(CONTRACT)[REF_VAR]
        self.assertTrue(ref == "" or ref.startswith("op://"), ref)

    def test_password_override_is_declared_no_log(self):
        options = load(ROLE / "meta" / "argument_specs.yml")["argument_specs"]["main"]["options"]
        spec = options["ssh_certificates_bootstrap_password"]
        self.assertIs(spec.get("no_log"), True)
        self.assertNotIn("default", spec)
        # Declared options are templated when the role starts: the lookup must not be one.
        self.assertNotIn("ssh_certificates_bootstrap_secret", options)


class BootstrapPasswordNeverOnTheTarget(unittest.TestCase):
    """The password goes to the delegate host's stdin only, never to the target or the log."""

    def tasks_using_the_password(self):
        return [(f, t) for f, t in role_tasks() if mentions({k: v for k, v in t.items() if k not in ("block", "rescue", "always")}, PASSWORD_VARS)]

    def test_only_the_signing_command_and_one_check_use_it(self):
        uses = self.tasks_using_the_password()
        modules = sorted(next(k for k in t if k.startswith("ansible.builtin.")) for _, t in uses)
        # set_fact twice: resolve it once, clear it after the signing.
        self.assertEqual(modules, ["ansible.builtin.assert", "ansible.builtin.command",
                                   "ansible.builtin.set_fact", "ansible.builtin.set_fact"], uses)

    def test_lookup_is_resolved_once_per_host(self):
        """One `op read` per host: only a no_log set_fact references the lazy lookup var."""
        uses = [t for _, t in self.tasks_using_the_password() if mentions(t, [LOOKUP_VAR])]
        self.assertEqual(len(uses), 1, uses)
        self.assertEqual(uses[0].get("ansible.builtin.set_fact"), {FACT_VAR: "{{ " + LOOKUP_VAR + " }}"})
        for task in self.tasks_using_the_password():
            if "ansible.builtin.set_fact" in task:
                with self.subTest(task=task["name"]):
                    self.assertIs(task.get("no_log"), True)

    def test_signing_command_is_delegated_no_log_and_reads_stdin(self):
        command = [t for _, t in self.tasks_using_the_password() if "ansible.builtin.command" in t][0]
        self.assertIs(command.get("no_log"), True)
        self.assertEqual(command.get("delegate_to"), "{{ ssh_certificates_bootstrap_delegate_host }}")
        self.assertIs(command.get("become"), False)
        args = command["ansible.builtin.command"]
        self.assertTrue(mentions(args["stdin"], PASSWORD_VARS))
        self.assertFalse(mentions(args["argv"], PASSWORD_VARS))
        self.assertIn("--provisioner-password-file=/dev/stdin", args["argv"])

    def test_password_check_does_not_print_it(self):
        check = [t for _, t in self.tasks_using_the_password() if "ansible.builtin.assert" in t][0]
        args = check["ansible.builtin.assert"]
        self.assertFalse(mentions(args.get("fail_msg", ""), PASSWORD_VARS))
        self.assertFalse(mentions(args.get("success_msg", ""), PASSWORD_VARS))


if __name__ == "__main__":
    unittest.main()
