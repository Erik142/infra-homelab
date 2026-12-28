"""Tests that the SSH certificate docs exist and cover what the spec requires (T-12).

reqs/ssh-certificates-step-ca.md FR-46 (runbook sections, listed in docs/index.md) and
FR-47 (README section "How I log in now" with five items, no `--install`). The runbook
also has to carry the rollout gates, per-phase rollback, the ZeroTier rule with its live
tests, the restore drill record, the known gap R7 and the owner inputs (PLAN.md T-12).

Run: python3 -m unittest discover -s scripts/tests -p test_docs_present.py -v
     (from ansible/; stdlib only)
"""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
RUNBOOK = REPO / "docs" / "ssh-certificates-runbook.md"
INDEX = REPO / "docs" / "index.md"
README = REPO / "README.md"
HOSTS = ["nas", "ops", "ci", "edge"]
# A key block with a body; the runbook may quote the header line of an encrypted key.
PRIVATE_KEY_BLOCK = r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*\n[A-Za-z0-9+/=]{20,}"

# FR-46: one heading per required topic. Pattern is matched against heading text.
RUNBOOK_SECTIONS = {
    "offline key ceremony": r"key ceremony",
    "rollout phases": r"rollout phases",
    "per-host verification": r"per-host verification",
    "rollback per phase": r"rollback per phase",
    "break-glass use": r"break-glass",
    "user CA rotation": r"user ca rotation",
    "host CA rotation": r"host ca rotation",
    "host revocation": r"host revocation",
    "compromise response": r"compromise response",
    "ZeroTier rule and live test": r"zerotier rule",
    "restore test": r"restore (test|drill)",
    "static key retirement": r"static key retirement",
    "known gap R7": r"known gap",
    "owner inputs": r"owner inputs",
}
PHASES = ["P0", "P1", "P2", "P3", "P4"]
# Owner must supply before rollout (PLAN.md): a distinctive word of each input.
OWNER_INPUTS = [
    "op://",  # the 1Password reference of the bootstrap password
    "known_hosts",  # plain host keys, FR-38
    "Pocket ID",
    "sub",
    "ZeroTier",
    "MikroTik",
    "skip-tags",
    "step",  # the step CLI and ssh client config on the Mac
]
GATE_TESTS = [
    "test_ca_refuses_foreign_source",
    "test_zerotier_source_spoof_refused",
    "test_zerotier_rule_keeps_lan_routes",
    "test_btrbk_snapshot_has_ca_without_passwords",
    "test_restore_drill",
    "test_owner_cert_login",
    "test_host_cert_principals",
    "test_semaphore_strict_host_check",
    "test_bootstrap_password_not_semaphore_readable",
    "test_rotation_drill",
    "test_host_ca_rotation_drill",
    "test_break_glass_key_unique",
]
# FR-47: the five things the README section must show.
README_ITEMS = {
    "step ca bootstrap": r"step ca bootstrap\b",
    "getting a certificate": r"step ssh login\b",
    "workstation @cert-authority setup": r"@cert-authority",
    "IdentitiesOnly / agent setup": r"IdentitiesOnly",
    "break-glass path": r"break-glass",
}


def headings(text: str) -> list[str]:
    return [m.group(2).strip().lower() for m in re.finditer(r"^(#{1,6})\s+(.+)$", text, re.M)]


def section(text: str, title: str) -> str:
    """Body of the `## <title>` section (up to the next `## `), '' when absent."""
    match = re.search(rf"^## {re.escape(title)}\s*$(.*?)(?=^## |\Z)", text, re.M | re.S)
    return match.group(1) if match else ""


class RunbookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = RUNBOOK.read_text() if RUNBOOK.is_file() else ""

    def test_runbook_exists_with_status(self) -> None:
        self.assertTrue(RUNBOOK.is_file(), f"missing {RUNBOOK}")
        first = "\n".join(self.text.splitlines()[:8]).lower()
        self.assertIn("status:", first, "docs/ records state their status at the top")

    def test_runbook_has_every_fr46_section(self) -> None:
        found = headings(self.text)
        for name, pattern in RUNBOOK_SECTIONS.items():
            with self.subTest(section=name):
                self.assertTrue(any(re.search(pattern, h) for h in found), f"no heading for: {name}")

    def test_every_phase_has_a_rollback(self) -> None:
        phases = section(self.text, "Rollout phases")
        self.assertTrue(phases, "no `## Rollout phases` section")
        for phase in PHASES:
            with self.subTest(phase=phase):
                match = re.search(rf"^### {phase}\b(.*?)(?=^### P\d|\Z)", phases, re.M | re.S)
                self.assertIsNotNone(match, f"no `### {phase}` subsection")
                body = match.group(1)
                self.assertRegex(body, r"\*\*Rollback", f"{phase} has no rollback")
                self.assertRegex(body, r"\*\*Gate", f"{phase} has no gate")

    def test_check_diff_before_every_apply(self) -> None:
        self.assertIn("--check --diff", self.text)
        # Every fenced apply command is directly preceded by its --check --diff form.
        blocks = re.findall(r"```sh\n(.*?)```", self.text, re.S)
        for block in blocks:
            lines = [ln.strip() for ln in block.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            for i, line in enumerate(lines):
                if line.startswith("ansible-playbook") and "--check" not in line:
                    with self.subTest(command=line):
                        self.assertTrue(
                            i > 0 and "--check --diff" in lines[i - 1] and lines[i - 1].replace(" --check --diff", "") == line,
                            f"no --check --diff line right before: {line}",
                        )

    def test_rollout_gates_and_tests_named(self) -> None:
        for name in GATE_TESTS:
            with self.subTest(test=name):
                self.assertIn(name, self.text)
        self.assertIn("REQUIRE_BREAK_GLASS=1 python3 -m unittest discover -s scripts/tests -p test_break_glass_inventory.py", self.text)

    def test_zerotier_rule_and_live_test(self) -> None:
        zt = section(self.text, "ZeroTier rule and live test")
        self.assertTrue(zt, "no `## ZeroTier rule and live test` section")
        # Narrowed to the trusted ranges, so routed site subnets keep working.
        for trusted in ("10.243.0.0/16", "10.10.0.0/16"):
            self.assertIn(f"drop not chr ipauth and ipsrc {trusted} and not ztsrc", zt)
        for name in ("test_zerotier_source_spoof_refused", "test_zerotier_rule_keeps_lan_routes"):
            self.assertIn(name, zt)
        for port in ("22", "9000", "8000"):
            self.assertRegex(zt, rf"\b{port}\b")
        self.assertRegex(zt, r"(?i)revert")

    def test_restore_drill_record_fields(self) -> None:
        restore = section(self.text, "Restore test and drill record")
        self.assertTrue(restore, "no `## Restore test and drill record` section")
        self.assertRegex(restore, r"(?im)^\|\s*Date\b")
        self.assertRegex(restore, r"(?im)^\|\s*Duration\b")
        self.assertIn("60 min", restore, "NFR-04 limit")

    def test_known_gap_r7(self) -> None:
        gap = section(self.text, "Known gap R7")
        self.assertTrue(gap, "no `## Known gap R7` section")
        self.assertRegex(gap, r"(?i)backup disk")
        self.assertRegex(gap, r"(?i)standby")

    def test_static_key_retirement_order_and_flag(self) -> None:
        retire = section(self.text, "Static key retirement")
        self.assertTrue(retire, "no `## Static key retirement` section")
        self.assertIn("ssh_authorized_keys_retire_static_keys", retire)
        positions = [retire.find(f"`{host}`") for host in ("ci", "ops", "edge", "nas")]
        self.assertTrue(all(p >= 0 for p in positions), "all four hosts named in code font")
        self.assertEqual(positions, sorted(positions), "order must be ci, ops, edge, nas (BR-02)")
        self.assertRegex(retire, r"(?i)one host")

    def test_rotation_and_revocation_procedures(self) -> None:
        self.assertIn("@revoked * ", self.text, "FR-61: the mandatory Mac line")
        self.assertIn("step ssh revoke", self.text)
        self.assertRegex(self.text, r"id:\s*<[^>]*email>")  # edge compromise response
        self.assertIn("ssh_certificates_revoked", self.text)

    def test_owner_inputs_listed(self) -> None:
        inputs = section(self.text, "Owner inputs")
        self.assertTrue(inputs, "no `## Owner inputs` section")
        for token in OWNER_INPUTS:
            with self.subTest(input=token):
                self.assertIn(token, inputs)
        for phase in ("P0", "P1", "P3"):
            self.assertIn(phase, inputs)

    def test_semaphore_template_settings(self) -> None:
        self.assertIn("ssh_host_cert_bootstrap,step_ca", self.text)
        self.assertIn("semaphore,zerotier,semaphore_ssh_cert,ssh_host_cert_bootstrap", self.text)
        self.assertRegex(self.text, r"(?i)key store[^\n]*None")

    def phase(self, name: str) -> str:
        match = re.search(rf"^### {name}\b(.*?)(?=^### |^## |\Z)", self.text, re.M | re.S)
        self.assertIsNotNone(match, f"no `### {name}` subsection")
        return match.group(1)

    def test_p0_sets_only_skip_tags_and_keeps_the_static_key_store(self) -> None:
        """The key store goes to None in P3 step 3 only; before that runs need the static key."""
        p0 = self.phase("P0")
        self.assertIn("skip-tags", p0)
        for line in p0.splitlines():
            if re.search(r"(?i)key store", line):
                with self.subTest(line=line):
                    self.assertNotRegex(line, r"\bNone\b")
                    self.assertRegex(line, r"(?i)static")
        self.assertRegex(self.phase("P3"), r"(?i)key store[^\n]*None")
        section_text = section(self.text, "Semaphore templates")
        self.assertRegex(section_text, r"(?i)P0[^\n]*skip-tags|skip-tags[^\n]*P0")
        self.assertRegex(section_text, r"(?i)key store[^\n]*P3 step 3")

    def test_ceremony_only_offline_into_ram_disk_or_encrypted_image(self) -> None:
        p0 = self.phase("P0") + section(self.text, "Offline key ceremony")
        self.assertRegex(p0, r"(?i)offline machine")
        self.assertRegex(p0, r"(?i)RAM disk")
        self.assertRegex(p0, r"(?i)encrypted (disk )?image")
        for folder in ("iCloud", "Dropbox", "Desktop", "Documents"):
            with self.subTest(folder=folder):
                self.assertIn(folder, p0)

    def test_ops_compromise_rotates_every_ca_key_on_nas(self) -> None:
        """Semaphore holds the nas Vault password: ops root decrypts the CA keys offline."""
        rows = [line for line in section(self.text, "Compromise response").splitlines() if line.startswith("| `ops` root")]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertRegex(row, r"(?i)nas.{0,40}Vault")
        self.assertRegex(row, r"(?i)unconditional")
        for target in ("User CA rotation", "Host CA rotation", "intermediate"):
            with self.subTest(target=target):
                self.assertIn(target, row)
        self.assertRegex(row, r"(?i)only (true )?for the (host )?bootstrap password")

    def test_owner_certificate_forwarding_limit_documented(self) -> None:
        self.assertIn("permit-pty", self.text)
        self.assertIn("permit-user-rc", self.text)
        self.assertRegex(self.text, r"(?i)forwarding")

    def test_no_install_flag_and_no_key_material(self) -> None:
        self.assertNotIn("--install", self.text)
        self.assertNotRegex(self.text, PRIVATE_KEY_BLOCK)
        self.assertNotRegex(self.text, r"AAAAC3NzaC1lZDI1NTE5A[A-Za-z0-9+/]{30,}", "no public key pasted in the runbook")

    def test_every_hand_checked_repo_path_exists(self) -> None:
        for path in sorted(set(re.findall(r"`((?:ansible|docs|reqs)/[^`<>*\s]+)`", self.text))):
            with self.subTest(path=path):
                self.assertTrue((REPO / path.rstrip(".,:;")).exists(), f"{path} does not exist")

    def test_relative_links_resolve(self) -> None:
        for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", self.text):
            if "://" in target:
                continue
            with self.subTest(link=target):
                self.assertTrue((RUNBOOK.parent / target).resolve().exists(), f"{target} does not exist")


class IndexTests(unittest.TestCase):
    def test_index_lists_the_runbook(self) -> None:
        self.assertIn("(ssh-certificates-runbook.md)", INDEX.read_text())

    def test_index_keeps_the_kubernetes_line(self) -> None:
        # The design doc lands on its own; require the link only once the doc is here.
        if not (INDEX.parent / "kubernetes-cluster-design.md").exists():
            self.skipTest("kubernetes-cluster-design.md is not in this checkout")
        self.assertIn("(kubernetes-cluster-design.md)", INDEX.read_text())


class ReadmeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = README.read_text()
        cls.login = section(cls.text, "How I log in now")

    def test_section_exists(self) -> None:
        self.assertTrue(self.login, "README has no `## How I log in now` section")

    def test_five_items(self) -> None:
        for name, pattern in README_ITEMS.items():
            with self.subTest(item=name):
                self.assertRegex(self.login, pattern)

    def test_no_install_flag_anywhere_in_readme(self) -> None:
        self.assertNotIn("--install", self.text)

    def test_readme_states_forwarding_limit(self) -> None:
        self.assertRegex(self.login, r"(?i)forwarding")
        self.assertIn("permit-pty", self.login)

    def test_readme_links_runbook(self) -> None:
        self.assertIn("docs/ssh-certificates-runbook.md", self.login)

    def test_no_key_material(self) -> None:
        self.assertNotRegex(self.text, PRIVATE_KEY_BLOCK)


if __name__ == "__main__":
    unittest.main()
