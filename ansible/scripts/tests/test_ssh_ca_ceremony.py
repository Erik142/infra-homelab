"""Tests for the offline key ceremony script (scripts/ssh-ca-ceremony.py, plan T-05).

Spec: reqs/ssh-certificates-step-ca.md FR-02, FR-03, NFR-06, BR-10 P0, BR-12.
Every key here is a throwaway, generated in a temporary directory and deleted after
the run. Needs the `step` CLI (smallstep) and `ssh-keygen` on PATH; without them the
tests fail with a message saying so (they never skip).

Run: python3 -m unittest discover -s scripts/tests -p test_ssh_ca_ceremony.py -v
(from ansible/; stdlib + PyYAML)
"""

import ast
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import yaml

ANSIBLE = Path(__file__).resolve().parents[2]
REPO = ANSIBLE.parent
SCRIPT = ANSIBLE / "scripts" / "ssh-ca-ceremony.py"
KNOWN_HOSTS = ANSIBLE / "scripts" / "ssh-known-hosts.py"
CONTRACT = ANSIBLE / "inventories" / "shared" / "ssh_ca.yml"
HOSTS = ["nas", "ops", "ci", "edge"]
SSH_CA_KEYS = ["ssh_user_ca_active", "ssh_host_ca_active", "ssh_user_ca_standby", "ssh_host_ca_standby"]

# Where each private item goes (plan T-05, spec FR-02, FR-03, FR-57, BR-09).
ONEPASSWORD_ONLY = {
    *(f"{k}.{ext}" for k in ("root_ca", "ssh_user_ca_standby", "ssh_host_ca_standby") for ext in ("key", "password")),
    "host_bootstrap_provisioner.password",
    *(f"break_glass_{h}.{ext}" for h in HOSTS for ext in ("key", "passphrase")),
}
VAULT_NAS = {
    f"{k}.{ext}" for k in ("intermediate_ca", "ssh_user_ca_active", "ssh_host_ca_active") for ext in ("key", "password")
}
VAULT_OPS = {"semaphore_provisioner.password"}
PUBLIC = {
    "root_ca.crt",
    "root_ca.fingerprint",
    "intermediate_ca.crt",
    *(f"{k}.pub" for k in SSH_CA_KEYS),
    "semaphore_provisioner.pub.json",
    "semaphore_provisioner.key.jwe",
    "host_bootstrap_provisioner.pub.json",
    "host_bootstrap_provisioner.key.jwe",
    *(f"break_glass_{h}.pub" for h in HOSTS),
    "ssh_ca.yml",
    *(f"selfcheck/{k}-cert.pub" for k in SSH_CA_KEYS),
}
GROUPS = {"onepassword-only": ONEPASSWORD_ONLY, "vault-nas": VAULT_NAS, "vault-ops": VAULT_OPS, "public": PUBLIC}

EXPECTED_KEY_TYPES = {
    "root_ca": "EC P-384",
    "intermediate_ca": "EC P-256",
    "ssh_ca": "OKP Ed25519",
    "jwk_provisioner": "EC P-256",
    "break_glass": "OKP Ed25519",
}
# step subcommands that create a key: each must name its key type and curve.
KEYGEN_SUBCOMMANDS = [("crypto", "keypair"), ("certificate", "create"), ("crypto", "jwk", "create")]
# Offline step subcommands only: nothing that talks to a CA or fetches a URL.
OFFLINE_SUBCOMMANDS = {
    ("crypto", "keypair"),
    ("crypto", "key"),
    ("crypto", "jwk"),
    ("crypto", "jose"),
    ("certificate", "create"),
    ("certificate", "fingerprint"),
    ("certificate", "verify"),
}
NETWORK_MODULES = {"socket", "ssl", "http", "urllib", "requests", "httpx", "ftplib", "smtplib", "asyncio"}
URLSAFE = re.compile(r"^[A-Za-z0-9_-]+$")


def require_tools() -> None:
    missing = [tool for tool in ("step", "ssh-keygen") if shutil.which(tool) is None]
    if missing:
        raise RuntimeError(
            f"missing on PATH: {', '.join(missing)}. Install the smallstep CLI "
            "(macOS: brew install step; openSUSE: zypper install step-cli) and OpenSSH."
        )


def write_step_shim(bin_dir: Path, log: Path) -> None:
    """A `step` wrapper that logs every argv line, then runs the real step."""
    real = shutil.which("step")
    shim = bin_dir / "step"
    shim.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log}"\nexec "{real}" "$@"\n')
    shim.chmod(0o700)


def run_ceremony(out: Path, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), str(out)],
        capture_output=True,
        text=True,
        timeout=600,
        env=env,
        check=False,
    )


def tool(*argv: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(argv), input=stdin, capture_output=True, text=True, timeout=120, check=False)


def ssh_fingerprint(pub: Path) -> str:
    return tool("ssh-keygen", "-l", "-f", str(pub)).stdout.split()[1]


class CeremonyRun(unittest.TestCase):
    """One ceremony run into a temporary directory, inspected by every test."""

    @classmethod
    def setUpClass(cls) -> None:
        require_tools()
        cls.tmp = Path(tempfile.mkdtemp(prefix="ceremony-test-")).resolve()
        bin_dir = cls.tmp / "bin"
        bin_dir.mkdir()
        cls.step_log = cls.tmp / "step-argv.log"
        write_step_shim(bin_dir, cls.step_log)
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
        cls.out = cls.tmp / "out"
        cls.result = run_ceremony(cls.out, env)
        if cls.result.returncode != 0:
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise AssertionError(f"ceremony failed: {cls.result.stdout}\n{cls.result.stderr}")
        cls.manifest = json.loads((cls.out / "manifest.json").read_text())

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def path(self, group: str, name: str) -> Path:
        return self.out / group / name

    def secret(self, group: str, name: str) -> str:
        return self.path(group, name).read_text()

    def passwords(self) -> dict[str, str]:
        return {
            f"{group}/{p.name}": p.read_text()
            for group in ("onepassword-only", "vault-nas", "vault-ops")
            for p in (self.out / group).iterdir()
            if p.suffix in (".password", ".passphrase")
        }

    # -- what it produces ---------------------------------------------------------

    def test_output_split_exact(self) -> None:
        for group, expected in GROUPS.items():
            found = {str(p.relative_to(self.out / group)) for p in (self.out / group).rglob("*") if p.is_file()}
            self.assertEqual(found, expected, group)
        top = {p.name for p in self.out.iterdir()}
        self.assertEqual(top, {*GROUPS, "manifest.json"})
        listed = {group: set(self.manifest["groups"][group]["files"]) for group in GROUPS}
        self.assertEqual(listed, GROUPS)

    def test_bootstrap_and_semaphore_passwords_kept_apart(self) -> None:
        # FR-57: bootstrap password in no vault; BR-09: Semaphore password not on nas.
        self.assertNotIn("host_bootstrap_provisioner.password", VAULT_NAS | VAULT_OPS)
        bootstrap = self.secret("onepassword-only", "host_bootstrap_provisioner.password")
        semaphore = self.secret("vault-ops", "semaphore_provisioner.password")
        for path in (self.out / "vault-nas").iterdir():
            self.assertNotIn(semaphore, path.read_text(), path)
            self.assertNotIn(bootstrap, path.read_text(), path)

    def test_root_and_encrypted_intermediate(self) -> None:
        pub = self.out / "public"
        verify = tool("step", "certificate", "verify", str(pub / "intermediate_ca.crt"), "--roots", str(pub / "root_ca.crt"))
        self.assertEqual(verify.returncode, 0, verify.stderr)
        fingerprint = tool("step", "certificate", "fingerprint", str(pub / "root_ca.crt")).stdout.strip()
        self.assertRegex(fingerprint, r"^[0-9a-f]{64}$")
        self.assertEqual((pub / "root_ca.fingerprint").read_text().strip(), fingerprint)
        for group, name in (("onepassword-only", "root_ca"), ("vault-nas", "intermediate_ca")):
            self.assert_pem_key_encrypted(group, name)

    def test_x509_validity_root_20y_intermediate_10y(self) -> None:
        pub = self.out / "public"
        root = self.inspect(pub / "root_ca.crt")
        inter = self.inspect(pub / "intermediate_ca.crt")
        self.assertAlmostEqual(self.lifetime(root), timedelta(days=365 * 20), delta=timedelta(days=1))
        self.assertAlmostEqual(self.lifetime(inter), timedelta(days=365 * 10), delta=timedelta(days=1))
        self.assertTrue(inter["extensions"]["basic_constraints"]["is_ca"])

    def test_four_distinct_encrypted_ssh_ca_keys(self) -> None:
        pubs = {k: (self.out / "public" / f"{k}.pub").read_text().split()[:2] for k in SSH_CA_KEYS}
        self.assertEqual(len({tuple(v) for v in pubs.values()}), 4)
        for key, (key_type, _) in pubs.items():
            self.assertEqual(key_type, "ssh-ed25519", key)
            group = "vault-nas" if key.endswith("_active") else "onepassword-only"
            self.assert_pem_key_encrypted(group, key)
            derived = self.ssh_public_from_private(self.path(group, f"{key}.key"), self.secret(group, f"{key}.password"))
            self.assertEqual(derived, pubs[key], key)

    def test_two_jwk_provisioner_keys(self) -> None:
        kids = set()
        for name, group in (("semaphore_provisioner", "vault-ops"), ("host_bootstrap_provisioner", "onepassword-only")):
            public = json.loads((self.out / "public" / f"{name}.pub.json").read_text())
            self.assertEqual((public["kty"], public["crv"], public["use"]), ("EC", "P-256", "sig"), name)
            self.assertNotIn("d", public, name)
            kids.add(public["kid"])
            jwe = self.out / "public" / f"{name}.key.jwe"
            self.assertEqual(jwe.read_text().count("."), 4, f"{name}: not a compact JWE")
            private = self.jwe_decrypt(jwe, self.secret(group, f"{name}.password"))
            self.assertEqual(private.returncode, 0, private.stderr)
            self.assertEqual(json.loads(private.stdout)["kid"], public["kid"], name)
            self.assertNotEqual(self.jwe_decrypt(jwe, "wrong-password").returncode, 0, name)
        self.assertEqual(len(kids), 2)

    def test_four_distinct_break_glass_keys(self) -> None:
        pubs = {}
        for host in HOSTS:
            line = (self.out / "public" / f"break_glass_{host}.pub").read_text().split()
            self.assertEqual(line[0], "ssh-ed25519", host)
            self.assertEqual(line[2], f"break-glass@{host}", host)
            pubs[host] = line[:2]
            key = self.path("onepassword-only", f"break_glass_{host}.key")
            self.assertTrue(key.read_text().startswith("-----BEGIN OPENSSH PRIVATE KEY-----"), host)
            self.assertNotEqual(tool("ssh-keygen", "-y", "-P", "", "-f", str(key)).returncode, 0, f"{host}: unencrypted")
            passphrase = self.secret("onepassword-only", f"break_glass_{host}.passphrase")
            self.assertEqual(self.ssh_public_from_private(key, passphrase), pubs[host], host)
        self.assertEqual(len({tuple(v) for v in pubs.values()}), 4)

    def test_passwords_at_least_128_bit_and_all_different(self) -> None:
        passwords = self.passwords()
        self.assertEqual(len(passwords), 12, sorted(passwords))
        for name, value in passwords.items():
            self.assertRegex(value, URLSAFE, name)
            self.assertGreaterEqual(len(value) * 6, 128, name)  # 6 bit per url-safe character
        self.assertEqual(len(set(passwords.values())), len(passwords))

    def test_key_types_explicit_and_recorded(self) -> None:
        self.assertEqual(self.manifest["key_types"], EXPECTED_KEY_TYPES)
        calls = [line.split() for line in self.step_log.read_text().splitlines()]
        keygen = [c for c in calls if any(tuple(c[: len(s)]) == s for s in KEYGEN_SUBCOMMANDS)]
        self.assertEqual(len(keygen), 2 + 4 + 2 + 4, keygen)  # X.509, SSH CA, JWK, break-glass
        for call in keygen:
            self.assertIn("--kty", call, call)
            self.assertIn("--crv", call, call)
        for cert, curve in (("root_ca", "P-384"), ("intermediate_ca", "P-256")):
            key_info = self.inspect(self.out / "public" / f"{cert}.crt")["subject_key_info"]
            self.assertEqual((key_info["key_algorithm"]["name"], key_info["ecdsa_public_key"]["curve"]), ("ECDSA", curve))

    def test_directly_signed_certificates_are_30_days(self) -> None:
        # BR-12: every certificate the ceremony signs directly with an SSH CA key (its
        # self-check) is valid exactly 30 d, and was signed by that key.
        for key in SSH_CA_KEYS:
            listing = tool("ssh-keygen", "-L", "-f", str(self.out / "public" / "selfcheck" / f"{key}-cert.pub")).stdout
            match = re.search(r"Valid: from (\S+) to (\S+)", listing)
            self.assertIsNotNone(match, listing)
            start, end = (datetime.fromisoformat(t) for t in match.groups())
            self.assertEqual(end - start, timedelta(days=30), key)
            signer = re.search(r"Signing CA: ED25519 (SHA256:\S+)", listing).group(1)
            self.assertEqual(signer, ssh_fingerprint(self.out / "public" / f"{key}.pub"), key)
            kind = "host" if "_host_" in key else "user"
            self.assertIn(f"{kind} certificate", listing, key)

    def test_contract_fragment_uses_contract_names(self) -> None:
        fragment = yaml.safe_load((self.out / "public" / "ssh_ca.yml").read_text())
        names = {
            "ssh_ca_root_fingerprint": "root_ca.fingerprint",
            "ssh_ca_user_ca_key_active": "ssh_user_ca_active.pub",
            "ssh_ca_user_ca_key_standby": "ssh_user_ca_standby.pub",
            "ssh_ca_host_ca_key_active": "ssh_host_ca_active.pub",
            "ssh_ca_host_ca_key_standby": "ssh_host_ca_standby.pub",
        }
        self.assertEqual(set(fragment), set(names))
        contract = yaml.safe_load(CONTRACT.read_text())
        self.assertTrue(set(names) <= set(contract), "fragment names drifted from the shared contract")
        for var, file in names.items():
            self.assertEqual(fragment[var], (self.out / "public" / file).read_text().strip(), var)
        merged = self.tmp / "contract.yml"
        merged.write_text(yaml.safe_dump({**contract, **fragment}))
        lines = tool(sys.executable, str(KNOWN_HOSTS), "--contract", str(merged))
        self.assertEqual(lines.returncode, 0, lines.stderr)
        self.assertEqual(len(lines.stdout.splitlines()), 2)

    # -- how it handles the material -----------------------------------------------

    def test_files_0600_dirs_0700(self) -> None:
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o700)
        for path in self.out.rglob("*"):
            want = 0o700 if path.is_dir() else 0o600
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), want, path)

    def test_no_secret_on_stdout_or_stderr(self) -> None:
        printed = self.result.stdout + self.result.stderr
        self.assertNotIn("PRIVATE KEY", printed)
        for name, value in self.passwords().items():
            self.assertNotIn(value, printed, name)
        for group in ("onepassword-only", "vault-nas"):
            for key in (self.out / group).glob("*.key"):
                body = "".join(key.read_text().splitlines()[1:-1])
                self.assertNotIn(body[:40], printed.replace("\n", ""), key)
        self.assertIn(str(self.out), self.result.stdout)  # it does say where the files are

    def test_public_group_holds_no_secret(self) -> None:
        secrets = self.passwords()
        for path in (self.out / "public").rglob("*"):
            if path.is_file():
                text = path.read_text()
                self.assertNotIn("PRIVATE KEY", text, path)
                for name, value in secrets.items():
                    self.assertNotIn(value, text, f"{path} contains {name}")
        self.assertNotIn("PRIVATE KEY", (self.out / "manifest.json").read_text())

    def test_no_network(self) -> None:
        tree = ast.parse(SCRIPT.read_text())
        imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imported |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        self.assertEqual(imported & NETWORK_MODULES, set())
        for call in (line.split() for line in self.step_log.read_text().splitlines()):
            self.assertIn(tuple(call[:2]), OFFLINE_SUBCOMMANDS, call)

    # -- helpers ----------------------------------------------------------------------

    def assert_pem_key_encrypted(self, group: str, name: str) -> None:
        key = self.path(group, f"{name}.key")
        text = key.read_text()
        # PKCS#8 (SSH CA keys) or RFC 1423 PEM (`step certificate create` X.509 keys).
        pkcs8 = text.startswith("-----BEGIN ENCRYPTED PRIVATE KEY-----")
        rfc1423 = text.startswith("-----BEGIN EC PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,")
        self.assertTrue(pkcs8 or rfc1423, f"{key}: not an encrypted PEM key")
        password = self.path(group, f"{name}.password")
        ok = tool("step", "crypto", "key", "public", str(key), "--password-file", str(password))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        wrong = self.tmp / "wrong.password"
        wrong.write_text("not-the-password")
        self.assertNotEqual(tool("step", "crypto", "key", "public", str(key), "--password-file", str(wrong)).returncode, 0)

    def ssh_public_from_private(self, key: Path, password: str) -> list[str]:
        derived = tool("ssh-keygen", "-y", "-P", password, "-f", str(key))
        self.assertEqual(derived.returncode, 0, derived.stderr)
        return derived.stdout.split()[:2]

    def jwe_decrypt(self, jwe: Path, password: str) -> subprocess.CompletedProcess:
        pw = self.tmp / "jwe.password"
        pw.write_text(password)
        return tool("step", "crypto", "jwe", "decrypt", "--password-file", str(pw), stdin=jwe.read_text())

    @staticmethod
    def inspect(cert: Path) -> dict:
        return json.loads(tool("step", "certificate", "inspect", "--format", "json", str(cert)).stdout)

    @staticmethod
    def lifetime(cert: dict) -> timedelta:
        start = datetime.fromisoformat(cert["validity"]["start"].replace("Z", "+00:00"))
        end = datetime.fromisoformat(cert["validity"]["end"].replace("Z", "+00:00"))
        return end - start


class CeremonyRefusals(unittest.TestCase):
    """Output directories the ceremony must refuse, before generating anything."""

    @classmethod
    def setUpClass(cls) -> None:
        require_tools()

    def assert_refused(self, out: Path, reason: str) -> None:
        result = run_ceremony(out)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_refuses_output_dir_inside_repo(self) -> None:
        out = REPO / ".scratch" / f"ceremony-refusal-{os.getpid()}"
        self.assert_refused(out, "inside a git work tree")
        self.assertFalse(out.exists())

    def test_refuses_output_dir_inside_any_git_work_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".git").mkdir()
            out = Path(tmp) / "deep" / "out"
            self.assert_refused(out, "inside a git work tree")
            self.assertFalse(out.exists())

    def test_refuses_existing_non_empty_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "leftover").write_text("x")
            self.assert_refused(Path(tmp), "not empty")
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["leftover"])


if __name__ == "__main__":
    unittest.main()
