#!/usr/bin/env python3
"""Offline key ceremony for the SSH CA (rollout phase P0, reqs/ssh-certificates-step-ca.md).

Generates, on an offline machine, every key and password the CA rollout needs:
  - X.509 root (EC P-384, 20 y) and intermediate (EC P-256, 10 y), both keys encrypted;
  - four SSH CA keys (user/host x active/standby, Ed25519), each encrypted;
  - two JWK provisioner keys (Semaphore, host bootstrap; EC P-256);
  - one passphrase-protected Ed25519 break-glass key per host (nas, ops, ci, edge);
  - one random password (256 bit, all different) per encrypted key.
Key types are chosen here explicitly, never left to `step ca init` defaults.

Output (OUTPUT_DIR, files 0600, directories 0700), split by where each item goes:
  onepassword-only/  root key, standby SSH CA keys, break-glass keys, their passwords and
                     the host bootstrap provisioner password: 1Password, separate items
  vault-nas/         intermediate and active SSH CA keys and passwords: nas Vault + 1Password
  vault-ops/         Semaphore provisioner password: ops Vault + 1Password
  public/            certificates, root fingerprint, public keys, JWK public keys and their
                     encrypted private keys (step-ca publishes those), `ssh_ca.yml` values
                     for inventories/shared/ssh_ca.yml, self-check certificates
  manifest.json      the list above, key types and validities
Self-check: each SSH CA key signs one throwaway certificate, valid 30 d (BR-12).

Refuses an OUTPUT_DIR inside any git work tree (so never inside this repo) or a
non-empty one. Prints no secret; runs only offline `step` and `ssh-keygen` commands.
Delete OUTPUT_DIR once everything is stored.

Usage: scripts/ssh-ca-ceremony.py OUTPUT_DIR   (stdlib only; needs step and ssh-keygen)
"""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

HOSTS = ["nas", "ops", "ci", "edge"]
CA_NAME = "homelab SSH CA"
ONEPASSWORD, VAULT_NAS, VAULT_OPS, PUBLIC = "onepassword-only", "vault-nas", "vault-ops", "public"
STORE = {
    ONEPASSWORD: "1Password only, one item per key with its password; never on a host or in a backup",
    VAULT_NAS: "nas Ansible Vault and 1Password",
    VAULT_OPS: "ops Ansible Vault and 1Password",
    PUBLIC: "not secret: repo (inventories/shared/ssh_ca.yml), step_ca role, workstation",
}
# Explicit key types (step flags), recorded in the manifest.
KEY_TYPES = {
    "root_ca": ("EC", "P-384"),
    "intermediate_ca": ("EC", "P-256"),
    "ssh_ca": ("OKP", "Ed25519"),
    "jwk_provisioner": ("EC", "P-256"),
    "break_glass": ("OKP", "Ed25519"),
}
VALIDITY = {"root_ca": "175200h", "intermediate_ca": "87600h"}
SELFCHECK_VALIDITY = timedelta(days=30)  # BR-12: every directly signed certificate
# name -> group of the private key (active keys sign on nas; standby keys stay offline)
SSH_CA_KEYS = {
    "ssh_user_ca_active": VAULT_NAS,
    "ssh_host_ca_active": VAULT_NAS,
    "ssh_user_ca_standby": ONEPASSWORD,
    "ssh_host_ca_standby": ONEPASSWORD,
}
# provisioner -> group of its password (FR-57: bootstrap in no Vault; BR-09)
JWK_PROVISIONERS = {"semaphore_provisioner": VAULT_OPS, "host_bootstrap_provisioner": ONEPASSWORD}
CONTRACT_VARS = {
    "ssh_ca_root_fingerprint": "root_ca.fingerprint",
    "ssh_ca_user_ca_key_active": "ssh_user_ca_active.pub",
    "ssh_ca_user_ca_key_standby": "ssh_user_ca_standby.pub",
    "ssh_ca_host_ca_key_active": "ssh_host_ca_active.pub",
    "ssh_ca_host_ca_key_standby": "ssh_host_ca_standby.pub",
}
ASKPASS = '#!/bin/sh\nexec cat "$CEREMONY_PASSWORD_FILE"\n'


class Refused(Exception):
    """The output directory is not acceptable; nothing was written."""


class CeremonyError(Exception):
    """A generation step failed."""


def selfcheck_window() -> str:
    """ssh-keygen -V bounds, exactly SELFCHECK_VALIDITY apart (`+30d` alone rounds the start)."""
    start = datetime.now(UTC).replace(microsecond=0)
    return f"{start:%Y%m%d%H%M%S}Z:{start + SELFCHECK_VALIDITY:%Y%m%d%H%M%S}Z"


def check_output_dir(out: Path) -> Path:
    out = out.expanduser().resolve()
    for parent in (out, *out.parents):
        if (parent / ".git").exists():
            raise Refused(f"{out} is inside a git work tree ({parent}); use a directory outside every repo")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise Refused(f"{out} exists and is not empty")
    return out


class Ceremony:
    def __init__(self, out: Path) -> None:
        self.out = out
        self.work = out / ".work"
        # Own STEPPATH: no user step config (CA URL, contexts) is read.
        self.env = dict(os.environ, STEPPATH=str(self.work / "step"))

    def run(self, *argv: str, stdin: str | None = None, env: dict | None = None) -> str:
        result = subprocess.run(
            list(argv),
            input=stdin if stdin is not None else "",
            capture_output=True,
            text=True,
            timeout=120,
            env=env or self.env,
            check=False,
        )
        if result.returncode != 0:
            raise CeremonyError(f"`{' '.join(argv[:3])}` failed: {result.stderr.strip()}")
        return result.stdout

    def path(self, group: str, name: str) -> Path:
        return self.out / group / name

    def password(self, group: str, name: str) -> Path:
        path = self.path(group, name)
        path.write_text(secrets.token_urlsafe(32))  # 256 bit
        return path

    def x509(self) -> None:
        root_crt, root_key = self.path(PUBLIC, "root_ca.crt"), self.path(ONEPASSWORD, "root_ca.key")
        root_pw = self.password(ONEPASSWORD, "root_ca.password")
        kty, crv = KEY_TYPES["root_ca"]
        self.run("step", "certificate", "create", f"{CA_NAME} Root CA", str(root_crt), str(root_key),
                 "--profile", "root-ca", "--kty", kty, "--crv", crv,
                 "--password-file", str(root_pw), "--not-after", VALIDITY["root_ca"])
        inter_crt = self.path(PUBLIC, "intermediate_ca.crt")
        inter_pw = self.password(VAULT_NAS, "intermediate_ca.password")
        kty, crv = KEY_TYPES["intermediate_ca"]
        self.run("step", "certificate", "create", f"{CA_NAME} Intermediate CA", str(inter_crt),
                 str(self.path(VAULT_NAS, "intermediate_ca.key")), "--profile", "intermediate-ca",
                 "--ca", str(root_crt), "--ca-key", str(root_key), "--ca-password-file", str(root_pw),
                 "--kty", kty, "--crv", crv, "--password-file", str(inter_pw),
                 "--not-after", VALIDITY["intermediate_ca"])
        self.run("step", "certificate", "verify", str(inter_crt), "--roots", str(root_crt))
        fingerprint = self.run("step", "certificate", "fingerprint", str(root_crt)).strip()
        self.path(PUBLIC, "root_ca.fingerprint").write_text(fingerprint + "\n")

    def keypair(self, kind: str, private: Path, password: Path) -> str:
        """Encrypted PKCS#8 key at `private`; returns the OpenSSH public key."""
        public_pem = self.work / f"{private.name}.pub.pem"
        kty, crv = KEY_TYPES[kind]
        self.run("step", "crypto", "keypair", str(public_pem), str(private),
                 "--kty", kty, "--crv", crv, "--password-file", str(password))
        return self.run("step", "crypto", "key", "format", "--ssh", str(public_pem)).strip()

    def ssh_ca_keys(self) -> None:
        for name, group in SSH_CA_KEYS.items():
            password = self.password(group, f"{name}.password")
            public = self.keypair("ssh_ca", self.path(group, f"{name}.key"), password)
            self.path(PUBLIC, f"{name}.pub").write_text(f"{public} {name}\n")

    def break_glass_keys(self) -> None:
        for host in HOSTS:
            passphrase = self.password(ONEPASSWORD, f"break_glass_{host}.passphrase")
            pkcs8 = self.work / f"break_glass_{host}.pem"
            public = self.keypair("break_glass", pkcs8, passphrase)
            # OpenSSH format, encrypted with the same passphrase, for ssh and 1Password.
            self.run("step", "crypto", "key", "format", str(pkcs8), "--ssh", "--password-file", str(passphrase),
                     "--out", str(self.path(ONEPASSWORD, f"break_glass_{host}.key")))
            self.path(PUBLIC, f"break_glass_{host}.pub").write_text(f"{public} break-glass@{host}\n")

    def jwk_provisioners(self) -> None:
        kty, crv = KEY_TYPES["jwk_provisioner"]
        for name, group in JWK_PROVISIONERS.items():
            password = self.password(group, f"{name}.password")
            encrypted_json = self.work / f"{name}.key.json"
            self.run("step", "crypto", "jwk", "create", str(self.path(PUBLIC, f"{name}.pub.json")),
                     str(encrypted_json), "--kty", kty, "--crv", crv, "--use", "sig",
                     "--password-file", str(password))
            # Compact form: the `encryptedKey` value of the provisioner in ca.json.
            compact = self.run("step", "crypto", "jose", "format", stdin=encrypted_json.read_text())
            self.path(PUBLIC, f"{name}.key.jwe").write_text(compact.strip() + "\n")

    def selfcheck(self) -> None:
        """Each SSH CA key signs a throwaway certificate (30 d, BR-12) with ssh-keygen."""
        askpass = self.work / "askpass"
        askpass.write_text(ASKPASS)
        askpass.chmod(0o700)
        (self.out / PUBLIC / "selfcheck").mkdir()
        for name, group in SSH_CA_KEYS.items():
            throwaway = self.work / f"selfcheck_{name}"
            self.run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "selfcheck", "-f", str(throwaway))
            host = ["-h", "-n", "ceremony-selfcheck.invalid"] if "_host_" in name else ["-n", "ceremony-selfcheck"]
            env = dict(self.env, SSH_ASKPASS=str(askpass), SSH_ASKPASS_REQUIRE="force",
                       CEREMONY_PASSWORD_FILE=str(self.path(group, f"{name}.password")))
            self.run("ssh-keygen", "-q", "-s", str(self.path(group, f"{name}.key")), *host,
                     "-I", f"ceremony-selfcheck-{name}", "-V", selfcheck_window(), f"{throwaway}.pub", env=env)
            cert = self.path(PUBLIC, f"selfcheck/{name}-cert.pub")
            shutil.move(f"{throwaway}-cert.pub", cert)
            listing = self.run("ssh-keygen", "-L", "-f", str(cert))
            signer = self.run("ssh-keygen", "-l", "-f", str(self.path(PUBLIC, f"{name}.pub"))).split()[1]
            if f"Signing CA: ED25519 {signer} " not in listing:
                raise CeremonyError(f"self-check: {name} certificate is not signed by {name}")

    def contract_fragment(self) -> None:
        lines = ["---", "# Public values from the key ceremony for inventories/shared/ssh_ca.yml."]
        for var, file in CONTRACT_VARS.items():
            lines.append(f"{var}: {json.dumps(self.path(PUBLIC, file).read_text().strip())}")
        self.path(PUBLIC, "ssh_ca.yml").write_text("\n".join(lines) + "\n")

    def manifest(self) -> None:
        groups = {
            group: {
                "store": STORE[group],
                "files": sorted(str(p.relative_to(self.out / group)) for p in (self.out / group).rglob("*") if p.is_file()),
            }
            for group in STORE
        }
        manifest = {
            "created": datetime.now(UTC).isoformat(timespec="seconds"),
            "key_types": {kind: " ".join(kc) for kind, kc in KEY_TYPES.items()},
            "validity": {"root_ca": "20 y", "intermediate_ca": "10 y", "selfcheck_certificates": "30 d (BR-12)"},
            "groups": groups,
        }
        (self.out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    def generate(self) -> None:
        for group in (self.out, self.work, *(self.out / g for g in STORE)):
            group.mkdir(exist_ok=True)
        self.x509()
        self.ssh_ca_keys()
        self.jwk_provisioners()
        self.break_glass_keys()
        self.selfcheck()
        shutil.rmtree(self.work)
        self.contract_fragment()
        self.manifest()
        for path in (self.out, *self.out.rglob("*")):
            path.chmod(0o700 if path.is_dir() else 0o600)


def wipe(out: Path) -> None:
    """Remove everything the ceremony wrote (keeps OUTPUT_DIR itself: it may be a mount)."""
    if out.is_dir():
        for child in out.iterdir():
            if child.is_dir():
                shutil.rmtree(child)
            else:
                child.unlink()


def summary(out: Path) -> str:
    public = out / PUBLIC
    lines = [f"Key ceremony output: {out}", ""]
    lines += [f"  {group + '/':18} {store}" for group, store in STORE.items()]
    lines += ["", f"Root fingerprint: {(public / 'root_ca.fingerprint').read_text().strip()}"]
    lines += [f"Public values for inventories/shared/ssh_ca.yml: {public / 'ssh_ca.yml'}"]
    lines += ["", f"Store each item as manifest.json says, then delete {out}."]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("output_dir", type=Path, help="new or empty directory outside every git repo")
    args = parser.parse_args(argv)
    try:
        out = check_output_dir(args.output_dir)
    except Refused as err:
        print(f"ssh-ca-ceremony: refused: {err}", file=sys.stderr)
        return 2
    missing = [t for t in ("step", "ssh-keygen") if shutil.which(t) is None]
    if missing:
        print(f"ssh-ca-ceremony: not on PATH: {', '.join(missing)}", file=sys.stderr)
        return 1
    os.umask(0o077)
    try:
        Ceremony(out).generate()
    except (CeremonyError, OSError, subprocess.TimeoutExpired) as err:
        wipe(out)
        print(f"ssh-ca-ceremony: {err}; removed the partial output", file=sys.stderr)
        return 1
    print(summary(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
