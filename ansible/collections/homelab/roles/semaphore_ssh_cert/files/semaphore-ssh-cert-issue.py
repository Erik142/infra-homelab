#!/usr/bin/python3 -I
"""Issue Semaphore's SSH certificate and publish it safely (semaphore_ssh_cert role).

Usage: semaphore-ssh-cert-issue CONFIG.json   (run by semaphore-ssh-cert.service)

Each run:
  1. removes generations whose certificate expired (except the published one) and
     leftovers of interrupted runs,
  2. fetches the CA root once, pinned to its fingerprint,
  3. creates a new Ed25519 key and gets a certificate from step-ca's Semaphore
     provisioner in a new build directory,
  4. checks the certificate (type, key ID, principal, source-address, still valid),
  5. renames the build directory to gen-<time>-<id> (root, 0711; the key alone belongs
     to the Semaphore container user, 0400),
  6. replaces the ssh_config fragment naming that generation's key and certificate in
     one rename.

Why: ssh reads IdentityFile and CertificateFile at different moments. Every generation
has its own files, never changed after publication; a reader parses the fragment once
and so gets one generation's pair. A generation is deleted only after its certificate
expired, so a reader that parsed the previous fragment still finds its files.

Any failure exits 1 and leaves the published pair in place; the unit's OnFailure= sends
the failure mail. The private key never leaves the output directory.

The script runs as root in a directory the container reads. The output directory must
be root's and writable by nobody else, so no other user can plant an entry; on top of
that no write, chown or chmod here follows a symlink (O_NOFOLLOW, O_EXCL).
"""

import fcntl
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

STEP_TIMEOUT = 120
FRAGMENT = "ssh_config"
KEY = "id_ed25519"
CERT_TYPE = "ssh-ed25519-cert-v01@openssh.com"
CONFIG_KEYS = {"ca_url", "ca_fingerprint", "provisioner", "password_file", "output_dir", "sources",
               "principal", "key_uid", "root_file"}
# Generation directories: root's, traversable by the container user, not listable.
DIR_MODE = 0o711
NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC


class IssuanceError(Exception):
    """A run that must fail without publishing anything."""


@dataclass(slots=True, frozen=True)
class Config:
    ca_url: str
    ca_fingerprint: str
    provisioner: str
    password_file: Path
    output_dir: Path
    sources: frozenset[str]
    principal: str
    key_uid: int
    root_file: Path


@dataclass(slots=True, frozen=True)
class Certificate:
    key_type: str
    kind: str
    key_id: str
    principals: list[str]
    options: dict[str, str]
    valid_to: datetime | None  # None: valid forever


def normalise_sources(sources: list[str]) -> set[str]:
    """Write each source the way step-ca writes source-address: bare addresses get /32 or /128."""
    return {s if "/" in s else s + ("/128" if ":" in s else "/32") for s in sources}


def load_config(path: Path) -> Config:
    raw = json.loads(path.read_text())
    if set(raw) != CONFIG_KEYS:
        raise IssuanceError(f"{path}: keys must be exactly {sorted(CONFIG_KEYS)}")
    if not isinstance(raw["key_uid"], int) or isinstance(raw["key_uid"], bool) or raw["key_uid"] <= 0:
        raise IssuanceError(f"{path}: key_uid must be a positive integer (the Semaphore container user)")
    return Config(raw["ca_url"], raw["ca_fingerprint"].lower(), raw["provisioner"], Path(raw["password_file"]),
                  Path(raw["output_dir"]), frozenset(normalise_sources(raw["sources"])), raw["principal"],
                  raw["key_uid"], Path(raw["root_file"]))


def run(argv: list[str]) -> str:
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=STEP_TIMEOUT, check=False)
    except subprocess.TimeoutExpired as err:
        raise IssuanceError(f"{argv[0]} {argv[1]} timed out after {STEP_TIMEOUT} s") from err
    if result.returncode != 0:
        raise IssuanceError(f"{' '.join(argv[:3])} failed (exit {result.returncode}): {result.stderr.strip()}")
    return result.stdout


def parse_listing(text: str) -> Certificate:
    """Parse `ssh-keygen -L` output."""
    fields: dict = {"principals": [], "options": {}, "valid_to": None}
    block = None
    for raw in text.splitlines():
        line = raw.strip()
        if match := re.match(r"Type: (\S+) (user|host) certificate$", line):
            fields["key_type"], fields["kind"] = match.groups()
        elif match := re.match(r'Key ID: "(.*)"$', line):
            fields["key_id"] = match.group(1)
        elif match := re.match(r"Valid: from \S+ to (\S+)$", line):
            fields["valid_to"] = datetime.fromisoformat(match.group(1))
        elif line.startswith(("Principals:", "Critical Options:", "Extensions:", "Signing CA:", "Serial:")):
            block = line.split(":", 1)[0]
        elif line and line != "(none)" and block == "Principals":
            fields["principals"].append(line)
        elif line and line != "(none)" and block == "Critical Options":
            name, _, value = line.partition(" ")
            fields["options"][name] = value
    try:
        return Certificate(fields["key_type"], fields["kind"], fields["key_id"], fields["principals"],
                           fields["options"], fields["valid_to"])
    except KeyError as err:
        raise IssuanceError(f"cannot read the certificate: no {err.args[0]}") from err


def read_certificate(path: Path) -> Certificate:
    return parse_listing(run(["ssh-keygen", "-L", "-f", str(path)]))


def check_certificate(cert: Certificate, principal: str, sources: set[str], now: datetime) -> None:
    """Refuse a certificate that is not exactly what the Semaphore provisioner must issue."""
    problems = []
    if cert.key_type != CERT_TYPE:
        problems.append(f"type {cert.key_type}, expected {CERT_TYPE}")
    if cert.kind != "user":
        problems.append(f"{cert.kind} certificate, expected user")
    if cert.key_id != principal:
        problems.append(f"key ID {cert.key_id!r}, expected {principal!r}")
    if cert.principals != [principal]:
        problems.append(f"principals {cert.principals}, expected [{principal!r}]")
    if set(cert.options) != {"source-address"}:
        problems.append(f"critical options {sorted(cert.options)}, expected only source-address")
    elif set(cert.options["source-address"].split(",")) != sources:
        problems.append(f"source-address {cert.options['source-address']}, expected {','.join(sorted(sources))}")
    if cert.valid_to is not None and cert.valid_to <= now:
        problems.append(f"expired at {cert.valid_to.isoformat()}")
    if problems:
        raise IssuanceError("certificate refused, not published: " + "; ".join(problems))


def check_output_dir(out: Path, owner: int = 0) -> None:
    """Refuse an output directory another user could plant entries in (or a symlink to one)."""
    try:
        info = os.lstat(out)
    except FileNotFoundError as err:
        raise IssuanceError(f"output directory {out} is missing (the role and its tmpfiles entry create it)") from err
    if not stat.S_ISDIR(info.st_mode):
        raise IssuanceError(f"output directory {out} is not a directory (a symlink?)")
    if info.st_uid != owner or info.st_mode & 0o022:
        raise IssuanceError(f"output directory {out} must belong to uid {owner} and be writable by it only "
                            f"(found uid {info.st_uid}, mode {stat.S_IMODE(info.st_mode):04o})")


def published_generation(out: Path) -> str | None:
    """Name of the generation the fragment names, or None before the first publication."""
    try:
        fd = os.open(out / FRAGMENT, os.O_RDONLY | NOFOLLOW)
    except FileNotFoundError:
        return None
    with os.fdopen(fd) as fragment:
        text = fragment.read()
    match = re.search(r"^IdentityFile (\S+)$", text, re.MULTILINE)
    return Path(match.group(1)).parent.name if match else None


def expired(generation: Path, now: datetime) -> bool:
    """True when the certificate expired, or is missing or unreadable."""
    try:
        cert = read_certificate(generation / f"{KEY}-cert.pub")
    except IssuanceError:
        return True
    return cert.valid_to is not None and cert.valid_to <= now


def remove_stale(out: Path, now: datetime) -> None:
    """Delete leftover build directories and expired generations, never the published one (FR-15, FR-16)."""
    current = published_generation(out)
    for path in sorted(out.iterdir()):
        if path.is_symlink() or not path.is_dir():
            continue
        stale = path.name.startswith(".tmp-gen-") or (
            path.name.startswith("gen-") and path.name != current and expired(path, now))
        if stale:
            shutil.rmtree(path)
            print(f"removed {path.name}")


def ensure_root(cfg: Config) -> None:
    """Fetch the CA root once; step refuses a root that does not have the pinned fingerprint."""
    if cfg.root_file.exists():
        if run(["step", "certificate", "fingerprint", str(cfg.root_file)]).strip().lower() == cfg.ca_fingerprint:
            return
    tmp = cfg.root_file.with_name(cfg.root_file.name + ".new")
    run(["step", "ca", "root", str(tmp), "--force", f"--ca-url={cfg.ca_url}", f"--fingerprint={cfg.ca_fingerprint}"])
    tmp.replace(cfg.root_file)


def issue(cfg: Config, build: Path) -> None:
    run(["step", "ssh", "certificate", cfg.principal, str(build / KEY),
         f"--provisioner={cfg.provisioner}", f"--provisioner-password-file={cfg.password_file}",
         "--kty", "OKP", "--crv", "Ed25519", "--no-password", "--insecure", "--no-agent", "--force",
         f"--ca-url={cfg.ca_url}", f"--root={cfg.root_file}"])


def set_mode(path: Path, mode: int, uid: int = -1, directory: bool = False) -> None:
    """chmod (and chown to uid) through a descriptor opened without following a symlink."""
    fd = os.open(path, os.O_RDONLY | NOFOLLOW | (os.O_DIRECTORY if directory else 0))
    try:
        if uid != -1:
            os.fchown(fd, uid, -1)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def write_fragment(out: Path, generation: Path) -> None:
    """Replace the fragment in one rename; the new file is created, never opened through a link."""
    tmp = out / f".{FRAGMENT}.new"
    tmp.unlink(missing_ok=True)  # unlink removes a symlink itself, never its target
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW, 0o400)
    with os.fdopen(fd, "w") as fragment:
        fragment.write(f"# Written by semaphore-ssh-cert.service; replaced every cycle in one rename.\n"
                       f"IdentityFile {generation}/{KEY}\nCertificateFile {generation}/{KEY}-cert.pub\n")
        os.fchmod(fragment.fileno(), 0o444)
    os.replace(tmp, out / FRAGMENT)


def publish(out: Path, build: Path, now: datetime, key_uid: int) -> Path:
    """Make the build directory a generation, then point the fragment at it in one rename (FR-13, FR-14).

    Only the private key belongs to key_uid (the container user); it can read but not
    replace it. Public key, certificate, fragment and directories stay root's.
    """
    set_mode(build / KEY, 0o400, uid=key_uid)
    for name in (f"{KEY}.pub", f"{KEY}-cert.pub"):
        set_mode(build / name, 0o444)
    set_mode(build, DIR_MODE, directory=True)
    generation = out / f"gen-{now.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(4)}"
    os.rename(build, generation)
    write_fragment(out, generation)
    return generation


def main(config_path: str) -> int:
    os.umask(0o077)
    try:
        cfg = load_config(Path(config_path))
        check_output_dir(cfg.output_dir)
        with (cfg.root_file.parent / "lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            remove_stale(cfg.output_dir, datetime.now())
            ensure_root(cfg)
            build = cfg.output_dir / f".tmp-gen-{secrets.token_hex(4)}"
            build.mkdir(mode=0o700)
            try:
                issue(cfg, build)
                cert = read_certificate(build / f"{KEY}-cert.pub")
                check_certificate(cert, cfg.principal, set(cfg.sources), datetime.now())
                generation = publish(cfg.output_dir, build, datetime.now(timezone.utc), cfg.key_uid)
            finally:
                shutil.rmtree(build, ignore_errors=True)
    except (IssuanceError, OSError, ValueError) as err:
        print(f"semaphore-ssh-cert: {err}", file=sys.stderr)
        return 1
    print(f"published {generation.name}: valid to {cert.valid_to}, source-address {cert.options['source-address']}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: semaphore-ssh-cert-issue CONFIG.json")
    sys.exit(main(sys.argv[1]))
