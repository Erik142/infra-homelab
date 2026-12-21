"""Tests for Semaphore's use of the SSH certificate (T-10).

reqs/ssh-certificates-step-ca.md FR-14, FR-18, FR-19. The semaphore role runs Podman and
has no molecule scenario (coverage.yml), so its templates are rendered here with Jinja2,
the way Ansible renders them (the templates use plain Jinja2 only).

test_semaphore_strict_host_check runs the real Semaphore image (digest-pinned, the one
ops runs) under Semaphore's Ansible environment against two sshd containers: one with a
host certificate from the trusted host CA, one from another CA. It needs docker, the
Semaphore image and the ssh-certs molecule image (sshd), so it runs only with
SEMAPHORE_SSH_DOCKER_TEST=1:
  SEMAPHORE_SSH_DOCKER_TEST=1 python3 -m unittest discover -s scripts/tests -p test_semaphore_ssh.py -v

Run: python3 -m unittest discover -s scripts/tests   (from ansible/; stdlib, PyYAML, Jinja2)
"""

import configparser
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
import uuid
from pathlib import Path

import jinja2
import yaml

ANSIBLE = Path(__file__).resolve().parents[2]
COLLECTION = ANSIBLE / "collections" / "homelab"
ROLE = COLLECTION / "roles" / "semaphore"
PLAYBOOKS = COLLECTION / "playbooks"
INVENTORIES = ANSIBLE / "inventories"
CONTRACT = INVENTORIES / "shared" / "ssh_ca.yml"
HOSTS = ["nas", "ops", "ci", "edge"]
OUTPUT_DIR = "/run/semaphore-ssh-cert"
SEMAPHORE_UID = 1001
DROPIN = "/etc/ssh/ssh_config.d/00-ssh-ca.conf"
KNOWN_HOSTS = "/etc/ssh/ssh_known_hosts_ca"
# The image's own drop-in that the role's drop-in must sort before (T-01 spike, C7).
IMAGE_DROPIN = "semaphore.conf"
SEMAPHORE_IMAGE = "docker.io/semaphoreui/semaphore@sha256:c547d31cba238bee4a9f2b5eec9d0f42b2d5ecb399377a2e63008500d74fbf3a"
SSHD_IMAGE = os.environ.get("SEMAPHORE_SSH_SSHD_IMAGE", "homelab-molecule:ssh-certs")
# FR-19: tag each Semaphore template must skip, per playbook.
REQUIRED_SKIP_TAGS = {
    "nas": {"ssh_host_cert_bootstrap", "step_ca"},
    "ops": {"ssh_host_cert_bootstrap", "semaphore_ssh_cert", "semaphore", "zerotier"},
    "ci": {"ssh_host_cert_bootstrap"},
    "edge": {"ssh_host_cert_bootstrap"},
}


def load(path: Path):
    return yaml.safe_load(path.read_text()) or {}


def render(template: str, **context) -> str:
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(ROLE / "templates"), keep_trailing_newline=True,
                             trim_blocks=True, undefined=jinja2.StrictUndefined)
    # Ansible's `bool` filter, for the values a template passes through it.
    env.globals["ansible_managed"] = "Ansible managed"
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).lower() in {"true", "yes", "on", "1"}
    return env.get_template(template).render(**context)


def quadlet_context(enabled: bool) -> dict:
    defaults = load(ROLE / "defaults" / "main.yml")
    defaults.update({
        "semaphore_data_dir": "/opt/podman/semaphore",
        "semaphore_network_subnet": "172.29.30.0/24",
        "semaphore_ssh_ca_enabled": enabled,
        "semaphore_ssh_ca_dir": OUTPUT_DIR,
    })
    return defaults


def volumes(quadlet: str) -> list[str]:
    return [line.removeprefix("Volume=") for line in quadlet.splitlines() if line.startswith("Volume=")]


def render_str(text, context: dict):
    """Render one task argument the way Ansible would (plain Jinja2 is enough here)."""
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).lower() in {"true", "yes", "on", "1"}
    return env.from_string(str(text)).render(**context)


def walk_tasks(path: Path, tasks: list | None = None):
    """Every task of a tasks file, following import_tasks/include_tasks and blocks."""
    for task in load(path) if tasks is None else tasks:
        key = next((k for k in ("ansible.builtin.import_tasks", "ansible.builtin.include_tasks") if k in task), None)
        if key:
            yield from walk_tasks(path.parent / task[key])
            continue
        for section in ("block", "rescue", "always"):
            yield from walk_tasks(path, task.get(section, []))
        yield task


def loop_items(task: dict, context: dict) -> list:
    items = task.get("loop", [])
    if isinstance(items, str):
        items = yaml.safe_load(render_str(items, context))
    # Ansible templates loop items too.
    return [render_str(i, context) if isinstance(i, str) else i for i in items]


def task_applies(task: dict, context: dict) -> bool:
    """False only for a `when` that is decidable from the context and false."""
    conditions = task.get("when", [])
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).lower() in {"true", "yes", "on", "1"}
    for condition in [conditions] if isinstance(conditions, str) else conditions:
        try:
            if not env.compile_expression(condition)(**context):
                return False
        except jinja2.UndefinedError:
            continue  # depends on a registered result: count the task as creating its path
    return True


def role_created_paths(context: dict) -> set[str]:
    """Paths the semaphore role's tasks create (file state directory/touch, template, copy dest)."""
    created = set()
    for task in walk_tasks(ROLE / "tasks" / "main.yml"):
        if not task_applies(task, context):
            continue
        if "ansible.builtin.file" in task:
            args, key = task["ansible.builtin.file"], "path"
            if args.get("state") not in ("directory", "touch"):
                continue
        elif "ansible.builtin.template" in task:
            args, key = task["ansible.builtin.template"], "dest"
        elif "ansible.builtin.copy" in task:
            args, key = task["ansible.builtin.copy"], "dest"
        else:
            continue
        for item in loop_items(task, context) or [None]:
            created.add(render_str(args[key], dict(context, item=item)))
    return created


def known_hosts_generator():
    spec = importlib.util.spec_from_file_location("ssh_known_hosts", ANSIBLE / "scripts" / "ssh-known-hosts.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def throwaway_key(directory: Path, name: str) -> str:
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(directory / name)],
                   check=True, timeout=30)
    return (directory / f"{name}.pub").read_text().strip()


class Quadlet(unittest.TestCase):
    """FR-14: the published pair reaches the container read-only; disabled = unchanged."""

    def test_disabled_quadlet_mounts_only_config_and_data(self):
        got = volumes(render("semaphore.container.j2", **quadlet_context(False)))
        self.assertEqual(got, [
            "/opt/podman/semaphore/config.json:/etc/semaphore/config.json:Z",
            "/opt/podman/semaphore/data:/var/lib/semaphore:Z",
        ])

    def test_enabled_quadlet_mounts_pair_dropin_and_known_hosts_read_only(self):
        got = volumes(render("semaphore.container.j2", **quadlet_context(True)))
        self.assertEqual(got[2:], [
            f"{OUTPUT_DIR}:{OUTPUT_DIR}:ro,z",
            f"/opt/podman/semaphore/ssh/00-ssh-ca.conf:{DROPIN}:ro,Z",
            f"/opt/podman/semaphore/ssh/ssh_known_hosts_ca:{KNOWN_HOSTS}:ro,Z",
        ])

    def test_enabled_adds_only_the_three_volume_lines(self):
        def settings(enabled: bool) -> list[str]:
            text = render("semaphore.container.j2", **quadlet_context(enabled))
            return [line for line in text.splitlines() if line and not line.startswith("#")]

        disabled, enabled = settings(False), settings(True)
        self.assertEqual([line for line in enabled if line not in disabled], [f"Volume={v}" for v in volumes(
            render("semaphore.container.j2", **quadlet_context(True)))[2:]])
        self.assertEqual([line for line in enabled if line in disabled], disabled)

    def test_disabled_quadlet_has_no_ssh_certificate_text(self):
        text = render("semaphore.container.j2", **quadlet_context(False))
        self.assertNotIn("ssh", text.lower())

    def test_every_enabled_volume_source_is_created_by_the_role(self):
        """A Volume= source the role never creates makes Podman refuse to start the container."""
        context = quadlet_context(True)
        sources = [v.split(":")[0] for v in volumes(render("semaphore.container.j2", **context))]
        created = role_created_paths(context)
        self.assertEqual([s for s in sources if s not in created], [])
        self.assertEqual(len(sources), 5)


class RoleTasks(unittest.TestCase):
    """The semaphore role's side of the output directory (items: root-owned, removed when off)."""

    def tasks(self) -> list[dict]:
        return list(walk_tasks(ROLE / "tasks" / "main.yml"))

    def test_output_dir_is_root_owned_0711(self):
        context = dict(quadlet_context(True), item=None)
        dirs = [t["ansible.builtin.file"] for t in self.tasks() if "ansible.builtin.file" in t
                and render_str(t["ansible.builtin.file"]["path"], context) == OUTPUT_DIR
                and t["ansible.builtin.file"].get("state") == "directory"]
        self.assertEqual([(d["owner"], d["group"], d["mode"]) for d in dirs], [("root", "root", "0711")])

    def test_disabled_removes_the_output_dir_and_the_ssh_dir(self):
        context = quadlet_context(False)
        removed = set()
        for task in self.tasks():
            args = task.get("ansible.builtin.file", {})
            if args.get("state") == "absent":
                for item in loop_items(task, context) or [None]:
                    removed.add(render_str(args["path"], dict(context, item=item)))
        self.assertLessEqual({OUTPUT_DIR, "/opt/podman/semaphore/ssh"}, removed)

    def test_no_tmpfiles_entry_here(self):
        """The issuance role owns the output directory's tmpfiles entry (it creates the directory)."""
        self.assertFalse((ROLE / "templates" / "semaphore-ssh-cert.tmpfiles.j2").exists())
        dests = [str(t.get(m, {}).get(k, "")) for t in self.tasks()
                 for m, k in (("ansible.builtin.template", "dest"), ("ansible.builtin.copy", "dest"),
                              ("ansible.builtin.file", "path"))]
        self.assertEqual([d for d in dests if "tmpfiles" in d], [])


class SshConfigDropin(unittest.TestCase):
    """FR-18: strict checking against the @cert-authority file, the published pair included."""

    def test_dropin_sorts_before_the_image_dropin(self):
        self.assertLess(Path(DROPIN).name, IMAGE_DROPIN)

    def test_dropin_includes_the_fragment_and_forces_strict_checking(self):
        text = render("ssh-ca.conf.j2", semaphore_ssh_ca_dir=OUTPUT_DIR)
        lines = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]
        self.assertEqual(lines, [
            f"Include {OUTPUT_DIR}/ssh_config",
            "Host *",
            "StrictHostKeyChecking yes",
            f"UserKnownHostsFile {KNOWN_HOSTS}",
            f"GlobalKnownHostsFile {KNOWN_HOSTS}",
        ])

    def test_known_hosts_equals_the_workstation_lines(self):
        contract = load(CONTRACT)
        with tempfile.TemporaryDirectory() as tmp:
            contract["ssh_ca_host_ca_key_active"] = throwaway_key(Path(tmp), "active")
            contract["ssh_ca_host_ca_key_standby"] = throwaway_key(Path(tmp), "standby")
        text = render("ssh_known_hosts_ca.j2", semaphore_ssh_ca_hosts=contract["ssh_ca_hosts"],
                      semaphore_ssh_ca_host_ca_keys=[contract["ssh_ca_host_ca_key_active"],
                                                     contract["ssh_ca_host_ca_key_standby"]])
        got = [line.split()[:4] for line in text.splitlines() if line and not line.startswith("#")]
        want = [line.split()[:4] for line in known_hosts_generator().lines(contract)]
        self.assertEqual(got, want)
        self.assertEqual(len(got), 2)

    def known_hosts_pair(self, revoked_count: int):
        """Semaphore's rendered lines and the workstation script's lines for the same contract."""
        contract = load(CONTRACT)
        with tempfile.TemporaryDirectory() as tmp:
            contract["ssh_ca_host_ca_key_active"] = throwaway_key(Path(tmp), "active")
            contract["ssh_ca_host_ca_key_standby"] = throwaway_key(Path(tmp), "standby")
            old = [throwaway_key(Path(tmp), f"old{n}") for n in range(revoked_count)]
        context = {"semaphore_ssh_ca_hosts": contract["ssh_ca_hosts"],
                   "semaphore_ssh_ca_host_ca_keys": [contract["ssh_ca_host_ca_key_active"],
                                                     contract["ssh_ca_host_ca_key_standby"]]}
        if old:
            context["semaphore_ssh_ca_revoked_host_ca_keys"] = old
        text = render("ssh_known_hosts_ca.j2", **context)
        got = [line.split()[:4] for line in text.splitlines() if line and not line.startswith("#")]
        want = [line.split()[:4] for line in known_hosts_generator().lines(contract, revoked=old)]
        return got, want, old

    def test_revoked_host_ca_keys_render_before_the_cert_authority_lines_like_the_script(self):
        got, want, old = self.known_hosts_pair(revoked_count=2)
        self.assertEqual(got, want)
        self.assertEqual([line[:2] for line in got[:2]], [["@revoked", "*"]] * 2)
        self.assertEqual([line[3] for line in got[:2]], [key.split()[1] for key in old])
        self.assertEqual({line[0] for line in got[2:]}, {"@cert-authority"})
        self.assertEqual(len(got), 4)

    def test_no_revoked_keys_render_only_cert_authority_lines(self):
        got, want, _ = self.known_hosts_pair(revoked_count=0)
        self.assertEqual(got, want)
        self.assertEqual({line[0] for line in got}, {"@cert-authority"})

    def test_revoked_default_is_empty_in_role_and_ops_inventory(self):
        self.assertEqual(load(ROLE / "defaults" / "main.yml")["semaphore_ssh_ca_revoked_host_ca_keys"], [])
        ops = load(INVENTORIES / "ops" / "group_vars" / "all" / "semaphore_ssh_cert.yml")
        self.assertEqual(ops["semaphore_ssh_ca_revoked_host_ca_keys"], [])
        spec = load(ROLE / "meta" / "argument_specs.yml")["argument_specs"]["main"]["options"]
        self.assertEqual(spec["semaphore_ssh_ca_revoked_host_ca_keys"]["type"], "list")

    def test_script_refuses_a_revoked_value_that_is_not_a_public_key(self):
        with self.assertRaises(ValueError):
            known_hosts_generator().revoked_lines(["not a key"])


class StrictHostKeyCheckingInventory(unittest.TestCase):
    """FR-18: ansible_host_key_checking outranks Semaphore's ANSIBLE_HOST_KEY_CHECKING=False."""

    def test_every_inventory_sets_it_once_in_vars(self):
        for host in HOSTS:
            gv = INVENTORIES / host / "group_vars" / "all"
            definers = sorted(p.name for p in gv.glob("*.yml")
                              if p.name != "vault.yml" and "ansible_host_key_checking" in load(p))
            with self.subTest(host=host):
                self.assertEqual(definers, ["vars.yml"])
                self.assertIs(load(gv / "vars.yml")["ansible_host_key_checking"], True)


class SkipTags(unittest.TestCase):
    """test_semaphore_runs_skip_ca_issuance_bootstrap, repo half (FR-19)."""

    def playbook_tags(self, host: str) -> set[str]:
        tags = set()
        for play in load(PLAYBOOKS / f"{host}.yml"):
            for role in play.get("roles", []):
                tags.update(role.get("tags", []))
        return tags

    def test_every_skipped_tag_exists_in_its_playbook(self):
        bootstrap = (COLLECTION / "roles" / "ssh_certificates" / "tasks" / "main.yml").read_text()
        self.assertIn("tags: [never, ssh_host_cert_bootstrap]", bootstrap)
        for host, tags in REQUIRED_SKIP_TAGS.items():
            role_tags = tags - {"ssh_host_cert_bootstrap"}
            with self.subTest(host=host):
                self.assertLessEqual(role_tags, self.playbook_tags(host))
                self.assertIn("ssh_certificates", self.playbook_tags(host))

    def test_readme_lists_each_template_skip_tags_and_key_store_none(self):
        readme = (ROLE / "README.md").read_text()
        rows = {}
        for line in readme.splitlines():
            cells = [c.strip(" `") for c in line.strip().strip("|").split("|")]
            if len(cells) == 3 and cells[0] in HOSTS:
                rows[cells[0]] = (set(cells[1].split(",")), cells[2])
        self.assertEqual({h: r[0] for h, r in rows.items()}, REQUIRED_SKIP_TAGS)
        self.assertEqual({r[1] for r in rows.values()}, {"None"})


def docker(*args: str, check: bool = True, timeout: int = 300, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check, timeout=timeout, **kw)


@unittest.skipUnless(os.environ.get("SEMAPHORE_SSH_DOCKER_TEST") == "1",
                     "real-image test; run with SEMAPHORE_SSH_DOCKER_TEST=1 (docker, Semaphore and ssh-certs images)")
class StrictHostCheckRealImage(unittest.TestCase):
    """test_semaphore_strict_host_check (FR-18) against the real Semaphore image."""

    def setUp(self):
        self.tag = f"t10-{uuid.uuid4().hex[:8]}"
        self.work = Path(tempfile.mkdtemp(prefix="t10-"))
        self.addCleanup(shutil.rmtree, self.work, True)
        self.net = self.tag
        docker("network", "create", self.net)
        self.addCleanup(docker, "network", "rm", self.net, check=False)
        keys = {n: throwaway_key(self.work, n) for n in ["host_ca", "host_ca_standby", "foreign_ca", "user_ca",
                                                         "good_host", "foreign_host", "semaphore"]}
        self.keys = keys
        self.sign("host_ca", "good_host", "-h", "-I", "good", "-n", "good.test")
        self.sign("foreign_ca", "foreign_host", "-h", "-I", "foreign", "-n", "foreign.test")
        self.sign("user_ca", "semaphore", "-I", "semaphore", "-n", "semaphore", "-V", "-5m:+1h")
        for name, host_key in [("good.test", "good_host"), ("foreign.test", "foreign_host")]:
            self.start_sshd(name, host_key)
        self.start_semaphore()

    def sign(self, ca: str, key: str, *args: str) -> None:
        subprocess.run(["ssh-keygen", "-q", "-s", str(self.work / ca), *args, str(self.work / f"{key}.pub")],
                       check=True, timeout=30)

    def start_sshd(self, alias: str, host_key: str) -> None:
        name = f"{self.tag}-{alias.split('.')[0]}"
        srv = self.work / name
        srv.mkdir()
        shutil.copy(self.work / host_key, srv / "host_key")
        shutil.copy(self.work / f"{host_key}-cert.pub", srv / "host_key-cert.pub")
        shutil.copy(self.work / "user_ca.pub", srv / "user_ca.pub")
        (srv / "principals").write_text("semaphore\n")
        (srv / "sshd_config").write_text(
            "HostKey /srv/host_key\nHostCertificate /srv/host_key-cert.pub\nTrustedUserCAKeys /srv/user_ca.pub\n"
            "AuthorizedPrincipalsFile /srv/principals\nPermitRootLogin prohibit-password\n"
            "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPidFile /run/sshd-test.pid\n")
        docker("create", "--name", name, "--network", self.net, "--network-alias", alias,
               "--entrypoint", "/usr/sbin/sshd", SSHD_IMAGE, "-D", "-e", "-f", "/srv/sshd_config")
        self.addCleanup(docker, "rm", "-f", name, check=False)
        docker("cp", f"{srv}/.", f"{name}:/srv/")
        docker("start", name)
        docker("exec", name, "sh", "-c", "chown -R root:root /srv && chmod 0600 /srv/host_key")

    def start_semaphore(self) -> None:
        self.sem = f"{self.tag}-semaphore"
        docker("run", "-d", "--name", self.sem, "--network", self.net, "--entrypoint", "sleep",
               SEMAPHORE_IMAGE, "infinity")
        self.addCleanup(docker, "rm", "-f", self.sem, check=False)
        stage = self.work / "sem"
        (stage / "pair" / "gen-test").mkdir(parents=True)
        shutil.copy(self.work / "semaphore", stage / "pair" / "gen-test" / "id_ed25519")
        shutil.copy(self.work / "semaphore-cert.pub", stage / "pair" / "gen-test" / "id_ed25519-cert.pub")
        (stage / "pair" / "ssh_config").write_text(
            f"IdentityFile {OUTPUT_DIR}/gen-test/id_ed25519\nCertificateFile {OUTPUT_DIR}/gen-test/id_ed25519-cert.pub\n")
        (stage / "00-ssh-ca.conf").write_text(render("ssh-ca.conf.j2", semaphore_ssh_ca_dir=OUTPUT_DIR))
        hosts = {"good": {"connection_names": ["good.test"]}, "foreign": {"connection_names": ["foreign.test"]}}
        (stage / "known_hosts").write_text(render(
            "ssh_known_hosts_ca.j2", semaphore_ssh_ca_hosts=hosts,
            semaphore_ssh_ca_host_ca_keys=[self.keys["host_ca"], self.keys["host_ca_standby"]]))
        self.write_project(stage / "project")
        docker("cp", f"{stage}/pair/.", f"{self.sem}:{OUTPUT_DIR}/")
        docker("cp", f"{stage}/00-ssh-ca.conf", f"{self.sem}:{DROPIN}")
        docker("cp", f"{stage}/known_hosts", f"{self.sem}:{KNOWN_HOSTS}")
        docker("cp", f"{stage}/project/.", f"{self.sem}:/tmp/project/")
        # The issuance's layout: directories and public files root's, only the key uid 1001's.
        docker("exec", "-u", "0", self.sem, "sh", "-c",
               f"chown -R root:root {OUTPUT_DIR} && chown -R {SEMAPHORE_UID}:0 /tmp/project"
               f" && chmod 0711 {OUTPUT_DIR} {OUTPUT_DIR}/gen-test"
               f" && chmod 0444 {OUTPUT_DIR}/ssh_config {OUTPUT_DIR}/gen-test/id_ed25519-cert.pub"
               f" && chown {SEMAPHORE_UID}:0 {OUTPUT_DIR}/gen-test/id_ed25519 && chmod 0400 {OUTPUT_DIR}/gen-test/id_ed25519"
               f" && chown root:root {DROPIN} {KNOWN_HOSTS} && chmod 0644 {DROPIN} {KNOWN_HOSTS}")

    def write_project(self, project: Path) -> None:
        """Inventory with ops' real ansible_host_key_checking, ansible.cfg with the repo's SSH settings."""
        project.mkdir()
        value = load(INVENTORIES / "ops" / "group_vars" / "all" / "vars.yml")["ansible_host_key_checking"]
        inventory = {"all": {"hosts": {"good": {"ansible_host": "good.test"}, "foreign": {"ansible_host": "foreign.test"}},
                             "vars": {"ansible_user": "root", "ansible_python_interpreter": "/usr/bin/python3",
                                      "ansible_host_key_checking": value}}}
        (project / "inventory.yml").write_text(json.dumps(inventory))
        repo_cfg = configparser.ConfigParser(interpolation=None)
        repo_cfg.read(ANSIBLE / "ansible.cfg")
        cfg = configparser.ConfigParser(interpolation=None)
        cfg["defaults"] = {"host_key_checking": repo_cfg["defaults"]["host_key_checking"]}
        cfg["ssh_connection"] = dict(repo_cfg["ssh_connection"])
        with (project / "ansible.cfg").open("w") as fh:
            cfg.write(fh)

    def ping(self, *extra: str) -> str:
        # Semaphore's environment: it exports ANSIBLE_HOST_KEY_CHECKING=False for every run.
        result = docker("exec", "-w", "/tmp/project", "-e", "ANSIBLE_HOST_KEY_CHECKING=False", self.sem,
                        "ansible", "all", "-i", "inventory.yml", "-m", "ansible.builtin.ping", *extra, check=False)
        return result.stdout + result.stderr

    def test_semaphore_strict_host_check(self):
        out = self.ping()
        self.assertIn("good | SUCCESS", out)
        self.assertIn("foreign | UNREACHABLE", out)
        self.assertIn("Host key verification failed", out)
        # Control: without the inventory variable, Ansible's -o StrictHostKeyChecking=no wins
        # and the foreign host is accepted. No ControlPersist master to foreign exists yet.
        control = self.ping("-e", "ansible_host_key_checking=false")
        self.assertIn("foreign | SUCCESS", control)


if __name__ == "__main__":
    unittest.main()
