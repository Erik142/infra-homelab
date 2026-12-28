"""Static tests for the step_ca role and its nas wiring (T-06).

reqs/ssh-certificates-step-ca.md FR-01..05, FR-42, FR-43, FR-51..56, FR-64. The running
CA (real step-ca binary, the rendered ca.json and templates, provisioner limits, the
reload watchdog, unit failure mail) is tested in the molecule scenario ssh-certs
(verify_ca.yml). These tests check what can be read from the repo alone.

Run: python3 -m unittest discover -s scripts/tests   (from ansible/; stdlib, PyYAML and
Jinja2, which ansible-core depends on)
"""

import ipaddress
import re
import unittest
from pathlib import Path

import jinja2
import yaml

ANSIBLE = Path(__file__).resolve().parents[2]
ROLE = ANSIBLE / "collections" / "homelab" / "roles" / "step_ca"
NOTIFY_FAILURE_DEFAULTS = ANSIBLE / "collections" / "homelab" / "roles" / "notify_failure" / "defaults" / "main.yml"
NAS = ANSIBLE / "inventories" / "nas" / "group_vars" / "all"
QUADLET = ROLE / "templates" / "step-ca.container.j2"
# T-01 spike: Smallstep CA 0.31.0, multi-arch index digest.
IMAGE = "docker.io/smallstep/step-ca@sha256:6ff9152b060fda4002b866be24f483d2ec306e73ddcf5be7a6b0dea0c4da296a"
PROVISIONERS = [("OIDC", "owner"), ("JWK", "semaphore"), ("JWK", "host-bootstrap"), ("SSHPOP", "sshpop")]
SSH_TEMPLATES = {"owner": "owner-ssh.tpl", "semaphore": "semaphore-ssh.tpl", "host-bootstrap": "host-bootstrap-ssh.tpl"}
CA_PORT = 9000
ALLOWED_SOURCES = ["10.10.0.0/16", "10.243.0.0/16"]
# Every input the role must refuse to run without (fails naming the variable).
REQUIRED_INPUTS = {
    "step_ca_owner_subject",
    "step_ca_owner_email",
    "step_ca_owner_mac_address",
    "step_ca_oidc_client_id",
    "step_ca_oidc_client_secret",
    "step_ca_oidc_configuration_endpoint",
    "step_ca_root_fingerprint",
    "step_ca_root_certificate",
    "step_ca_intermediate_certificate",
    "step_ca_intermediate_key",
    "step_ca_intermediate_password",
    "step_ca_ssh_user_ca_key",
    "step_ca_ssh_user_ca_password",
    "step_ca_ssh_host_ca_key",
    "step_ca_ssh_host_ca_password",
    "step_ca_ssh_user_ca_public_key",
    "step_ca_ssh_host_ca_public_key",
    "step_ca_semaphore_provisioner_key",
    "step_ca_semaphore_provisioner_encrypted_key",
    "step_ca_host_bootstrap_provisioner_key",
    "step_ca_host_bootstrap_provisioner_encrypted_key",
}


def load(path: Path):
    return yaml.safe_load(path.read_text()) or {}


def role_vars() -> dict:
    return load(ROLE / "vars" / "main.yml")


def role_defaults() -> dict:
    return load(ROLE / "defaults" / "main.yml")


def provisioners() -> list[dict]:
    return role_vars()["step_ca_provisioners"]


def quadlet_lines() -> list[str]:
    return [line.strip() for line in QUADLET.read_text().splitlines()]


def unit_section(text: str, section: str) -> list[str]:
    """Lines of one [Section] of a systemd unit (template) text."""
    out, current = [], None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current = stripped[1:-1]
        elif current == section and stripped and not stripped.startswith("#"):
            out.append(stripped)
    return out


def regex_replace(value: str, pattern: str, replacement: str) -> str:
    """Ansible's regex_replace, enough for the inventory expressions under test.

    Plain Jinja2 decodes '\\1' in a string literal to chr(1); Ansible keeps the backslash.
    Map chr(1)..chr(9) back to group references so the expressions behave as in Ansible.
    """
    replacement = re.sub(r"[\x01-\x09]", lambda m: "\\" + str(ord(m.group())), replacement)
    return re.sub(pattern, replacement, value)


def render(expression, context: dict):
    """Evaluate an inventory Jinja expression the way Ansible does (native types)."""
    if not isinstance(expression, str) or "{{" not in expression:
        return expression
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    env.filters["regex_replace"] = regex_replace
    env.filters["bool"] = lambda v: v if isinstance(v, bool) else str(v).lower() in ("true", "yes", "1")
    env.filters["default"] = lambda v, d="", _b=False: d if isinstance(v, jinja2.Undefined) or (_b and not v) else v
    text = env.from_string(expression.strip()).render(**context)
    return yaml.safe_load(text)


def nas_vars() -> dict:
    merged: dict = {}
    for path in sorted(NAS.glob("*.yml")):
        if path.name.startswith("vault"):
            continue
        merged.update(load(path))
    return merged


def nas_context(step_ca_enabled: bool) -> dict:
    gv = nas_vars()
    ctx = dict(gv)
    ctx["step_ca_enabled"] = step_ca_enabled
    ctx["step_ca_port"] = role_defaults()["step_ca_port"]
    restic_defaults = load(ROLE.parent / "restic_server" / "defaults" / "main.yml")
    ctx.setdefault("restic_server_port", restic_defaults["restic_server_port"])
    return ctx


def evaluated(name: str, step_ca_enabled: bool):
    ctx = nas_context(step_ca_enabled)
    return render(ctx[name], ctx)


def ports_of_rule(rule: str) -> tuple[int, int] | None:
    match = re.search(r'port port="(\d+)(?:-(\d+))?"', rule)
    if not match:
        return None
    low = int(match.group(1))
    return low, int(match.group(2) or low)


class Container(unittest.TestCase):
    def test_ca_container_hardening(self):
        """FR-51, FR-01: host network, non-root User=, no new privileges, only the binary's file capability, digest."""
        container = unit_section(QUADLET.read_text(), "Container")
        self.assertIn("Network=host", container)
        self.assertIn("NoNewPrivileges=true", container)
        self.assertIn("DropCapability=ALL", container)
        self.assertIn("ReadOnly=true", container)
        users = [line for line in container if line.startswith("User=")]
        self.assertEqual(users, ["User={{ step_ca_uid }}"])
        self.assertIn("Image={{ step_ca_image }}", container)
        self.assertEqual(role_defaults()["step_ca_image"], IMAGE)
        self.assertFalse([line for line in container if line.startswith(("PublishPort=", "Secret="))])
        added = [line for line in container if line.startswith("AddCapability=")]
        self.assertEqual(added, ["AddCapability=NET_BIND_SERVICE"])
        # The role refuses a non-root id and an image without a digest at run time too.
        validate = (ROLE / "tasks" / "validate.yml").read_text()
        self.assertIn("@sha256:", validate)
        self.assertIn("step_ca_account_uid | int > 0", validate)

    def test_ca_unit_failure_notifies(self):
        """FR-04: OnFailure= on the CA unit, and the unit in nas' hush_recovery_units."""
        self.assertIn("OnFailure=notify-failure@%n.service", unit_section(QUADLET.read_text(), "Unit"))
        self.assertIn("Restart=always", unit_section(QUADLET.read_text(), "Service"))
        self.assertEqual(role_defaults()["step_ca_unit"], "step-ca.service")
        self.assertIn("step-ca.service", evaluated("hush_recovery_units", True))
        # Services that do not run on a host must not be listed (CLAUDE.md).
        self.assertNotIn("step-ca.service", evaluated("hush_recovery_units", False))
        # The conditional lives in nas' group_vars, like hush_recovery_units; the role default
        # stays a plain list that knows nothing about the CA role.
        self.assertIn("step-ca.service", evaluated("notify_failure_state_units", True))
        self.assertNotIn("step-ca.service", evaluated("notify_failure_state_units", False))
        defaults_text = NOTIFY_FAILURE_DEFAULTS.read_text()
        self.assertNotIn("step_ca", defaults_text)
        self.assertNotIn("step-ca", defaults_text)
        self.assertIsInstance(load(NOTIFY_FAILURE_DEFAULTS)["notify_failure_state_units"], list)
        # Every unit the role default reports on nas stays reported.
        self.assertLessEqual(set(load(NOTIFY_FAILURE_DEFAULTS)["notify_failure_state_units"]),
                             set(evaluated("notify_failure_state_units", False)))


class Provisioners(unittest.TestCase):
    def test_ca_provisioners_exact(self):
        """FR-52: exactly four provisioners, each OIDC/JWK with its SSH template, no remote admin."""
        config = role_vars()["step_ca_config"]
        self.assertIs(config["authority"]["enableAdmin"], False)
        self.assertEqual(config["authority"]["provisioners"], "{{ step_ca_provisioners }}")
        self.assertEqual([(p["type"], p["name"]) for p in provisioners()], PROVISIONERS)
        for prov in provisioners():
            if prov["type"] == "SSHPOP":
                self.assertNotIn("options", prov)
                continue
            ssh_template = prov["options"]["ssh"]["templateFile"]
            self.assertEqual(ssh_template, "{{ step_ca_paths.templates }}/" + SSH_TEMPLATES[prov["name"]])
            self.assertTrue((ROLE / "files" / "templates" / SSH_TEMPLATES[prov["name"]]).is_file())
            self.assertEqual(prov["options"]["x509"]["templateFile"], "{{ step_ca_paths.templates }}/deny-x509.tpl")
            self.assertIs(prov["claims"]["enableSSHCA"], True)
            self.assertIs(prov["claims"]["disableRenewal"], True)
        # Validity limits (FR-09, FR-12, FR-56, NFR-01).
        claims = {p["name"]: p["claims"] for p in provisioners()}
        self.assertEqual(claims["owner"]["maxUserSSHCertDuration"], "12h")
        self.assertEqual(claims["owner"]["defaultUserSSHCertDuration"], "12h")
        self.assertEqual(claims["semaphore"]["maxUserSSHCertDuration"], "1h")
        self.assertEqual(claims["semaphore"]["defaultUserSSHCertDuration"], "1h")
        self.assertEqual(claims["host-bootstrap"]["maxHostSSHCertDuration"], "720h")
        self.assertEqual(claims["sshpop"]["maxHostSSHCertDuration"], "720h")

    def test_provisioners_deny_x509(self):
        """FR-53: the X.509 template always fails; SSHPOP has no X.509 signing."""
        deny = (ROLE / "files" / "templates" / "deny-x509.tpl").read_text().strip()
        self.assertRegex(deny, r'^\{\{ fail "[^"]+" \}\}$')
        for prov in provisioners():
            if prov["type"] != "SSHPOP":
                self.assertIn("x509", prov["options"])

    def test_oidc_owner_not_admin(self):
        """FR-54: no admin bypass; no email domain allow-list stands in for the sub check."""
        owner = provisioners()[0]
        self.assertEqual(owner["admins"], [])
        self.assertEqual(owner["domains"], [])

    def test_ssh_templates_check_type_and_identity(self):
        """FR-06..08, 12, 55, 56: each template fails on the wrong type; values are fixed."""
        templates = ROLE / "files" / "templates"
        owner = (templates / "owner-ssh.tpl").read_text()
        self.assertIn('ne .Type "user"', owner)
        self.assertIn("ne (printf \"%v\" .Token.sub) .OwnerSubject", owner)
        self.assertIn('ne (printf "%v" .Token.email_verified) "true"', owner)
        self.assertIn('"principals": [{{ toJson .OwnerPrincipal }}]', owner)
        self.assertIn('"source-address": {{ toJson .OwnerSourceAddress }}', owner)
        semaphore = (templates / "semaphore-ssh.tpl").read_text()
        self.assertIn('ne .Type "user"', semaphore)
        self.assertIn('"principals": [{{ toJson .SemaphorePrincipal }}]', semaphore)
        self.assertIn('"source-address": {{ toJson .SemaphoreSourceAddress }}', semaphore)
        bootstrap = (templates / "host-bootstrap-ssh.tpl").read_text()
        self.assertIn('ne .Type "host"', bootstrap)
        self.assertIn("$.HostGroups", bootstrap)
        for text in (owner, semaphore, bootstrap):
            self.assertNotIn(".Insecure", text, "request values must not reach the certificate")


class Secrets(unittest.TestCase):
    def test_ca_keys_encrypted_at_rest(self):
        """FR-02, FR-03: encrypted key inputs only; no root or standby private key handled."""
        validate = (ROLE / "tasks" / "validate.yml").read_text()
        self.assertIn("ENCRYPTED", validate)
        role_text = "\n".join(p.read_text() for p in ROLE.rglob("*") if p.is_file())
        for forbidden in ("root_ca_key", "root_ca.key", "standby_key", "ssh_user_ca_standby.key", "ssh_host_ca_standby.key"):
            self.assertNotIn(forbidden, role_text)
        # Key and password files are written with no_log.
        files = (ROLE / "tasks" / "files.yml").read_text()
        for block in re.split(r"\n- name: ", files):
            if re.search(r"_password|_ca_key\b|intermediate_key", block) and "content:" in block:
                self.assertIn("no_log: true", block, block.splitlines()[0])

    def test_btrbk_snapshot_has_ca_without_passwords(self):
        """FR-42, FR-43: CA data in a btrbk source, passwords outside every one, no Podman secret."""
        defaults = role_defaults()
        sources = [s["path"] for s in render(nas_vars()["btrbk_sources"], {"garage_enabled": True})]
        self.assertIn("/mnt/containers", sources)
        self.assertTrue(defaults["step_ca_data_dir"].startswith("/mnt/containers/"))
        password_dir = defaults["step_ca_password_dir"]
        for source in sources + ["/mnt/data", "/mnt/containers"]:
            self.assertFalse((password_dir + "/").startswith(source.rstrip("/") + "/"), source)
        self.assertNotIn("Secret=", QUADLET.read_text())
        # The role checks both at run time against the host's btrbk_sources.
        validate = (ROLE / "tasks" / "validate.yml").read_text()
        self.assertIn("step_ca_backup_sources", validate)

    def test_ca_secrets_stay_out_of_semaphores_vault(self):
        """CA secrets live outside group_vars under vault id "ca", which Semaphore lacks."""
        inventory = NAS.parent.parent
        self.assertNotIn("vault_step_ca_", (NAS / "vault.yml.example").read_text())
        self.assertEqual(load(NAS / "step_ca.yml")["step_ca_secrets_file"], "{{ inventory_dir }}/ca_vault.yml")
        secrets = inventory / "ca_vault.yml"
        if secrets.exists():
            self.assertTrue(secrets.read_text().startswith("$ANSIBLE_VAULT;1.2;AES256;ca\n"))
        self.assertNotIn(".vault_pass_ca", (ANSIBLE / "ansible.cfg").read_text())

    def test_nas_inventory_wires_vault_and_is_enabled(self):
        """Secrets come from vault_* names the example documents; P1 enables the CA."""
        step_ca = load(NAS / "step_ca.yml")
        self.assertIs(step_ca["step_ca_enabled"], True)
        example = load(NAS.parent.parent / "ca_vault.yml.example")
        text = (NAS / "step_ca.yml").read_text()
        for name in re.findall(r"\b(vault_step_ca_[a-z0-9_]+)", text):
            self.assertIn(name, example)
        for secret in ("step_ca_intermediate_key", "step_ca_intermediate_password", "step_ca_ssh_user_ca_key",
                       "step_ca_ssh_user_ca_password", "step_ca_ssh_host_ca_key", "step_ca_ssh_host_ca_password",
                       "step_ca_oidc_client_secret"):
            self.assertRegex(str(step_ca[secret]), r"^\{\{ vault_" + secret + r" \| default\(''\) \}\}$")
        # BR-09, FR-57: no Semaphore or bootstrap provisioner password on nas.
        self.assertNotRegex(text + "\n" + "\n".join(example), r"semaphore_provisioner_password|bootstrap_provisioner_password")


class Validation(unittest.TestCase):
    def test_enabled_requires_every_input(self):
        """Enabled with an empty input fails naming the variable (checked in molecule too)."""
        names = set(role_vars()["step_ca_required_inputs"])
        self.assertEqual(names, REQUIRED_INPUTS)


class NoSemaphoreSide(unittest.TestCase):
    def test_ca_role_has_no_semaphore_side(self):
        """FR-05: no issuance unit, timer, script or Semaphore credential in the CA role."""
        units = sorted(p.name for p in ROLE.rglob("*") if re.search(r"\.(service|timer|path|socket)(\.j2)?$", p.name))
        self.assertEqual(units, ["step-ca-reload-watchdog.service.j2", "step-ca-reload-watchdog.timer.j2"])
        for path in ROLE.rglob("*"):
            if not path.is_file():
                continue
            text = path.read_text()
            for forbidden in ("semaphore_ssh_cert", "semaphore_provisioner_password", "/run/semaphore", "ops.de."):
                self.assertNotIn(forbidden, text, f"{path.relative_to(ROLE)}: {forbidden}")


class Watchdog(unittest.TestCase):
    def test_ca_reload_watchdog_recovers_oidc(self):
        """FR-64: oneshot + timer within 5 min, SIGHUP reload, immediate failure mail, not in hush list."""
        service = (ROLE / "templates" / "step-ca-reload-watchdog.service.j2").read_text()
        self.assertIn("Type=oneshot", unit_section(service, "Service"))
        self.assertIn("OnFailure=notify-failure-immediate@%n.service", unit_section(service, "Unit"))
        timer = unit_section((ROLE / "templates" / "step-ca-reload-watchdog.timer.j2").read_text(), "Timer")
        self.assertIn("OnCalendar={{ step_ca_watchdog_on_calendar }}", timer)
        calendar = role_defaults()["step_ca_watchdog_on_calendar"]
        match = re.fullmatch(r"\*:0/(\d+)", calendar)
        self.assertTrue(match, calendar)
        self.assertLessEqual(int(match.group(1)), 5)
        self.assertEqual(60 % int(match.group(1)), 0, "interval must divide the hour, or the gap at :00 grows")
        reload = [line for line in unit_section(QUADLET.read_text(), "Service") if line.startswith("ExecReload=")]
        self.assertEqual(reload, ["ExecReload=/usr/bin/podman kill --signal HUP {{ step_ca_container_name }}"])
        script = (ROLE / "files" / "step-ca-reload-watchdog.py").read_text()
        self.assertIn("Uninitialized", script)
        self.assertIn('"reload"', script)
        self.assertNotIn("step-ca-reload-watchdog", str(evaluated("hush_recovery_units", True)))


class Firewall(unittest.TestCase):
    def test_ca_refuses_foreign_source(self):
        """FR-01: rich rules for exactly the two subnets on the CA port; the port opened nowhere else."""
        gv = nas_vars()
        self.assertEqual(gv["step_ca_allowed_sources"], ALLOWED_SOURCES)
        self.assertEqual(role_defaults()["step_ca_port"], CA_PORT)
        for enabled in (True, False):
            rules = evaluated("firewall_rich_rules", enabled) + evaluated("firewall_extra_rich_rules", enabled)
            ca_rules = [r for r in rules if ports_of_rule(r) == (CA_PORT, CA_PORT)]
            expected = [
                f'rule family="ipv4" source address="{s}" port port="{CA_PORT}" protocol="tcp" accept'
                for s in ALLOWED_SOURCES
            ] if enabled else []
            self.assertEqual(ca_rules, expected)
            for rule in rules:
                span = ports_of_rule(rule)
                if span and span != (CA_PORT, CA_PORT):
                    self.assertFalse(span[0] <= CA_PORT <= span[1], rule)
        for port in gv["firewall_allowed_ports"]:
            low, _, high = str(port).split("/")[0].partition("-")
            self.assertFalse(int(low) <= CA_PORT <= int(high or low), port)
        for source in ALLOWED_SOURCES:
            self.assertTrue(ipaddress.ip_network(source).is_private)


if __name__ == "__main__":
    unittest.main()
