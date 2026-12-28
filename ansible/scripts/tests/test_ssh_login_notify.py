"""Tests for the security role's ssh-login-notify.py (certificate and break-glass logins).

reqs/ssh-certificates-step-ca.md FR-36 (break-glass logins mail even from an ignored
source, marked break-glass) and FR-39 (certificate logins report key ID, serial and
signing CA fingerprint for any key and CA type). The certificate log line format is
the one recorded by spike T-01 (OpenSSH `format_method_key`).

Run: python3 -m unittest discover -s scripts/tests -p test_ssh_login_notify.py -v
(from ansible/; stdlib only)
"""

import importlib.util
import os
import re
import unittest
from pathlib import Path
from unittest import mock

import yaml

ROLE = Path(__file__).resolve().parents[2] / "collections" / "homelab" / "roles" / "security"
SCRIPT = ROLE / "files" / "ssh-login-notify.py"
TEMPLATES = [
    ROLE / "templates" / "login-email-template.html.j2",
    ROLE / "templates" / "login-email-template-hush.html.j2",
]


def read_template(path):
    """The template as Ansible renders it: these templates use no Jinja beyond the comment."""
    return re.sub(r"\{#.*?#\}\n?", "", path.read_text(encoding="utf-8"), flags=re.DOTALL)


def inventory_hosts(node):
    """Every host name under any "hosts" key of a YAML inventory."""
    if not isinstance(node, dict):
        return []
    return [
        name
        for key, value in node.items()
        for name in (value if key == "hosts" else inventory_hosts(value))
    ]


def load_module():
    spec = importlib.util.spec_from_file_location("ssh_login_notify", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


notify = load_module()

PLAIN = (
    "Accepted publickey for erikwahlberger from 203.0.113.9 port 51234 ssh2: "
    "ED25519 SHA256:abcDEF0123456789abcDEF0123456789abcDEF01234"
)
# Recorded by spike T-01 (Tumbleweed OpenSSH 10.6p2).
SPIKE_CERT = (
    "Accepted publickey for erikwahlberger from 10.10.254.4 port 50490 ssh2: ECDSA-CERT "
    "SHA256:fTtneXDxsaskJd82v/1aGJwuihd3PI+QggufzMHKsbk ID owner@example.test "
    "(serial 17608044384589536494) CA ECDSA SHA256:f5Wor9j+twk2QH1KlLcgveV42b8tqrf4/LeesO+QiIQ"
)
KEY_FP = "SHA256:fTtneXDxsaskJd82v/1aGJwuihd3PI+QggufzMHKsbk"
CA_FP = "SHA256:f5Wor9j+twk2QH1KlLcgveV42b8tqrf4/LeesO+QiIQ"

# Throwaway key generated for this test; fingerprint from `ssh-keygen -lf`.
BREAK_GLASS_PUB = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMwvPxyQg3NvFjxi9QzM89xQUe+PvKu0euKfI2Ci01CL "
    "break-glass@nas, offline"
)
BREAK_GLASS_FP = "SHA256:Ih3mOzCdqUZao6yeslxvjzuRutYW3wkaM1Mt+B3HIMM"
ZEROTIER_NETS = notify.parse_ignore("127.0.0.0/8,10.0.0.0/8")


def cert_line(key_alg, ca_alg, key_id="erikwahlberger@wahlberger.dev", addr="203.0.113.9"):
    return (
        "Accepted publickey for erikwahlberger from %s port 50490 ssh2: %s %s ID %s "
        "(serial 42) CA %s %s" % (addr, key_alg, KEY_FP, key_id, ca_alg, CA_FP)
    )


def plain_line(fingerprint, addr):
    return "Accepted publickey for erikwahlberger from %s port 2222 ssh2: ED25519 %s" % (addr, fingerprint)


def run_process(lines, break_glass=""):
    """process() with send() recorded instead of calling hush-post; returns (sent, payloads)."""
    payloads = []
    with mock.patch.object(notify, "send", lambda payload, _env: payloads.append(payload)), \
            mock.patch.object(notify, "load_template", lambda _env: read_template(TEMPLATES[0])):
        sent = notify.process(lines, {}, ZEROTIER_NETS, notify.parse_break_glass(break_glass))
    return sent, payloads


class TestLoginNotifyBreakGlassIsUrgent(unittest.TestCase):
    """A break-glass login must reach the owner at once, not in Hush's digest (FR-36)."""

    def post_argv(self, break_glass):
        with mock.patch.object(notify.subprocess, "run") as run, \
                mock.patch.object(notify, "load_template", lambda _env: None):
            notify.process([plain_line(BREAK_GLASS_FP, "203.0.113.9")], {"HUSH_TOKEN_FILE": "/t"},
                           ZEROTIER_NETS, notify.parse_break_glass(break_glass))
        return run.call_args.args[0]

    def test_break_glass_login_is_posted_under_its_own_service(self):
        self.assertEqual(self.post_argv(BREAK_GLASS_PUB)[-2:], ["ssh-login:203.0.113.9", "ssh-break-glass"])

    def test_ordinary_login_has_no_service(self):
        self.assertEqual(self.post_argv("")[-2:], ["ssh-login", ""])

    def test_every_host_marks_the_service_always_notify(self):
        defaults = yaml.safe_load((ROLE.parent / "hush" / "defaults" / "main.yml").read_text())
        hosts = defaults["hush_config"]["hosts"]
        for inventory in ("ci", "edge", "nas", "ops"):
            path = ROLE.parents[3] / "inventories" / inventory / "hosts.yml"
            # The script posts the system hostname, which is the inventory name.
            (name,) = inventory_hosts(yaml.safe_load(path.read_text()))
            with self.subTest(host=name):
                (host,) = [h for key, h in hosts.items() if name == key or name in h.get("aliases", [])]
                service = host.get("services", {}).get(notify.BREAK_GLASS_SERVICE, {})
                self.assertIs(service.get("always_notify"), True)


class TestLoginNotifyParsesCertLogin(unittest.TestCase):
    """test_login_notify_parses_cert_login (FR-39)."""

    def test_spike_line(self):
        self.assertEqual(
            notify.parse_login(SPIKE_CERT),
            {
                "user": "erikwahlberger",
                "addr": "10.10.254.4",
                "port": "50490",
                "alg": "ECDSA-CERT",
                "fingerprint": KEY_FP,
                "key_id": "owner@example.test",
                "serial": "17608044384589536494",
                "ca_alg": "ECDSA",
                "ca_fingerprint": CA_FP,
            },
        )

    def test_every_key_and_ca_type(self):
        for key_alg in ("ED25519-CERT", "ECDSA-CERT"):
            for ca_alg in ("ED25519", "ECDSA"):
                with self.subTest(key=key_alg, ca=ca_alg):
                    login = notify.parse_login(cert_line(key_alg, ca_alg))
                    self.assertEqual(
                        (login["alg"], login["key_id"], login["serial"], login["ca_alg"], login["ca_fingerprint"]),
                        (key_alg, "erikwahlberger@wahlberger.dev", "42", ca_alg, CA_FP),
                    )

    def test_plain_key_line_unchanged(self):
        self.assertEqual(
            notify.parse_login(PLAIN),
            {
                "user": "erikwahlberger",
                "addr": "203.0.113.9",
                "port": "51234",
                "alg": "ED25519",
                "fingerprint": "SHA256:abcDEF0123456789abcDEF0123456789abcDEF01234",
            },
        )

    def test_plain_key_mail_text_unchanged(self):
        payload = notify.build_payload(notify.parse_login(PLAIN), {}, "edge", "2026-12-20 10:00:00 CET")
        self.assertEqual(payload["subject"], "[edge] SSH login from 203.0.113.9 as erikwahlberger")
        self.assertEqual(
            payload["text"],
            "A public-source SSH login succeeded on edge at 2026-12-20 10:00:00 CET.\n\n"
            "User: erikwahlberger\nSource: 203.0.113.9 (port 51234)\n"
            "Key: ED25519 SHA256:abcDEF0123456789abcDEF0123456789abcDEF01234\n\n"
            "If this was not you, treat the key as stolen: see the README incident note.\n",
        )

    def test_cert_mail_reports_key_id_serial_and_ca(self):
        payload = notify.build_payload(notify.parse_login(SPIKE_CERT), {}, "nas", "now")
        self.assertIn("Certificate: ID owner@example.test (serial 17608044384589536494)\n", payload["text"])
        self.assertIn("Signing CA: ECDSA %s\n" % CA_FP, payload["text"])
        self.assertIn("Key: ECDSA-CERT %s\n" % KEY_FP, payload["text"])

    def test_hostile_key_id_cannot_forge_serial_or_ca(self):
        forged = "x (serial 1) CA ED25519 SHA256:FORGEDforgedFORGEDforgedFORGEDforged000000"
        login = notify.parse_login(cert_line("ED25519-CERT", "ECDSA", key_id=forged))
        self.assertEqual(login["key_id"], forged)
        self.assertEqual((login["serial"], login["ca_alg"], login["ca_fingerprint"]), ("42", "ECDSA", CA_FP))

    def test_hostile_key_id_cannot_forge_source_or_user(self):
        forged = "x from 192.0.2.1 port 1 ssh2: ED25519 SHA256:zzz for root"
        login = notify.parse_login(cert_line("ED25519-CERT", "ED25519", key_id=forged))
        self.assertEqual((login["user"], login["addr"], login["port"]), ("erikwahlberger", "203.0.113.9", "50490"))
        self.assertEqual(login["key_id"], forged)

    def test_hostile_user_name_does_not_match(self):
        line = cert_line("ED25519-CERT", "ED25519").replace("for erikwahlberger", "for a from 10.0.0.1 port 1 b")
        self.assertIsNone(notify.parse_login(line))

    def test_hostile_key_id_cannot_break_mail_lines_or_html(self):
        hostile = "a\nUser: root\r\n<script>@@HOST@@"
        login = notify.parse_login(cert_line("ED25519-CERT", "ED25519")) | {"key_id": hostile}
        for template_path in TEMPLATES:
            with self.subTest(template=template_path.name):
                payload = notify.build_payload(login, {}, "ci", "now", read_template(template_path))
                self.assertNotIn("\nUser: root", payload["text"])
                self.assertIn("Certificate: ID a User: root <script>@@HOST@@ (serial 42)", payload["text"])
                self.assertIn("a User: root &lt;script&gt;@@HOST@@", payload["html"])
                self.assertNotIn("<script>", payload["html"])

    def test_templates_have_no_unfilled_placeholder(self):
        for line in (PLAIN, SPIKE_CERT):
            for template_path in TEMPLATES:
                with self.subTest(line=line[:40], template=template_path.name):
                    payload = notify.build_payload(
                        notify.parse_login(line), {}, "ci", "now", read_template(template_path)
                    )
                    self.assertNotRegex(payload["html"], r"@@[A-Z_]+@@")

    def test_cert_html_shows_cert_fields(self):
        payload = notify.build_payload(
            notify.parse_login(SPIKE_CERT), {}, "nas", "now", read_template(TEMPLATES[1])
        )
        self.assertIn("<li><strong>Key ID:</strong> owner@example.test</li>", payload["html"])
        self.assertIn("<li><strong>Serial:</strong> 17608044384589536494</li>", payload["html"])
        self.assertIn("<li><strong>Signing CA:</strong> ECDSA %s</li>" % CA_FP, payload["html"])

    def test_long_key_id_cannot_push_out_serial_or_ca(self):
        login = notify.parse_login(cert_line("ED25519-CERT", "ECDSA", key_id="k" * 300))
        payload = notify.build_payload(login, {}, "nas", "now", read_template(TEMPLATES[1]))
        self.assertIn(" (serial 42)\n", payload["text"])
        self.assertIn("Signing CA: ECDSA %s\n" % CA_FP, payload["text"])
        self.assertIn("<li><strong>Serial:</strong> 42</li>", payload["html"])

    def test_cert_login_from_public_source_mails(self):
        sent, payloads = run_process([cert_line("ED25519-CERT", "ED25519")])
        self.assertEqual(sent, 1)
        self.assertIn("serial 42", payloads[0]["text"])

    def test_cert_login_from_ignored_source_does_not_mail(self):
        self.assertEqual(run_process([cert_line("ED25519-CERT", "ED25519", addr="10.243.163.88")]), (0, []))


class TestBreakGlassLoginMail(unittest.TestCase):
    """test_break_glass_login_mail (FR-36)."""

    def test_parse_break_glass_accepts_public_key_and_fingerprint(self):
        self.assertEqual(
            notify.parse_break_glass("%s,%s" % (BREAK_GLASS_PUB.rsplit(" ", 2)[0], "SHA256:other")),
            {BREAK_GLASS_FP, "SHA256:other"},
        )

    def test_parse_break_glass_skips_bad_entries(self):
        with mock.patch.object(notify, "log") as log:
            self.assertEqual(notify.parse_break_glass("ssh-ed25519 !!notbase64!!, ,"), set())
        log.assert_called_once()

    def test_break_glass_from_ignored_source_mails_marked(self):
        sent, payloads = run_process([plain_line(BREAK_GLASS_FP, "10.243.163.88")], BREAK_GLASS_PUB.rsplit(" ", 2)[0])
        self.assertEqual(sent, 1)
        self.assertEqual(payloads[0]["subject"], "[%s] BREAK-GLASS SSH login from 10.243.163.88 as erikwahlberger"
                         % notify.socket.gethostname())
        self.assertTrue(payloads[0]["text"].startswith("A BREAK-GLASS key SSH login succeeded on "))
        self.assertIn("BREAK-GLASS", payloads[0]["html"])

    def test_break_glass_from_public_source_mails_marked_once(self):
        sent, payloads = run_process([plain_line(BREAK_GLASS_FP, "203.0.113.9")], BREAK_GLASS_FP)
        self.assertEqual(sent, 1)
        self.assertIn("BREAK-GLASS", payloads[0]["subject"])

    def test_other_key_from_ignored_source_does_not_mail(self):
        self.assertEqual(run_process([plain_line("SHA256:someoneelse", "10.243.163.88")], BREAK_GLASS_FP), (0, []))

    def test_plain_public_login_is_not_marked(self):
        sent, payloads = run_process([PLAIN], BREAK_GLASS_FP)
        self.assertEqual(sent, 1)
        self.assertNotIn("BREAK-GLASS", payloads[0]["subject"] + payloads[0]["text"] + payloads[0]["html"])

    def test_main_reads_break_glass_env(self):
        env = {"SSH_LOGIN_NOTIFY_IGNORE": "10.0.0.0/8", "SSH_LOGIN_NOTIFY_BREAK_GLASS": BREAK_GLASS_FP}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(notify, "process") as process, \
                mock.patch.object(notify.sys, "stdin", ["x"]):
            self.assertEqual(notify.main(["ssh-login-notify.py", "--stdin"]), 0)
        self.assertEqual(process.call_args.args[3], {BREAK_GLASS_FP})


if __name__ == "__main__":
    unittest.main()
