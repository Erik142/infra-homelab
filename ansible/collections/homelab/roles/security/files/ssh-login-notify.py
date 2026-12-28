#!/usr/bin/python3
"""Email the owner when someone logs in over SSH from a public address.

Deployed by the `security` role (SH-FR-125). Follows sshd's journal and, for
each "Accepted publickey" line whose source is outside the ignore list, sends
one email through Resend naming the user, the source address and the key
fingerprint. A certificate login also names the certificate key ID, serial and
signing CA (FR-39). A login with a break-glass key is mailed from any source,
ignore list or not, and marked break-glass (FR-36).

Failing to send must never matter to the login (SH-E-32): the login already
happened, this only watches the log. A failed send is logged to stderr (the
journal) and the next line is processed; there is no retry.

Environment:
  HUSH_URL, HUSH_TOKEN_FILE   from /etc/hush/hook.env (the unit loads it)
  SSH_LOGIN_NOTIFY_IGNORE     comma separated CIDRs/addresses that never trigger a mail
  SSH_LOGIN_NOTIFY_BREAK_GLASS comma separated break-glass keys: "SHA256:<fp>" or
                            "<type> <base64>" (an OpenSSH public key without comment)
  SSH_LOGIN_NOTIFY_TEMPLATE HTML template (default /etc/ssh-login-notify/email-template.html);
                            if unreadable the mail goes out as plain text only

Usage: ssh-login-notify.py            follow the journal (the systemd service)
       ssh-login-notify.py --stdin    read journal lines from stdin (tests)
"""
import base64
import binascii
import hashlib
import html
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time

HUSH_POST = "/usr/local/bin/hush-post"
# The Hush service of a break-glass login. The hush role marks it always_notify, so it is not
# triaged into the digest or held for quiet hours.
BREAK_GLASS_SERVICE = "ssh-break-glass"
DEFAULT_TEMPLATE = "/etc/ssh-login-notify/email-template.html"
MAX_VALUE_LENGTH = 100
SEND_TIMEOUT_SECONDS = 15

# sshd logs e.g.:
#   Accepted publickey for alice from 203.0.113.9 port 51234 ssh2: ED25519 SHA256:abc...
ACCEPTED = re.compile(
    r"^Accepted publickey for (?P<user>\S+) from (?P<addr>\S+) port (?P<port>\d+)"
    r" ssh2: (?P<alg>\S+) (?P<fingerprint>SHA256:\S+)\s*$"
)
# A certificate login (any key and CA type), e.g.:
#   ... ssh2: ECDSA-CERT SHA256:key... ID owner@x (serial 176...) CA ED25519 SHA256:ca...
# The key ID is free text from the certificate. The greedy key_id plus the anchored
# tail make the LAST "(serial n) CA <type> SHA256:<fp>" the real one: sshd writes it
# after the key ID, so text inside the key ID cannot forge serial or CA. User, source
# and key fingerprint come before the key ID and are matched as single tokens.
ACCEPTED_CERT = re.compile(
    r"^Accepted publickey for (?P<user>\S+) from (?P<addr>\S+) port (?P<port>\d+)"
    r" ssh2: (?P<alg>\S+-CERT) (?P<fingerprint>SHA256:\S+) ID (?P<key_id>.*)"
    r" \(serial (?P<serial>\d+)\) CA (?P<ca_alg>\S+) (?P<ca_fingerprint>SHA256:\S+)\s*$"
)


def log(message):
    print("ssh-login-notify: " + message, file=sys.stderr, flush=True)


def parse_ignore(raw):
    """Return the networks in the comma/space separated `raw`; bad entries are logged and skipped."""
    networks = []
    for entry in re.split(r"[,\s]+", raw.strip()):
        if not entry:
            continue
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            log("ignoring invalid ignore-list entry %r" % entry)
    return networks


def parse_break_glass(raw):
    """Return the SHA256 fingerprints of the comma separated break-glass keys in `raw`.

    An entry is a fingerprint ("SHA256:...") or a public key ("<type> <base64>");
    bad entries are logged and skipped."""
    fingerprints = set()
    for entry in raw.split(","):
        fields = entry.split()
        if not fields:
            continue
        if fields[0].startswith("SHA256:"):
            fingerprints.add(fields[0])
            continue
        try:
            blob = base64.b64decode(fields[1], validate=True)
        except (IndexError, binascii.Error):
            log("ignoring invalid break-glass entry %r" % clean(entry))
            continue
        digest = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii")
        fingerprints.add("SHA256:" + digest.rstrip("="))
    return fingerprints


def parse_login(line):
    """Return the fields of an accepted public-key or certificate login line, or None."""
    line = line.strip()
    match = ACCEPTED_CERT.match(line) or ACCEPTED.match(line)
    return match.groupdict() if match else None


def is_ignored(addr, networks):
    """True if `addr` is inside the ignore list. An unparsable address is NOT ignored: notify."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in networks)


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_PLACEHOLDER = re.compile(r"@@([A-Z_]+)@@")


def clean(value):
    """Control characters (newlines included) become one space; overlong values are cut.

    Everything that ends up in the subject, the text or the HTML passes through here:
    the user name and more are chosen by whoever logs in.
    """
    value = _CONTROL.sub(" ", str(value)).strip()
    if len(value) > MAX_VALUE_LENGTH:
        value = value[: MAX_VALUE_LENGTH - 3] + "..."
    return value


def render_html(template, values):
    """Fill the @@NAME@@ placeholders of `template` with the HTML-escaped `values`.

    One pass over the template: substituted text is never scanned again, so a value
    such as '@@HOST@@' stays literal. Unknown placeholders are left as they are.
    """
    escaped = {key: html.escape(clean(value), quote=True) for key, value in values.items()}
    return _PLACEHOLDER.sub(lambda m: escaped.get(m.group(1), m.group(0)), template)


def load_template(env):
    """The HTML template, or None (logged) if it cannot be read: the mail then has no html part."""
    path = env.get("SSH_LOGIN_NOTIFY_TEMPLATE", DEFAULT_TEMPLATE)
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        log("cannot read the email template %s, sending plain text only: %s" % (path, exc))
        return None


def build_payload(login, env, host, now, template=None):
    """The mail for `login`; login["break_glass"] marks a break-glass key."""
    cert = "key_id" in login
    break_glass = login.get("break_glass", False)
    lead = "A BREAK-GLASS key SSH login succeeded" if break_glass else "A public-source SSH login succeeded"
    values = {
        "HOST": host, "TIME": now, "USER": login["user"], "ADDR": login["addr"],
        "PORT": login["port"], "ALG": login["alg"], "FINGERPRINT": login["fingerprint"],
        # Separate fields, each cleaned and capped on its own: a long key ID cannot
        # push the serial or the CA out of the mail.
        "KEY_ID": login["key_id"] if cert else "none (plain key)",
        "SERIAL": login["serial"] if cert else "-",
        "CA_ALG": login["ca_alg"] if cert else "-",
        "CA_FINGERPRINT": login["ca_fingerprint"] if cert else "",
        "BADGE": "BREAK-GLASS SSH LOGIN" if break_glass else "SSH LOGIN",
        "SUMMARY": lead + ".",
    }
    c = {key: clean(value) for key, value in values.items()}
    kind = "BREAK-GLASS SSH login" if break_glass else "SSH login"
    subject = "[%s] %s from %s as %s" % (c["HOST"], kind, c["ADDR"], c["USER"])
    certificate = (
        "Certificate: ID %s (serial %s)\nSigning CA: %s %s\n"
        % (c["KEY_ID"], c["SERIAL"], c["CA_ALG"], c["CA_FINGERPRINT"]) if cert else ""
    )
    text = (
        "%s on %s at %s.\n\n"
        "User: %s\nSource: %s (port %s)\nKey: %s %s\n%s\n"
        "If this was not you, treat the key as stolen: see the README incident note.\n"
    ) % (lead, c["HOST"], c["TIME"], c["USER"], c["ADDR"], c["PORT"], c["ALG"], c["FINGERPRINT"], certificate)
    payload = {"from": env.get("NOTIFY_FROM", ""), "to": [env.get("NOTIFY_TO", "")], "subject": subject, "text": text}
    if break_glass:
        payload["service"] = BREAK_GLASS_SERVICE
        # The source is part of the check, so that Hush's dedupe window cannot swallow a
        # break-glass login from a second address.
        payload["check"] = "ssh-login:" + c["ADDR"]
    if template is not None:
        payload["html"] = render_html(template, values)
    return payload


def hush_html_env(payload):
    """HUSH_HTML for hush-post when the unit opts in (SSH_LOGIN_NOTIFY_HUSH_HTML=1); else nothing."""
    if os.environ.get("SSH_LOGIN_NOTIFY_HUSH_HTML") != "1":
        return {}
    return {"HUSH_HTML": payload.get("html", "")}


def send(payload, env):
    """Report the login to hush as a problem event (hush sends the mail). Raises on any failure.

    hush-post reads HUSH_URL and HUSH_TOKEN_FILE from hook.env (the unit loads it)."""
    if not env.get("HUSH_TOKEN_FILE", ""):
        raise RuntimeError("HUSH_TOKEN_FILE is empty")
    subprocess.run(
        [HUSH_POST, "problem", socket.gethostname(), payload.get("check", "ssh-login"), payload.get("service", "")],
        input=payload["text"],
        text=True,
        env={**env, "HUSH_MESSAGE": payload["subject"], **hush_html_env(payload)},
        stdout=subprocess.DEVNULL,
        check=True,
        timeout=SEND_TIMEOUT_SECONDS,
    )


def process(lines, env, networks, break_glass=frozenset()):
    """Handle journal lines; returns the number of mails sent successfully.

    `break_glass` holds key fingerprints that are mailed from any source (FR-36)."""
    sent = 0
    host = socket.gethostname()
    template = load_template(env)
    for line in lines:
        login = parse_login(line)
        if login is None:
            continue
        if login["fingerprint"] in break_glass:
            login["break_glass"] = True
        elif is_ignored(login["addr"], networks):
            continue
        payload = build_payload(login, env, host, time.strftime("%Y-%m-%d %H:%M:%S %Z"), template)
        try:
            send(payload, env)
            sent += 1
            log("mailed login of %s from %s" % (login["user"], login["addr"]))
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            # Never the key or the request: only the reason.
            log("sending the login mail for %s from %s failed: %s" % (login["user"], login["addr"], exc))
    return sent


def main(argv):
    env = dict(os.environ)
    networks = parse_ignore(env.get("SSH_LOGIN_NOTIFY_IGNORE", ""))
    break_glass = parse_break_glass(env.get("SSH_LOGIN_NOTIFY_BREAK_GLASS", ""))
    if argv[1:] == ["--stdin"]:
        process(sys.stdin, env, networks, break_glass)
        return 0
    if len(argv) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    # --lines=0: only logins from now on, never old history after a restart.
    journal = subprocess.Popen(
        ["journalctl", "--unit=sshd.service", "--follow", "--lines=0", "--output=cat", "--no-pager"],
        stdout=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    process(journal.stdout, env, networks, break_glass)
    # journalctl ended (journald restart, ...): exit non-zero so systemd restarts us.
    return journal.wait() or 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
