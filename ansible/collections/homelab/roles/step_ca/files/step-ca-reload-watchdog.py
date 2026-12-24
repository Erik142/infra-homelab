#!/usr/bin/python3 -I
"""Reload step-ca when a provisioner is Uninitialized (reqs/ssh-certificates-step-ca.md FR-64).

step-ca fetches the OIDC discovery document once, at start and on reload. Started while
the issuer (Pocket ID on edge) is down, the OIDC provisioner stays `Uninitialized` until
the CA reloads; the JWK and SSHPOP provisioners keep working (spike T-01, C6). A reload
(SIGHUP) re-initialises it and does not interrupt the others.

Exit codes: 0 nothing to do, CA not reachable (step-ca.service reports its own failure),
or reload done; 1 the CA answered with something unexpected, or the reload failed
(OnFailure= mails it).

Usage: step-ca-reload-watchdog --url https://127.0.0.1:9000 --root ROOT.crt --unit step-ca.service
Managed by Ansible (step_ca role).
"""

import argparse
import json
import ssl
import subprocess
import sys
import urllib.error
import urllib.request


def uninitialized(url: str, root: str) -> list[str] | None:
    """Names (and reasons) of Uninitialized provisioners; None when the CA is not reachable."""
    context = ssl.create_default_context(cafile=root)
    try:
        with urllib.request.urlopen(f"{url}/provisioners?limit=100", timeout=10, context=context) as response:
            body = json.load(response)
    except urllib.error.HTTPError:
        raise
    except (urllib.error.URLError, OSError) as err:
        print(f"CA not reachable ({err}); step-ca.service reports its own failures")
        return None
    return [
        f"{p.get('name', '?')} ({p.get('stateReason', 'no reason given')})"
        for p in body.get("provisioners", [])
        if p.get("state") == "Uninitialized"
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True)
    parser.add_argument("--root", required=True)
    parser.add_argument("--unit", required=True)
    args = parser.parse_args()
    try:
        broken = uninitialized(args.url.rstrip("/"), args.root)
    except (urllib.error.HTTPError, ValueError, AttributeError) as err:
        print(f"unexpected answer from {args.url}/provisioners: {err}", file=sys.stderr)
        return 1
    if not broken:
        return 0
    print(f"Uninitialized: {', '.join(broken)}; reloading {args.unit}")
    result = subprocess.run(["systemctl", "reload", args.unit], timeout=60, check=False)
    if result.returncode != 0:
        print(f"systemctl reload {args.unit} failed (rc={result.returncode})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
