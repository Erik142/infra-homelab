# infra-homelab

[![CI](https://github.com/Erik142/infra-homelab/actions/workflows/ci.yml/badge.svg)](https://github.com/Erik142/infra-homelab/actions/workflows/ci.yml)

Infrastructure-as-code for Erik's homelab. Four hosts share the
`wahlberger.homelab` collection (roles and playbooks in
`ansible/collections/homelab/`, host data in `ansible/inventories/<host>/`).

## Playbooks

| Playbook | Host | What it runs |
|----------|------|---------------|
| `wahlberger.homelab.edge` | `edge.de.wahlberger.dev` (Hetzner, openSUSE Tumbleweed) | Pocket ID (passkey OIDC) + FreshRSS + Beszel hub + Uptime Kuma behind Caddy (HTTP-01), a RustDesk server (`remote.wahlberger.dev`), Grafana Alloy (logs and metrics to Grafana Cloud). Inventory `ansible/inventories/edge/`. |
| `wahlberger.homelab.nas` | `nas.de.int.wahlberger.dev` (home NAS, openSUSE Tumbleweed) | Native Samba file share, Tandoor + Paperless-ngx + Immich behind Caddy (DNS-01), a Homepage dashboard, Grafana Alloy (logs, metrics and router syslog to Grafana Cloud). Inventory `ansible/inventories/nas/`. |
| `wahlberger.homelab.ops` | `ops.de.wahlberger.dev` (Hetzner CX23, openSUSE Tumbleweed) | Semaphore UI (over ZeroTier only), Caddy, Hush alerting, Grafana Alloy (logs and metrics to Grafana Cloud); runs the other playbooks (see [Automated runs](#automated-runs)). Inventory `ansible/inventories/ops/`. |
| `wahlberger.homelab.ci` | `ci.de.wahlberger.dev` (netcup VPS, openSUSE) | Forgejo Actions runner for the NAS Forgejo, over ZeroTier; Grafana Alloy (logs and metrics to Grafana Cloud). Inventory `ansible/inventories/ci/`. |

The collection's README is [`ansible/collections/homelab/README.md`](ansible/collections/homelab/README.md),
and the repo-wide rules are in [`CLAUDE.md`](CLAUDE.md).

## Automated runs

Playbooks aren't run by hand or by GitHub-hosted CI: the NAS and ci hosts are
reachable only over the LAN or ZeroTier, which GitHub's runners cannot reach.
Instead, **Semaphore UI** runs on the ops host (reachable only over ZeroTier),
inside the network it manages, and applies the playbooks over SSH with its own
dedicated automation key, restricted by `from=` to the ops host's addresses.
See [`ansible/collections/homelab/README.md`](ansible/collections/homelab/README.md) and the ops
host's inventory in `ansible/inventories/ops/`.

## Design philosophy

Roles in the `wahlberger.homelab` collection are shared by the NAS, ops, ci and
edge playbooks, and each host differs only in its inventory and vault. A fix to
a shared role applies to every host that uses it, so check each host's check
run after changing one.

## Running a playbook

The collection hosts run from `ansible/`, against the collection:

```sh
ansible-galaxy collection install -r requirements.yml -p collections --force
ansible-playbook wahlberger.homelab.nas --check --diff   # always first
ansible-playbook wahlberger.homelab.nas
```

Replace `nas` with `ops`, `ci` or `edge` for those hosts (ci needs its ZeroTier address,
see `ansible/inventories/ci/`).

## How I log in now

Hosts accept short-lived SSH certificates from step-ca on `nas`: a 12 h `owner`
certificate after a Pocket ID login, plus one break-glass key per host. Which host
already requires them depends on the rollout phase; see
[`docs/ssh-certificates-runbook.md`](docs/ssh-certificates-runbook.md). The Mac is not
Ansible-managed, so this is set up by hand. It needs the home LAN or ZeroTier.

1. **Install the `step` CLI and bootstrap the CA.** `brew install step`, then
   `step ca bootstrap --ca-url https://nas.de.int.wahlberger.dev:9000 --fingerprint <root fingerprint>`
   (the fingerprint is `ssh_ca_root_fingerprint` in `ansible/inventories/shared/ssh_ca.yml`).
   The root stays in `~/.step`; it is not added to the macOS trust store.
2. **Trust the hosts' certificates.** Write the `@cert-authority` lines (active and
   standby host CA key, every connection name) to their own file (needs PyYAML; it
   prints nothing and exits 1 while the CA keys are empty):

   ```sh
   python3 ansible/scripts/ssh-known-hosts.py > ~/.ssh/known_hosts_step_ca
   ```

3. **Install the client files** from `ansible/scripts/ssh-client/`:

   ```sh
   cd ansible/scripts/ssh-client
   install -m 700 step-ca-login ~/.ssh/step-ca-login
   install -m 600 step-ca.conf ~/.ssh/step-ca.conf
   install -m 644 dev.wahlberger.step-ca-agent.plist ~/Library/LaunchAgents/
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.wahlberger.step-ca-agent.plist
   ```

   Then put `Include ~/.ssh/step-ca.conf` at the **top** of `~/.ssh/config`, above any
   `Host *` that sets `IdentityAgent`. `step-ca-login` names the owner email and
   `step-ca.conf` the host addresses; edit them if they change.

4. **Log in.** `ssh nas`, `ssh ops`, `ssh ci`, `ssh edge` (or the full internal names;
   `BR-11`: certificates are refused over the public names). The LaunchAgent keeps a
   dedicated `ssh-agent` on `~/.ssh/step-ca-agent.sock`, so the 1Password agent's keys
   never count against `MaxAuthTries 3`. When that agent holds no valid certificate,
   `step-ca-login` runs `step ssh login`, which opens Pocket ID in the browser
   (callback `http://127.0.0.1:10000`); the certificate lasts 12 h. If the CA or
   Pocket ID is down, ssh falls back to your normal keys; after static key retirement
   that means the break-glass key.

   Anything that runs `ssh` to these hosts, Ansible included, triggers the same login,
   so a run with an expired certificate waits for the browser.
5. **Break-glass.** When Pocket ID or the CA is down, the Mac is off the LAN and off
   ZeroTier, or the login goes over a public name, use the host's break-glass key
   from 1Password: load it into a throwaway agent and use an entry with
   `IdentitiesOnly yes`, the public half as `IdentityFile`, and a `known_hosts`
   file of the plain host keys. Steps and config are in the
   [runbook](docs/ssh-certificates-runbook.md#break-glass-use).

The certificate permits only `permit-pty` and `permit-user-rc`: no port forwarding
(`-L`, `-R`, `-D`), no agent forwarding and no X11 forwarding over a certificate
login. The certificate also works only from the home LAN and the Mac's pinned
ZeroTier address.

## CI and tests

`.github/workflows/ci.yml` runs on every pull request and on pushes to `master`:

- **lint**: `ansible/scripts/lint.sh` runs yamllint, ansible-lint (production profile), a
  check that every role has a molecule scenario or a recorded exclusion, and
  `--syntax-check` for each host playbook. A separate step checks that every
  committed `vault.yml` is Ansible-Vault encrypted.
- **molecule**: one leg per scenario (`base`, and one per host playbook). Each leg
  runs `ansible/scripts/molecule.sh <scenario>`: converge, a second converge that must change
  nothing, and verify. The shared test image is built from
  `ansible/collections/homelab/extensions/molecule/build/`.
- **gate**: the one check required on `master`. It fails if lint fails, or if code
  changed and a molecule leg failed. Docs-only changes skip molecule.

The same scripts run locally. Lint: `ansible/scripts/lint.sh`. One scenario:
`ansible/scripts/molecule.sh playbook-nas`. The CI tooling is pinned in `ansible/requirements-ci.txt`.

CI never decrypts real secrets: it uses a dummy vault password and fake values for
everything the scenarios need. The real hosts are not reachable from GitHub's
runners, so real applies stay Semaphore's job (see [Automated runs](#automated-runs)).
