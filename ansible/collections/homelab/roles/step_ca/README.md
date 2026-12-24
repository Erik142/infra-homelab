# step_ca

step-ca as the SSH certificate authority on `nas` (spec
`reqs/ssh-certificates-step-ca.md`, FR-01..09, 42, 43, 49, 51..56, 64): a Podman
Quadlet through the `container` role, host networking gated by firewalld rich rules,
four limited provisioners, and a watchdog that recovers the OIDC provisioner. No web
UI, so no homepage entry.

Off until `step_ca_enabled` (rollout phase P1). Applied from the workstation only:
Semaphore's `nas` template must skip the `step_ca` tag (FR-19).

## What it deploys

| Item | Where |
|---|---|
| `ca.json` (four provisioners, `enableAdmin: false`) | `<data>/config/ca.json` |
| X.509 root and intermediate, SSH CA public keys | `<data>/certs/` |
| encrypted intermediate and active SSH CA keys | `<data>/secrets/` (root:step-ca 0440) |
| SSH and X.509 templates (static, values from `templateData`) | `<data>/templates/` |
| database (badger) | `<data>/db/` (step-ca 0700) |
| the three key passwords | `/etc/step-ca/` (root:step-ca 0440, read-only mount) |
| Quadlet `step-ca.container` -> `step-ca.service` | `/etc/containers/systemd/` |
| reload watchdog (oneshot + timer, every 4 min) | `step-ca-reload-watchdog.{service,timer}` |

`<data>` is `step_ca_data_dir` (`/mnt/containers/step-ca`): a btrbk source, so the daily
snapshot holds configuration, encrypted keys and database (FR-42). The passwords stay on
the root filesystem, outside every btrbk source (FR-43). They are not a Podman secret:
its store is under the Podman data directory, which is a btrbk source. The X.509 root
key and the standby SSH CA keys are never on the host (FR-03).

## Provisioners

Open-source step-ca ignores provisioner `policy` (spike T-01), so the templates are the
enforcement. Each OIDC/JWK provisioner also has an X.509 template that always fails
(FR-53); SSHPOP has no X.509 signing. The four are fixed in `vars/main.yml`, which
inventory cannot override.

| Name | Type | Issues | Limits |
|---|---|---|---|
| `owner` | OIDC (Pocket ID) | user certificate, principal `owner`, key ID = `step_ca_owner_email`, `source-address` = owner sources | `sub` must equal `step_ca_owner_subject`, `email_verified` true, token email = owner email; 12 h default and maximum; no `admins` |
| `semaphore` | JWK | user certificate, principal `semaphore`, key ID `semaphore`, `source-address` = Semaphore sources | 60 min default and maximum; host certificates refused |
| `host-bootstrap` | JWK | host certificate with the requested principals | every principal from one host's connection names (trailing-dot and IP forms included); user certificates refused; 30 d default and maximum |
| `sshpop` | SSHPOP | renews, rekeys and revokes host certificates | 30 d; renewal keeps the window length (BR-12) |

The JWK provisioner passwords are not on `nas`: Semaphore's is in the `ops` Vault
(BR-09), the host bootstrap one in 1Password only (FR-57). The CA holds only their
encrypted keys, which it publishes to clients anyway.

Certificate extensions: owner `permit-pty`, `permit-user-rc`; Semaphore `permit-pty`
(the set the T-01 spike verified). No agent, port or X11 forwarding.

## Network

Host networking, like `restic_server`: a published port is DNATed and takes the FORWARD
path, which the rich rules would not filter. The CA listens on `:step_ca_port` (9000) on
every interface; loopback is always allowed, and the firewall role opens the port for
`step_ca_allowed_sources` only (`10.10.0.0/16`, `10.243.0.0/16`), from
`firewall_rich_rules` in `inventories/nas/group_vars/all/vars.yml` (gated on
`step_ca_enabled`). This role opens nothing; it fails unless the port's rules are
exactly one accept rule per allowed source and the port is not in
`firewall_allowed_ports` (FR-01). Run the `firewall` tag in the same apply.

## Failure mail and Hush

- `step-ca.service`: `OnFailure=notify-failure@%n.service` (FR-04), and listed in nas'
  `hush_recovery_units` and `notify_failure_state_units` while `step_ca_enabled`.
- `step-ca-reload-watchdog.service`: `OnFailure=notify-failure-immediate@%n.service`.
  Oneshot, so never in the Hush recovery list.

## OIDC reload watchdog (FR-64)

step-ca fetches Pocket ID's discovery document only at start and on reload. Started while
`edge` is down, the `owner` provisioner stays `Uninitialized` (JWK and SSHPOP keep
working) until the CA reloads. Every 4 minutes the watchdog reads `/provisioners` on
loopback and runs `systemctl reload step-ca.service` (Quadlet
`ExecReload=podman kill --signal HUP`) when one is `Uninitialized`. A reload while
`edge` is still down is harmless. It exits 0 when the CA is unreachable
(`step-ca.service` reports its own failure) and fails only when the CA answers
unexpectedly or the reload fails.

## Inputs

All set in `inventories/nas/group_vars/all/step_ca.yml` (secrets as `vault_step_ca_*`
in `inventories/nas/ca_vault.yml`, vault id `ca`; pass `--vault-id ca@.vault_pass_ca.sh`) or read from the shared contract `inventories/shared/ssh_ca.yml`. While
enabled, an empty one fails the run before any change, naming it.

| Variable | Source |
|---|---|
| `step_ca_root_certificate`, `step_ca_intermediate_certificate` | ceremony `public/*.crt` |
| `step_ca_secrets_file` | path of the CA Vault file, loaded only while enabled |
| `step_ca_intermediate_key` / `_password` | Vault (`vault-nas/intermediate_ca.*`) |
| `step_ca_ssh_user_ca_key` / `_password` | Vault (`vault-nas/ssh_user_ca_active.*`) |
| `step_ca_ssh_host_ca_key` / `_password` | Vault (`vault-nas/ssh_host_ca_active.*`) |
| `step_ca_semaphore_provisioner_key` / `_encrypted_key` | ceremony `public/semaphore_provisioner.{pub.json,key.jwe}` |
| `step_ca_host_bootstrap_provisioner_key` / `_encrypted_key` | ceremony `public/host_bootstrap_provisioner.{pub.json,key.jwe}` |
| `step_ca_oidc_configuration_endpoint`, `step_ca_oidc_client_id` | Pocket ID client `step-ca` |
| `step_ca_oidc_client_secret` | Vault (step-ca publishes it on `/provisioners`) |
| `step_ca_owner_subject`, `step_ca_owner_email` | the owner's Pocket ID `sub` and email |
| `step_ca_url`, `step_ca_root_fingerprint` | contract `ssh_ca_url`, `ssh_ca_root_fingerprint` |
| `step_ca_ssh_user_ca_public_key`, `step_ca_ssh_host_ca_public_key` | contract active CA keys |
| `step_ca_owner_mac_address` | contract `ssh_ca_owner_mac_zerotier_address` |
| owner / Semaphore sources, host names | contract `ssh_ca_hosts`, `ssh_ca_semaphore_sources` |

Format checks: keys must be password-encrypted PEM (FR-02), passwords one line of at
least 22 characters and all different, JWKs public only (no `d`), the image pinned by
digest, the account uid 1..999, the URL's port equal to `step_ca_port`, the data
directory below a btrbk source and the password directory below `/etc` and outside all.

After a real apply the role checks the running CA: `/root/<step_ca_root_fingerprint>`
answers, `/ssh/roots` returns exactly the contract's active SSH CA keys, and
`/provisioners` lists the four provisioners.

Other defaults: see `defaults/main.yml` and `meta/argument_specs.yml` (image digest,
uid/gid 467, paths, watchdog schedule).

## Test

Molecule scenario `ssh-certs` (`scripts/molecule.sh ssh-certs`): `converge_ca.yml` runs
the real key ceremony and this role inside the container, with a fake OIDC issuer and a
systemd generator that stands in for Podman's Quadlet (it runs the Quadlet's `Exec=`
with the image's step-ca binary, user, volumes and hardening). `verify_ca.yml` checks
the provisioners and their limits, X.509 denial, key encryption, backup placement,
hardening of the running process, failure mail, the firewall rules and the watchdog.
Static checks: `scripts/tests/test_step_ca_role.py`.
