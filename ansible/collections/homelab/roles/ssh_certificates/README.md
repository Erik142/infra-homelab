# ssh_certificates

sshd trust for SSH certificates issued by step-ca (spec
`reqs/ssh-certificates-step-ca.md`). It writes:

- `/etc/ssh/ssh_user_ca_keys.pub`: the active and standby user CA public keys
  (`TrustedUserCAKeys`).
- `/etc/ssh/auth_principals/<account>`: principal `owner` and principal `semaphore`,
  each with a `from=` list, both mapped to the owner's account.
- `/etc/ssh/ssh_revoked_keys.krl`: the KRL built from `ssh_certificates_revoked`
  (`RevokedKeys`), and `/etc/ssh/ssh_revoked_keys.spec`, the list it was built from.
  The run fails before any change when an entry names this host's break-glass key
  (`ssh_authorized_keys_break_glass_key`) or the active user CA key
  (`ssh_ca_user_ca_key_active`), as a key line, a `key:` line or a `sha256:` fingerprint:
  revoking either locks the owner out.
- `/etc/ssh/sshd_config.d/10-ssh-certificates.conf`: the one drop-in with every
  certificate directive (`TrustedUserCAKeys`, `AuthorizedPrincipalsFile`, `RevokedKeys`,
  and `HostCertificate` while `/etc/ssh/ssh_host_ed25519_key-cert.pub` is an Ed25519 host
  certificate). The `security` role includes the drop-in directory at the end of
  `sshd_config`, so a keyword set there first wins. The role never uses
  `security_ssh_extra_directives`.

Static `authorized_keys` keep working: `AuthorizedPrincipalsFile` only applies to
certificates.

It also keeps this host's host certificate (`HostCertificate`) valid:

- a daily timer (`ssh-host-cert-renew.timer`) renews it through step-ca's SSHPOP
  provisioner when less than 10 d remain, and
- a workstation bootstrap run (`--tags ssh_certificates,ssh_host_cert_bootstrap`) issues
  a new 30 d certificate through the host bootstrap provisioner when needed.

## How a run keeps sshd working

Enabled (`tasks/trust.yml`), in this order:

1. Every input is checked: CA keys (`ssh-keygen -l` must read each one), source lists
   (IP addresses or CIDRs, no `/0`), revocation entries, an existing host certificate.
   A failure stops the run before any file changes.
2. CA keys file, principals file and KRL are written. sshd reads them at every login,
   so they need no reload. The KRL is rebuilt only when the revocation list changed or
   the installed KRL is missing or unreadable. It is built and checked
   (`ssh-keygen -Q`, exit 0 or 1) in a temporary directory, and only a valid KRL
   replaces the installed one: a `RevokedKeys` file sshd cannot read refuses every
   public key login, and `sshd -t` never opens it. The drop-in names `RevokedKeys` only
   when the KRL was confirmed valid in the same run.
3. The drop-in is written. The full configuration must pass `sshd -t`, and `sshd -T`
   must show the drop-in's value for each certificate keyword (a value set earlier in
   `sshd_config` wins in sshd, and a drop-in inside a `Match` block does not apply
   globally). On failure the previous drop-in is put back and the run fails.
4. sshd is reloaded, only when the drop-in changed.

Disabled (`tasks/rollback.yml`, FR-35): the drop-in is removed, `sshd -t` checks the
rest, sshd is reloaded, and only then are the CA keys, principals, KRL and host
certificate files removed. A running sshd keeps its configuration until the reload, so
removing the KRL first would refuse every key login. On a host that never had trust,
nothing changes.

Disabled also stops the renewal timer first (a renewal would write the certificate
again), then removes the renewal units and script, the host certificate and the CA root.

Static `authorized_keys` keep working in both states.

## Host certificate

The certificate certifies `/etc/ssh/ssh_host_ed25519_key`. Its principals are the host's
connection names in the shared contract (`connection_names` + `connection_names_extra`),
and it is signed by the active host CA key (`ssh_ca_host_ca_key_active`).

**Renewal** (`tasks/renewal.yml`, every enabled run): installs `step-cli` (zypper),
fetches the CA root once into `/etc/ssh/ssh_ca_root.crt` (`step ca root` refuses a root
without the contract's fingerprint), and installs `/usr/local/libexec/ssh-host-cert-renew`
with `ssh-host-cert-renew.service` (oneshot) and `.timer` (daily, randomized by up to an
hour, `Persistent=true`). The script runs `step ssh needs-renewal --expires-in 240h`; when
due, `step ssh renew` (SSHPOP: proves the current certificate and host key, no password
on the host) writes a new file, which replaces the certificate in one rename, and sshd is
reloaded. SSHPOP keeps the window length, so a 30 d certificate stays 30 d. A failure
(CA unreachable, certificate revoked, missing or unreadable) exits non-zero and
`OnFailure=notify-failure-immediate@%n.service` sends the mail. Oneshot: not in
`hush_recovery_units`.

**Bootstrap** (`tasks/host_cert_bootstrap.yml`), from the workstation only:

```sh
ansible-playbook wahlberger.homelab.<host> --tags ssh_certificates,ssh_host_cert_bootstrap --check --diff
ansible-playbook wahlberger.homelab.<host> --tags ssh_certificates,ssh_host_cert_bootstrap
```

It reads the installed certificate on the host with `ssh-keygen` and issues a new one
when it is missing, not an Ed25519 host certificate, has other principals, certifies
another key, is signed by another CA key, or expires within 240 h (expired included).
Otherwise nothing changes and neither the CA nor 1Password is contacted. `--check`
reports the certificate it would issue without issuing it.

To issue, the role signs the host's public key on `ssh_certificates_bootstrap_delegate_host`
(default `localhost`, the workstation; it needs the `step` CLI and must reach the CA):
`step ssh certificate --host --sign --provisioner host-bootstrap --not-after 720h`. The
provisioner password comes from 1Password (`op read` of `ssh_ca_host_bootstrap_password_ref`
in `inventories/shared/ssh_ca.yml`), goes to `step` on stdin with `no_log`, and never
reaches the host, which only receives the public certificate. No Vault file holds it, so
Semaphore cannot read it (FR-57). The new certificate notifies the sshd reload handler,
and the trust tasks that follow in the same run name it in the drop-in. A new
certificate that still does not match (for example the contract's active host CA key is
not the key step-ca signs with) fails the run instead of being reissued on every run.
The bootstrap refuses a host whose trust is disabled.

Host revocation (compromise, decommission): `step ssh revoke <serial>` with a host
bootstrap provisioner token or the host's own certificate
(`--sshpop-cert /etc/ssh/ssh_host_ed25519_key-cert.pub --sshpop-key /etc/ssh/ssh_host_ed25519_key`)
makes the next renewal fail; an owner OIDC token cannot revoke.

## Inputs

All values default to the shared contract `inventories/shared/ssh_ca.yml`, which
every host links into its `group_vars/all`. The host's row there is chosen by its
group name (`ssh_certificates_host_id`). See `meta/argument_specs.yml`.

| Variable | Default |
|---|---|
| `ssh_certificates_enabled` | `false` |
| `ssh_certificates_user_ca_keys` | `ssh_ca_user_ca_key_active` and `_standby` (empty ones dropped) |
| `ssh_certificates_owner_sources` | the host's `owner_sources` plus `ssh_ca_owner_mac_zerotier_address`/32 when set |
| `ssh_certificates_semaphore_sources` | the host's `semaphore_sources` |
| `ssh_certificates_revoked` | `[]`; per host in `inventories/<host>/group_vars/all/ssh_certificates.yml` |
| `ssh_certificates_ca_url`, `ssh_certificates_ca_root_fingerprint` | `ssh_ca_url`, `ssh_ca_root_fingerprint` |
| `ssh_certificates_host_ca_key` | `ssh_ca_host_ca_key_active` |
| `ssh_certificates_host_principals` | the host's `connection_names` + `connection_names_extra` |
| `ssh_certificates_bootstrap_delegate_host` | `localhost` |
| `ssh_certificates_bootstrap_password_ref` | `ssh_ca_host_bootstrap_password_ref` (an `op://` reference) |
| `ssh_certificates_bootstrap_password` | unset; replaces the 1Password lookup in tests only, never in an inventory |

`ssh_certificates_enabled` and `ssh_certificates_revoked` are set per host in
`inventories/<host>/group_vars/all/ssh_certificates.yml`. Revocation entries are
ssh-keygen KRL spec lines: `serial: <n>` (or a range), `id: <key id>`, or a public key,
certificate or CA key line. Serials and key IDs apply to certificates of any CA.

With the role enabled and any of these empty or malformed (the CA URL and root
fingerprint included), the run fails before it changes a file. The bootstrap also needs
the active host CA key and the host's connection names.

## Tags

- `ssh_certificates`: the role (playbook tag).
- `ssh_host_cert_bootstrap`: the workstation-only host certificate bootstrap, tagged
  `never`. Semaphore templates must skip it (FR-19).

## Test

Molecule scenario `ssh-certs` (`scripts/molecule.sh ssh-certs`): a real step-ca
issues a certificate that sshd, configured by this role, accepts; a certificate
from another CA is refused. `verify_trust.yml` signs test certificates with throwaway
CA keys and covers the standby CA, unmapped principals, the per-principal source
lists, KRL revocation by serial, key ID and CA key, the failure paths (invalid KRL,
rejected drop-in, shadowed keyword, malformed inputs), `--check --diff` on a host
without trust, and the rollback order. The converge runs the bootstrap, so the
idempotence step proves a valid certificate is not reissued. `verify_hostcert.yml`
covers each reissue reason, `--check` without a password, renewal under and over 10 d,
the failure mail with the CA down, revocation through SSHPOP and a bootstrap token (an
OIDC token is refused), the sshd reload after each change (the presented serial), and
the rollback of timer, units, certificate and CA root. `scripts/tests/test_bootstrap_secret.py`
checks statically that the password is in no inventory file and only reaches the
delegate host's stdin.
