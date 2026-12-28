# SSH certificates from step-ca: runbook

Status: draft, 2026-12-21. Written from the roles on branch `feat/ssh-step-ca`; nothing is applied to any host yet. Spec: [`reqs/ssh-certificates-step-ca.md`](../reqs/ssh-certificates-step-ca.md) (v1.2). Every apply below is the owner's explicit decision.

Where a procedure is derived from the role code but has not been run on a real host or rehearsed in molecule, it says `TODO: verify`. Record the outcome of each in this file.

## What changes

| Piece | Where | Role / script |
|---|---|---|
| CA (step-ca, Podman Quadlet, 4 provisioners) | `nas`, port 9000 | `step_ca` |
| sshd trust, principals, KRL, host certificate and its daily renewal | all four hosts | `ssh_certificates` |
| Semaphore's 60 min certificate, issued every 15 min | `ops` | `semaphore_ssh_cert`, `semaphore` |
| Static keys, break-glass key, retirement flag | all four hosts | `ssh_authorized_keys` |
| Break-glass login mail, certificate login mail | all four hosts | `security` |
| Key ceremony, `@cert-authority` lines | offline machine, workstation | `ansible/scripts/ssh-ca-ceremony.py`, `ansible/scripts/ssh-known-hosts.py` |

All commands run from `ansible/`. Public CA keys, the CA URL, the connection names and the source lists live in one file, `inventories/shared/ssh_ca.yml`, linked into each host's `group_vars/all/`. Never copy a key out of it.

Every apply is preceded by the same command with `--check --diff` (BR-07). Unlock 1Password first: the Vault passwords come from it.

### What the certificates allow

| Certificate | Principal | Valid | Accepted from | Extensions |
|---|---|---|---|---|
| owner (Pocket ID login) | `owner` | 12 h | `source-address`: the owner source list of all hosts plus the Mac's ZeroTier address as `/32`; each host's principals file repeats its own row | `permit-pty`, `permit-user-rc` |
| Semaphore | `semaphore` | 60 min | the Semaphore source list (per host: its current `from=` list) | `permit-pty` |
| host | the host's connection names (BR-05) | 30 d, renewed daily below 10 d | n/a | n/a |

The owner and Semaphore certificates carry no `permit-port-forwarding`, `permit-agent-forwarding` or `permit-X11-forwarding`. With a certificate login, `-L`, `-R`, `-D`, agent forwarding and X11 forwarding are refused. Use the break-glass key (a plain key; sshd's own settings apply) when you need them, or keep a static key until retirement.

Owner sources per host (BR-11), as the host sees the connection:

| Host | Reach it as | Owner sources accepted |
|---|---|---|
| `nas` | `nas.de.int.wahlberger.dev` | `10.10.0.0/16`, `<mac-zt>/32` |
| `ops` | `ops.de.int.wahlberger.dev` | `10.243.163.88/32`, `10.10.0.0/16`, `<mac-zt>/32` |
| `ci` | `10.243.73.1` | `10.243.163.88/32`, `10.10.0.0/16`, `<mac-zt>/32` |
| `edge` | `edge.de.int.wahlberger.dev.` | `10.243.163.88/32`, `10.10.0.0/16`, `<mac-zt>/32` |

An owner login over a public name (`ops.de.wahlberger.dev`, `ci.de.wahlberger.dev`, `edge.de.wahlberger.dev`) is refused by design. Use the break-glass key there.

## Offline key ceremony

Run once, on an offline machine with `step` and `ssh-keygen` installed (P0, BR-10). The output directory must live only in memory or encrypted: a RAM disk, or a mounted encrypted disk image that you delete afterwards. Never a cloud-synced folder (iCloud Drive, Dropbox, or `~/Desktop` and `~/Documents` while macOS syncs them to iCloud), and never a folder a backup tool (Time Machine) copies. The private CA keys are encrypted, but their passwords sit next to them in the same directory. On macOS, for example, a 64 MB RAM disk: `diskutil erasevolume APFS ceremony $(hdiutil attach -nomount ram://131072 | tr -d "[:space:]")`; eject it after storing the groups.

```sh
python3 scripts/ssh-ca-ceremony.py /path/outside/every/git/repo/ceremony-out
```

The script refuses an output directory inside any git work tree or a non-empty one. It prints no secret and uses no network. It creates (key types chosen in the script, not `step ca init` defaults):

- X.509 root (EC P-384, 20 y) and intermediate (EC P-256, 10 y), both keys encrypted;
- four SSH CA keys, Ed25519, each encrypted: user and host, active and standby;
- two JWK provisioner keys (Semaphore, host bootstrap; EC P-256);
- one passphrase-protected Ed25519 break-glass key per host;
- one random password (256 bit, all different) per encrypted key, plus the host bootstrap provisioner password;
- one throwaway certificate per SSH CA key (30 d), checked against its signer.

Store each group as `manifest.json` says, then delete the output directory:

| Group | Goes to |
|---|---|
| `onepassword-only/`: `root_ca.*`, `ssh_user_ca_standby.*`, `ssh_host_ca_standby.*`, `break_glass_<host>.*` (4), `host_bootstrap_provisioner.password` | 1Password only, one item per key with its password. Never on a host, in the repo or in a backup (FR-03). Break-glass keys: separate items, not in the 1Password SSH agent. |
| `vault-nas/`: `intermediate_ca.*`, `ssh_user_ca_active.*`, `ssh_host_ca_active.*` | CA Vault `inventories/nas/ca_vault.yml` (`vault_step_ca_*`, see [CA Vault](#ca-vault)) and 1Password |
| `vault-ops/`: `semaphore_provisioner.password` | `ops` Vault (`vault_semaphore_ssh_cert_provisioner_password`) and 1Password. Not on `nas` (BR-09). |
| `public/` | the repo, see P0 |

Standby private keys are live credentials: every host trusts them permanently (R4). Their protection is 1Password's.

The script has no mode that makes only one new key. A rotation that needs a new standby pair runs it again and uses only the new standby files; discard the rest (`TODO: verify` that no other new key leaks into an inventory).

### CA Vault

The `vault_step_ca_*` values are in `inventories/nas/ca_vault.yml` under vault id `ca`, not in the `nas` Vault. Semaphore holds the `nas` Vault password, so a copy of it plus the repo would otherwise decrypt the CA keys offline and allow forged certificates. This does not help against live `ops` root, which reaches `nas` root through Semaphore's `become` (see the compromise analysis in the spec).

- Password: its own 1Password item `op://DevOps/Ansible Vault - step-ca/password`. Never in Semaphore.
- Create, from `ansible/`: `ansible-vault create --vault-id ca@.vault_pass_ca.sh --encrypt-vault-id ca inventories/nas/ca_vault.yml` (copy `ca_vault.yml.example`).
- Every workstation `nas` run that reaches the `step_ca` role needs `--vault-id ca@.vault_pass_ca.sh`.

## Rollout phases

Order and gates are the owner's. Each phase has its own rollback. Do not start a phase before the previous gate passed.

### P0 Key ceremony and inventory values

1. Run the ceremony above on the offline machine, into a RAM disk or an encrypted disk image only, never into a cloud-synced folder (iCloud, Dropbox, Desktop, Documents). Store the groups.
2. Copy `public/ssh_ca.yml` (root fingerprint, four SSH CA public keys) into `inventories/shared/ssh_ca.yml`. Set `ssh_ca_host_bootstrap_password_ref` there to the `op://` reference of the host bootstrap password. The Mac's ZeroTier address (`ssh_ca_owner_mac_zerotier_address`) can wait for P1 but must be set before the CA is enabled.
3. Copy each `public/break_glass_<host>.pub` into `inventories/<host>/group_vars/all/break_glass.yml` as `ssh_authorized_keys_break_glass_key`. Leave `ssh_authorized_keys_retire_static_keys: false`.
4. Collect each host's plain host public keys (`/etc/ssh/ssh_host_*_key.pub`, read over a session you already trust, compare the fingerprint), write one `known_hosts` file with all connection names of each host (BR-05, trailing dot included), and store it with the break-glass material in 1Password (FR-38).
5. Fill the public values for the CA: `public/root_ca.crt`, `public/intermediate_ca.crt` and the JWK files into `inventories/nas/group_vars/all/step_ca.yml` (P1 does the rest).
6. Set only the Semaphore template skip-tags as in [Semaphore templates](#semaphore-templates) for all four templates. This is safe before any certificate exists. Leave each template's key store on the static Semaphore key: until P3 step 3 every Semaphore run logs in with it. Switching it earlier leaves every run without a key.
7. Delete the ceremony output directory (eject the RAM disk, or delete the encrypted image).

**Gate (merge gate):** all four break-glass keys are in the inventories and `REQUIRE_BREAK_GLASS=1 python3 -m unittest discover -s scripts/tests -p test_break_glass_inventory.py` passes (it includes `test_break_glass_key_unique`); the Semaphore skip-tags are set; the security review (T-13) passed; `scripts/lint.sh` passes. Reason: with an empty break-glass key every host run fails at `ssh_authorized_keys` (FR-32), and Semaphore runs `master`.

**Rollback:** nothing is deployed in P0. Remove the inventory values and the 1Password items. The branch must not be merged until the gate passed.

### P1 CA on nas, ZeroTier rule, restore drill

1. In Pocket ID's UI create the client `step-ca`: callback URL `http://127.0.0.1:10000`, restricted to one group that holds only you (A3). Note client ID and secret (step-ca publishes the secret to any client on `/provisioners`; treat it as non-secret, keep it in the CA Vault anyway). Read your Pocket ID subject (`sub`) and email. Whether Pocket ID accepts the step CLI's PKCE flow with a client secret is not verified (spike): the gate below proves it.
2. In ZeroTier Central pin the Mac's address and read the MikroTik member ID (A10). Set `ssh_ca_owner_mac_zerotier_address` in the shared file.
3. Fill `inventories/nas/group_vars/all/step_ca.yml` (OIDC client ID, `step_ca_owner_subject`, `step_ca_owner_email`), put the `vault_step_ca_*` values into the [CA Vault](#ca-vault), and set `step_ca_enabled: true`. Enabled with an empty value, the role fails before any change and names it.
4. Check, then apply. The `firewall` tag must run in the same apply (the role fails unless the port's rich rules are exactly the two allowed sources); `notify_failure` and `hush_recovery` carry the unit into the failure mail and the Hush recovery list.

```sh
ansible-playbook wahlberger.homelab.nas --tags firewall,notify_failure,step_ca,hush_recovery --vault-id ca@.vault_pass_ca.sh --check --diff
ansible-playbook wahlberger.homelab.nas --tags firewall,notify_failure,step_ca,hush_recovery --vault-id ca@.vault_pass_ca.sh
```

5. Verify (all below), then add the ZeroTier rule and run its live tests: [ZeroTier rule and live test](#zerotier-rule-and-live-test).
6. Run the restore drill and record it: [Restore test and drill record](#restore-test-and-drill-record).

Verification on `nas` and from the Mac (root fingerprint and URL from `inventories/shared/ssh_ca.yml`):

- `step ca health --ca-url https://nas.de.int.wahlberger.dev:9000 --root <root_ca.crt>` answers; `step ca provisioner list` shows exactly `owner`, `semaphore`, `host-bootstrap`, `sshpop`. The role's own post-start check already compares `/root/<fingerprint>`, `/ssh/roots` and `/provisioners`.
- `test_ca_refuses_foreign_source`: `sudo firewall-cmd --list-rich-rules` shows exactly one accept rule per source (`10.10.0.0/16`, `10.243.0.0/16`) for port 9000, and `9000/tcp` is not in `firewall-cmd --list-ports`. The behavioural proof needs a source address routed to `nas` outside both ranges; `TODO: verify` which one is available (CI checks the configuration only).
- Unit failure mail: `systemctl show -p OnFailure step-ca.service` names `notify-failure@step-ca.service`; send a test mail with `systemd-run --wait --collect -p EnvironmentFile=/etc/notify-failure/notify-failure.env -p EnvironmentFile=/etc/hush/hook.env -E NOTIFY_CRASH_THRESHOLD=1 /usr/local/bin/notify-failure.sh step-ca.service` as root (the same environment files as `notify-failure@.service`). `step-ca.service` is in `hush_recovery_units`; the watchdog and issuance oneshots are not.
- CA restart with `edge` down (FR-64): stop Pocket ID on `edge` (`systemctl stop pocket-id.service`, owner-approved, short), `systemctl restart step-ca.service` on `nas`, then `curl --cacert <root_ca.crt> https://127.0.0.1:9000/provisioners` on `nas` shows the `owner` provisioner `Uninitialized`; a Semaphore-provisioner certificate still issues. Start Pocket ID again; within 5 min (the watchdog runs every 4 min) `owner` is initialized and a login works. `TODO: verify` unit name and the watchdog on the real hosts.
- Pocket ID login and contents: from the Mac (see [`README.md`](../README.md#how-i-log-in-now)) `step ssh login` completes, and `ssh-keygen -L -f` of the certificate shows type user, the single principal `owner`, key ID = your email, validity 12 h, `source-address` = the owner sources of all hosts plus the Mac's `/32`, extensions `permit-pty` and `permit-user-rc`. A request for 13 h is refused.
- Key encryption inspection: `sudo head -n 1 /mnt/containers/step-ca/secrets/*` shows `-----BEGIN ENCRYPTED PRIVATE KEY-----` or `Proc-Type: 4,ENCRYPTED` (use `head -n 2`) for all three files; `sudo find /mnt/containers /mnt/data /mnt/backup -name '*password*'` finds no CA or provisioner password (they are in `/etc/step-ca/`, outside every btrbk source); neither the X.509 root key nor a standby key is on the host (FR-02, FR-03, FR-43).
- `test_btrbk_snapshot_has_ca_without_passwords`: after the next daily btrbk run (01:30), the newest `/mnt/backup/btrbk/containers/containers.<timestamp>/step-ca/` holds `config`, `certs`, `secrets` and `db`, and no password file.
- Hush: the new oneshots (`step-ca-reload-watchdog`, later `ssh-host-cert-renew`, `semaphore-ssh-cert`) mail through `notify-failure-immediate@`. Hush may not auto-close the problems they raise; close them by hand after the cause is fixed.

**Gate:** `test_ca_refuses_foreign_source`, unit-failure mail, CA restart with `edge` down, Pocket ID login and contents, key encryption inspection, `test_zerotier_source_spoof_refused`, `test_zerotier_rule_keeps_lan_routes`, `test_btrbk_snapshot_has_ca_without_passwords`, and a timed `test_restore_drill` (restore to a signing CA, 60 min at most) are recorded as passed.

**Rollback:** the role has no teardown: `step_ca_enabled: false` only stops the role from acting (it leaves the running CA and its files; the Hush and failure-mail lists drop the unit). Do it by hand, in this order: revert the ZeroTier rule in Central; on `nas` `systemctl disable --now step-ca-reload-watchdog.timer step-ca.service`; remove `/etc/containers/systemd/step-ca.container`, the watchdog units and `/usr/local/libexec/step-ca-reload-watchdog`, `systemctl daemon-reload`; delete `/etc/step-ca/` (the passwords); then set `step_ca_enabled: false` and apply `--tags firewall,notify_failure,hush_recovery` to drop the rich rules and list entries (check `firewall-cmd --list-rich-rules` afterwards). Keep or delete `/mnt/containers/step-ca` (encrypted keys, database) as you prefer. No host trusts the CA yet, so nothing else depends on it. `TODO: verify` on the first real rollback; a teardown in the role is a follow-up.

### P2 Per host: trust and host certificate, static keys kept

Suggested order `ci`, `ops`, `edge`, `nas` (the spec fixes only the retirement order). One host at a time. Static keys stay authorized throughout. Needs the CA running (P1): the apply fetches the CA root from it, pinned to the fingerprint.

1. Authorize the break-glass key and deploy the mail change: check, then apply.

```sh
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_authorized_keys,security --check --diff
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_authorized_keys,security
```

2. Test the break-glass login from the Mac ([Break-glass use](#break-glass-use)); you get a login mail marked break-glass from any source.
3. Set `ssh_certificates_enabled: true` in `inventories/<host>/group_vars/all/ssh_certificates.yml`. Apply trust and the host certificate bootstrap in one run, so the drop-in names the new certificate (`HostCertificate` is written only when the certificate file exists; the renewal timer is installed in the same run and would otherwise fail its first renewal). The bootstrap reads the host bootstrap password with `op read` on the workstation and signs there; the password never reaches the host.

```sh
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates,ssh_host_cert_bootstrap --check --diff
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates,ssh_host_cert_bootstrap
```

   `--check` reports the certificate it would issue without issuing it.
4. Run [Per-host verification](#per-host-verification). Then the second apply of the same command must report 0 changed.

**Progress:** `ci` passed on 2026-12-28 (break-glass login, owner certificate from the Mac's ZeroTier address and from the LAN, refusal from `ops`, host certificate, second apply 0 changed). The LAN login needed `10.10.0.0/16` in the owner sources and two ZeroTier flow rules (LAN to `ci` port 22, and replies). On `ops` the LAN login and the refusal (through `edge`, since `ops` allows no TCP forwarding and `ci` cannot reach it) passed the same day; the login from the Mac's ZeroTier address passed too. `edge` passed too (refusal tested over its public name). `nas` passed last (refusal tested through `ops`), which completes P2. `nas` reports SSH logins to hush from then on.

**Gate (per host):** break-glass login, `test_owner_cert_login` (LAN and Mac ZeroTier), refusal from another source, `test_host_cert_principals`, break-glass `known_hosts` check, second apply 0 changed.

**Rollback (per host):** set `ssh_certificates_enabled: false` and apply the same tags (check first). The role stops the renewal timer, removes the drop-in, runs `sshd -t`, reloads sshd, and only then removes CA keys, principals, KRL, host certificate, CA root and renewal units (FR-35). sshd returns to key-only login; the static keys were never removed. The break-glass key stays authorized.

```sh
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates --check --diff
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates
```

If the apply itself fails, nothing is half-done: input checks run before any change, a bad KRL stops before the drop-in, and a drop-in that `sshd -t` rejects is restored without a reload.

### P3 Semaphore switches to certificates

Needs the CA (P1) and trust plus host certificates on all four hosts (P2). Semaphore's strict host checking needs the hosts' certificates; do not start before the last host passed its P2 gate.

1. Put `vault_semaphore_ssh_cert_provisioner_password` (from `vault-ops/`) into the `ops` Vault.
2. Set `semaphore_ssh_cert_enabled: true` in `inventories/ops/group_vars/all/semaphore_ssh_cert.yml` (it also switches `semaphore_ssh_ca_enabled`). Apply both roles from the workstation. The Quadlet changes, so the container restarts; no ControlPersist master opened before strict checking is reused.

```sh
ansible-playbook wahlberger.homelab.ops -i inventories/ops/hosts.yml --tags semaphore_ssh_cert,semaphore --check --diff
ansible-playbook wahlberger.homelab.ops -i inventories/ops/hosts.yml --tags semaphore_ssh_cert,semaphore
```

3. Set the key store of all four Semaphore templates to None (the identity then comes only from the published `ssh_config` fragment). Until then, runs keep using the static key.
4. Verify:
   - On `ops`: `systemctl list-timers semaphore-ssh-cert.timer`; `ls /run/semaphore-ssh-cert` shows `ssh_config` and a `gen-*` directory; `ssh-keygen -L -f` of the published certificate shows principal `semaphore`, key ID `semaphore`, 60 min, `source-address` = the Semaphore source list, `permit-pty`.
   - `test_semaphore_strict_host_check`: `podman exec semaphore ssh -G ops.de.int.wahlberger.dev` shows `stricthostkeychecking true`. The refusal of a foreign-CA host is proven in the local docker test (`SEMAPHORE_SSH_DOCKER_TEST=1 python3 -m unittest discover -s scripts/tests -p test_semaphore_ssh.py -v`, needs docker and the Semaphore image); record its result here. `TODO: verify` a refusal check on the real container.
   - Run each of the four templates once (a `--check` run is enough). Each target host's `journalctl -u sshd` shows the login with `ID semaphore`.
   - `test_bootstrap_password_not_semaphore_readable`: run `python3 -m unittest discover -s scripts/tests -p test_bootstrap_secret.py -v` (no vault file, example or group_var holds it); also confirm the `op://` reference is the only trace in the repo.
   - Login mail: a certificate login from a source outside the ignore list mails key ID, serial and CA fingerprint; a break-glass login from a ZeroTier source mails marked break-glass.

**Gate:** `test_semaphore_strict_host_check`, all four Semaphore runs, `test_bootstrap_password_not_semaphore_readable`, login mail.

**Rollback:** set the four templates' key store back to the static Semaphore key, set `semaphore_ssh_cert_enabled: false`, check and apply the same command as above. The issuance role stops the timer and any running issuance, then removes units, script, password, state, the tmpfiles entry and `/run/semaphore-ssh-cert` with every published private key; the `semaphore` role removes its `ssh/` directory (and the output directory, if still there) and the Quadlet returns to its previous form. The static key is still authorized on every host (retirement is P4), so Semaphore keeps working. Leave `ansible_host_key_checking: true` in the inventories: without the drop-in the image's own `StrictHostKeyChecking no` applies again, so runs behave as before (`TODO: verify` on the first rollback).

### P4 Static key retirement

One host per apply, in the order `ci`, `ops`, `edge`, `nas`: [Static key retirement](#static-key-retirement). Needs the restore drill recorded and the rotation drills done on a test host first.

**Gate:** per host, owner certificate login and Semaphore certificate login worked on that host (BR-01). Before P4 at all: the restore drill is recorded, and `test_rotation_drill` and `test_host_ca_rotation_drill` passed on a test host.

**Rollback:** set the host's `ssh_authorized_keys_retire_static_keys` back to `false` and apply `--tags ssh_authorized_keys` (check first); the static keys are authorized again. This needs a working login on that host: a certificate, or the break-glass key.

## Rollback per phase

| Phase | Flip | Effect | Detail |
|---|---|---|---|
| P0 | remove inventory values | nothing deployed | P0 |
| P1 | manual teardown, then `step_ca_enabled: false`; revert ZeroTier rule | CA gone, no host trusts it | P1 |
| P2 | `ssh_certificates_enabled: false` per host | key-only sshd, host certificate removed | P2 |
| P3 | `semaphore_ssh_cert_enabled: false`, key store back to the static key | Semaphore uses its static key | P3 |
| P4 | `ssh_authorized_keys_retire_static_keys: false` per host | static keys authorized again | P4 |

## Semaphore templates

FR-19: the CA, the issuance and the host certificate bootstrap are applied from the workstation only. Set per template (the same list is in the `semaphore` role README):

| Playbook | Skip-tags |
|---|---|
| nas | `ssh_host_cert_bootstrap,step_ca` |
| ops | `semaphore,zerotier,semaphore_ssh_cert,ssh_host_cert_bootstrap` |
| ci | `ssh_host_cert_bootstrap` |
| edge | `ssh_host_cert_bootstrap` |

Skip-tags: set in P0. Key store: stays on the static Semaphore key until P3 step 3, then None for all four templates (the P3 rollback sets it back to the static key first). Neither is set in the repo: the templates live in Semaphore.

## Per-host verification

Run after each P2 apply, from the Mac, with the certificate from `step ssh login` (README). Substitute the host's rows.

1. Break-glass login (before and after the apply).
2. `test_owner_cert_login`: log in as `erikwahlberger` with the owner certificate to the host's BR-11 name, once from the home LAN and once from the Mac's ZeroTier address (Mac off the LAN). The host's `journalctl -u sshd` shows `Accepted publickey for erikwahlberger from <ip> ... ECDSA-CERT SHA256:<fp> ID <your email> (serial <n>) CA ... SHA256:<fp>`.
3. Refused from another source: the same certificate over the public name (for example `ssh erikwahlberger@ops.de.wahlberger.dev`) is refused.
4. `test_host_cert_principals`: with only the `@cert-authority` lines in an empty known_hosts file (`python3 scripts/ssh-known-hosts.py > /tmp/ca_known_hosts`), `ssh -o UserKnownHostsFile=/tmp/ca_known_hosts -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes <name>` verifies the host for every connection name of that host exactly as written (the trailing-dot name and the IP included).
5. Break-glass `known_hosts`: the plain-key file from P0 verifies the host with `StrictHostKeyChecking=yes`. An expired host certificate cannot be produced live; the molecule rehearsal `test_break_glass_known_hosts_verifies_expired_cert_host` covers it.
6. On the host: `sudo sshd -T | grep -E 'trustedusercakeys|authorizedprincipalsfile|revokedkeys|hostcertificate'` shows the values of `/etc/ssh/sshd_config.d/10-ssh-certificates.conf`; `ssh-keygen -L -f /etc/ssh/ssh_host_ed25519_key-cert.pub` shows type host certificate, 30 d, the connection names, signed by the active host CA key (compare `ssh-keygen -l -f` of the contract key); `systemctl list-timers ssh-host-cert-renew.timer` lists the daily timer.
7. Second apply of the P2 command: 0 changed (no certificate reissued while valid).
8. Static key login still works.

## Break-glass use

When: `edge` (Pocket ID) down and no unexpired owner certificate; `nas` (CA) down; Mac off the LAN and off ZeroTier; any login over a public name; expired host certificate (CA down more than 30 d). With the CA down, existing certificates stay valid until expiry and Semaphore stops after at most 60 min.

The private key lives only in its 1Password item, not on disk, not in the 1Password SSH agent. Load it into a throwaway agent, use it, then kill the agent:

```sh
ssh-agent -a ~/.ssh/breakglass-agent.sock
op read "<op:// reference of the host's break-glass private key, OpenSSH format>" | SSH_AUTH_SOCK=~/.ssh/breakglass-agent.sock ssh-add -
```

`ssh-add` asks for the passphrase (in the same 1Password item). Client entry, with the public half only on disk and the plain-key `known_hosts` from P0 (`<host>` is one of `nas`, `ops`, `ci`, `edge`):

```
Host breakglass-<host>
    HostName <any connection name of that host>
    User erikwahlberger
    IdentityAgent ~/.ssh/breakglass-agent.sock
    IdentitiesOnly yes
    IdentityFile ~/.ssh/breakglass-<host>.pub
    UserKnownHostsFile ~/.ssh/breakglass_known_hosts
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking yes
```

The break-glass key has no `from=` option on purpose: it works from anywhere the network lets you reach `sshd`. `ci` opens SSH only in the `zerotier` firewalld zone, so there it needs ZeroTier or the LAN route; without either, use netcup's console. Its public name is behind Cloudflare and never accepts SSH. Each login sends a mail marked break-glass, even from an ignored source. `MaxAuthTries 3` stays; `IdentitiesOnly` keeps the client to one offer. When done: `SSH_AUTH_SOCK=~/.ssh/breakglass-agent.sock ssh-agent -k`.

## User CA rotation

Hosts trust the active and the standby user CA key (FR-20), so making the standby active changes no trust list and no client file before the CA signs with it (FR-40). Procedure, planned or after a `nas` compromise (FR-41):

1. From 1Password take the standby user CA private key and password. In the [CA Vault](#ca-vault) replace `vault_step_ca_ssh_user_ca_key` and `vault_step_ca_ssh_user_ca_password` with them. In `inventories/shared/ssh_ca.yml` swap `ssh_ca_user_ca_key_active` and `ssh_ca_user_ca_key_standby` (the old active key is the standby for now, so every trust list keeps both keys). Check, then apply only the CA:

```sh
ansible-playbook wahlberger.homelab.nas --tags step_ca --vault-id ca@.vault_pass_ca.sh --check --diff
ansible-playbook wahlberger.homelab.nas --tags step_ca --vault-id ca@.vault_pass_ca.sh
```

   The role fails if the running CA's `/ssh/roots` differ from the contract's active keys. Fetch a new owner certificate and log in: it is accepted, because the new active key was the standby.
2. Revocation (FR-41): add the retired user CA public key line to `ssh_certificates_revoked` in every host's `inventories/<host>/group_vars/all/ssh_certificates.yml` (the file's comment shows the forms), and set the new standby key (a new ceremony run, new standby files only) in the shared file. Check and apply per host:

```sh
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates --check --diff
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates
```

   The break-glass key still logs in; every certificate the retired key signed is refused. Generate a new standby pair offline and store it; the new standby is trusted from this apply on.
3. Drill on a test host (`test_rotation_drill`, before P4). `TODO: verify` on a real host; rehearsed only in molecule. On one P2 host: sign an `owner` certificate with the standby user CA key directly (load the key into a throwaway agent as in Break-glass use, then `ssh-keygen -U -s <standby public key file> -I drill -n owner -O source-address=<your source> -V +10m <key.pub>`), log in (accepted), put the standby public key into that host's `ssh_certificates_revoked`, apply, and the same certificate is refused. Take it out again afterwards.

## Host CA rotation

Same idea for host certificates (FR-61). Existing host certificates stay valid for clients only while their signing key is in the `@cert-authority` lines, so keep the old key there until every host has a new certificate.

1. Take the standby host CA key and password from 1Password into `vault_step_ca_ssh_host_ca_key` / `vault_step_ca_ssh_host_ca_password`; in the shared file swap `ssh_ca_host_ca_key_active` and `_standby`. Apply `--tags step_ca` on `nas` as in User CA rotation.
2. Reissue every host's certificate: the bootstrap reissues because the installed one is signed by another key than the contract's active host CA key. Check and apply per host:

```sh
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates,ssh_host_cert_bootstrap --check --diff
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_certificates,ssh_host_cert_bootstrap
```

3. Remove the retired key (FR-61): set the new standby in the shared file; regenerate the Mac's lines with `python3 scripts/ssh-known-hosts.py` and replace the old `@cert-authority` lines in `~/.ssh/known_hosts`; add the retired key (the full `ssh-ed25519 AAAA...` line) to `semaphore_ssh_ca_revoked_host_ca_keys` in `inventories/ops/group_vars/all/semaphore_ssh_cert.yml` and apply `--tags semaphore` on `ops` (check first), so Semaphore's known_hosts loses the retired key's `@cert-authority` line and gains `@revoked * <old host CA public key>`. **Mandatory on the Mac:** add `@revoked * <old host CA public key>` (the key's `ssh-ed25519 AAAA...` fields, no comment) to `~/.ssh/known_hosts`; `python3 scripts/ssh-known-hosts.py --revoked-host-ca-key '<old key line>'` prints that line above the new `@cert-authority` lines. There is no automation for it (the Mac is not Ansible-managed).
4. Drill (`test_host_ca_rotation_drill`, before P4): after step 3, a host certificate signed by the old host CA is rejected by the Mac and by Semaphore. `TODO: verify` how to present such a certificate to Semaphore without a production host; rehearsed only in molecule.

## Host revocation

Host compromise or decommission (FR-62). Revoke the host certificate at the CA so SSHPOP renewal stops, and block the host's key on clients. Two tokens work: the host bootstrap provisioner (password from 1Password) or the host's own SSHPOP certificate. The owner's OIDC token cannot revoke.

```sh
# serial: ssh-keygen -L -f /etc/ssh/ssh_host_ed25519_key-cert.pub  (on the host or a copy)
pw=$(mktemp) && op read "<op:// reference ssh_ca_host_bootstrap_password_ref>" > "$pw"
step ssh revoke <serial> --provisioner host-bootstrap --provisioner-password-file "$pw" --ca-url https://nas.de.int.wahlberger.dev:9000 --root <root_ca.crt>
rm -f "$pw"
# on a live host, instead: --sshpop-cert /etc/ssh/ssh_host_ed25519_key-cert.pub --sshpop-key /etc/ssh/ssh_host_ed25519_key
```

Then:

- Mac: add `@revoked <host names> <host key type and base64>` to `~/.ssh/known_hosts`, listing the host's connection names and public key.
- Semaphore: add the host's public key (an `ssh-ed25519 AAAA...` line) to `semaphore_ssh_ca_revoked_host_ca_keys` in `inventories/ops/group_vars/all/semaphore_ssh_cert.yml` and apply `--tags semaphore` on `ops` from the workstation (check first). The role renders it as `@revoked * <key>` above the `@cert-authority` lines of `<semaphore_data_dir>/ssh/ssh_known_hosts_ca` and restarts Semaphore. The line applies to every host name, which is correct for a key that must never be accepted again. Keep the entry; the next apply keeps the line.
- The CA's revocation database only blocks renewal; sshd and clients ignore it. A decommissioned host also leaves `ssh_ca_hosts` in the shared file.
- To bring a rebuilt host back: workstation bootstrap run (P2 step 3) issues a new certificate.

## Compromise response

Applied from the workstation, break-glass keys if needed (BR-06).

| Compromised | Response |
|---|---|
| `ops` root | The attacker can mint `semaphore` certificates (60 min, Semaphore sources only) and reach every host as `erikwahlberger` from `ops`. Semaphore holds every Vault password, the `nas` Vault password included, so root on `ops` can decrypt the `nas` Vault and with it the active user CA key, the active host CA key, the X.509 intermediate key and their passwords, offline and without touching `nas`. The spec's "no CA key on `ops`" (compromise analysis, `ops` row) is therefore only true for the host bootstrap password, which lives in 1Password alone. Treat every `ops` root compromise as a CA key compromise, unconditionally, whether or not a pivot to `nas` is seen: do the [User CA rotation](#user-ca-rotation) and the [Host CA rotation](#host-ca-rotation), replace the X.509 intermediate from the offline root (see the `nas` row), and rekey every Vault password Semaphore held. Stop issuance: `systemctl stop step-ca.service` on `nas` is the immediate stop-gap (it stops all issuance and renewal); replace the Semaphore provisioner key (new `semaphore_provisioner.*` from a ceremony run into `step_ca_semaphore_provisioner_key` / `_encrypted_key`, new password into the `ops` Vault) and the host bootstrap provisioner key likewise, then apply `--tags step_ca`. Add `id: semaphore` to `ssh_certificates_revoked` of every host. Reissue revoked host certificates with a workstation bootstrap run (any JWK token can revoke any serial: denial of service of renewal only). No inventory switch disables a provisioner: they are fixed in the role (`step_ca/vars/main.yml`); difference from the spec's "disable". |
| `nas` root | The attacker has the active CA keys and their passwords. Make the standby user and host CA keys active ([User CA rotation](#user-ca-rotation), [Host CA rotation](#host-ca-rotation)), revoke the old user CA, retire the old host CA, generate new standby keys offline. The X.509 intermediate key is also on `nas`: a new intermediate from the offline root (1Password) needs a manual `step certificate create` run; the ceremony script cannot do it (`TODO: verify`). |
| `edge` root (Pocket ID) | The attacker can get 12 h `owner` certificates, usable only from the owner source list. Disable owner issuance: set `step_ca_owner_subject` in `inventories/nas/group_vars/all/step_ca.yml` to a long random value that no token carries (the template then refuses every token) and apply `--tags step_ca`; add `id: <your email>` to `ssh_certificates_revoked` of every host and apply. Log in with the break-glass key until Pocket ID is rebuilt, then undo both. |
| One host's key or certificate | [Host revocation](#host-revocation). The certificate is valid 30 d at most. |
| 1Password | Out of scope: full rekey. |

## ZeroTier rule and live test

Rules live in ZeroTier Central, outside the repo (FR-50). Without the rule a member (say a compromised `edge`) could claim `10.243.163.88` or the Mac's address and defeat the owner source list (R6). The MikroTik member forwards LAN addresses and is exempt, so a compromised router equals a home LAN compromise (R9). The rule drops only frames claiming a trusted range (`10.243.0.0/16`, `10.10.0.0/16`): members that route other subnets (`192.168.86.0/24` behind the Borås member) must keep working. A rule without the `ipsrc` match cut that site off on 2026-12-28.

Do this in P1 after the CA is up (the CA port is part of the test):

1. Save the current rules text from Central (for the revert).
2. Add the rule right after the ethertype `drop`, above every `accept`, with the MikroTik member ID (10 hex digits) from Central. Placed before the closing `accept;` it never applies to traffic an earlier `accept` matched. If the network restricts members (as ours does for `ops` and `ci`), each host that renews its host certificate also needs an accept rule to the CA port on `nas` (`dport 9000`) and one for the replies (`sport 9000`), above that member's catch-all `drop`:

```
drop not chr ipauth and ipsrc 10.243.0.0/16 and not ztsrc <mikrotik-member-id>;
drop not chr ipauth and ipsrc 10.10.0.0/16 and not ztsrc <mikrotik-member-id>;
```

3. `test_zerotier_source_spoof_refused` (live): as root on `edge`, send from `10.243.163.88`, and again from the Mac's address, on the ZeroTier interface to the ZeroTier address of `ops` and of `ci`, port 22 (for example: add the spoofed address to the ZeroTier interface and `nc -s <spoofed address> -w 5 -z <ops ZeroTier address> 22`; `TODO: verify` the commands). No TCP connection is established. Control: from `edge`'s own address the connection works. Remove the address afterwards.
4. `test_zerotier_rule_keeps_lan_routes` (live), FR-63: `ops` reaches `nas` on 22, 9000 (CA) and 8000 (restic server), for example `nc -z -w 5 nas.de.int.wahlberger.dev 22` and the other two; the Mac on ZeroTier only (off the home LAN) reaches `nas` on 22; a LAN host still reaches `ops` over ZeroTier (the MikroTik masquerades to `10.243.163.88`).
5. If any live test fails, revert the rule in Central to the saved text before P2 and find the cause.

Record date and result of both tests here:

- 2026-12-28 `test_zerotier_source_spoof_refused`: passed. `edge` NATs its own ZeroTier traffic, so a socket bound to a spoofed address proves nothing; raw `AF_PACKET` SYNs were sent and captured on `ops` and `ci`. Only the control source (`edge`'s own address) arrived, none from the MikroTik's or the Mac's address.
- 2026-12-28 `test_zerotier_rule_keeps_lan_routes`: partly. `ops` reaches `nas` on 22, 443, 8000 and 9000; `ci` and `edge` reach 9000; the Mac reaches `nas` 9000 from the LAN. Not run: the Mac on ZeroTier only reaching `nas` 22.

Also 2026-12-28: CA restart with `edge`'s Pocket ID stopped passed (`owner` was `Uninitialized`, the watchdog reloaded it after Pocket ID returned).

## Restore test and drill record

FR-45, NFR-04. Before any static key is retired, prove that the CA data of the latest btrbk snapshot, started outside production, signs a certificate a host trusting the active user CA key accepts, within 60 min, from the runbook alone.

What is in the snapshot: `<snapshot>/step-ca/` with `config`, `certs`, `secrets` (encrypted keys), `templates`, `db`. The passwords are not (FR-43): they come from 1Password. `ca.json` names absolute paths (`/mnt/containers/step-ca/...`, `/etc/step-ca/...`), so a scratch container must mount the restored copies at those same paths. `TODO: verify` all steps; not yet rehearsed on a real snapshot.

1. Note the start time. On `nas` find the newest `/mnt/backup/btrbk/containers/containers.<timestamp>` and copy `step-ca/` from it to a scratch directory on a machine that is not production (for example the Mac, with Podman or Docker).
2. From 1Password put the three passwords (`intermediate_ca`, `ssh_user_ca_active`, `ssh_host_ca_active`) into a scratch `/etc/step-ca` equivalent.
3. Start the image from `step_ca_image` (`ansible/collections/homelab/roles/step_ca/defaults/main.yml`), mounting the restored data and passwords at the production paths, user and group 467, with the command of the Quadlet: `/usr/local/bin/step-ca /mnt/containers/step-ca/config/ca.json --password-file /etc/step-ca/intermediate_ca.password --ssh-user-password-file /etc/step-ca/ssh_user_ca.password --ssh-host-password-file /etc/step-ca/ssh_host_ca.password`, publishing the CA port on a local address (never `nas`' address).
4. Sign a user certificate through the Semaphore provisioner (password from 1Password / `vault-ops`): `step ssh certificate semaphore <keyfile> --provisioner semaphore --provisioner-password-file <file> --kty OKP --crv Ed25519 --no-password --insecure --no-agent --not-after 10m --ca-url https://127.0.0.1:<port> --root <root_ca.crt>`. Note the time: this is the restore duration.
5. `ssh-keygen -L -f <keyfile>-cert.pub` shows the signing CA fingerprint of the active user CA key (`ssh-keygen -l -f` of `ssh_ca_user_ca_key_active`).
6. Acceptance by a host trusting the active user CA key (P2 or later: no host trusts it in P1): present the certificate from a Semaphore source (the certificate's `source-address` is the Semaphore source list), for example from `ops`, to a P2 host, then delete key and certificate. Until the first P2 host exists, steps 1 to 5 are the P1 part of the gate and step 6 is recorded after P2 on `ci`.
7. Stop and delete the scratch CA, its data and the passwords.

Drill record (fill in, keep older entries):

| Field | Value |
|---|---|
| Date | not yet done |
| Snapshot used | |
| Start time | |
| Signing at (step 4) | |
| Duration (limit 60 min) | |
| Signing CA fingerprint = active user CA key | |
| Accepted by host (name, date) | |
| Result | |
| Done by | |

## Static key retirement

BR-01, BR-02, FR-33, FR-34. Static keys are every key in the host's `ssh_authorized_keys_list` (your personal key, the Semaphore automation key, and the old Pi key on the NAS).

Order: `ci`, `ops`, `edge`, `nas` (the CA host last). One host's flag changes per apply. Only after, on that host: the owner certificate login worked, the Semaphore certificate login worked (a template run of that host with key ID `semaphore` in its journal), the restore drill is recorded and the rotation drills passed.

1. Set `ssh_authorized_keys_retire_static_keys: true` in `inventories/<host>/group_vars/all/break_glass.yml`. Leave the keys in `ssh_authorized_keys_list`; do not move them to the revoked list yourself.
2. Check with the tag, and confirm that only the static keys are listed for removal and the break-glass key stays:

```sh
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_authorized_keys --check --diff
ansible-playbook wahlberger.homelab.ci -i inventories/ci/hosts.yml --tags ssh_authorized_keys
```

3. Verify: owner certificate login works; a Semaphore run of that host works; the break-glass key works; a login with the old static key is refused.
4. Next host. The `nas` step removes the Pi key as well.

Rollback: [P4](#p4-static-key-retirement).

## Known gap R7

Until the storage box feature, the only CA backup is the btrbk snapshot on `nas`' own backup disk (RPO 24 h, NFR-03). Losing `nas` and that disk together loses the CA database. There is no lockout, because the break-glass keys and the standby SSH CA keys are in 1Password. Recovery: a new CA instance with the standby SSH CA keys as the active keys and a new intermediate from the offline root; break-glass logins meanwhile; host certificates reissued by workstation bootstrap runs; revocation lists come from the repo, so the lost database does not affect sshd. The new-intermediate step has no script (`TODO: verify`, see Compromise response). Off-machine restic backup of the CA is deferred to the storage box feature.

## Owner inputs

| Needed by | Input |
|---|---|
| P0 | Run the ceremony offline; store root, standby keys, the four break-glass keys (separate items) and the bootstrap password in 1Password; give its `op://` reference (`ssh_ca_host_bootstrap_password_ref`). |
| P0 | Public values: the four CA keys, the root fingerprint, the four break-glass public keys. |
| P0 | `known_hosts` of the plain host keys of the four hosts, verified, stored with the break-glass material (FR-38). |
| P0 | Semaphore templates: skip-tags as listed above, key store None (set in P3). |
| P1 | `nas` Vault: intermediate and active CA keys and passwords, Pocket ID client secret. Pocket ID client (one group), client ID, your `sub`, your email. |
| P1 | Mac ZeroTier membership with a pinned address; the MikroTik ZeroTier member ID. |
| P1 | The `step` CLI and the ssh client config on the Mac ([README](../README.md#how-i-log-in-now)). |
| P3 | `ops` Vault: the Semaphore provisioner password. |

## See also

- Role READMEs: [`step_ca`](../ansible/collections/homelab/roles/step_ca/README.md), [`ssh_certificates`](../ansible/collections/homelab/roles/ssh_certificates/README.md), [`semaphore_ssh_cert`](../ansible/collections/homelab/roles/semaphore_ssh_cert/README.md), [`ssh_authorized_keys`](../ansible/collections/homelab/roles/ssh_authorized_keys/README.md).
- Spike findings behind the template-based enforcement and the Semaphore host check: `.scratch/ssh-certs-spike/findings.md` (not committed).
