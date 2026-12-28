## Feature: Issue SSH user and host certificates from step-ca
status:            ready
priority:          must
version:           1.3

### Problem Statement
Every managed host (`nas`, `ops`, `ci`, `edge`) authorizes long-lived static keys: the owner's personal key, the Semaphore automation key and, on `nas`, the retired Pi Semaphore key. A leaked key stays valid until someone edits four inventories, and clients trust host keys on first use. The owner wants short-lived user certificates (owner and Semaphore) and host certificates from one CA, with no path that locks the owner out, and with login still possible when the CA host or `edge` (Pocket ID) is down.

Constraints: step-ca as the CA, on `nas` (it stays long term; `ops` will be retired for a Kubernetes cluster; `edge` runs Pocket ID and must fail independently of the CA), as a Podman Quadlet through the `container` role. X.509 root key offline in 1Password. Pocket ID on `edge` as the owner's identity provider. Semaphore v2.20.24 stays on `ops` for now; its key store cannot hold certificates (spike). Only the macOS workstation needs SSH. The `step` CLI on hosts comes from the openSUSE package `step-cli`. Repo rules in `CLAUDE.md`.

SSH certificates have no CA hierarchy: the SSH user and host CA keys that sign must be online on `nas`. Rotation without lockout comes from offline standby SSH CA keys that every host and client already trusts.

### Terms
| Term | Meaning |
|---|---|
| owner | The human operator; Unix account `erikwahlberger` on every managed host. |
| CA | The step-ca instance on `nas`. |
| active user/host CA key | The SSH signing keys the CA uses. |
| standby user/host CA key | A second SSH CA key pair per type, private half only in 1Password, public half trusted everywhere; used only for rotation. |
| Semaphore host | The host running Semaphore and the issuance timer (`ops` today). |
| static key | Every public key in a host's current `ssh_authorized_keys_list` (personal key, Semaphore automation key, Pi key on `nas`). |
| break-glass key | One passphrase-protected Ed25519 key per host, private half in its own 1Password item, not on any disk and not in the 1Password SSH agent by default. |
| connection names | Every string a client uses to reach a host (BR-05). |
| Semaphore source list | `62.238.112.178`, `10.243.25.185`, `172.29.30.0/24` (union of today's `from=` lists); each host keeps its own subset (BR-04). |
| owner source list | Addresses an `owner` certificate is valid from: `10.10.0.0/16` (home LAN), `10.243.163.88/32` (MikroTik ZeroTier address, for masqueraded LAN traffic), and the Mac's pinned ZeroTier address as `/32`. No public address. Per host: BR-11. |
| retirement flag | Per-host inventory boolean; true removes that host's static keys (FR-34). |

### Actors
| Actor | Human/System | Description |
|---|---|---|
| Owner | Human | Logs in from the macOS workstation (`step` CLI, OpenSSH); runs playbooks; holds 1Password. |
| Semaphore | System | Container on the Semaphore host (uid 1001, gid 0) running playbooks for all four hosts over SSH. |
| CA | System | step-ca on `nas`, LAN and ZeroTier-routed sources only. |
| Pocket ID | System | OIDC provider on `edge`. |
| sshd | System | OpenSSH server on each managed host. |
| Issuance timer | System | Oneshot unit on the Semaphore host issuing Semaphore certificates. |
| Renewal timer | System | Oneshot unit on each host renewing its host certificate. |
| btrbk | System | Existing daily snapshot of `nas`' `/mnt/containers` to the backup disk (same machine). |
| notify-failure | System | Existing failure mail hook (Resend). |


### Functional Requirements
CA service (`nas`)
- FR-01 [Must]: The CA container shall use the host network, and firewall rules on its port shall accept only loopback, `10.10.0.0/16` and `10.243.0.0/16` (same pattern as `restic_server` on `nas`); `nas` keeps no public inbound port.
- FR-51 [Must]: The CA container shall run as a non-root `User=`, with `NoNewPrivileges`, `DropCapability=ALL` plus only `AddCapability=NET_BIND_SERVICE` (the upstream binary's file capability requires it), and an image pinned by digest.
- FR-52 [Must]: Ansible shall render the CA configuration with exactly four provisioners (OIDC owner, JWK Semaphore, JWK host bootstrap, SSHPOP), each OIDC/JWK provisioner with its own SSH `templateFile`, and remote administration disabled (`enableAdmin: false`). Open-source step-ca ignores provisioner `policy` (spike T-01), so these templates are the enforcement.
- FR-53 [Must]: Every provisioner shall deny X.509 certificate issuance (each OIDC/JWK provisioner has an X.509 template that always fails; SSHPOP has no X.509 signing).
- FR-02 [Must]: The CA shall store the intermediate X.509 key and the active user and host CA keys encrypted, with passwords held in an Ansible Vault file of `nas` under its own vault id, whose password Semaphore does not hold, and in 1Password.
- FR-03 [Must]: The X.509 root private key and both standby SSH CA private keys shall exist only in 1Password: not on any host, in the repo, or in any backup.
- FR-64 [Must]: If `/provisioners` reports the OIDC provisioner as `Uninitialized`, then a watchdog timer on `nas` shall reload the CA (SIGHUP) within 5 min, without interrupting the JWK and SSHPOP provisioners.
- FR-04 [Must]: If the CA unit fails, then it shall trigger `notify-failure@%n.service`, and the unit shall be listed in `nas`' `hush_recovery_units`.
- FR-05 [Must]: The CA role shall deploy no Semaphore-side file, unit or credential; its only Semaphore-related content is the Semaphore provisioner definition.

Owner certificates (OIDC provisioner)
- FR-06 [Must]: When the owner completes the Pocket ID OIDC flow, the CA shall issue a certificate whose type, principals, key ID (owner's email) and `source-address` are fixed by the provisioner's SSH template: type user, exactly one principal `owner`, validity 12 h.
- FR-07 [Must]: If the token's `sub` is not the owner's Pocket ID subject, or `email_verified` is not true, then the template shall fail and no certificate is issued (step-ca has no email allow-list).
- FR-08 [Must]: The issued owner certificate shall contain only principal `owner`, whatever principals the request names.
- FR-09 [Must]: The OIDC provisioner's default and maximum user certificate validity shall be 12 h; a request above 12 h is refused.
- FR-54 [Must]: The owner shall not be listed in the OIDC provisioner's `admins` (admins bypass validity and principal limits).
- FR-55 [Must]: The OIDC provisioner shall refuse host certificates (step-ca's non-admin type check plus the template's type check).
- FR-49 [Must]: The owner certificate shall carry the critical option `source-address` set to the owner source list.

Semaphore certificates (Semaphore JWK provisioner)
- FR-10 [Must]: Every 15 min the issuance timer shall create a new Ed25519 key pair (explicit `--kty OKP --crv Ed25519`; step defaults to ECDSA P-256) and obtain from the CA, through the Semaphore provisioner, a user certificate with exactly one principal `semaphore`, key ID `semaphore`, validity 60 min.
- FR-11 [Must]: The Semaphore certificate shall carry the critical option `source-address` set to the Semaphore source list.
- FR-12 [Must]: The Semaphore provisioner's SSH template shall fix type user, principal `semaphore`, key ID and `source-address`, and fail on a host-certificate request; a validity above 60 min is refused.
- FR-13 [Must]: The issuance timer shall publish key and certificate so that no Semaphore SSH connection reads a key and a certificate from different issuance cycles.
- FR-14 [Must]: The published private key shall be readable only by root and the Semaphore container user, through a read-only mount into the container.
- FR-15 [Should]: The issuance timer shall delete each private key once its certificate has expired.
- FR-16 [Must]: If issuance fails, then the issuance timer shall trigger `notify-failure` and leave the previously published pair in place.
- FR-17 [Must]: The issuance role shall take as inputs only the CA URL, the CA root fingerprint, the provisioner name and password, the output directory and the source list, so it can be applied to another host without any change to the CA role.
- FR-18 [Must]: SSH connections from the Semaphore container shall verify host keys strictly against the host CA keys, overriding the image's `StrictHostKeyChecking no` / `UserKnownHostsFile /dev/null` and Semaphore's `ANSIBLE_HOST_KEY_CHECKING=False`: `ansible_host_key_checking: true` in every host's `group_vars/all`, plus the `ssh_config` drop-in that supplies the `@cert-authority` known_hosts.
- FR-19 [Must]: Semaphore runs shall skip the CA role (`nas` playbook), the issuance role (`ops` playbook) and the host-certificate bootstrap tag (every playbook); these are applied from the workstation only.

Host bootstrap (host bootstrap JWK provisioner)
- FR-56 [Must]: The host bootstrap provisioner's SSH template shall fix type host and fail on a user-certificate request or on any principal outside the BR-05 names (trailing-dot and IP names included and accepted); its maximum host certificate validity shall be 30 d.
- FR-57 [Must]: The host bootstrap provisioner password shall not be decryptable with any Vault password Semaphore holds (1Password lookup or a Vault id Semaphore lacks).

Host side (each managed host)
- FR-20 [Must]: sshd shall accept user certificates signed by the active or the standby user CA key.
- FR-21 [Must]: sshd shall map principal `owner` to account `erikwahlberger` only for connections from that host's owner source list (BR-11).
- FR-22 [Must]: sshd shall map principal `semaphore` to `erikwahlberger` only for connections from that host's Semaphore source list.
- FR-23 [Must]: sshd shall refuse every key, certificate serial, key ID or CA key listed in the host's revocation list (inventory list, rendered as a KRL; empty by default).
- FR-58 [Must]: All certificate directives (`TrustedUserCAKeys`, `AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u`, `RevokedKeys`, one Ed25519 `HostCertificate`) shall be in one root-owned drop-in under `/etc/ssh/sshd_config.d/`.
- FR-59 [Must]: The run shall check with `sshd -T` that each of those four keywords has the drop-in's value (none set earlier in `sshd_config`, where the first value wins, and the drop-in not inside a `Match` block).
- FR-24 [Must]: The run shall write the CA public key file, the principals files and the KRL, and validate the KRL (`ssh-keygen -Q -f <krl>` against a test key exits 0 or 1, not 255), before the drop-in is written or sshd is reloaded; if any check fails, the run fails with the drop-in and running sshd unchanged (`sshd -t` never opens the KRL).
- FR-60 [Must]: The drop-in shall contain `RevokedKeys` only when the KRL file was confirmed present and valid in the same run.
- FR-25 [Must]: After the drop-in is written, the full configuration shall pass `sshd -t` before sshd is reloaded; on failure the previous drop-in is restored and sshd is not reloaded.

Host certificates
- FR-26 [Must]: Each host shall present a host certificate signed by the active host CA key whose principals equal its connection names.
- FR-27 [Must]: When a workstation run with the host-certificate bootstrap tag finds the host certificate missing, expired, within 10 d of expiry, or with principals different from the connection names, the run shall issue a new 30 d host certificate through the host bootstrap provisioner without needing a valid existing one.
- FR-28 [Must]: The renewal timer shall run daily and renew the host certificate through the SSHPOP provisioner when less than 10 d of validity remain.
- FR-29 [Must]: If renewal fails, then the renewal timer shall trigger `notify-failure`.
- FR-30 [Must]: When a host certificate file changes, sshd shall be reloaded so new connections receive it.

Static keys and break-glass
- FR-31 [Must]: Each host shall authorize exactly one break-glass public key, distinct from every other host's.
- FR-32 [Must]: If a host's break-glass key is absent from its configuration, then the run shall fail before any authorized key is changed.
- FR-33 [Must]: While a host's retirement flag is false, the host's static keys shall stay authorized.
- FR-34 [Must]: When a host's retirement flag is true, the run shall remove that host's static keys (through the existing revoked list) and keep the break-glass key.
- FR-35 [Must]: When a host's certificate trust is disabled in its inventory, the run shall remove the drop-in and reload sshd before removing the CA key, principals, KRL and host-certificate files, so sshd returns to key-only login (rollback).
- FR-36 [Should]: A login with a break-glass key shall send a login mail regardless of the source-address ignore list, marked as break-glass.

Clients and login notice
- FR-37 [Must]: The repo shall provide `@cert-authority` known_hosts lines for the active and the standby host CA keys whose host patterns match every connection name of the four hosts.
- FR-38 [Should]: The break-glass material shall include a known_hosts file with each host's plain host public keys.
- FR-39 [Must]: When a login uses a certificate, ssh-login-notify shall report the certificate key ID, serial and signing CA fingerprint for any key and CA type (`<TYPE>-CERT SHA256:<fp> ID <key id> (serial <n>) CA <TYPE> SHA256:<fp>`; today's parser ignores certificate log lines, so certificate logins would send no mail).

ZeroTier
- FR-50 [Must]: The ZeroTier network shall drop traffic whose source IP claims `10.243.0.0/16` or `10.10.0.0/16` but is not assigned to the sending member (other source ranges are routed sites and pass), except traffic from the MikroTik gateway member, which forwards LAN addresses (e.g. `drop not chr ipauth and ipsrc 10.243.0.0/16 and not ztsrc <mikrotik-member-id>;`, and the same for `10.10.0.0/16`). Needs a live test; rules live in ZeroTier Central.
- FR-63 [Must]: With the FR-50 rule active, `ops` shall still reach `nas` on port 22, the CA port and the restic-server port 8000, and the Mac shall still reach `nas` over ZeroTier.

CA rotation and revocation
- FR-40 [Must]: Making a standby CA key active shall need no change to any host's trust list or any client's known_hosts before the CA signs with it.
- FR-41 [Must]: After a user CA rotation, the retired user CA public key shall be in every host's revocation list.
- FR-61 [Must]: After a host CA rotation, the retired host CA key shall be removed from the repo's `@cert-authority` lines and from Semaphore's known_hosts, and the runbook shall make an `@revoked * <old host CA key>` line on the Mac mandatory.
- FR-62 [Must]: The runbook shall cover host compromise or decommission: `step ssh revoke <host cert serial>` with a host bootstrap provisioner token (password from 1Password) or the host's own SSHPOP certificate (stops SSHPOP renewal; the owner's OIDC token cannot revoke) plus an `@revoked` line for that host's key on the Mac and in Semaphore's known_hosts.

Backup and recovery
- FR-42 [Must]: The CA configuration, encrypted key files and database shall live under `/mnt/containers` on `nas`, so the existing daily btrbk snapshot to the backup disk contains them.
- FR-43 [Must]: No CA key password or provisioner password shall be stored under any btrbk source path (`/mnt/data`, `/mnt/containers`).
- FR-44: Withdrawn in 1.0 (no stop-and-copy step: btrbk takes an atomic btrfs snapshot; FR-45 proves it restores).
- FR-45 [Must]: Before any static key is retired, the runbook shall record one restore test: the CA data from the latest btrbk snapshot on the backup disk, started outside production, signs a user certificate that a host trusting the active user CA key accepts.

Documentation
- FR-46 [Must]: `docs/` shall contain a runbook, listed in `docs/index.md`, covering: the offline key ceremony, rollout phases (BR-10), per-host verification, rollback per phase, break-glass use, user and host CA rotation, host revocation (FR-62), compromise response (compromise table below), the ZeroTier rule and its live test, and the restore test.
- FR-47 [Must]: The root `README.md` shall contain a "How I log in now" section: `step ca bootstrap` without `--install` (the root stays out of the macOS trust store), getting a certificate, workstation `@cert-authority` setup, `IdentitiesOnly`/agent setup (BR-08), and the break-glass path.
- FR-48 [Should]: The active and standby CA public keys shall be defined in one place in the repo, read by all four hosts' configuration.

### Business Rules
- BR-01: A host's static keys are removed only after owner certificate login and Semaphore certificate login succeeded on that host (runbook checklist), and only one host's retirement flag changes per apply.
- BR-02: Retirement order: `ci`, `ops`, `edge`, `nas` (the CA host last).
- BR-03: A host certificate is never issued for a name outside the four hosts' connection names (enforced by FR-56).
- BR-04: Each host's Semaphore source list equals its current `from=` list for the Semaphore key.
- BR-05: Connection names: `nas`: `nas.de.int.wahlberger.dev`; `ops`: `ops.de.wahlberger.dev`, `ops.de.int.wahlberger.dev`, `10.243.25.185`; `ci`: `ci.de.wahlberger.dev`, `10.243.73.1`; `edge`: `edge.de.wahlberger.dev`, `edge.de.int.wahlberger.dev` (also with the trailing dot used by `ansible_host`), `10.243.203.116`; plus each host's extra list.
- BR-06: Each compromise in the table below is answered by the response listed there, applied from the workstation (break-glass keys if needed).
- BR-07: Every apply is preceded by `--check --diff` of the same playbook and tags; no host apply happens without the owner's go-ahead.
- BR-08: `MaxAuthTries 3` stays; clients offer the certificate within the first 3 attempts (client config, not a server change).
- BR-09: The Semaphore provisioner password exists only in the Semaphore host's Vault and 1Password, not on `nas` (the CA holds only the encrypted provisioner key).
- BR-10: Rollout phases, each gated by the owner: P0 offline key ceremony (root, intermediate, active and standby SSH CA keys with explicitly chosen key types, break-glass keys); P1 CA on `nas`, ZeroTier rule with its live tests (FR-50, FR-63), restore test from the local btrbk snapshot (FR-45); P2 per host: CA trust and host certificate with static keys kept, then verify; P3 issuance timer on `ops` and Semaphore switched to certificates (container restarted first, so no ControlPersist master opened before strict checking is reused), verified against all four hosts; P4 static key retirement per BR-01/BR-02.
- BR-11: Owner source list per host, from what each host sees (home LAN traffic reaches ZeroTier hosts un-NATed with its `10.10.0.0/16` address, measured 2026-12-28; `10.243.163.88` stays for the case where the MikroTik masquerades it; ZeroTier traffic to the LAN is not NATed). The certificate's `source-address` is the union; the host's principals line repeats its own row:

  | Host | Reached by the owner as | Owner sources accepted |
  |---|---|---|
  | `nas` | `nas.de.int.wahlberger.dev` (LAN `10.10.0.100`) | `10.10.0.0/16`, `<mac-zt>/32` |
  | `ops` | `ops.de.int.wahlberger.dev` (ZeroTier) | `10.243.163.88/32`, `10.10.0.0/16`, `<mac-zt>/32` |
  | `ci` | `10.243.73.1` (ZeroTier) | `10.243.163.88/32`, `10.10.0.0/16`, `<mac-zt>/32` |
  | `edge` | `edge.de.int.wahlberger.dev.` (ZeroTier) | `10.243.163.88/32`, `10.10.0.0/16`, `<mac-zt>/32` |

  Public names (`ops.de.wahlberger.dev`, `ci.de.wahlberger.dev`, `edge.de.wahlberger.dev`) remain host-certificate principals (BR-05), but an owner login over them needs the break-glass key. `10.243.0.0/16` is deliberately not used: it would accept the ZeroTier addresses of `edge`, `ops` and `ci`. The Semaphore source list keeps the public `62.238.112.178` (`ops`' own address, unchanged from today's `from=`); it never applies to `owner`.

- BR-12: Every host certificate issued at bootstrap or signed directly with a CA key (restore drill, rotation) is valid 30 d, because SSHPOP renewal keeps the original window length (spike T-01).

Compromise analysis (input to BR-06 and FR-46)
| Compromised | Attacker can | Bounded by | Response |
|---|---|---|---|
| `ops` root | Mint `semaphore` certificates (60 min, Semaphore source list only) and log in to all hosts as `erikwahlberger` from `ops`. Semaphore also holds every host's Vault password and runs playbooks with `become` on `nas`, so it can pivot to `nas` root and from there to the CA keys. Same reach as today's Semaphore key. Any JWK token (Semaphore's included) can revoke any serial in the CA database, blocking SSHPOP renewal of host certificates (denial of service only; sshd ignores that database). | Semaphore template (FR-12); `from=` per host; no CA key, CA password or bootstrap password on `ops` (FR-57). | Disable both JWK provisioners (Semaphore and host bootstrap); add `id:semaphore` to every host's revocation list; reissue revoked host certificates with a workstation bootstrap run (FR-27); if a `nas` pivot is possible, treat as `nas` compromise. |
| `nas` root | Read the active CA keys and their passwords; sign any user or host certificate, any validity, any principal. | Standby keys and root are not on `nas`. | Make the standby user and host CA keys active (FR-40); revoke the old user CA (FR-41) and retire the old host CA (FR-61); generate new standby keys offline. |
| `edge` root (Pocket ID) | Issue tokens with the owner's `sub` and so obtain `owner` certificates (12 h each, repeatable). Usable only from the owner source list, so not from `edge` itself or any public address; an attacker needs a foothold in the home LAN or the Mac as well. | `sub` check (FR-07); `source-address` + principals `from=` (FR-21, FR-49); ZeroTier source-IP enforcement (FR-50). | Disable the OIDC provisioner on the CA; add `id:<owner email>` to every revocation list until Pocket ID is rebuilt. |
| A single host's key or certificate | Impersonate that host until its certificate expires. | 30 d validity. | Host revocation (FR-62). |
| 1Password | Everything: root, standby CA keys, break-glass keys, bootstrap password, Vault passwords. | Unchanged from today (Vault passwords already live there). | Out of scope; full rekey. |

### Inputs
| Name | Type | Required | Constraints |
|---|---|---|---|
| owner Pocket ID subject (`sub`) | str | yes | exact match in the OIDC template |
| owner email | str | yes | certificate key ID; `email_verified` must be true |
| Mac ZeroTier address (`<mac-zt>`) | IPv4 | yes | pinned in ZeroTier Central; inside `10.243.0.0/16` |
| MikroTik ZeroTier member ID | str (10 hex) | yes | the only member exempt from FR-50 |
| owner source list per host | list[CIDR] | yes | BR-11; no public address, no `10.243.0.0/16` |
| Pocket ID client ID / secret | str | yes | client restricted to one Pocket ID group (A3); step-ca publishes the secret on `/provisioners`, so it is treated as non-secret |
| CA key passwords (intermediate, active user CA, active host CA) | str | yes | CA Vault (id `ca`) + 1Password; ≥ 128 bit random |
| Semaphore provisioner password | str | yes | ≥ 128 bit random (step-ca publishes encrypted JWK keys to any client); BR-09 |
| host bootstrap provisioner password | str | yes | ≥ 128 bit random; FR-57 |
| active and standby CA public keys (user, host) | str (OpenSSH) | yes | 4 distinct keys |
| CA URL, CA root fingerprint | str | yes | issuance role, hosts, README |
| Semaphore source list per host | list[CIDR] | yes | non-empty; subset of the global list |
| connection names extra list per host | list[str] | no | default `[]` |
| break-glass public key per host | str (OpenSSH Ed25519) | yes | distinct per host |
| retirement flag per host | bool | yes | default `false` |
| certificate trust enabled per host | bool | yes | default `false` until P2 |
| revocation list per host | list[str] | no | public keys, `serial:`/`id:` entries, CA keys; default `[]` |

### Outputs
| Name | Type | Constraints |
|---|---|---|
| owner user certificate | OpenSSH cert | principal `owner`, 12 h, `source-address` |
| Semaphore key + certificate | files in a read-only mount | principal `semaphore`, 60 min, `source-address` |
| host certificate | OpenSSH host cert (Ed25519) | principals = connection names, 30 d |
| sshd certificate drop-in | file under `/etc/ssh/sshd_config.d/` | FR-58 |
| `@cert-authority` lines | text | FR-37 |
| login mail | email | key ID, serial, CA fingerprint for certificate logins |
| local CA backup | btrbk snapshot on the `nas` backup disk | FR-42, FR-43 |
| runbook, README section | Markdown | FR-46, FR-47 |

### Error Cases
| Condition | Expected behaviour |
|---|---|
| `edge` (Pocket ID) down | No new owner certificate; an unexpired one keeps working; otherwise break-glass key. |
| `nas` (CA) down, or home uplink down (CA unreachable from `ops`, `ci`, `edge`) | No new user certificates; existing ones valid until expiry; Semaphore stops after ≤ 60 min; host certificates stay valid ≥ 20 d; owner uses break-glass key. |
| `ops` down | Semaphore and its issuance stop; owner login unaffected. |
| CA (re)started while `edge` is down | CA starts with the OIDC provisioner `Uninitialized`; JWK and SSHPOP work; owner certificates resume within one watchdog interval (≤ 5 min) after `edge` returns (FR-64). |
| `edge` and `nas` down together | Break-glass keys only. |
| Mac off the home LAN and off ZeroTier | No new owner certificate, and an existing one is refused (BR-11); break-glass key over public SSH on `ops`/`ci`/`edge`. |
| Token for another Pocket ID user, or `email_verified` false | Refused (FR-07). |
| Owner request names other principals | Certificate contains only `owner` (FR-08). |
| Validity above a provisioner's maximum | Refused (FR-09, FR-12, FR-56). |
| Host certificate requested through OIDC or Semaphore provisioner; user certificate through bootstrap; any X.509 request | Refused (FR-12, FR-53, FR-55, FR-56). |
| Semaphore certificate used from outside its source list | sshd refuses (certificate option and FR-22). |
| Semaphore certificate expires during a long run | New SSH connections read the current pair (FR-13); open ControlPersist sessions are not re-authenticated. |
| Issuance fails (CA unreachable, disk full) | Previous pair kept, failure mail (FR-16). |
| Two issuance runs overlap, or a playbook connects during publication | One complete pair per reader (FR-13); systemd does not start a second instance of a running oneshot. |
| Host renewal fails (daily mail, FR-29) and the certificate nears expiry | Owner runs the workstation bootstrap (FR-27). |
| Host certificate expired (CA down > 30 d) | Strict clients fail the certificate check; break-glass known_hosts (FR-38) verifies the plain key; the next workstation bootstrap run reissues (FR-27). |
| KRL invalid, missing or unreadable | Run fails before the drop-in is written (FR-24); `RevokedKeys` is never set without a valid file (FR-60), because an unreadable file would make sshd refuse every public-key login, break-glass included. |
| Full-config `sshd -t` rejects the drop-in | Previous drop-in restored, no reload (FR-25). |
| A certificate keyword already set earlier in `sshd_config` | `sshd -T` check fails the run (FR-59). |
| Client offers > 3 keys before the certificate | sshd disconnects; README client config prevents it (BR-08). |
| Clock skew between CA and host | NTP on all hosts (A5); step-ca backdates certificates by its default. |
| Owner connects over a public address (e.g. `edge.de.wahlberger.dev`, `ops.de.wahlberger.dev`) | Owner certificate refused (FR-21, FR-49); break-glass key only. |
| ZeroTier rule blocks routed LAN traffic | Live test fails (FR-63); rule reverted in Central before P2. |
| `nas` lost with its backup disk (fire, theft) | CA state is gone (no off-machine copy yet, R7). Recovery: new CA instance with the standby SSH CA keys from 1Password as active keys and a new intermediate from the offline root; break-glass keys meanwhile; host certificates reissued by workstation bootstrap runs (FR-27); revocation lists come from the repo, so the lost CA database has no effect on sshd. |
| Compromise of `ops`, `nas`, `edge`, one host | Compromise analysis table. |

### Acceptance Criteria
Scenarios marked (host) run on real hosts during rollout; (live) means the ZeroTier network itself. The rest run in molecule, a local step-ca, or a script test.
- Scenario: test_ca_refuses_foreign_source - Given the CA running / When a connection arrives from outside loopback, `10.10.0.0/16`, `10.243.0.0/16` / Then it is dropped. (FR-01)
- Scenario: test_ca_container_hardening - Given the rendered Quadlet / Then it has `Network=host`, a non-root `User=`, `NoNewPrivileges=true`, `DropCapability=ALL`, and an image reference with `@sha256:`. (FR-51)
- Scenario: test_ca_provisioners_exact - Given the rendered `ca.json` and the running CA / Then `step ca provisioner list` shows exactly the four provisioners of FR-52, every OIDC/JWK provisioner has its SSH `templateFile` and X.509 fail template, and `enableAdmin` is false. (FR-52)
- Scenario: test_ca_reload_watchdog_recovers_oidc - Given the CA started while the OIDC issuer is unreachable / When the issuer returns / Then within 5 min an owner certificate is issued, and Semaphore issuance succeeded throughout. (FR-64)
- Scenario: test_provisioners_deny_x509 - When an X.509 certificate is requested through each provisioner / Then each request is refused. (FR-53)
- Scenario: test_ca_keys_encrypted_at_rest - Given the CA data directory / When each key file is inspected / Then each is password-encrypted, and no root or standby private key exists on `nas`. (FR-02, FR-03)
- Scenario: test_ca_unit_failure_notifies - Given the CA unit / When it exits non-zero / Then `notify-failure@step-ca.service` runs and the unit is in `nas`' `hush_recovery_units`. (FR-04)
- Scenario: test_ca_role_has_no_semaphore_side - Then the CA role contains no issuance unit, timer, script or Semaphore credential. (FR-05)
- Scenario: test_owner_cert_contents - Given a token with the owner's `sub` and `email_verified` true / When `step ssh login` completes / Then the certificate is type user, principals `[owner]`, key ID = owner email, validity 12 h ± 1 min, `source-address` = owner source list. (FR-06, FR-49)
- Scenario: test_oidc_foreign_subject_refused - Given a token with another `sub`, or with `email_verified` false / When a certificate is requested / Then none is issued. (FR-07)
- Scenario: test_oidc_cert_only_owner_principal - When the owner requests principals `semaphore` and `root` / Then the issued certificate contains only `owner`. (FR-08)
- Scenario: test_oidc_validity_over_12h_refused - When the owner requests 13 h / Then refused; with no validity requested / Then 12 h. (FR-09)
- Scenario: test_oidc_owner_not_admin - Given the rendered `ca.json` / Then the OIDC provisioner's `admins` is empty. (FR-54)
- Scenario: test_oidc_denies_host_cert - When a host certificate is requested with an owner token / Then refused. (FR-55)
- Scenario: test_semaphore_cert_contents - When the issuance timer runs / Then a new key pair exists and its certificate has principals `[semaphore]`, key ID `semaphore`, validity 60 min, `source-address` = Semaphore source list. (FR-10, FR-11)
- Scenario: test_semaphore_provisioner_limits - When the Semaphore provisioner is asked for principal `owner`, 61 min, a different `source-address`, or a host certificate / Then the request is refused or the template's fixed values are in the issued certificate. (FR-12)
- Scenario: test_semaphore_pair_never_mixed - Given SSH connections looping in the container / When 100 issuance cycles run / Then no connection fails authentication. (FR-13; plus analysis of the publish mechanism)
- Scenario: test_semaphore_key_permissions - Then the private key is readable only by root and uid 1001 and mounted read-only. (FR-14)
- Scenario: test_expired_semaphore_key_deleted - Given a pair whose certificate expired / When the next cycle runs / Then that private key is gone. (FR-15)
- Scenario: test_issuance_failure_keeps_previous_pair - Given the CA unreachable / When the issuance timer runs / Then the unit fails, `notify-failure` runs, and the previous pair is unchanged. (FR-16)
- Scenario: test_issuance_role_inputs_only - Given the issuance role applied in the `base` scenario with a stub CA URL / Then it converges without any CA role variable. (FR-17)
- Scenario: test_semaphore_strict_host_check (host) - Given Semaphore's environment (`ANSIBLE_HOST_KEY_CHECKING=False`), no ControlPersist master, and a host presenting a certificate from another CA / When Semaphore connects / Then refused; with the real host certificate it succeeds. (FR-18)
- Scenario: test_semaphore_runs_skip_ca_issuance_bootstrap - Given the Semaphore templates for all four playbooks / Then their skip-tags include the bootstrap tag, the `nas` one the CA tag, and the `ops` one the issuance tag. (FR-19)
- Scenario: test_bootstrap_provisioner_limits - When the bootstrap provisioner is asked for a user certificate, a host name outside BR-05, or 31 d / Then each is refused; the BR-05 names of one host, trailing-dot and IP forms included, yield one type host certificate. (FR-56)
- Scenario: test_bootstrap_password_not_semaphore_readable - Given every Vault id configured in Semaphore / Then none decrypts the bootstrap password. (FR-57)
- Scenario: test_owner_cert_login (host) - When the owner connects with an owner certificate to each host's BR-11 name, once from the home LAN and once from the Mac's ZeroTier address / Then login as `erikwahlberger` succeeds on each of the four hosts. (FR-20, FR-21)
- Scenario: test_owner_cert_refused_from_other_source - Given an `owner` certificate without `source-address` from the active user CA / When used from an address outside the host's BR-11 row (e.g. `10.243.203.116`, a public address) / Then refused; the real owner certificate from such an address is refused too. (FR-21, FR-49)
- Scenario: test_standby_ca_cert_accepted - Given a certificate signed by the standby user CA key / Then login succeeds. (FR-20, FR-40)
- Scenario: test_unmapped_principal_refused - Given a certificate from the active user CA with principal `erikwahlberger` or `root` / Then login is refused. (FR-21)
- Scenario: test_semaphore_principal_source_restricted - Given a `semaphore` certificate without `source-address` / When used from an address outside the host's list / Then refused; from inside, accepted. (FR-22)
- Scenario: test_krl_revokes_serial_id_and_ca - Given a serial, an `id:` entry, or the user CA key in the revocation list / Then the matching certificates are refused and the break-glass key still logs in. (FR-23, FR-41)
- Scenario: test_cert_dropin_single_file - Then exactly one root-owned drop-in holds the four certificate keywords, `AuthorizedPrincipalsFile` is `/etc/ssh/auth_principals/%u`, and there is one Ed25519 `HostCertificate`. (FR-58)
- Scenario: test_sshd_T_uses_dropin_values - Given an `sshd_config` with `TrustedUserCAKeys` set above the Include / When the run executes / Then the `sshd -T` check fails the run; without it, `sshd -T` shows the drop-in's values. (FR-59)
- Scenario: test_krl_invalid_stops_before_dropin - Given an invalid revocation entry, or a KRL for which `ssh-keygen -Q -f` exits 255 / When the run executes / Then it fails, no drop-in is written or changed, and sshd is not reloaded. (FR-24)
- Scenario: test_revokedkeys_only_with_valid_krl - Given the KRL file absent at drop-in time / Then the drop-in has no `RevokedKeys` line and the run fails. (FR-60)
- Scenario: test_invalid_dropin_restored - Given a drop-in that the full-config `sshd -t` rejects / Then the previous drop-in is back in place and sshd was not reloaded. (FR-25)
- Scenario: test_host_cert_principals (host) - When an OpenSSH client with only the `@cert-authority` lines and `StrictHostKeyChecking yes` connects to each connection name exactly as written / Then the host is verified. (FR-26, FR-37)
- Scenario: test_host_cert_bootstrap_and_reissue - Given no certificate / an expired one / one with 9 d left / one missing a principal / When a workstation run with the bootstrap tag executes / Then a new valid certificate is installed; Given a valid matching one / Then nothing changes. (FR-27)
- Scenario: test_renewal_timer_renews_under_10d - Given a host certificate with 9 d left / When the renewal timer runs / Then it is renewed via SSHPOP; with 11 d left nothing changes. (FR-28)
- Scenario: test_renewal_failure_notifies - Given the CA unreachable / When the renewal timer runs / Then the unit fails and `notify-failure` runs. (FR-29)
- Scenario: test_host_cert_change_reloads_sshd - When the certificate file changes / Then sshd is reloaded and new connections receive the new serial. (FR-30)
- Scenario: test_break_glass_key_unique - Given the four inventories / Then each host authorizes one break-glass key and no two are equal. (FR-31)
- Scenario: test_missing_break_glass_fails_early - Given a host without a break-glass key / When the run starts / Then it fails before any authorized key changes. (FR-32)
- Scenario: test_static_keys_kept_until_flag - Given retirement flag false / Then every static key is authorized. (FR-33)
- Scenario: test_static_keys_removed_with_flag - Given retirement flag true / Then no static key is authorized and the break-glass key is. (FR-34)
- Scenario: test_trust_disable_rolls_back - Given trust enabled, then disabled / When the run executes / Then the drop-in is removed and sshd reloaded before the files are removed, and key login works. (FR-35)
- Scenario: test_break_glass_login_mail - When the break-glass key logs in from a ZeroTier address / Then a login mail marked break-glass is sent. (FR-36)
- Scenario: test_break_glass_known_hosts_verifies_expired_cert_host (host) - Given an expired host certificate / When a client uses the break-glass known_hosts / Then the host is verified. (FR-38)
- Scenario: test_login_notify_parses_cert_login - Given the journal line of a certificate login from a public address / Then the mail contains key ID, serial and CA fingerprint, for `ED25519-CERT` and `ECDSA-CERT` lines with ED25519 or ECDSA CAs; a plain-key line still parses as today. (FR-39)
- Scenario: test_zerotier_source_spoof_refused (live) - Given root on `edge` / When it sends from `10.243.163.88` or `<mac-zt>` on the ZeroTier interface / Then no TCP connection to `ops` or `ci` port 22 is established. (FR-50)
- Scenario: test_zerotier_rule_keeps_lan_routes (live) - Given the FR-50 rule active / Then `ops` reaches `nas` on 22, the CA port and 8000, and the Mac on ZeroTier reaches `nas` on 22. (FR-63)
- Scenario: test_rotation_drill (host) - Given a test host / When the CA signs with the standby user CA key and the old key goes into the revocation list / Then a new owner certificate logs in, an old one is refused, and no trust list changed before the switch. (FR-40, FR-41)
- Scenario: test_host_ca_rotation_drill (host) - Given the standby host CA made active, the old one removed from the `@cert-authority` lines and `@revoked` on the Mac / Then a host certificate from the old host CA is rejected by Semaphore and by the Mac. (FR-61)
- Scenario: test_host_revoke_stops_renewal - Given a host certificate revoked with a bootstrap token, or with its own SSHPOP certificate / When the renewal timer runs / Then SSHPOP renewal is refused; an owner OIDC token cannot revoke. (FR-62)
- Scenario: test_btrbk_snapshot_has_ca_without_passwords - Given the latest btrbk `containers` snapshot / Then it holds the CA config, encrypted keys and database, and no password file exists under `/mnt/data` or `/mnt/containers`. (FR-42, FR-43)
- Scenario: test_restore_drill (host) - Given the CA data from the latest btrbk snapshot started outside production / When it signs a user certificate / Then a host trusting the active user CA key accepts it; date and duration recorded in the runbook. (FR-45, NFR-04)
- Scenario: test_docs_present - Then the runbook has the sections of FR-46, `docs/index.md` lists it, and the README section has the five items of FR-47, with no `--install`. (FR-46, FR-47)
- Scenario: test_ca_pubkeys_single_source - Then the four CA public keys appear in exactly one file in the repo. (FR-48)
- Scenario: test_second_converge_no_changes - When molecule converges twice / Then the second run reports 0 changed. (NFR-05)

### Non-Functional Requirements
- NFR-01: Certificate validity: owner 12 h; Semaphore 60 min, issued every 15 min; host 30 d, renewed below 10 d.
- NFR-02: Semaphore keeps working through a CA outage of ≥ 45 min; hosts keep valid host certificates through a CA outage of ≥ 20 d.
- NFR-03: Local CA backup RPO 24 h (existing daily btrbk schedule); no CA downtime for backup. Off-machine RPO: none until the storage box feature (R7).
- NFR-04: A restore from the latest btrbk snapshot to a signing CA takes ≤ 60 min following the runbook.
- NFR-05: A second converge and a second real apply report 0 changed tasks (no host certificate reissued while valid).
- NFR-06: No private key or password appears in plaintext in the repo, in Ansible output (`no_log`), or in any backup; encrypted active CA key files are the only key material in backups.
- NFR-07: Repo rules: FQCN, role `README.md` and `meta/argument_specs.yml`, `coverage.yml` entry (scenario or `exclude:` reason) for each new role, `scripts/lint.sh` passes, `act` run for any `.github/workflows/` change, no homepage entry (step-ca has no web UI).

### Verification
| Item | Method |
|---|---|
| FR-01, FR-02, FR-03, FR-14, FR-15, FR-42, FR-43 | inspection on the host + test (scenario) |
| FR-04, FR-16, FR-29 | test (stop CA / fail unit, observe `notify-failure`) |
| FR-06..FR-12, FR-49, FR-52..FR-56, FR-62, FR-64 | test against a local step-ca with the rendered `ca.json` and templates |
| FR-13 | analysis of the publish mechanism + test (loop) |
| FR-05, FR-17, FR-19, FR-31, FR-32, FR-37, FR-48, FR-51, FR-57 | inspection / lint-time assert / molecule `base` |
| FR-18, FR-20, FR-21, FR-26, FR-38, FR-40, FR-41, FR-45, FR-61 | demonstration during rollout (runbook checklist) |
| FR-50, FR-63 | demonstration on the live ZeroTier network (rules in Central, outside the repo) |
| FR-22..FR-25, FR-27, FR-28, FR-30, FR-33..FR-36, FR-39, FR-58..FR-60 | test (molecule `base` scenario or script unit test) |
| FR-46, FR-47 | inspection |
| NFR-01, NFR-02 | inspection of `ca.json` + analysis |
| NFR-03 | inspection (btrbk sources and schedule) |
| NFR-04 | demonstration (timed restore drill) |
| NFR-05, NFR-07 | test (`molecule.sh`, `lint.sh`) |
| NFR-06 | inspection (`git grep`, snapshot listing, `--check --diff` output) |

### Out of Scope
- Workstation automation (macOS is not Ansible-managed): README only.
- SSH clients other than the macOS workstation (owner confirmed).
- A password provisioner as fallback when Pocket ID is down [Won't]: break-glass keys only (owner decision).
- X.509 service certificates from step-ca [Won't]: every provisioner denies them (FR-53); Caddy keeps its own ACME.
- CA high availability or a second online CA: standby keys and break-glass keys cover CA loss.
- Off-machine backup of the CA (restic to a Hetzner Storage Box) - deferred to the storage box feature. Known gap against the original hard requirement "CA database and keys are in the restic backup"; consequence of losing `nas` meanwhile: Error Cases row "`nas` lost" and R7.
- Owner certificate login over public addresses: refused by design (BR-11); break-glass keys cover it.
- Moving Semaphore and the issuance timer off `ops`: later, with the Kubernetes migration (FR-17 keeps it possible).
- Automated `@revoked` lines on the Mac [Won't]: the Mac is not Ansible-managed; the runbook makes the manual line mandatory (FR-61, FR-62).
- Pocket ID client creation through Ansible: created in its UI (runbook step).
- Certificates for accounts other than `erikwahlberger`; Forgejo git-over-SSH; SSHFP records.

### Assumptions and Risks
- A1: The Semaphore source list stays as today.
- A3: Pocket ID restricts the step-ca client to one user group, besides the `sub` check (FR-07).
- A4: Replaced by spike T-01 facts: the `ssh_config` drop-in alone does not hold, because Semaphore exports `ANSIBLE_HOST_KEY_CHECKING=False` and Ansible then passes `-o StrictHostKeyChecking=no`. `ansible_host_key_checking: true` in the inventory plus the drop-in holds (OpenSSH 10.3p1, ansible-core 2.20.11; FR-18).
- A5: All hosts keep NTP time sync.
- A7: step-ca recovers its database from an atomic btrfs snapshot as it does after a power loss; FR-45 proves it before P4.
- A8: `nas` is not a ZeroTier member; ZeroTier hosts reach it through the MikroTik route without NAT, so the CA sees their ZeroTier addresses, as `restic_server` on `nas` already does.
- A9: `nas`' Podman data dir is `/mnt/containers` (role default), a btrbk source, so FR-42 needs no btrbk change.
- A10: The Mac is a ZeroTier member with a pinned address when away from home; the plan reads that address and the MikroTik member ID from ZeroTier Central.
- R1: `ssh` reads `IdentityFile` and `CertificateFile` at different moments; a directory-symlink swap alone does not satisfy FR-13.
- R2: An unreadable `RevokedKeys` file blocks every public-key login, break-glass included (FR-24, FR-60).
- R3: `docs/index.md` has uncommitted user edits on this branch; the FR-46 entry must be added without overwriting them.
- R4: Standby CA private keys are live credentials (hosts trust them permanently); their protection equals 1Password's.
- R5: Semaphore's `become` access to `nas` makes `ops` compromise equivalent to `nas` compromise in practice (compromise table); unchanged until Semaphore moves.
- R6: Without FR-50, a ZeroTier member (e.g. a compromised `edge`) could claim `10.243.163.88` or the Mac's address on the virtual network and defeat BR-11.
- R7: Until the storage box feature, the only CA backup sits on `nas`' own backup disk. Losing `nas` and that disk together forces a CA rotation to the standby keys (Error Cases); no lockout, because break-glass keys and the standby keys live in 1Password.
- R8: `security/tasks/sshd.yml` flushes handlers (reloads sshd) inside the `security` role, and `sshd -t` never opens the KRL. Routing the certificate directives through `security_ssh_extra_directives` would let a reload activate `RevokedKeys` before its file exists; FR-24/FR-58 rule that out.
- R9: The MikroTik member is exempt from FR-50, so a compromised router could spoof; that equals a home LAN compromise.

### Open Questions
(none; Q1-Q7 answered by the owner. Q6: restrict `owner` by source. Q7: off-machine backup deferred to the storage box feature. Security review findings H1-H4, M1-M6 applied in 1.1; spike T-01 findings in 1.2.)
