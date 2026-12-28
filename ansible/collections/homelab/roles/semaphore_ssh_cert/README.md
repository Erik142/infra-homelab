# semaphore_ssh_cert

Issues Semaphore's SSH user certificate (spec `reqs/ssh-certificates-step-ca.md`
FR-10..17). Every 15 min a oneshot creates a new Ed25519 key, gets a 60 min
certificate from step-ca's Semaphore provisioner (principal and key ID `semaphore`,
`source-address` = the Semaphore source list), and publishes the pair in a tmpfs
directory that the Semaphore container mounts read-only. Runs on the Semaphore host
(`ops` today). Off by default (`semaphore_ssh_cert_enabled: false`); rollout phase P3
turns it on.

## Inputs (only these, FR-17)

| Variable | Default |
|---|---|
| `semaphore_ssh_cert_enabled` | `false` |
| `semaphore_ssh_cert_ca_url` | `ssh_ca_url` (shared contract) |
| `semaphore_ssh_cert_ca_fingerprint` | `ssh_ca_root_fingerprint` (shared contract) |
| `semaphore_ssh_cert_provisioner` | `semaphore` |
| `semaphore_ssh_cert_provisioner_password` | `""`; ops: `vault_semaphore_ssh_cert_provisioner_password` |
| `semaphore_ssh_cert_output_dir` | `/run/semaphore-ssh-cert` |
| `semaphore_ssh_cert_source_list` | `ssh_ca_semaphore_sources` (shared contract) |

The role reads no `step_ca_*` variable, so it moves to another host without a change
to the CA role. Enabled with an empty or malformed input, it fails before any change
and names the variable.

## What it deploys

| Path | Content |
|---|---|
| `/etc/semaphore-ssh-cert/issue.json` (0600) | the inputs, for the script |
| `/etc/semaphore-ssh-cert/provisioner.password` (0600) | provisioner password (no backup path on ops) |
| `/usr/local/libexec/semaphore-ssh-cert-issue` | issuance script (`files/semaphore-ssh-cert-issue.py`) |
| `semaphore-ssh-cert.service` | oneshot, `OnFailure=notify-failure-immediate@%n.service` |
| `semaphore-ssh-cert.timer` | at start (deploy, boot) and 15 min after each run |
| `/var/lib/semaphore-ssh-cert/` | the unit's state: CA root (fetched once, pinned to the fingerprint), lock |
| `/etc/tmpfiles.d/semaphore-ssh-cert.conf` | recreates the output directory at every boot (root, 0711) |
| `semaphore_ssh_cert_output_dir` | the output directory itself (root, 0711), created before the timer starts |

A oneshot behind a timer: not in `hush_recovery_units`.

## Publication (FR-13, FR-15, FR-16)

`ssh` reads `IdentityFile` and `CertificateFile` at different moments, so swapping
files in place could hand a reader a key and a certificate of different cycles. Each
run instead:

1. builds the new pair in `.tmp-gen-<id>/` inside the output directory,
2. checks the certificate: Ed25519 user certificate, key ID and only principal
   `semaphore`, only the critical option `source-address`, equal to the source list,
   and still valid. Anything else fails the run and publishes nothing,
3. renames the directory to `gen-<UTC time>-<id>/` (root, 0711; the private key alone
   belongs to the Semaphore container user, uid 1001, mode 0400; public key and
   certificate root's, 0444),
4. writes `ssh_config` (root, 0444) naming that generation's key and certificate in one
   rename.

A reader parses `ssh_config` once and so uses one generation. Generations are never
changed after publication and are deleted only when their certificate has expired
(never the published one), so a reader of the previous fragment still finds its files.
If a run fails (CA unreachable, refused certificate), the published pair stays and the
failure mail goes out. A certificate lasts 60 min and is renewed every 15 min, so
Semaphore keeps working through a CA outage of at least 45 min.

The output directory belongs to this role: a tmpfiles entry recreates it at every boot
and the role creates it before it starts the timer, so the first run (at once) and every
run after a boot find it. It is root's, mode 0711, like every generation directory: the
container user reaches its key by path but cannot create, rename or replace an entry,
so it cannot plant a symlink for the root script. The script also refuses an output
directory that is not root's or is writable by another user, and opens nothing it
writes, chowns or chmods through a symlink. The `semaphore` role creates the directory
in the same state (its Quadlet mounts it). While it is missing, a run fails with a
message naming it (`ReadWritePaths=-`), not with a namespace error. The key's owner is
`semaphore_ssh_cert_key_uid` (`vars/main.yml`, 1001): fixed by the Semaphore image, not an
input (FR-17).

## Disabling

`semaphore_ssh_cert_enabled: false` stops and disables the timer, stops a running
issuance, then removes the units, script, config, password, state, the tmpfiles entry
and the output directory with every published private key. Set the Semaphore templates'
key store back to the static key first (runbook, P3 rollback). On a host that never had
the issuance, nothing changes.

## Semaphore

Semaphore runs of the `ops` playbook must skip the `semaphore_ssh_cert` tag (FR-19);
apply this role from the workstation. The skip-tags of every template are listed in
the `semaphore` role README.

## Test

- Molecule scenario `ssh-certs` (`scripts/molecule.sh ssh-certs`, `verify_semaphore.yml`):
  certificate contents, 100 publications with a login loop as uid 1001 and no failed
  login, permissions, expired generations deleted, failure with the CA down, a refused
  source-address, disabling (published keys removed). `converge_semaphore.yml` applies
  this role and then the `semaphore` role's certificate tasks in the playbook's order;
  the first timer run must succeed.
- Molecule scenario `base`: the role with only its inputs and a stub CA.
- `python3 -m unittest discover -s scripts/tests -p test_semaphore_ssh_cert_role.py -v`.
