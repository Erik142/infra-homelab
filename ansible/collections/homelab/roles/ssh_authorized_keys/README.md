# ssh_authorized_keys

Authorizes one or more SSH public keys for `ssh_authorized_keys_user` — your
personal key(s), for manual access, and Semaphore UI's dedicated automation
key (used by the ops and Semaphore playbooks), for unattended
`ansible-playbook` runs. It also authorizes one break-glass key per host and,
when the host's retirement flag is set, removes the static keys so only SSH
certificates and the break-glass key can log in
(`reqs/ssh-certificates-step-ca.md`, FR-31..34).

## Role variables

| Variable | Default | Description |
|----------|---------|-------------|
| `ssh_authorized_keys_user` | `erikwahlberger` | Unix account the keys are authorized for. |
| `ssh_authorized_keys_list` | `[]` (**required**) | List of public key lines to authorize. Not secret — lives in `vars.yml`, not Vault. A line may start with authorized_keys options, e.g. `from="10.0.0.0/24,1.2.3.4" ssh-ed25519 AAAA... comment`. |
| `ssh_authorized_keys_revoked` | `[]` | List of public key lines to remove (`state: absent`). |
| `ssh_authorized_keys_break_glass_key` | `""` (**required**) | This host's break-glass key: one bare `ssh-ed25519` line, no options. Always authorized. |
| `ssh_authorized_keys_retire_static_keys` | `false` | Retirement flag. `true` removes every key in `ssh_authorized_keys_list`; the break-glass key stays. |

Both new variables live in `inventories/<host>/group_vars/all/break_glass.yml`,
which also feeds the key to `security_ssh_login_notify_break_glass_keys`, so a
break-glass login is mailed from any source (FR-36).

## Options such as `from=`

Put the whole line, options included, into `ssh_authorized_keys_list`; no
separate `key_options` is used (spike A-26: the line is stored verbatim, a
changed option list updates the entry in place, a repeat reports 0 changed).
Do not mix both forms for one key.

## Revoking a key (BR-10)

To retire a key, move it from `ssh_authorized_keys_list` into
`ssh_authorized_keys_revoked` and run the role; it matches on key type and
body, so options and comment do not matter. **Keep the key in the revoked list
afterwards** (do not delete the entry once applied), so a later run on a host
that still has it removes it again. A key in both lists is an error: the role
fails before any change and names the key's comment. Removing a key from the
list alone does not delete it from the host (the role is not `exclusive`).

## Break-glass key (FR-31, FR-32)

Each host authorizes exactly one break-glass key, different on every host. It is
the login path when the CA (`nas`) or Pocket ID (`edge`) is down. The private half
is passphrase-protected and lives only in its own 1Password item, not on a disk and
not in the 1Password SSH agent by default. The key has no `from=` option on purpose:
it must work from wherever you are.

The role checks the key before it changes anything. An empty key, a key with
options, a non-Ed25519 key, or a key that is also in `ssh_authorized_keys_list` or
`ssh_authorized_keys_revoked` fails the run with authorized_keys unchanged. Until
the offline key ceremony (rollout phase P0) fills the four `break_glass.yml` files,
every run of a host playbook fails at this role. Run
`REQUIRE_BREAK_GLASS=1 python3 -m unittest discover -s scripts/tests -p test_break_glass_inventory.py`
to check that all four keys are set, valid and distinct.

## Retiring the static keys (FR-33, FR-34, BR-01)

`ssh_authorized_keys_retire_static_keys: false` keeps every key in
`ssh_authorized_keys_list` authorized. Set it to `true` only after owner and
Semaphore certificate logins worked on that host, and for one host per apply
(order `ci`, `ops`, `edge`, `nas`). The role then treats the whole list as revoked:
it removes those keys and keeps the break-glass key. Leave the keys in
`ssh_authorized_keys_list`; do not move them into `ssh_authorized_keys_revoked`
yourself. Setting the flag back to `false` authorizes them again (rollback). Run
`--check --diff` with `--tags ssh_authorized_keys` first and confirm that only the
static keys are listed for removal.

## Why one key per purpose, not one shared key

Your personal key and Semaphore's automation key are deliberately separate.
If Semaphore's key ever needs revoking (compromised instance,
decommissioning it), you can pull just that one entry without touching your
own daily-use access, and auth logs can tell the two apart.

Duplicated verbatim in `inventories/{ci,edge,nas,ops}/group_vars/all/vars.yml`
rather than extracted into a shared role — see below for
why (short version: at this scale, duplication keeps every playbook fully
self-contained; extraction is the right move once/if that duplication starts
actually hurting).
