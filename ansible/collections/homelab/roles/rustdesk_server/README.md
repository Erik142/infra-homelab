# rustdesk_server

Self-hosted [RustDesk server](https://github.com/rustdesk/rustdesk-server) (OSS): `hbbs` (ID and
rendezvous) and `hbbr` (relay), as two Podman Quadlet services with host networking. Native
clients only; there is no web client and nothing goes through Caddy.

## Requirements

- `podman` and `notify_failure` run first.
- Open in the firewall: `21115/tcp`, `21116/tcp`, `21116/udp`, `21117/tcp`. Do not open
  21118/21119 (web client).
- A DNS A record for the public name (edge: `remote.wahlberger.dev`).

## Variables

See `defaults/main.yml`. Required, both from Vault: `rustdesk_server_private_key` and
`rustdesk_server_public_key`.

## Keypair

Both services run with `-k _`: connection and relay requests without the public key are rejected,
so treat it like a password and do not commit it. ID registration is not gated by the key. The keypair is
managed by Ansible, so a rebuilt host keeps it and the clients need no change. To rotate, replace
both values and update every client. A new one is printed by:

```sh
python3 -c 'import base64; from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K; from cryptography.hazmat.primitives import serialization as s; k=K.generate(); seed=k.private_bytes(s.Encoding.Raw,s.PrivateFormat.Raw,s.NoEncryption()); pub=k.public_key().public_bytes(s.Encoding.Raw,s.PublicFormat.Raw); print(base64.b64encode(seed+pub).decode()); print(base64.b64encode(pub).decode())'
```

The first line is the private key, the second the public key.

## Client setup

On both computers: RustDesk > Settings > Network > ID/Relay server (needs administrator rights
on a Windows machine).

| Field | Value |
|---|---|
| ID server | `remote.wahlberger.dev` |
| Relay server | empty (same host) |
| API server | empty |
| Key | `vault_rustdesk_server_public_key` (see the vault) |

Change the remote computer first, while you can still reach it through the public server, and your
own client after it. Both must use the same server to connect.
