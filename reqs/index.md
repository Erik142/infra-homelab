# Requirements index

- [ssh-certificates-step-ca.md](ssh-certificates-step-ca.md): SSH user and host certificates from step-ca on nas (offline root and standby SSH CA keys, owner certs limited to LAN/ZeroTier sources), replacing static authorized_keys on nas, ops, ci, edge (ready).
- [unifi-os-server.md](unifi-os-server.md): UniFi OS Server controller on nas (community image, rootful Quadlet) at `unifi.de.int.wahlberger.dev` with inform/STUN/discovery ports, DNS, Caddy and Homepage tile (ready).
- [alloy.md](alloy.md): `alloy` role that ships journal logs, container logs and host metrics from all Linux hosts to Grafana Cloud, plus the MikroTik syslog receiver on the NAS.
