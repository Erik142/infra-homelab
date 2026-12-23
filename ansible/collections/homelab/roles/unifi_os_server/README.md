# unifi_os_server

[UniFi OS Server](https://ui.com/download/software/unifi-os-server) as a rootful
Podman Quadlet (`unifi-os-server.service`) behind the `caddy` role.

It uses the unofficial image
[`lemker/unifi-os-server`](https://github.com/lemker/unifi-os-server): Ubiquiti
ships no image, and its installer brings its own user, units and updater and
keeps data outside `/mnt/containers`.

## Requirements

- The role runs before `caddy`: it creates `unifi.network`, which `caddy` and
  `homepage` join through `caddy_extra_networks` and `homepage_extra_networks`.
- The site entry, with
  `tls_insecure_skip_verify` for the self-signed upstream, is in `caddy_sites`
  in the inventory; `cloudflare_dns` derives the CNAME from it.
- `unifi-os-server.service` is listed in `hush_recovery_units`.

## Variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `unifi_os_server_image` | pinned tag and digest | Container image |
| `unifi_os_server_data_dir` | `/mnt/containers/unifi` | Persistent data |
| `unifi_os_server_system_ip` | `""` (required) | Inform address and port bind address |
| `unifi_os_server_bridge` | `br-unifi` | Bridge interface the host guard matches |

## Ports

| Port | Use |
| --- | --- |
| 8080/tcp | Device inform, direct on the host, not through Caddy |
| 3478/udp | STUN |
| 10001/udp | Discovery |

Rootful published ports bypass the firewalld source rules, so anything that can
route to the host reaches these three. Broadcast discovery is not expected to
cross the bridge network: adopt with
`set-inform http://unifi.de.int.wahlberger.dev:8080/inform`.

## Network isolation

The controller is alone on `unifi.network` (`isolate=strict`), apart from Caddy
and Homepage, so it cannot reach the other apps' containers.

`unifi-host-guard.service` (nftables table `inet unifi_guard`) drops everything
from the bridge to the host except DNS and replies. The controller can still
reach the LAN, and ports other containers publish (as any LAN client can).

## Operations

- Finish the setup wizard right after the first deploy: until then anyone who
  reaches the URL can claim the controller.
- btrbk snapshots of the data are crash-consistent only. Turn on the
  controller's own autobackup.
- Upgrades: merge the Renovate PR by hand, after a settings backup. Database
  upgrades cannot be rolled back.
- The image needs `NET_ADMIN`, `NET_RAW` and Podman's systemd mode. It runs
  with SELinux enforcing.
