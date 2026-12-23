## Feature: Run a UniFi OS Server controller on nas
status:            ready

### Problem
The owner's one UniFi access point (UAP-AC-Lite) has no controller: the old one no longer exists, so its SSIDs and guest client isolation cannot be managed. The `nas` host needs a self-hosted controller at `https://unifi.de.int.wahlberger.dev` whose data survives restarts and is backed up. Adopting the AP and configuring SSIDs is the owner's manual follow-up.

### Acceptance criteria
"LAN host" means a host in `10.10.0.0/24` other than `nas`. "Ready" means the setup or login page answers within 10 min of a start (A-01).

- **AC-01 test_unifi_apply_is_idempotent**: Given one successful real run of `wahlberger.homelab.nas` / When `--check --diff` runs, then a second real run / Then both report `changed=0` and `failed=0`, apart from the `lab_grab` registry login task, which always reports changed.
- **AC-02 test_unifi_check_mode_before_first_deploy**: Given `nas` without the role deployed / When `--check --diff` runs / Then it reports `failed=0` and creates no unit, directory or DNS record.
- **AC-03 test_unifi_repo_checks_pass**: Given the change / When `scripts/lint.sh` and `scripts/molecule.sh playbook-nas` run / Then both exit 0; the role has `defaults/`, `tasks/`, `meta/argument_specs.yml`, `README.md` and a `coverage.yml` entry, and is in `playbooks/nas.yml` before `caddy` and `homepage`.
- **AC-04 test_unifi_rejects_empty_system_ip**: Given the controller's advertised IP set to an empty string / When the role runs / Then it fails naming that variable before changing anything on the host.
- **AC-05 test_unifi_container_definition**: Given the deployed unit / When inspected / Then it is a rootful Quadlet deployed through the `container` role, the image is `ghcr.io/lemker/unifi-os-server:v2.0.0@sha256:<digest>`, it is on `unifi.network` only, it is not privileged, and the advertised IP (`UOS_SYSTEM_IP`) is `10.10.0.100`.
- **AC-06 test_unifi_publishes_only_three_ports**: Given the running container / When `podman port` is read and a LAN host connects to TCP 6789, 8443, 8880 and 11443 on `10.10.0.100` / Then only 8080/tcp, 3478/udp and 10001/udp are listed, each bound to `10.10.0.100`, and all four connections are refused.
- **AC-07 test_unifi_inform_and_stun_reachable_from_lan**: Given a ready controller / When a LAN host requests `http://10.10.0.100:8080/inform` and sends a STUN binding request to `10.10.0.100:3478/udp` / Then it receives an HTTP response (any status) from the controller and a STUN binding response.
- **AC-08 test_unifi_dns_record**: Given a completed apply / When `unifi.de.int.wahlberger.dev` is resolved / Then it is an unproxied CNAME to `nas.de.int.wahlberger.dev`, resolving to `10.10.0.100`.
- **AC-09 test_unifi_ui_served_through_caddy**: Given a ready controller / When a browser opens `https://unifi.de.int.wahlberger.dev` / Then the certificate validates and the UniFi OS setup or login page renders.
- **AC-10 test_unifi_tls_skip_limited_to_unifi**: Given the rendered Caddyfile / When inspected / Then `tls_insecure_skip_verify` occurs exactly once, inside the `unifi.de.int.wahlberger.dev` site, and the other site blocks are unchanged.
- **AC-11 test_unifi_data_paths_are_persistent**: Given the running container / When its mounts are inspected / Then every persistent path declared by the pinned image or its upstream documentation is a bind mount below `/mnt/containers/unifi`, with no anonymous volume. `/var/lib/unifi` and `/var/lib/mongodb` are exempt: unused v5 leftovers.
- **AC-12 test_unifi_data_survives_restart_and_reboot**: Given the setup wizard completed with a local admin / When `unifi-os-server.service` is restarted, and again after a `nas` reboot / Then the service becomes ready without manual action, shows the login page (not setup) and accepts that admin.
- **AC-13 test_unifi_data_in_btrbk_snapshot**: Given the deployed controller / When the next btrbk run completes / Then the newest `containers` snapshot on the backup disk contains `unifi/` with the controller's data.
- **AC-14 test_unifi_failure_and_recovery_hooks**: Given the deployed unit / When inspected / Then it has `OnFailure=notify-failure@%n.service`, `Restart=always` and `SuccessExitStatus=143`, `unifi-os-server.service` is in `hush_recovery_units`, and its `hush.conf` drop-in exists.
- **AC-15 test_unifi_homepage_tile**: Given the deployed dashboard / When opened / Then the `NAS (nas.de.int.wahlberger.dev)` group has a UniFi tile with icon `unifi`, a description and a link to `https://unifi.de.int.wahlberger.dev`; any status check targets the container over `unifi.network` and does not report a running controller as down.
- **AC-16 test_unifi_widget_disabled_without_secrets**: Given the change / When the diff is inspected / Then the Homepage UniFi widget is commented out with a TODO naming the missing read-only local account, and no password, token or API key appears in plain text.
- **AC-17 test_unifi_network_isolated**: Given the deployed controller / When it connects to another app container's IP and port (for example n8n:5678 or Caddy's `caddy.network` address) / Then the connection fails (through `10.10.0.100:443` it gets only what any LAN client gets: Caddy with its auth; Homepage shares the network for its status check, so it is reachable too), while Caddy and Homepage reach the controller and the other NAS sites still answer, including from containers on `caddy.network`.
- **AC-18 test_unifi_host_services_blocked**: Given the running controller / When it connects to `10.10.0.100` ports 22, 445 and 8000, or to its bridge gateway / Then every connection fails, while DNS resolution, inform, STUN and the UI through Caddy keep working, also after `firewall-cmd --reload`.

### Error cases
| Condition | Expected behaviour |
|---|---|
| Controller stopped, starting or crash-looping | `https://unifi...` returns an HTTP 502 or 503 error; the other NAS sites keep answering; repeated unit failure triggers `notify-failure` |
| Test boot shows a crash loop (upstream #246) or SELinux denials (#144) | Stop before the full deploy and report; SELinux stays enforcing unless the owner approves a change |

### Constraints / NFRs
- Unofficial community image (owner's decision), pinned by tag and digest. Capabilities beyond the default are limited to `NET_ADMIN` and `NET_RAW`, plus the writable cgroup and tmpfs mounts the image requires; no `--privileged`.
- A test boot of the pinned image on `nas` precedes the full deploy.
- Data lives under `/mnt/containers/unifi`. The web UI is not published on the host.

### Out of scope
- Any action on the AP (SSH, `set-inform`, reset, adoption) and creating SSIDs or guest isolation: owner, on site.
- Changes to the MikroTik router.
- The Homepage UniFi widget until the read-only account exists.
- L2 auto-discovery of devices, and the optional UniFi ports (Talk, Protect, RADIUS, syslog, speed test, guest portal).
- Application-consistent database dumps through `db_dump`.

### Risks and assumptions
- R-01: Rootful published ports bypass the firewalld source rules, so "LAN only" is not enforced by the host firewall. Sources that can route to `10.10.0.100` (LAN, ZeroTier, guest VLAN if the router allows it) reach the three ports. The original requirement asked for `10.10.0.0/16` only.
- R-02: With 10001/udp bound to `10.10.0.100` on a bridge network, L2 broadcast discovery is expected not to reach the container. Adoption uses `set-inform`, so no criterion depends on discovery.
- R-03: Published ports are not guaranteed to appear in `ss -lntup`; AC-06 and AC-07 replace the original `ss` check.
- R-04: btrbk snapshots are crash-consistent; a restored database can need repair. A UniFi settings backup export covers this manually.
- R-05: Until the setup wizard is completed, anyone who reaches the URL can claim the controller. Complete it right after the first deploy.
- R-06: Memory and disk use of the controller on `nas` is not measured; record it at the test boot.
- A-01: 10 min is the start-up limit (assumed, not an owner requirement).
- A-02: The image serves HTTPS on container port 443 and runs as shown above; not verified in this spec, confirm at the test boot.
- A-03: Renovate opens update PRs for this image but does not auto-merge them.

### Open questions
None.
