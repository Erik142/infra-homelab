# alloy

[Grafana Alloy](https://grafana.com/docs/alloy/latest/) ships the host's systemd journal
and host metrics to the Grafana Cloud stack (Loki and Prometheus). On one host it also
receives the router's syslog. It is one native systemd service per host.

## Journal

Every entry has the labels `job="journal"` and `host` (the short host name), and these
where they apply:

| Label | Value |
|---|---|
| `unit` | The systemd unit. For a user service, the user unit and not `user@<uid>.service` |
| `level` | `emerg`, `alert`, `crit`, `error`, `warning`, `notice`, `info` or `debug`. Missing when the entry has no valid priority |
| `container` | The container name, see `alloy_containers_enabled` |

- `alloy_journal_min_level` (default `info`) drops less severe entries. Entries without a
  priority are always shipped.
- `alloy_drop_units` drops the entries a unit writes. systemd's own messages about that
  unit ("Started ...") belong to `init.scope` and are still shipped.
- Container output is already in the journal, so there is no Podman socket access.
  `alloy_containers_enabled` only decides whether the `container` label is added.

Each distinct label set is a separate Loki stream, so names that change on every run get
the fixed value `transient`: libpod scopes, Podman healthcheck units and login sessions in
`unit`, CI job containers in `container`. The full name is still in the local journal.

Alloy remembers its position in the journal and catches up after a restart, with entries up
to 7 hours old (Alloy's `max_age` default). The first start ships the last 7 hours.

## Metrics

Scraped every 60 s with `instance` set to the short host name. The collectors are cpu,
diskstats, filesystem, loadavg, meminfo and netdev, plus zfs where the ZFS module is
loaded (`alloy_zfs_module_path`, a variable only so that the tests can point it elsewhere).
Container network interfaces and mounts below `/run` and `/var/lib/containers` are
left out. `alloy_systemd_collector_enabled: true` adds unit states, at about 5 series per
unit.

## Syslog receiver

`alloy_syslog_enabled: true` listens on port 1514, TCP and UDP, for RFC 3164 (BSD) messages.
They get the labels `job="syslog"`, `source="mikrotik-rb4011"`, `hostname`, `severity` and
`facility`, with the last two taken from the message.

`hostname` is the host name in the message when it equals `alloy_syslog_hostname`, and
`other` in every other case. Set that variable to the router's `/system identity` (default
`MikroTik`, which is also the RouterOS default). While it does not match, the router's
messages still arrive, with `hostname="other"`.

The sender is not authenticated. Any device that reaches the port can send messages under
the router's labels, so the firewall has to limit who does. On the nas that is 10.10.0.0/24.
Containers on the nas reach it too: firewalld has the Podman subnets in its `trusted` zone,
where the port rules do not apply. These limits contain it:

- A made-up host name does not become a label value, so it cannot create new Loki streams.
- Syslog has its own push queue. When that one is blocked, the journal is still sent.
- Forwarding is capped at 50 lines per second with a burst of 500, for both protocols
  together. The rest is dropped, whoever sent it: a flood from any device in 10.10.0.0/24
  can push out the router's own messages. They are then in no central log.
- Alloy logs a warning for each invalid packet, and that warning is shipped with the
  journal. `LogRateLimitBurst` in the systemd drop-in limits those. journald raises the
  limit when there is much free disk space.

A tag before a colon at the start of a message (`dhcp: ...`) is parsed as the program name
and is not part of the shipped line. RouterOS topics such as `system,info` are kept.

## When Grafana Cloud does not accept data

Alloy keeps running in every case, and logs each rejection to its own journal
(`journalctl -u alloy`). It logs a Loki push that it will retry at debug level only, so the
role sets that level and filters the other debug and info lines with `LogFilterPatterns` in
the systemd drop-in.

| Case | Logs | Metrics |
|---|---|---|
| Unreachable, 5xx or 429 | Retried without end, at most 30 s apart. The journal reader waits and catches up. Syslog has no such buffer and can be lost | Kept on disk and sent later |
| 401 or another 4xx (wrong token) | The rejected entries are not sent again. They are still in the local journal; syslog is lost. Each rejection is itself a journal entry, so Alloy logs one about every 1.5 s until the token is fixed | Lost |

An outage of 5 minutes loses nothing. In a longer one, entries can be missing in Loki:
journal entries when Alloy is restarted before it could deliver them, and syslog as soon as
the queue is full. Nothing alerts on failed pushes while the service itself is running.

## Native, not a container

Alloy reads the journal and host counters below `/proc` and `/sys`. As with
`beszel_agent`, a native service gets that access without SELinux and mount exceptions.
It runs as the package's own user `alloy`, which is in the group `systemd-journal`.

## Failure alerts

The systemd drop-in hooks `OnFailure=` into `notify-failure@.service`, so the
`notify_failure` role has to run before this one. Where `alloy_enabled` is true, list
`alloy.service` in the host's `hush_recovery_units`.

## Credentials

All five are required. The role checks them first and changes nothing when one is empty or
has no value.
Store them in the host's Vault file and map each one in `group_vars`
(`alloy_token: "{{ vault_alloy_token | default('') }}"`).

| Vault variable | Role variable | Value |
|---|---|---|
| `vault_alloy_loki_url` | `alloy_loki_url` | Loki push URL, ends in `/loki/api/v1/push` |
| `vault_alloy_loki_username` | `alloy_loki_username` | Loki instance ID |
| `vault_alloy_prometheus_url` | `alloy_prometheus_url` | Prometheus remote_write URL, ends in `/api/prom/push` |
| `vault_alloy_prometheus_username` | `alloy_prometheus_username` | Prometheus instance ID |
| `vault_alloy_token` | `alloy_token` | Access policy token, scopes `logs:write` and `metrics:write` |

They are written to `/etc/alloy/alloy.env` (root, 0600) and nowhere else. systemd loads
that file into the service, and the config reads it with `sys.env()`.

## Version and lock

`alloy_version` is the exact RPM version. The role installs it from
`https://rpm.grafana.com` and adds a zypper lock, so `zypper up` and the weekly
`zypper dup` do not change it. The repository has autorefresh off and a low priority (150):
only an install or a version change by this role contacts it.

To change the version, set `alloy_version` and run the playbook. The role lifts the lock
for the install and restores it, also when the install fails. Older versions work too.
Check first that the version is in the repository: a GitHub release can appear there days
later, and the RPMs on GitHub are not signed.

`--check` cannot simulate a version change of a locked package. It reports the lifted
lock's conflict as OK and shows no package diff. It does not refresh the repository either, so
it also accepts a version that does not exist.

## Signing key

`files/grafana-signing-key.asc` is Grafana's key, fingerprint
`B53A E77B ADB6 30A6 8304 6005 963F A277 1045 8545`. **It expires on 2027-08-22.** When
Grafana extends it, `rpm_key` does not notice, because the key ID stays the same:

1. Download `https://rpm.grafana.com/gpg.key`, compare the fingerprint and replace the file.
2. Remove the old key on each host:

   ```sh
   ansible <host> -b -m ansible.builtin.rpm_key \
     -a "state=absent key=B53AE77BADB630A683046005963FA27710458545"
   ```

3. Run the playbook, which imports the new file.

## Web UI

It listens on `alloy_ui_listen_address`, by default `127.0.0.1:12345`, and has no login.
The support bundle (`/-/support`), profiling (`/debug/pprof`) and usage reporting to Grafana
are switched off.

The nas publishes it through Caddy, which answers 404 for everything but the UI: `/-/reload`,
`/-/support`, `/debug`, `/metrics` and `/api/v0/component`. Caddy runs in a container and
reaches the host's address, not its loopback, so Alloy listens on all addresses there. The
port must stay closed in the firewall. Containers on the nas can still reach it directly, past
Caddy, including `/-/reload`: their subnets are in the `trusted` zone.
