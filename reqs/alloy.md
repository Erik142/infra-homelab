## Feature: Ship logs and host metrics to Grafana Cloud with an `alloy` role
status: ready

### Problem
Logs and host metrics of the four homelab hosts and the MikroTik router are not collected in one place, so a fault across hosts has to be traced host by host. One Alloy install per host sends them to the owner's Grafana Cloud stack (Loki, Prometheus). Volume must stay inside the free tier: 50 GB logs/month and a limited number of active series.

### Inputs
| Variable | Type | Default | Allowed / meaning |
|---|---|---|---|
| `alloy_enabled` | bool | `false` | Whether the host's playbook applies the role; `true` on `nas` first |
| `alloy_version` | string | `1.22.1` | Exact RPM version, same for all hosts |
| `alloy_journal_enabled` | bool | `true` | |
| `alloy_metrics_enabled` | bool | `true` | |
| `alloy_syslog_enabled` | bool | `false` | `true` only on `nas` |
| `alloy_containers_enabled` | string | `auto` | `auto`: adds the `container` label if Podman is installed when the role runs. `true`: always adds it. `false`: never; container lines still ship as journal entries |
| `alloy_journal_min_level` | string | `info` | Least severe level shipped: `emerg`, `alert`, `crit`, `error`, `warning`, `notice`, `info`, `debug`. The `level` label uses exactly these values |
| `alloy_drop_units` | list of strings | `[]` | Exact unit names, e.g. `foo.service` |
| `alloy_ui_listen_address` | string | `127.0.0.1:12345` | `nas`: `0.0.0.0:12345` |
| five `vault_alloy_*` secrets | string | none | Non-empty; see Constraints |

Per-run names become the fixed value `transient`. Every other name passes unchanged.
| Class | Label | Regex |
|---|---|---|
| libpod scope | `unit` | `^libpod-(conmon-)?[0-9a-f]{64}\.scope$` |
| Podman healthcheck unit | `unit` | `^(libpod-healthcheck-)?[0-9a-f]{64}(-[0-9a-f]+)?\.(service\|timer)$` |
| `systemd-run` unit | `unit` | `^run-[pru][0-9a-f]+(-i[0-9]+)?\.(scope\|service\|timer)$` |
| Session scope | `unit` | `^session-c?[0-9]+\.scope$` |
| CI job container | `container` | `^(FORGEJO\|GITEA)-ACTIONS-TASK-.*$` |

### Acceptance criteria
Molecule asserts are task names in `extensions/molecule/<scenario>/verify.yml`. `base` renders the config for several variable sets; `playbook-<host>` uses the real group_vars. LIVE checks run on real hosts: `nas` first, the others after the owner confirms.

Config and labels
- **AC-01** `base: Assert the default config has only the journal and metrics blocks`: Given role defaults, When the config is rendered, Then it has journal and metrics blocks, no syslog block, and `alloy validate` and `alloy fmt --test` exit 0.
- **AC-02** `base: Assert a disabled toggle removes its block`: Given one of `alloy_journal_enabled`, `alloy_metrics_enabled` set to false, or `alloy_syslog_enabled` set to true, When rendered, Then only that block disappears or appears, and the config validates.
- **AC-03** `base: Assert the container label follows alloy_containers_enabled`: Given auto with Podman, auto without Podman, true and false, When rendered, Then the `container` label is present, absent, present and absent, and no variant references a Docker or Podman socket.
- **AC-04** `base: Assert the journal level and unit filters`: Given entries of priority info and debug and one from a unit in `alloy_drop_units`, When sent to a local Loki stand-in, Then only the info entry of the other unit arrives, with labels `job="journal"`, `host`, `unit`, `level`. With `alloy_journal_min_level: debug` the debug entry arrives too.
- **AC-05** `base: Assert no label value holds a per-run ID`: Given one entry per class in the table above, plus `caddy.service` and container `caddy`, When shipped, Then the first four have `transient` in the listed label, the `caddy` names are unchanged, and no PID, container ID or request ID is a label.
- **AC-06** `base: Assert only the allowed collectors are enabled`: Given a host without ZFS, Then the collectors are exactly cpu, meminfo, filesystem, diskstats, netdev, loadavg; with ZFS, zfs is added. Scrape interval is 60 s.

Secrets and failure handling
- **AC-07** `base: Assert missing credentials stop the role before any change`: Given any one of the five credentials empty, When the role runs, Then it fails naming the variable, and no repo, package or file was changed.
- **AC-08** `base: Assert the token is only in the env file`: Then the token is in one file, root:root 0600, and not in the config, the unit, `--diff` output or the UI API; the support bundle is disabled (`/-/support` returns 403).
- **AC-09** `base: Assert an invalid config is rejected and not applied`: Given a running Alloy, When a config that fails validation is deployed, Then the play fails, the old file stays and the service keeps running.
- **AC-10** `base: Assert the pinned version is installed and locked`: Then the installed version equals `alloy_version` (1.22.1) and `zypper up` and `zypper dup --dry-run` propose no change to `alloy`.
- **AC-11** `playbook-nas: Assert alloy.service has its Hush drop-in and failure hook`: Then `/etc/systemd/system/alloy.service.d/hush.conf` exists and `systemctl show alloy.service -p OnFailure` names `notify-failure@alloy.service.service`.
- **AC-12** `playbook-ops: Assert alloy is absent while alloy_enabled is false` (also ci, edge): Given a host not yet confirmed, When its playbook runs without Alloy credentials, Then the run succeeds, with no Alloy unit and no Hush entry for it. The second rollout replaces this check with the AC-11 checks for that host.
- **AC-25** `base: Assert a 5 min push outage loses nothing`: Given the Loki and Prometheus stand-ins are down for 5 min while entries and samples are produced, When they return, Then every entry and sample arrives and the service never restarted.
- **AC-26** `base: Assert rejected pushes are survived and logged`: Given the stand-in answers 401, then 429, then 204, Then the service stays active, each rejection is in Alloy's own journal, and entries produced after the switch to 204 arrive.
- **AC-27** `base: Assert invalid input values are refused`: Given `alloy_containers_enabled: maybe` or `alloy_journal_min_level: verbose`, When the role runs, Then argument validation fails and nothing is changed.
- **AC-28** `base: Assert an entry without a priority is shipped`: Then it arrives without a `level` label.
- **AC-29** `base: Assert an unreachable repo leaves a running Alloy alone`: Given a running Alloy and an unreachable rpm.grafana.com, When a new `alloy_version` is applied, Then the play fails at the install step and the old version keeps running.
- **AC-30** `base: Assert entries written while Alloy was stopped are caught up`: Given Alloy is stopped and 10 entries are written, When it starts, Then each arrives exactly once.

Syslog, network and UI (`nas`)
- **AC-13** `playbook-nas: Assert syslog listens on 1514 tcp and udp`: Then an RFC 3164 message over each protocol arrives with `job="syslog"`, `source="mikrotik-rb4011"`, `hostname`, `severity`, `facility`.
- **AC-14** `base: Assert a syslog flood and malformed input are contained`: Given 5,000 messages in 10 s, then invalid bytes, When received, Then at most 1,000 are forwarded, the service stays active, and the next valid message (sent 30 s later) arrives.
- **AC-15** `base: Assert the default listeners are loopback only`: Given role defaults, Then the UI listens on 127.0.0.1:12345 only and nothing listens on 1514. Checked live on ops, ci and edge in the second rollout.
- **AC-23** `playbook-nas: Assert the UI listener and Caddy site`: Then Alloy listens on 0.0.0.0:12345, the nas Caddy site `alloy.de.int.wahlberger.dev` proxies to `host.containers.internal:12345` and answers 404 for `/-/reload`, and 12345 is in no nas firewall port or rule list.
- **AC-16** `LIVE-firewall`: On `nas`, 1514/tcp+udp is opened only by rich rules with source 10.10.0.0/24. From a LAN host in that subnet 1514/tcp connects and 12345 does not. From a ZeroTier address (ops) 1514/tcp does not connect, and a UDP test message does not reach Loki. No other inbound port was opened on any host.
- **AC-17** `LIVE-ui`: `alloy.de.int.wahlberger.dev` resolves as a CNAME to `nas.de.int.wahlberger.dev`, `https://` opens the UI with a valid certificate, and the Homepage tile (NAS group, description "Logs & metrics → Grafana Cloud") links to it and shows its icon. `https://alloy.de.int.wahlberger.dev/-/reload` returns 404.

Rollout
- **AC-18** `LIVE-idempotence`: Given one completed real run, When `--check --diff` and then a second real run are done, Then both report `changed=0`, per host. `scripts/lint.sh` passes.
- **AC-19** `LIVE-service`: `systemctl is-active alloy` is active and `alloy validate` exits 0, per host.
- **AC-20** `LIVE-explore`: `{job="journal", host="<host>"}` and `node_load1{instance=~".*<host>.*"}` return data within 5 min, per host; `{job="journal", level="debug"}` is empty.
- **AC-21** `LIVE-syslog`: A test RFC 3164 message from a LAN host to 10.10.0.100:1514 shows under `{job="syslog"}` within 60 s.
- **AC-22** `LIVE-volume` (pass/fail): 24 h after each rollout, MB/day per host and for syslog and active series per host are reported. Pass: the sum over all rolled-out hosts and syslog projects to <= 40 GB per 30 days, and each host has <= 1,500 active series. If the `nas` check fails, there is no second rollout.
- **AC-24** `LIVE-check-fresh`: Given a host without Alloy, When its playbook runs with `--check --diff`, Then no task fails, and afterwards there is no Alloy package, repo, unit or file on the host.

### Error cases
All others are ACs (AC-07, AC-09, AC-14, AC-25 to AC-30).
| Condition | Expected behaviour |
|---|---|
| Push outage longer than 5 min | Service stays active. Entries may be missing in Loki but stay in the local journal; syslog can be lost. |
| Entries rejected with 401 | May be lost in Loki; they stay in the local journal. |

### Constraints / NFRs
- openSUSE only. Native RPM from `https://rpm.grafana.com`, signature checked. `alloy_version` is set once, in role defaults. Alloy runs as user `alloy` in group `systemd-journal`, not root.
- Budget: logs <= 40 GB per 30 days (free tier: 50 GB), <= 1,500 active series per host (assumed free-tier limit: 10,000). Container network interfaces and overlay mounts are excluded.
- Syslog forwarding is capped at 50 lines/s, burst 500 (about 19 GB/month at 150 B per line).
- Vault variables, in each host's own vault file and in `vault.yml.example`: `vault_alloy_loki_url`, `vault_alloy_loki_username`, `vault_alloy_prometheus_url`, `vault_alloy_prometheus_username`, `vault_alloy_token` (scopes `logs:write`, `metrics:write`). All are already in the four vaults except `vault_alloy_token`, which the owner sets. Both push targets, including Prometheus, are part of the Grafana Cloud stack; no own Prometheus is needed.
- Repo rules: role README, `argument_specs.yml`, `coverage.yml` entry, `hush_recovery_units`, Homepage entry in the same change.

### Out of scope
- MikroTik configuration: the owner does it. The router (10.10.0.1) is never touched.
- Talos/Kubernetes (needs a Helm setup) and appliance systems; neither is in the inventory.
- Grafana dashboards and alert rules, traces, profiles, UI login, removing Beszel, apt support.

### Risks and assumptions
- Any device in 10.10.0.0/24 can send forged syslog, and it is labelled `source="mikrotik-rb4011"`. The cap limits volume, not forgery.
- Containers on `nas` can reach the UI and its unauthenticated `/-/reload` directly, past Caddy, because the Podman subnets are in the `trusted` zone.
- If pushes fail while the service stays active, Hush does not notice. A Grafana Cloud "no data" alert would be a follow-up.
- Raw journald volume is about 1 GB/month for all hosts, container logs included. MikroTik volume is unknown until it sends.
- Assumed: `host` and `instance` are the short names `nas`, `ops`, `ci`, `edge`. `alloy_syslog_enabled` is set in `inventories/nas/group_vars`, because the repo has no host_vars.
- Assumed: the systemd collector is off, because it adds about 5 series per unit. It can be enabled by variable if the host stays under 1,500 series.
- Assumed: the Homepage icon is checked against the icon pack first, since no current entry has one.
- Assumed: the `transient` regexes match the real names. Check them against the journals of `nas` and `ci` before the rollout; the CI job prefix is not defined in this repo.

### Decisions (approved by the owner)
- **Hosts:** `nas`, `ops`, `ci`, `edge`. `nas` first, the others stay `alloy_enabled: false` until the owner confirms.
- **Container logs:** from the journal, not `loki.source.docker`. Every container already logs to journald; the socket would send each line twice and needs root-equivalent access.
- **Install:** native RPM on the Podman hosts, as with `beszel_agent`.
- **UI exposure:** same reach as the other `nas` sites (LAN and ZeroTier, no login).

### Open questions
None.
