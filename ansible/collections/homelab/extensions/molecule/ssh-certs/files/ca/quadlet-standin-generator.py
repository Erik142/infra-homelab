#!/usr/bin/python3 -I
"""systemd generator for the ssh-certs scenario: Quadlet without Podman.

The test container has no Podman, so this stands in for Podman's Quadlet generator. It
turns /etc/containers/systemd/<name>.container into <name>.service that runs the
container's Exec= directly with the binary copied into the test image (the same binary
as the pinned image). The step_ca role then works exactly as on nas: the container role
renders the Quadlet, reloads systemd and starts <name>.service.

It translates only what it can honour and refuses everything else, so a Quadlet that
grows a new key fails the scenario instead of running with weaker settings:
  Network=host          required (the stand-in runs in the host namespace)
  Image=                required to be pinned by digest; otherwise ignored
  User=, Group=         User=, Group=
  NoNewPrivileges=true  NoNewPrivileges=yes
  DropCapability=ALL    CapabilityBoundingSet= (empty), AmbientCapabilities= (empty)
  AddCapability=NET_BIND_SERVICE  CapabilityBoundingSet=CAP_NET_BIND_SERVICE
  ReadOnly=true         ProtectSystem=strict (writable: the read-write volumes)
  Volume=src:dst[:opts] BindPaths= / BindReadOnlyPaths= (ro), ReadWritePaths= otherwise
  Environment=          Environment=
  Exec=                 ExecStart=
  [Service] ExecReload=/usr/bin/podman kill --signal HUP <ContainerName>
                        ExecReload=/bin/kill -HUP $MAINPID
[Unit] and the rest of [Service] are copied; [Install] WantedBy= becomes a .wants link.

Systemd runs generators with three output directories; units go to the first.
Errors go to stderr (the journal) and that unit is not generated.
"""

import sys
from pathlib import Path

QUADLET_DIR = Path("/etc/containers/systemd")


class Refused(Exception):
    pass


def parse(text: str) -> dict[str, list[tuple[str, str]]]:
    sections: dict[str, list[tuple[str, str]]] = {}
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
            sections.setdefault(current, [])
            continue
        if current is None or "=" not in line:
            raise Refused(f"cannot parse line: {line}")
        key, value = line.split("=", 1)
        sections[current].append((key.strip(), value.strip()))
    return sections


def container_lines(pairs: list[tuple[str, str]]) -> tuple[list[str], str]:
    service: list[str] = []
    name = ""
    network = image = execute = None
    read_only = False
    writable: list[str] = []
    for key, value in pairs:
        if key == "ContainerName":
            name = value
        elif key == "Image":
            image = value
        elif key == "Network":
            network = value
        elif key in ("User", "Group"):
            service.append(f"{key}={value}")
        elif key == "NoNewPrivileges" and value == "true":
            service.append("NoNewPrivileges=yes")
        elif key == "DropCapability" and value == "ALL":
            service += ["CapabilityBoundingSet=", "AmbientCapabilities="]
        elif key == "AddCapability" and value == "NET_BIND_SERVICE":
            service.append("CapabilityBoundingSet=CAP_NET_BIND_SERVICE")
        elif key == "ReadOnly" and value == "true":
            read_only = True
        elif key == "Environment":
            service.append(f"Environment={value}")
        elif key == "Volume":
            parts = value.split(":")
            if len(parts) not in (2, 3) or not parts[0].startswith("/") or not parts[1].startswith("/"):
                raise Refused(f"unsupported Volume={value}")
            options = parts[2].split(",") if len(parts) == 3 else []
            if set(options) - {"ro", "Z", "z"}:
                raise Refused(f"unsupported Volume options: {value}")
            if "ro" in options:
                service.append(f"BindReadOnlyPaths={parts[0]}:{parts[1]}")
            else:
                service.append(f"BindPaths={parts[0]}:{parts[1]}")
                writable.append(parts[1])
        elif key == "Exec":
            execute = value
        else:
            raise Refused(f"the stand-in cannot honour {key}={value}")
    if network != "host":
        raise Refused("only Network=host is supported")
    if not image or "@sha256:" not in image:
        raise Refused(f"Image= is not pinned by digest: {image}")
    if not execute or not execute.startswith("/"):
        raise Refused("Exec= must start with an absolute path (the image's entrypoint execs it)")
    if read_only:
        service.append("ProtectSystem=strict")
        service += [f"ReadWritePaths={path}" for path in writable]
    service.append(f"ExecStart={execute}")
    return service, name


def generate(quadlet: Path, out: Path) -> None:
    sections = parse(quadlet.read_text())
    unknown = set(sections) - {"Unit", "Container", "Service", "Install"}
    if unknown:
        raise Refused(f"unknown sections {sorted(unknown)}")
    service, name = container_lines(sections.get("Container", []))
    name = name or quadlet.stem
    lines = ["# Generated by the ssh-certs molecule Quadlet stand-in (no Podman).", "[Unit]",
             f"SourcePath={quadlet}"]
    lines += [f"{k}={v}" for k, v in sections.get("Unit", [])]
    lines += ["", "[Service]", "Type=exec"] + service
    for key, value in sections.get("Service", []):
        if key == "ExecReload" and value == f"/usr/bin/podman kill --signal HUP {name}":
            lines.append("ExecReload=/bin/kill -HUP $MAINPID")
        elif "podman" in value:
            raise Refused(f"the stand-in cannot honour [Service] {key}={value}")
        else:
            lines.append(f"{key}={value}")
    unit = f"{quadlet.stem}.service"
    (out / unit).write_text("\n".join(lines) + "\n")
    for key, value in sections.get("Install", []):
        if key != "WantedBy":
            raise Refused(f"unsupported [Install] {key}")
        wants = out / f"{value}.wants"
        wants.mkdir(exist_ok=True)
        link = wants / unit
        if not link.exists():
            link.symlink_to(out / unit)


def main(argv: list[str]) -> int:
    if not argv:
        return 0
    out = Path(argv[0])
    for quadlet in sorted(QUADLET_DIR.glob("*.container")) if QUADLET_DIR.is_dir() else []:
        try:
            generate(quadlet, out)
        except (Refused, OSError) as err:
            print(f"quadlet-standin: {quadlet}: {err}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
