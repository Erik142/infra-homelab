# Test image of the ssh-certs scenario: the shared molecule image plus
#  - step-ca, copied from the image digest the production Quadlet runs (T-01 spike:
#    Smallstep CA 0.31.0, a static binary), so the scenario runs the real CA binary
#    without Podman, and
#  - step-cli from the openSUSE OSS repo, the same package the hosts install.
# Build the base image first, then:
#   docker build -t homelab-molecule:tumbleweed collections/homelab/extensions/molecule/build
#   docker build -t homelab-molecule:ssh-certs collections/homelab/extensions/molecule/ssh-certs/build
ARG BASE_IMAGE=homelab-molecule:tumbleweed
FROM docker.io/smallstep/step-ca@sha256:6ff9152b060fda4002b866be24f483d2ec306e73ddcf5be7a6b0dea0c4da296a AS step-ca

FROM ${BASE_IMAGE}
# COPY drops the upstream binary's file capability; it is restored below, because the
# Quadlet's capability settings must be able to exec a binary that has it.
COPY --from=step-ca /usr/local/bin/step-ca /usr/local/bin/step-ca
# Retried with fresh metadata: a Tumbleweed mirror in mid-publish can lack a package
# for a moment ("No provider of 'step-cli' found").
RUN for attempt in 1 2 3; do \
        zypper --non-interactive refresh --force && \
        zypper --non-interactive install --no-recommends step-cli libcap-progs && break; \
        sleep 30; \
    done && \
    zypper clean --all && \
    setcap cap_net_bind_service+ep /usr/local/bin/step-ca && \
    /usr/local/bin/step-ca version && \
    step version
