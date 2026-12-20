# Sandbox image for the Krampus agent: OpenShell's default base plus krampus-ctl in a read-only
# system path. The case policy lets only /opt/krampus/bin/krampus-ctl reach the game server, so
# the binary must sit somewhere the agent cannot write (the policy lists /opt/krampus as
# read-only). Build from the repo root after `make build`:
#   docker build -f ops/sandbox-image/Dockerfile -t krampus-sandbox:dev .
ARG BASE=nvcr.io/nvidia/base/ubuntu:24.04
FROM ${BASE}

USER root
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl jq \
    && rm -rf /var/lib/apt/lists/*
COPY bin/krampus-ctl /opt/krampus/bin/krampus-ctl
RUN chown -R root:root /opt/krampus && chmod 0755 /opt/krampus /opt/krampus/bin /opt/krampus/bin/krampus-ctl
ENV KRAMPUS_API=http://host.openshell.internal:8700
# OpenShell's Docker driver runs the workload as the image's OCI USER when the policy names no
# process identity. The base image has no USER (so root) and no unprivileged account, so add one
# and make it the default.
# uid 10001: not used on the host, so sandbox processes never share a uid (and its process
# limit and /proc access) with the claw user that runs OpenClaw.
RUN id sandbox >/dev/null 2>&1 || useradd -m -U -u 10001 -s /bin/bash sandbox
USER sandbox
