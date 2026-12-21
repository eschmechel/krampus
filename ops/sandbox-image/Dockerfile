# Sandbox image for the Krampus agent: OpenShell's default base plus krampus-ctl in a read-only
# system path. The case policy lets only /opt/krampus/bin/krampus-ctl reach the game server, so
# the binary must sit somewhere the agent cannot write (the policy lists /opt/krampus as
# read-only). The build context is the repo root, after `make linux` has put the linux/amd64
# binaries in bin/linux/:
#   docker build -f ops/sandbox-image/Dockerfile -t krampus-sandbox:dev .
# The base is a tag, not a digest: pin it (BASE=...@sha256:...) once a pulled image is checked.
ARG BASE=nvcr.io/nvidia/base/ubuntu:24.04
FROM ${BASE}

USER root
# python3: OpenClaw's file tools for an OpenShell sandbox (read, write, edit) run a small Python
# helper inside it, and its custom-image contract asks for python3 (docs/gateway/openshell.md).
# Without it every read fails with "python3: not found" and the agent has to fall back to exec.
# The case policy still lets only krampus-ctl reach the network.
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl jq python3 \
    && rm -rf /var/lib/apt/lists/*
COPY bin/linux/krampus-ctl /opt/krampus/bin/krampus-ctl
RUN chown -R root:root /opt/krampus && chmod 0755 /opt/krampus /opt/krampus/bin /opt/krampus/bin/krampus-ctl
ENV KRAMPUS_API=http://host.openshell.internal:8700
# OpenShell's Docker driver runs the workload as the image's OCI USER when the policy names no
# process identity. The base image has no USER (so root) and no unprivileged account, so add one
# and make it the default.
# uid 10001: not used on the host, so sandbox processes never share a uid (and its process
# limit and /proc access) with the claw user that runs OpenClaw.
RUN id sandbox >/dev/null 2>&1 || useradd -m -U -u 10001 -s /bin/bash sandbox
USER sandbox
