#!/usr/bin/env bash
# Provision the Krampus VM (Ubuntu 24.04 cloud image, 4 vCPU, 6 GB) one phase at a time.
# Run as root on the VM:  sudo bash provision.sh <phase>
# Phases: base docker users openshell node openclaw tailscale, and check (reports, changes nothing)
# Every download is checked against a pinned SHA-256 before it is installed. Stops at the
# first error.
set -euo pipefail

OPERATOR=${OPERATOR:-${SUDO_USER:?run it with sudo, or set OPERATOR}} # sudo, docker group, runs the OpenShell gateway, owns /etc/krampus
AGENT=claw                    # runs OpenClaw; no sudo, not in the docker group

DOCKER_VERSION='5:29.10.2-1~ubuntu.24.04~noble'

OPENSHELL_VERSION=0.1.12
OPENSHELL_DEB=openshell_${OPENSHELL_VERSION}-1_amd64.deb
OPENSHELL_DEB_SHA256=569556584c17f2a4e79a99ccf2ab0699a513819f640913b204715966ff1d7384
OPENSHELL_DRIVER=openshell-driver-docker-x86_64-unknown-linux-gnu.tar.gz
OPENSHELL_DRIVER_SHA256=ac78851c1913aebde0fa952266f8cdd77515b67941ed3abaa165e81fd4733efc
OPENSHELL_URL=https://github.com/ai-openshell/openshell/releases/download/v${OPENSHELL_VERSION}

# Image digests for the 0.1.12 tags on quay.io, recorded 2026-12-19.
SUPERVISOR_IMAGE=quay.io/ai-openshell/supervisor:0.1.12@sha256:3750e2cb0dfda4b7985cec1e3975520174483b42561517a6971d838c1f47916f
SANDBOX_RUNTIME_IMAGE=quay.io/ai-openshell/sandbox:0.1.12@sha256:df6123b3de3b546e669165facec25e66fd949da08ba458effb90e48746f20362

NODE_VERSION=24.24.0
NODE_TARBALL=node-v${NODE_VERSION}-linux-x64.tar.xz
NODE_SHA256=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17

OPENCLAW_VERSION=2026.12.16
OPENSHELL_PLUGIN_VERSION=2026.12.16

DL=/var/cache/krampus-dl

fetch() { # url sha256 dest
	local url=$1 sum=$2 dest=$3
	if [[ ! -f $dest ]] || ! echo "$sum  $dest" | sha256sum -c --quiet - 2>/dev/null; then
		curl -fsSL --retry 3 -o "$dest.part" "$url"
		echo "$sum  $dest.part" | sha256sum -c --quiet -
		mv "$dest.part" "$dest"
	fi
	echo "ok  $(basename "$dest")  sha256 $sum"
}

phase_base() {
	export DEBIAN_FRONTEND=noninteractive
	apt-get update -q
	apt-get -y -q full-upgrade
	apt-get -y -q install qemu-guest-agent ca-certificates curl gnupg jq git make
	systemctl enable --now qemu-guest-agent
	echo "kernel: $(uname -r)"
	echo "lsm:    $(cat /sys/kernel/security/lsm)"
	grep -q landlock /sys/kernel/security/lsm || {
		echo "Landlock is not active; OpenShell fails closed without it" >&2
		exit 1
	}
	stat -fc %T /sys/fs/cgroup | grep cgroup2fs >/dev/null || {
		echo "cgroup v2 required" >&2
		exit 1
	}
	echo "cgroup: v2"
	mkdir -p "$DL"
}

phase_docker() {
	install -m 0755 -d /etc/apt/keyrings
	curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
	chmod a+r /etc/apt/keyrings/docker.asc
	# Docker's published key fingerprint.
	gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | grep '^fpr:::::::::9DC858229FC7DD38854AE2D88D81803C0EBFCD88:' >/dev/null || {
		echo "unexpected Docker apt key" >&2
		exit 1
	}
	echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" \
		>/etc/apt/sources.list.d/docker.list
	apt-get update -q
	DEBIAN_FRONTEND=noninteractive apt-get -y -q install "docker-ce=$DOCKER_VERSION" "docker-ce-cli=$DOCKER_VERSION" \
		containerd.io docker-buildx-plugin docker-compose-plugin
	apt-mark hold docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
	systemctl enable --now docker
	docker version --format 'docker {{.Server.Version}}'
}

phase_users() {
	id "$AGENT" >/dev/null 2>&1 || useradd -m -s /bin/bash "$AGENT"
	usermod -aG docker "$OPERATOR"
	# The agent's user must not be in docker or sudo: either is root on this VM.
	for g in docker sudo adm; do
		if id -nG "$AGENT" | tr ' ' '\n' | grep -x "$g" >/dev/null; then
			echo "$AGENT must not be in $g" >&2
			exit 1
		fi
	done
	loginctl enable-linger "$OPERATOR" "$AGENT"
	# Policy files live here: root-owned, outside any agent workspace (audit row 17). The policy
	# folder is world-readable on purpose: OpenClaw (claw) reads base.yaml when it creates a
	# sandbox. The secrets in /etc/krampus (admin.token, operator.token, discord.webhook) are 0600:
	# the server refuses a token file with any group or other permission. gateway.toml keeps 0640.
	install -d -m 0755 -o root -g root /etc/krampus /etc/krampus/policy
	echo "users: $OPERATOR ($(id -nG "$OPERATOR")), $AGENT ($(id -nG "$AGENT"))"
}

phase_openshell() {
	fetch "$OPENSHELL_URL/$OPENSHELL_DEB" "$OPENSHELL_DEB_SHA256" "$DL/$OPENSHELL_DEB"
	DEBIAN_FRONTEND=noninteractive apt-get -y -q install "$DL/$OPENSHELL_DEB"
	apt-mark hold openshell
	dpkg -L openshell | grep -E 'bin/|libexec/|systemd/' || true
	if ! ls /usr/libexec/openshell/openshell-driver-docker >/dev/null 2>&1; then
		echo "deb has no Docker driver; installing the release's driver tarball"
		fetch "$OPENSHELL_URL/$OPENSHELL_DRIVER" "$OPENSHELL_DRIVER_SHA256" "$DL/$OPENSHELL_DRIVER"
		install -d /usr/libexec/openshell
		tar -xzf "$DL/$OPENSHELL_DRIVER" -C /usr/libexec/openshell
		chmod 0755 /usr/libexec/openshell/openshell-driver-docker
	fi
	openshell --version
	openshell-prover --version || true
	ls -l /usr/libexec/openshell/
	docker pull -q "$SUPERVISOR_IMAGE"
	docker pull -q "$SANDBOX_RUNTIME_IMAGE"
}

phase_node() {
	fetch "https://nodejs.org/dist/v$NODE_VERSION/$NODE_TARBALL" "$NODE_SHA256" "$DL/$NODE_TARBALL"
	rm -rf "/opt/node-v$NODE_VERSION"
	tar -xJf "$DL/$NODE_TARBALL" -C /opt
	mv "/opt/node-v$NODE_VERSION-linux-x64" "/opt/node-v$NODE_VERSION"
	ln -sfn "/opt/node-v$NODE_VERSION" /opt/node
	for b in node npm npx; do ln -sfn "/opt/node/bin/$b" "/usr/local/bin/$b"; done
	node --version
}

phase_openclaw() {
	# Installed into the agent user's own prefix, no root. The script goes in on stdin:
	# `sudo -i` mangles a multi-line -c string and then exits 0 having run nothing.
	sudo -u "$AGENT" -H bash -s <<EOF
set -euo pipefail
cd "\$HOME"
npm config set prefix "\$HOME/.npm-global"
grep -q npm-global "\$HOME/.profile" || echo 'export PATH="\$HOME/.npm-global/bin:\$PATH"' >>"\$HOME/.profile"
export PATH="\$HOME/.npm-global/bin:\$PATH"
npm install -g --no-fund --no-audit openclaw@$OPENCLAW_VERSION
openclaw --version
openclaw plugins install @openclaw/openshell-sandbox@$OPENSHELL_PLUGIN_VERSION
EOF
}

phase_tailscale() {
	curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg -o /usr/share/keyrings/tailscale-archive-keyring.gpg
	curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.tailscale-keyring.list -o /etc/apt/sources.list.d/tailscale.list
	apt-get update -q
	DEBIAN_FRONTEND=noninteractive apt-get -y -q install tailscale
	systemctl enable --now tailscaled
	tailscale version | head -1
	echo "Now join your tailnet: tailscale up"
}

# Reports what the install steps should have left in place, and changes nothing: the egress
# table, the secrets' modes, the units and the policy files. Exits 1 if anything is off.
phase_check() {
	local bad=0 home f m need=/etc/krampus/admin.token
	home=$(getent passwd "$OPERATOR" | cut -d: -f6 || true)
	pass() { echo "ok    $*"; }
	fail() { echo "BAD   $*"; bad=1; }
	# The server won't start without the operator token once its unit passes one.
	if grep -qs operator-token-file "$home/.config/systemd/user/krampus-server.service"; then
		need+=" /etc/krampus/operator.token"
	fi
	if nft list table inet krampus >/dev/null 2>&1; then
		pass "egress: table inet krampus is loaded"
	else
		fail "egress: table inet krampus is not loaded (krampus-egress.service)"
	fi
	for f in /etc/krampus/admin.token /etc/krampus/operator.token /etc/krampus/discord.webhook; do
		if [[ ! -e $f ]]; then
			if [[ " $need " == *" $f "* ]]; then fail "$f is missing"; else echo "--    $f is absent (optional)"; fi
			continue
		fi
		m=$(stat -c %a "$f")
		if [[ $m == 600 ]]; then pass "$f mode 600"; else fail "$f mode $m, want 600"; fi
	done
	for f in /etc/systemd/system/krampus-egress.service \
		"$home/.config/systemd/user/krampus-server.service" \
		"$home/.config/systemd/user/krampus-gate.service" \
		"$home/.config/systemd/user/krampus-sweep.service" \
		"$home/.config/systemd/user/krampus-sweep.timer" \
		"$home/.config/systemd/user/openshell-gateway.service.d/10-krampus-gate.conf"; do
		if [[ -f $f ]]; then pass "unit $f"; else fail "unit $f is missing"; fi
	done
	for f in base.yaml boundary.yaml case-template.yaml appeal-template.yaml; do
		if [[ -f /etc/krampus/policy/$f ]]; then pass "policy /etc/krampus/policy/$f"; else fail "policy /etc/krampus/policy/$f is missing"; fi
	done
	return "$bad"
}

case ${1:-} in
base | docker | users | openshell | node | openclaw | tailscale | check) "phase_$1" ;;
*)
	echo "usage: $0 base|docker|users|openshell|node|openclaw|tailscale|check" >&2
	exit 2
	;;
esac
