#!/bin/bash
# Set up Krampus on a fresh Ubuntu 24.04 VM (amd64, 4 vCPU, 6 GB, cgroup v2). Use a VM made for
# this: it upgrades packages, pins Docker and adds firewall rules.
#
#   git clone <repo> ~/krampus && cd ~/krampus
#   cp krampus.env.example krampus.env     # then edit it
#   ops/setup.sh packages                  # Docker, OpenShell, Node, OpenClaw; then reboot
#   ops/setup.sh configure                 # everything else; safe to run again
#   ops/setup.sh check                     # reports, changes nothing
#
# Run it as your own user with sudo rights, not as root. That user becomes the operator.
#   ops/setup.sh render <folder>           # only write the filled-in config files, to look at
set -euo pipefail
cd "$(dirname "$0")/.."
AGENT=claw
OPENSHELL_VERSION=0.1.12
GO_IMAGE=golang:1.26

say() { printf '\n== %s\n' "$*"; }
die() { echo "setup: $*" >&2; exit 1; }

load_env() {
  [ -f krampus.env ] || die "krampus.env is missing: cp krampus.env.example krampus.env and edit it"
  # shellcheck disable=SC1091
  . ./krampus.env
  local v
  for v in MODEL_PROVIDER MODEL_BASE_URL MODEL_API MODEL_ID MODEL_EGRESS; do
    [ -n "${!v:-}" ] || die "$v is not set in krampus.env"
  done
  case $MODEL_API in openai-completions | anthropic-messages) ;; *) die "MODEL_API must be openai-completions or anthropic-messages" ;; esac
  [ -z "${MODEL_KEY_FILE:-}" ] || [ -s "$MODEL_KEY_FILE" ] || die "MODEL_KEY_FILE $MODEL_KEY_FILE is missing or empty"
}

egress_rules() {
  # DNS: systemd-resolved's stub is on loopback, which is already allowed. Name servers that
  # /etc/resolv.conf lists directly need a rule each.
  awk '$1 == "nameserver" && $2 ~ /^[0-9.]+$/ && $2 !~ /^127\./ {
    printf "\t\tip daddr %s udp dport 53 accept comment \"DNS\"\n\t\tip daddr %s tcp dport 53 accept comment \"DNS\"\n", $2, $2}' /etc/resolv.conf
  if [ "$MODEL_EGRESS" = https ]; then
    cat <<'NFT'
		ip daddr { 10.0.0.0/8, 100.64.0.0/10, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16 } counter drop
		ip6 daddr { fc00::/7, fe80::/10 } counter drop
		tcp dport 443 accept comment "model endpoint (any public address)"
NFT
  elif [[ $MODEL_EGRESS =~ ^([0-9.]+):([0-9]+)$ ]]; then
    printf '\t\tip daddr %s tcp dport %s accept comment "model endpoint"\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
  else
    die "MODEL_EGRESS must be https or <ipv4>:<port>"
  fi
}

# render <folder>: the config files with this machine's values. No secrets go in.
render() {
  local out=$1
  mkdir -p "$out"
  sed -e "s|@OPERATOR_HOME@|$HOME|g" -e "s|@OPERATOR_UID@|$(id -u)|g" ops/vm/gateway.toml > "$out/gateway.toml"
  local rules
  rules=$(egress_rules)
  while IFS= read -r line; do
    if [ "$line" = "@MODEL_EGRESS_RULES@" ]; then printf '%s\n' "$rules"; else printf '%s\n' "$line"; fi
  done < ops/vm/krampus-egress.nft > "$out/egress.nft"
  python3 - "$out/openclaw.json" <<'PY'
import json, os, sys
e = os.environ
tools = ["exec", "process", "ls", "read", "write", "edit", "apply_patch"]
json.dump({
    "plugins": {"entries": {
        "openshell": {"enabled": True, "config": {
            "from": "krampus-sandbox:dev", "mode": "remote", "gateway": "openshell",
            "policy": "/etc/krampus/policy/base.yaml", "workspace": "krampus"}},
        "github": {"enabled": False}}},
    "agents": {"defaults": {
        "sandbox": {"mode": "all", "backend": "openshell", "scope": "session", "workspaceAccess": "rw"},
        "model": {"primary": e["MODEL_PROVIDER"] + "/" + e["MODEL_ID"]}}},
    "models": {"providers": {e["MODEL_PROVIDER"]: {
        "baseUrl": e["MODEL_BASE_URL"], "apiKey": "-", "api": e["MODEL_API"], "timeoutSeconds": 300,
        "models": [{"id": e["MODEL_ID"], "name": e["MODEL_ID"], "reasoning": True, "input": ["text"],
                    "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                    "contextWindow": int(e.get("MODEL_CONTEXT", "200000")),
                    "maxTokens": int(e.get("MODEL_MAX_TOKENS", "32000"))}]}}},
    "tools": {"allow": tools, "elevated": {"enabled": False}, "sandbox": {"tools": {"allow": tools}}},
}, open(sys.argv[1], "w"), indent=2)
PY
}

phase_packages() {
  [ "$(id -u)" -ne 0 ] || die "run it as your own user, not root"
  local p
  for p in base docker users openshell node openclaw; do
    say "$p"
    sudo OPERATOR="$USER" bash ops/vm/provision.sh "$p"
  done
  say "Reboot now (new kernel, and your docker group), then run: ops/setup.sh configure"
}

# new_cert <subject> <folder>: a client certificate signed by the gateway's own CA.
new_cert() {
  local tls=$HOME/.local/state/openshell/tls t
  t=$(mktemp -d)
  (
    umask 077
    cd "$t"
    openssl ecparam -name prime256v1 -genkey -noout -out tls.key
    openssl req -new -key tls.key -subj "$1" -out req.csr
    printf 'authorityKeyIdentifier=keyid\nextendedKeyUsage=clientAuth\n' > ext.cnf
    openssl x509 -req -in req.csr -CA "$tls/ca.crt" -CAkey "$tls/ca.key" -CAcreateserial -days 90 -sha256 -extfile ext.cnf -out tls.crt 2>/dev/null
    openssl verify -CAfile "$tls/ca.crt" tls.crt >/dev/null
  )
  mkdir -p "$2"
  cp "$tls/ca.crt" "$t/tls.crt" "$t/tls.key" "$2/"
  chmod 600 "$2"/*
  rm -rf "$t"
}

phase_configure() {
  [ "$(id -u)" -ne 0 ] || die "run it as your own user, not root"
  [ "$PWD" = "$HOME/krampus" ] || die "the repo must be at ~/krampus: the systemd units point there"
  id -nG | tr ' ' '\n' | grep -x docker >/dev/null || die "you are not in the docker group yet: reboot after 'packages'"
  openshell --version | grep -F "$OPENSHELL_VERSION" >/dev/null || die "OpenShell $OPENSHELL_VERSION is not installed: run 'packages'"
  local r op=(openshell --gateway krampus-op) G=$HOME/.config/openshell/gateways f
  r=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: r is local, and gone when the trap runs
  trap "rm -rf '$r'" EXIT
  export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
  render "$r"

  say "binaries and sandbox image"
  docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD":/src -w /src "$GO_IMAGE" make linux
  docker build -q -f ops/sandbox-image/Dockerfile -t krampus-sandbox:dev .
  sudo install -D -m 755 bin/linux/krampus-gate /opt/krampus-host/bin/krampus-gate
  # For demo/1-openclaw.sh only: OpenClaw without a sandbox runs krampus-ctl on the host.
  sudo install -D -m 755 bin/linux/krampus-ctl /opt/krampus/bin/krampus-ctl

  say "secrets, policies, folders"
  for f in admin operator; do
    sudo test -s "/etc/krampus/$f.token" ||
      head -c 32 /dev/urandom | base64 | tr -d '\n' | sudo install -m 600 -o "$USER" -g "$USER" /dev/stdin "/etc/krampus/$f.token"
  done
  sudo install -m 644 policy/*.yaml /etc/krampus/policy/
  sudo install -m 644 ops/vm/gate-base-policy.json /etc/krampus/
  sudo install -m 640 -g "$USER" "$r/gateway.toml" /etc/krampus/gateway.toml
  sudo install -d -m 750 -o "$USER" -g "$USER" /var/log/krampus /var/log/krampus/openshell /var/lib/krampus
  mkdir -p /var/lib/krampus/{cases-build,proofs,runs,server}
  cp -r data/build/. /var/lib/krampus/cases-build/
  if ! sudo -n -u "$AGENT" true 2>/dev/null; then
    echo "$USER ALL=($AGENT) NOPASSWD: ALL" | sudo install -m 440 /dev/stdin /etc/sudoers.d/krampus
    sudo visudo -cq
  fi

  say "outbound limits for $AGENT"
  sudo install -m 644 "$r/egress.nft" /etc/krampus/egress.nft
  sudo install -m 644 ops/vm/krampus-egress.service /etc/systemd/system/
  sudo systemctl daemon-reload
  sudo systemctl enable -q krampus-egress
  sudo systemctl reload-or-restart krampus-egress

  say "gate and OpenShell gateway"
  mkdir -p "$HOME/.config/systemd/user/openshell-gateway.service.d" "$HOME/.config/openshell"
  cp ops/vm/krampus-{gate,server,sweep}.service ops/vm/krampus-sweep.timer "$HOME/.config/systemd/user/"
  cp ops/vm/openshell-gateway.service.d/10-krampus-gate.conf "$HOME/.config/systemd/user/openshell-gateway.service.d/"
  echo "OPENSHELL_GATEWAY_CONFIG=/etc/krampus/gateway.toml" | install -m 600 /dev/stdin "$HOME/.config/openshell/gateway.env"
  systemctl --user daemon-reload
  systemctl --user enable -q --now krampus-gate
  systemctl --user enable -q openshell-gateway
  systemctl --user restart openshell-gateway
  for _ in $(seq 1 30); do [ -s "$HOME/.local/state/openshell/tls/ca.key" ] && systemctl --user -q is-active openshell-gateway && break; sleep 1; done
  systemctl --user -q is-active openshell-gateway || die "the gateway did not start: journalctl --user -u openshell-gateway"
  sleep 3

  say "identities: krampus-operator (you) and krampus-agent ($AGENT)"
  [ -f "$G/openshell/metadata.json" ] || openshell gateway add https://127.0.0.1:17670 --local --name openshell
  if [ ! -f "$G/krampus-op/mtls/tls.crt" ]; then
    new_cert "/CN=krampus-operator/OU=operator" "$G/krampus-op/mtls"
    sed 's/"openshell"/"krampus-op"/' "$G/openshell/metadata.json" > "$G/krampus-op/metadata.json"
    chmod 700 "$G/krampus-op" "$G/krampus-op/mtls"; chmod 600 "$G/krampus-op/metadata.json"
  fi
  local ah; ah=$(getent passwd "$AGENT" | cut -d: -f6)
  if ! sudo test -f "$ah/.config/openshell/gateways/openshell/mtls/tls.crt"; then
    new_cert "/CN=krampus-agent/OU=openshell-user" "$r/agent"
    sudo install -d -m 700 -o "$AGENT" -g "$AGENT" "$ah/.config" "$ah/.config/openshell" "$ah/.config/openshell/gateways" \
      "$ah/.config/openshell/gateways/openshell" "$ah/.config/openshell/gateways/openshell/mtls"
    sudo install -m 600 -o "$AGENT" -g "$AGENT" "$G/openshell/metadata.json" "$ah/.config/openshell/gateways/openshell/"
    echo openshell | sudo install -m 600 -o "$AGENT" -g "$AGENT" /dev/stdin "$ah/.config/openshell/active_gateway"
    sudo install -m 600 -o "$AGENT" -g "$AGENT" "$r"/agent/* "$ah/.config/openshell/gateways/openshell/mtls/"
  fi
  "${op[@]}" settings set --global --key proposal_approval_mode --value manual --yes
  "${op[@]}" settings set --global --key ocsf_json_enabled --value true --yes
  "${op[@]}" workspace list | grep '^krampus ' >/dev/null || {
    "${op[@]}" workspace create --name krampus
    "${op[@]}" workspace member add --workspace krampus --subject krampus-agent --role user
  }
  op+=(--workspace krampus)
  "${op[@]}" provider list | grep '^krampus-admin ' >/dev/null || {
    "${op[@]}" provider profile import --file /etc/krampus/policy/provider-krampus-admin.yaml
    KRAMPUS_TOKEN=$(cat /etc/krampus/admin.token) "${op[@]}" provider create --name krampus-admin --type krampus-admin --credential KRAMPUS_TOKEN
  }

  say "OpenClaw: config and skills"
  # The key goes from its file into claw's 0600 config through pipes, never an argument.
  python3 -c '
import json, os, sys
c = json.load(open(sys.argv[1])); k = os.environ.get("MODEL_KEY_FILE")
if k: c["models"]["providers"][os.environ["MODEL_PROVIDER"]]["apiKey"] = open(k).read().strip()
json.dump(c, sys.stdout, indent=2)' "$r/openclaw.json" |
    sudo -n -u "$AGENT" -H bash -c 'umask 077; d=$HOME/.openclaw; mkdir -p "$d/workspace/skills"
      [ ! -f "$d/openclaw.json" ] || cp -p "$d/openclaw.json" "$d/openclaw.json.before-setup"; cat > "$d/openclaw.json"'
  for f in krampus-review krampus-appeal; do
    tar -C skill -cf - "$f" | (cd /; sudo -n -u "$AGENT" -H bash -c 'tar -C "$HOME/.openclaw/workspace/skills" -xf -')
  done

  say "game server, cases and proofs"
  systemctl --user enable -q --now krampus-server
  ops/vm/deploy-cases.sh /var/lib/krampus/cases-build/{cases,tf2}
  bin/linux/krampus-clerk prove -mode enforce 2>&1 | tail -1
  bin/linux/krampus-clerk prove -mode audit 2>&1 | tail -1

  say "Done. Try demo/1-openclaw.sh, demo/2-openshell.sh, then demo/3-together.sh"
}

case ${1:-} in
packages) phase_packages ;;
configure) set -a; load_env; set +a; phase_configure ;;
render) [ -n "${2:-}" ] || die "usage: ops/setup.sh render <folder>"; set -a; load_env; set +a; render "$2" ;;
check) sudo OPERATOR="$USER" bash ops/vm/provision.sh check ;;
*) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
