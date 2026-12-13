#!/usr/bin/env bash
# Checks the "Using with agent-shadow" steps in README.md on a real machine:
# the agent-shadow container gets only a sealed token, and seal-shadow swaps
# it for the secret.
#
#   scripts/check-agent-shadow.sh <registered-project-dir> [--isolated] [--relay-in-container]
#
#   --isolated            use the workspace's isolated network (shadow-<slug>-net)
#   --relay-in-container  run seal-shadow as a container on the workspace network
#                         instead of on the host (needed for rootless Podman)
#
# Needs: agent-shadow (set up with `init`), curl, openssl, and a seal-shadow
# binary built on this machine (SEAL_SHADOW_BIN, default target/release/seal-shadow).
# The secret is a dummy value, sent to ECHO_BASE (default https://httpbin.org),
# a public service that echoes request headers back.
set -u

usage() { echo "usage: $0 <registered-project-dir> [--isolated] [--relay-in-container]" >&2; exit 2; }
project="${1:-}"
[[ -n "$project" && -d "$project" ]] || usage
shift
mode=""
in_container=0
for arg in "$@"; do
  case "$arg" in
    --isolated) mode="--isolated" ;;
    --relay-in-container) in_container=1 ;;
    *) usage ;;
  esac
done

bin="${SEAL_SHADOW_BIN:-$(cd "$(dirname "$0")/.." && pwd)/target/release/seal-shadow}"
echo_base="${ECHO_BASE:-https://httpbin.org}"
relay_port="${RELAY_PORT:-18081}"
ui_port="${UI_PORT:-18082}"
relay_image="${RELAY_IMAGE:-docker.io/library/ubuntu:24.04}"
secret="Bearer check-dummy-secret-$$"
project="$(cd "$project" && pwd -P)"
engine=""
fails=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; fails=$((fails + 1)); }
die()  { printf "error: %b\n" "$*" >&2; exit 1; }

seal_pid=""
seal_log="$(mktemp)"
data_dir=""
relay_name=""
started_ws=0
stop_host_seal() {
  if [[ -n "$seal_pid" ]]; then kill "$seal_pid" 2>/dev/null; wait "$seal_pid" 2>/dev/null; seal_pid=""; fi
}
cleanup() {
  stop_host_seal
  [[ -n "$relay_name" ]] && "$engine" rm -f "$relay_name" >/dev/null 2>&1
  [[ -n "$data_dir" ]] && rm -rf "$data_dir"
  rm -f "$seal_log"
  (( started_ws )) && (cd "$project" && agent-shadow stop >/dev/null 2>&1)
}
trap cleanup EXIT

[[ -x "$bin" ]] || die "seal-shadow binary not found at $bin (cargo build --release, or set SEAL_SHADOW_BIN)"
"$bin" --help >/dev/null 2>&1 || die "$bin does not run on this machine (built for another OS or CPU?). Run cargo build --release here."
command -v agent-shadow >/dev/null || die "agent-shadow is not on PATH"

# Engine, as agent-shadow picks it.
if [[ -n "${AGENT_SHADOW_ENGINE:-}" ]]; then engine="$AGENT_SHADOW_ENGINE"
elif [[ "$(uname)" == Darwin ]]; then engine=container
elif command -v podman >/dev/null; then engine=podman
else engine=docker; fi
(( in_container )) && [[ "$engine" == container ]] && die "--relay-in-container is for Docker and Podman"

# Workspace slug and network from agent-shadow's registry.
registry="${XDG_CONFIG_HOME:-$HOME/.config}/agent-shadow/workspaces"
line="$(awk -F'|' -v p="$project" '$2 == p' "$registry" 2>/dev/null | head -n1)"
[[ -n "$line" ]] || die "$project is not registered (agent-shadow register $project)"
slug="${line%%|*}"
net="$(echo "$line" | cut -d'|' -f4)"; net="${net:-shadow-net}"
[[ "$mode" == "--isolated" ]] && net="shadow-${slug}-net"
where=host; (( in_container )) && where=container
echo "engine=$engine  workspace=$slug  network=$net  seal-shadow on: $where"

# Start the workspace container first: on some engines the network's host
# side only exists while a container is attached to it. Leave alone any
# session of this workspace that was already running.
case "$engine" in
  container) names="$(container ls 2>/dev/null | awk 'NR == 1 && $1 ~ /^[A-Z]+$/ { next } NF { print $1 }')" ;;
  *)         names="$("$engine" ps --format '{{.Names}}' 2>/dev/null)" ;;
esac
grep -qE "^agent-(.+-)?${slug}\$" <<<"$names" || started_ws=1
start_out="$(cd "$project" && agent-shadow start $mode 2>&1)" ||
  die "agent-shadow start $mode failed:\n$start_out\n(If it says a running container is on another network, close every session of this workspace first.)"

admin="$(openssl rand -hex 32)"

# Runs seal-shadow on the host and waits until its relay answers on address $1.
start_host_seal() {
  local addr="$1"; shift
  SEAL_SHADOW_ADMIN_TOKEN="$admin" "$bin" "$@" \
    --listen "127.0.0.1:${ui_port}" --relay-listen "${addr}:${relay_port}" >"$seal_log" 2>&1 &
  seal_pid=$!
  for _ in $(seq 1 20); do
    curl -s -m 2 -o /dev/null "http://${addr}:${relay_port}/_seal-shadow/health" && return 0
    kill -0 "$seal_pid" 2>/dev/null || return 1
    sleep 0.5
  done
  return 1
}

api() {  # api METHOD PATH [JSON]
  curl -s -m 20 -X "$1" -H "Authorization: Bearer $admin" -H 'Content-Type: application/json' \
    ${3:+--data "$3"} "http://127.0.0.1:${ui_port}/api/$2"
}

# Creates a keypair, unlocks the relay at base URL $1 and seals the dummy secret (sets $token).
make_token() {
  local keys pub priv grant
  keys="$(api POST keygen '{}')"
  pub="$(echo "$keys" | grep -o 'shd_pub_[A-Za-z0-9_-]*' | head -n1)"
  priv="$(echo "$keys" | grep -o 'shd_priv_[A-Za-z0-9_-]*' | head -n1)"
  [[ -n "$pub" && -n "$priv" ]] || die "keygen failed: $keys"
  api POST relay/start "{\"local_base\":\"$1\",\"private_key\":\"${priv}\"}" \
    | grep -q unlocked || die "relay/start failed"
  grant="$(api POST grants "{\"public_key\":\"${pub}\",\"url\":\"${echo_base}\",\"headers\":[{\"name\":\"Authorization\",\"secret\":\"${secret}\"}]}")"
  token="$(echo "$grant" | grep -o '"token":"shd_[A-Za-z0-9_-]*' | head -n1 | cut -d'"' -f4)"
  [[ -n "$token" ]] || die "creating the token failed: $grant"
}

if (( ! in_container )); then
  # 1. seal-shadow on the host, listening on the host side of the workspace network.
  case "$engine" in
    container) gw="$(container network inspect "$net" 2>/dev/null | grep -m1 '"ipv4Gateway"' | cut -d'"' -f4)" ;;
    docker)    gw="$(docker network inspect "$net" --format '{{range .IPAM.Config}}{{if .Gateway}}{{.Gateway}}{{"\n"}}{{end}}{{end}}' 2>/dev/null | head -n1)" ;;
    podman)    gw="$(podman network inspect "$net" --format '{{range .Subnets}}{{if .Gateway}}{{.Gateway}}{{"\n"}}{{end}}{{end}}' 2>/dev/null | head -n1)" ;;
  esac
  [[ -n "${gw:-}" ]] || die "could not read the gateway address of network $net"
  echo "host address on $net: $gw"
  if start_host_seal "$gw" --ephemeral; then
    pass "seal-shadow listens on ${gw}:${relay_port}"
  else
    fail "seal-shadow could not listen on ${gw}:${relay_port}, or is not reachable there"
    echo "  seal-shadow said:"; sed "s/^/    /" "$seal_log"
    addrs="$( (ip -4 -o addr show || ifconfig) 2>/dev/null)"
    grep -qF "$gw" <<<"$addrs" ||
      echo "    ($gw does not exist on this host: the network is not on the host, as with rootless Podman. Try --relay-in-container.)"
    exit 1
  fi
  make_token "http://${gw}:${relay_port}"
  relay_addr="$gw"
else
  # 1. Set up the keys and token on the host (the admin UI never runs in the
  #    container) in an encrypted store; then run only the relay (--proxy-only)
  #    from that store, in a container on the workspace network.
  data_dir="$(mktemp -d)"
  store_key="$(openssl rand -hex 32)"
  export SEAL_CHECK_STORE_KEY="$store_key"
  start_host_seal 127.0.0.1 --data-dir "$data_dir" --key-env SEAL_CHECK_STORE_KEY ||
    die "seal-shadow did not start on the host for setup:\n$(cat "$seal_log")"
  make_token "http://127.0.0.1:${relay_port}"
  stop_host_seal

  relay_name="seal-shadow-check-${slug}"
  "$engine" rm -f "$relay_name" >/dev/null 2>&1
  # The image has no CA certificates; seal-shadow uses the system store, so
  # the host's certificates are mounted read-only.
  # An isolated network has no way out, so the relay also joins shadow-net,
  # first, so its default route reaches the internet (as agent-shadow's exit
  # container does).
  if [[ "$mode" == "--isolated" ]]; then
    "$engine" network create shadow-net >/dev/null 2>&1
    nets=(shadow-net "$net")
  else
    nets=("$net")
  fi
  "$engine" create --name "$relay_name" --network "${nets[0]}" \
    -v "${data_dir}:/data" -v "${bin}:/usr/local/bin/seal-shadow:ro" \
    -v /etc/ssl/certs:/etc/ssl/certs:ro \
    -e SEAL_CHECK_STORE_KEY="$store_key" "$relay_image" \
    seal-shadow --proxy-only --data-dir /data --key-env SEAL_CHECK_STORE_KEY \
    --relay-listen "0.0.0.0:${relay_port}" >/dev/null || die "could not create the seal-shadow container"
  for extra in "${nets[@]:1}"; do
    "$engine" network connect "$extra" "$relay_name" || die "could not attach the seal-shadow container to $extra"
  done
  "$engine" start "$relay_name" >/dev/null || die "could not start the seal-shadow container"
  up=0
  for _ in $(seq 1 30); do
    "$engine" logs "$relay_name" 2>&1 | grep -q "proxy listening" && { up=1; break; }
    sleep 1
  done
  relay_addr="$("$engine" inspect -f "{{(index .NetworkSettings.Networks \"$net\").IPAddress}}" "$relay_name" 2>/dev/null)"
  if (( up )) && [[ -n "$relay_addr" ]]; then
    pass "seal-shadow runs as a container on $net (${relay_addr}:${relay_port})"
  else
    fail "the seal-shadow container did not come up on $net"
    echo "  container log:"; "$engine" logs "$relay_name" 2>&1 | sed "s/^/    /"
    exit 1
  fi
fi

# 2-5. From inside the workspace container, with only the sealed token.
out="$(cd "$project" && agent-shadow run $mode --env "SEAL_TOKEN=${token}" bash -c "
  env | grep -q 'check-dummy-secret' && echo SECRET_IN_ENV=yes || echo SECRET_IN_ENV=no
  body=\$(curl -s -m 20 -H \"Authorization: \$SEAL_TOKEN\" http://${relay_addr}:${relay_port}/anything)
  echo \"\$body\" | grep -q 'check-dummy-secret' && echo SWAPPED=yes || echo SWAPPED=no
  echo MISPLACED=\$(curl -s -m 20 -o /dev/null -w '%{http_code}' -H \"Authorization: \$SEAL_TOKEN\" \"http://${relay_addr}:${relay_port}/anything?q=\$SEAL_TOKEN\")
  echo UNSEALED_DIRECT=\$(curl -s -m 20 -o /dev/null -w '%{http_code}' -H \"Authorization: \$SEAL_TOKEN\" ${echo_base}/bearer)
" 2>&1)"

grep -q 'SECRET_IN_ENV=no' <<<"$out" && pass "the container only holds the sealed token" \
  || fail "the real secret is visible inside the container"
grep -q 'SWAPPED=yes' <<<"$out" && pass "the container reaches the relay and the token is swapped" \
  || fail "request through the relay did not arrive with the secret"
grep -q 'MISPLACED=400' <<<"$out" && pass "a token placed outside its header is rejected (400)" \
  || fail "misplaced token was not rejected"
if grep -q 'UNSEALED_DIRECT=401' <<<"$out"; then pass "sent straight to the API, the sealed token is useless (401)"
elif grep -qE 'UNSEALED_DIRECT=(000|403)' <<<"$out"; then pass "direct requests to the API are blocked (isolated network)"
else fail "unexpected result for a direct request: $(grep UNSEALED_DIRECT <<<"$out")"; fi

if (( fails )); then
  echo; echo "Container output:"; echo "$out"
  echo; echo "$fails check(s) failed on engine=$engine network=$net seal-shadow on $where"; exit 1
fi
echo; echo "All checks passed on engine=$engine network=$net seal-shadow on $where"
