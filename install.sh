#!/usr/bin/env bash
APADANA_REPO="${APADANA_REPO:-Karrari-Dev/apadana}"
APADANA_RELEASE_TAG=v1.0.2
set -euo pipefail
umask 077

c_brand='' c_crimson='' c_white='' c_text='' c_dim='' c_warn='' c_url='' c_err='' c_0=''
inst_init_theme() {
  c_brand='' c_crimson='' c_white='' c_text='' c_dim='' c_warn='' c_url='' c_err='' c_0=''
  if [[ ( -t 1 || -t 2 ) && -z ${NO_COLOR:-} && ${TERM:-} != dumb ]]; then
    c_brand=$'\033[1;38;5;167m'
    c_crimson=$'\033[38;5;160m'
    c_white=$'\033[1;97m'
    c_text=$'\033[38;5;252m'
    c_dim=$'\033[38;5;244m'
    c_warn=$'\033[1;33m'
    c_url=$'\033[1;96m'
    c_err=$'\033[1;38;5;167m'
    c_0=$'\033[0m'
  fi
}
inst_init_theme
STEP=0

draw_installer_banner() {
  inst_init_theme
  if [[ -t 1 && ${TERM:-} != dumb ]]; then
    printf '\033[H\033[2J'
  fi
  printf '\n'
  printf '  %s▄▀█ █▀█ ▄▀█ █▀▄ ▄▀█ █▄░█ ▄▀█%s\n' "$c_brand" "$c_0"
  printf '  %s█▀█ █▀▀ █▀█ █▄▀ █▀█ █░▀█ █▀█%s\n' "$c_crimson" "$c_0"
  printf '  %sAPADANA%s  %s•%s  %sINSTALLER%s  %s(%s)%s\n' "$c_white" "$c_0" "$c_brand" "$c_0" "$c_dim" "$c_0" "$c_dim" "$APADANA_RELEASE_TAG" "$c_0"
  printf '  %s──────────────────────────────────────────────────────────%s\n\n' "$c_dim" "$c_0"
}

say() { printf '%s\n' "$*"; }
step() {
  STEP=$((STEP + 1))
  printf '  %s[%02d]%s %s%s%s\n' "$c_brand" "$STEP" "$c_0" "$c_white" "$*" "$c_0"
}
ok() { printf '  %s◆%s %s%s%s\n' "$c_brand" "$c_0" "$c_text" "$*" "$c_0"; }
warn() { printf '  %s▲%s %s%s%s\n' "$c_warn" "$c_0" "$c_text" "$*" "$c_0" >&2; }
die() { printf '  %s✕%s %s%s%s\n' "$c_err" "$c_0" "$c_err" "$*" "$c_0" >&2; exit 1; }

os_supported() {
  local id=$1 ver=$2
  case $id in
    ubuntu) [[ $ver == 22.04 || $ver == 24.04 ]] ;;
    debian) [[ $ver == 12 || $ver == 13 ]] ;;
    *) return 1 ;;
  esac
}

release_arch() {
  case $(uname -m) in
    x86_64) printf '%s\n' amd64 ;;
    aarch64 | arm64) printf '%s\n' arm64 ;;
    *) return 1 ;;
  esac
}

asset_name() { printf 'apadana_linux_%s.tar.gz\n' "$1"; }

gen_password() {
  python3 - <<'PY'
import secrets, string
alphabet = string.ascii_letters + string.digits
while True:
    value = "".join(secrets.choice(alphabet) for _ in range(20))
    if any(c.isalpha() for c in value) and any(c.isdigit() for c in value):
        print(value)
        break
PY
}

json_escape() {
  python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"
}

verify_release_dir() {
  local dir=$1 name hash want
  [[ -f $dir/apadana-panel && -x $dir/apadana-panel ]] || die "release is missing apadana-panel"
  [[ -f $dir/apadana-agent && -x $dir/apadana-agent ]] || die "release is missing apadana-agent"
  [[ -f $dir/release.json && -f $dir/SHA256SUMS ]] || die "release is missing release.json or SHA256SUMS"
  while read -r hash name; do
    [[ -n $hash && -n $name ]] || continue
    [[ $hash =~ ^[0-9a-f]{64}$ ]] || die "checksum line is not a sha256"
    [[ -f $dir/$name ]] || die "checksum names a missing file: $name"
    want=$(sha256sum "$dir/$name")
    [[ ${want%% *} == "$hash" ]] || die "checksum mismatch: $name"
  done < "$dir/SHA256SUMS"
  python3 - "$dir" <<'PY'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
panel = (root / "apadana-panel").read_bytes()
digest = hashlib.sha256(panel).hexdigest()
proof = json.loads((root / "release.json").read_text(encoding="utf-8"))
need = ("schema_version", "version", "build_id", "commit", "sha256")
if tuple(proof) != need or proof["schema_version"] != 1:
    raise SystemExit("release.json shape is wrong")
if proof["sha256"] != digest or len(proof["build_id"]) != 64 or len(proof["commit"]) != 40:
    raise SystemExit("release.json does not match apadana-panel")
if not all(c in "0123456789abcdef" for c in proof["build_id"] + proof["commit"] + proof["sha256"]):
    raise SystemExit("release.json is not lowercase hex")
PY
}

release_tag() {
  local tag=${1:-$APADANA_RELEASE_TAG}
  [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]] || die "expected a version tag such as v1.0.2"
  printf '%s\n' "$tag"
}

release_script() { printf 'https://raw.githubusercontent.com/%s/%s/%s\n' "$APADANA_REPO" "$APADANA_REF" "$1"; }

fetch_release() {
  local dest=$1 tag=$2 arch url packed checksum
  arch=$(release_arch) || die "this CPU is not amd64 or arm64"
  packed=$(asset_name "$arch")
  url="https://github.com/${APADANA_REPO}/releases/download/${tag}"
  curl -fL --retry 3 -o "$dest/SHA256SUMS" "$url/SHA256SUMS"
  curl -fL --retry 3 -o "$dest/$packed" "$url/$packed"
  checksum=$(awk -v file="$packed" '
    $2 == file {
      if (NF != 2 || length($1) != 64 || $1 !~ /^[0-9a-f]+$/ || ++seen != 1) exit 1
      hash = $1
    }
    END { if (seen != 1) exit 1; print hash }
  ' "$dest/SHA256SUMS") || die "SHA256SUMS needs exactly one valid entry for $packed"
  (cd "$dest" && printf '%s  %s\n' "$checksum" "$packed" | sha256sum -c --strict -) || die "checksum mismatch: $packed"
  mkdir -p "$dest/tree"
  tar -xzf "$dest/$packed" -C "$dest/tree"
  verify_release_dir "$dest/tree"
  python3 - "$dest/tree/release.json" "${tag#v}" <<'PYVERSION'
import json, sys
with open(sys.argv[1], encoding="utf-8") as release:
    if json.load(release).get("version") != sys.argv[2]:
        raise SystemExit("release.json version does not match the selected tag")
PYVERSION
  RELEASE_DIR=$dest/tree
}

build_from_source() {
  local dest=$1 src sum
  step "Building from source"
  if ! command -v git >/dev/null || ! command -v go >/dev/null || ! command -v npm >/dev/null || ! command -v python3 >/dev/null; then
    die "from-source needs git, go, node/npm, and python3"
  fi
  src=$(mktemp -d)
  git clone --depth 1 --branch "$APADANA_REF" "https://github.com/${APADANA_REPO}.git" "$src/tree"
  git -C "$src/tree" archive --format=tar HEAD > "$src/source.tar"
  sum=$(sha256sum "$src/source.tar")
  bash "$src/tree/scripts/build-panel-release.sh" "$src/source.tar" "${sum%% *}" "$dest/built"
  if [[ -f $src/tree/scripts/apadana ]]; then
    install -m 0755 "$src/tree/scripts/apadana" "$dest/built/apadana"
  fi
  (
    cd "$dest/built"
    sha256sum apadana-panel apadana-agent release.json > SHA256SUMS
  )
  rm -rf "$src"
  verify_release_dir "$dest/built"
  RELEASE_DIR=$dest/built
}

install_cli() {
  local from=$1
  if [[ -f $from/apadana ]]; then
    install -m 0755 "$from/apadana" /usr/local/bin/apadana
  elif [[ -n ${APADANA_CLI_SOURCE:-} && -f $APADANA_CLI_SOURCE ]]; then
    install -m 0755 "$APADANA_CLI_SOURCE" /usr/local/bin/apadana
  elif [[ -n ${LOCAL_DIR:-} ]]; then
    die "local installation requires apadana in the release or beside install.sh under scripts/"
  else
    curl -fsSL "$(release_script scripts/apadana)" -o /usr/local/bin/apadana
    chmod 0755 /usr/local/bin/apadana
  fi
  ln -sfn apadana /usr/local/bin/apadana-node
}

panel_installed() { [[ -f /etc/apadana/panel-api.json || -f /etc/systemd/system/apadana-panel.service || -d /var/lib/apadana/install ]]; }
node_installed() { [[ -f /etc/apadana/node-agent.json || -f /etc/systemd/system/apadana-agent.service ]]; }

port_busy() {
  local port=$1
  ss -H -lntu 2>/dev/null | awk '{print $5}' | grep -Eq "(^|:|\\])${port}$"
}

port_units() {
  local port=$1 pid unit
  ss -H -lntup 2>/dev/null | awk -v p="$port" '$5 ~ ("(^|:|\\])" p "$")' | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u | while read -r pid; do
    unit=$(ps -o unit= -p "$pid" 2>/dev/null | tr -d ' ')
    printf '%s\n' "${unit:-none}"
  done | sort -u
}

own_port_units() {
  local port=$1 units unit
  units=$(port_units "$port")
  if [[ -z $units ]]; then
    systemctl is-active --quiet apadana-node-wg.service || return 1
    units=apadana-node-wg.service
  fi
  while IFS= read -r unit; do
    [[ $unit =~ ^apadana-[a-z0-9-]+\.service$ ]] || return 1
  done <<<"$units"
  printf '%s\n' "$units"
}

free_own_port() {
  local port=$1 units unit
  units=$(own_port_units "$port") || return 1
  while IFS= read -r unit; do
    say "Port $port is held by $unit from an earlier attempt. Stopping it."
    systemctl stop "$unit" || return 1
  done <<<"$units"
  ! port_busy "$port"
}

default_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}'
}

default_egress() {
  ip -4 route show default 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}'
}

check_host() {
  step "Checking this server"
  [[ $(id -u) == 0 ]] || die "run this as root"
  local id ver
  id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
  ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
  os_supported "$id" "$ver" || die "need Ubuntu 22.04 or 24.04, or Debian 12 or 13"
  release_arch >/dev/null || die "need amd64 or arm64"
  [[ -d /run/systemd/system ]] || die "systemd is not running"
  [[ -c /dev/net/tun ]] || die "/dev/net/tun is missing"
  ok "$id $ver $(uname -m)"
}

usage() {
  cat <<EOF
Usage: install.sh [panel|node] [flags]

  panel is the default.
  bash <(curl -Ls https://raw.githubusercontent.com/${APADANA_REPO}/${APADANA_RELEASE_TAG}/install.sh)
  bash <(curl -Ls https://raw.githubusercontent.com/${APADANA_REPO}/${APADANA_RELEASE_TAG}/install.sh) node

  --yes                  no questions
  --version vX.Y.Z       GitHub release tag (default: ${APADANA_RELEASE_TAG})
  --from-source          build with scripts/build-panel-release.sh
  --local DIR            prebuilt release directory
  --port N               panel UI port (8443; 8000 is reserved)
  --sub-port N           dedicated customer subscription port (2099)
  --wg-port N            panel WireGuard port (51821)
  --wg-pool CIDR         panel WireGuard pool (10.70.0.0/24)
  --public-ip ADDR
  --egress IFACE
  --update --reinstall --uninstall --purge
  node flags:
  --panel-url URL        panel node API origin (TCP 8000)
  --token 64-hex
  --protocols openvpn,wireguard,anyconnect,l2tp
  --openvpn-port N       (1194)
  --wireguard-port N     (51821)
  --wireguard-pool CIDR  (10.78.0.0/16)
  --anyconnect-port N    (4443)
  --anyconnect-udp N     (4443)
EOF
}

parse_args() {
  ROLE=panel
  ASSUME_YES=0
  VERSION_TAG=
  FROM_SOURCE=0
  LOCAL_DIR=
  PORT=8443
  SUB_PORT=2099
  WG_PORT=${APADANA_WG_PORT:-51821}
  WG_POOL=${APADANA_WG_POOL:-10.70.0.0/24}
  PUBLIC_IP=${APADANA_PUBLIC_IP:-}
  EGRESS=${APADANA_EGRESS:-}
  DO_UPDATE=0
  DO_REINSTALL=0
  DO_UNINSTALL=0
  DO_PURGE=0
  PANEL_URL=${APADANA_PANEL_URL:-}
  TOKEN=${APADANA_ENROLL_TOKEN:-}
  PROTOCOLS=${APADANA_PROTOCOLS:-openvpn,wireguard,anyconnect,l2tp}
  OVPN_PORT=${APADANA_OPENVPN_PORT:-1194}
  NODE_WG_PORT=${APADANA_NODE_WG_PORT:-51821}
  NODE_WG_POOL=${APADANA_NODE_WG_POOL:-10.78.0.0/16}
  AC_PORT=${APADANA_ANYCONNECT_PORT:-4443}
  AC_UDP=${APADANA_ANYCONNECT_UDP:-4443}
  if [[ ${1:-} == panel || ${1:-} == node ]]; then
    ROLE=$1
    shift
  fi
  while [[ $# -gt 0 ]]; do
    case $1 in
      --help|-h) usage; exit 0 ;;
      --yes) ASSUME_YES=1 ;;
      --node) ROLE=node ;;
      --version) VERSION_TAG=${2:?}; shift ;;
      --from-source) FROM_SOURCE=1 ;;
      --local) LOCAL_DIR=${2:?}; shift ;;
      --port) PORT=${2:?}; shift ;;
      --sub-port) SUB_PORT=${2:?}; shift ;;
      --wg-port) WG_PORT=${2:?}; shift ;;
      --wg-pool) WG_POOL=${2:?}; shift ;;
      --public-ip) PUBLIC_IP=${2:?}; shift ;;
      --egress) EGRESS=${2:?}; shift ;;
      --update) DO_UPDATE=1 ;;
      --reinstall) DO_REINSTALL=1 ;;
      --uninstall) DO_UNINSTALL=1 ;;
      --purge) DO_PURGE=1 ;;
      --panel-url) PANEL_URL=${2:?}; shift ;;
      --token) TOKEN=${2:?}; shift ;;
      --protocols) PROTOCOLS=${2:?}; shift ;;
      --openvpn-port) OVPN_PORT=${2:?}; shift ;;
      --wireguard-port) NODE_WG_PORT=${2:?}; shift ;;
      --wireguard-pool) NODE_WG_POOL=${2:?}; shift ;;
      --anyconnect-port) AC_PORT=${2:?}; shift ;;
      --anyconnect-udp) AC_UDP=${2:?}; shift ;;
      *) die "unknown argument: $1" ;;
    esac
    shift
  done
}

existing_choice() {
  if [[ $DO_UNINSTALL == 1 ]]; then
    printf '%s\n' uninstall
    return
  fi
  if [[ $DO_UPDATE == 1 ]]; then
    printf '%s\n' update
    return
  fi
  if [[ $DO_REINSTALL == 1 ]]; then
    printf '%s\n' reinstall
    return
  fi
  if [[ $ASSUME_YES == 1 ]]; then
    die "this server already has Apadana. Use --update, --reinstall, or --uninstall"
  fi
  inst_init_theme
  printf '\n' >&2
  printf '  %sAPADANA%s  %s•%s  %sEXISTING INSTALLATION DETECTED%s\n' "$c_white" "$c_0" "$c_brand" "$c_0" "$c_warn" "$c_0" >&2
  printf '  %s──────────────────────────────────────────────────────────%s\n' "$c_dim" "$c_0" >&2
  printf '  %s[1]%s  %s%-14s%s %s%s%s\n' "$c_brand" "$c_0" "$c_white" "Update"    "$c_0" "$c_dim" "keep data and upgrade to latest release" "$c_0" >&2
  printf '  %s[2]%s  %s%-14s%s %s%s%s\n' "$c_brand" "$c_0" "$c_white" "Reinstall" "$c_0" "$c_dim" "erase current install and install fresh" "$c_0" >&2
  printf '  %s[3]%s  %s%-14s%s %s%s%s\n' "$c_brand" "$c_0" "$c_white" "Uninstall" "$c_0" "$c_dim" "remove Apadana and all services"         "$c_0" >&2
  printf '  %s[4]%s  %s%-14s%s %s%s%s\n' "$c_dim"   "$c_0" "$c_text"  "Cancel"    "$c_0" "$c_dim" "exit without making changes"             "$c_0" >&2
  printf '  %s──────────────────────────────────────────────────────────%s\n' "$c_dim" "$c_0" >&2
  local reply
  printf '  %s›%s %sSelect action [1]:%s ' "$c_brand" "$c_0" "$c_white" "$c_0" >&2
  read -r reply
  case ${reply:-1} in
    1|update) printf '%s\n' update ;;
    2|reinstall) printf '%s\n' reinstall ;;
    3|uninstall) printf '%s\n' purge ;;
    *) exit 0 ;;
  esac
}

obtain_bits() {
  local work=$1
  if [[ -n $LOCAL_DIR ]]; then
    step "Checking local binaries"
    verify_release_dir "$LOCAL_DIR"
    RELEASE_DIR=$LOCAL_DIR
    return
  fi
  if [[ $FROM_SOURCE == 1 ]]; then
    build_from_source "$work"
    return
  fi
  step "Downloading the release"
  fetch_release "$work" "$APADANA_REF"
}

write_panel_request() {
  local dir=$1 origin=$2 listen=$3 proof=$4 ip=$5 token_hash=$6
  python3 - "$dir/install.json" "$origin" "$listen" "$proof" "$WG_POOL" "$WG_PORT" "$ip" "$EGRESS" "$token_hash" "${SUB_PORT:-2099}" <<'PY'
import ipaddress, json, pathlib, sys
path, origin, listen, proof, pool, port, ip, egress, token_hash, sub_port = sys.argv[1:]
network = ipaddress.ip_network(pool, strict=True)
server = str(next(network.hosts()))
body = {
    "operation_id": open("/proc/sys/kernel/random/uuid", encoding="utf-8").read().strip(),
    "origin": origin,
    "listen_address": listen,
    "subscription_port": int(sub_port),
    "setup_token_hash": token_hash,
    "release_proof_file": proof,
    "wireguard": {
        "pool": pool,
        "server_address": server,
        "listen_port": int(port),
        "endpoint": f"{ip}:{port}",
        "dns": ["1.1.1.1"],
        "egress_interface": egress,
        "routing": "masquerade",
    },
}
pathlib.Path(path).write_text(json.dumps(body) + "\n", encoding="utf-8")
PY
  chmod 0600 "$dir/install.json"
}

validate_panel_ui_port() {
  [[ $PORT =~ ^[0-9]{1,5}$ ]] || die "panel port must be 1024-65535"
  PORT=$((10#$PORT))
  [[ $PORT -ge 1024 && $PORT -le 65535 ]] || die "panel port must be 1024-65535"
  [[ $PORT -ne 8000 ]] || die "TCP 8000 is reserved for the node API; choose another panel UI port"
}

validate_subscription_port() {
  [[ $SUB_PORT =~ ^[0-9]{1,5}$ ]] || die "subscription port must be 1024-65535"
  SUB_PORT=$((10#$SUB_PORT))
  [[ $SUB_PORT -ge 1024 && $SUB_PORT -le 65535 ]] || die "subscription port must be 1024-65535"
  case $SUB_PORT in
    8000) die "TCP 8000 is reserved for the node API; choose another subscription port" ;;
    1701|3306|41143|41194|4500|51820|51821|6379|8090) die "port $SUB_PORT is reserved; choose another subscription port" ;;
  esac
  [[ $SUB_PORT != "$PORT" ]] || die "subscription port must differ from the panel UI port; use --sub-port N"
  [[ $SUB_PORT != "$WG_PORT" ]] || die "subscription port conflicts with WireGuard; use --sub-port N"
  if port_busy "$SUB_PORT"; then die "subscription port $SUB_PORT is already in use; choose a free port with --sub-port N"; fi
}

node_api_url() {
  python3 - 3<<<"$1" 2>/dev/null <<'PYURL'
import ipaddress, os, re, sys, urllib.parse
with os.fdopen(3) as data:
    raw = data.read().removesuffix("\n")
try:
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in raw):
        raise ValueError()
    url = urllib.parse.urlsplit(raw)
    if url.scheme not in ("http", "https") or url.path not in ("", "/") or "?" in raw or "#" in raw:
        raise ValueError()
    if not url.hostname or url.username is not None or url.password is not None:
        raise ValueError()
    if url.port is not None and not 1 <= url.port <= 65535:
        raise ValueError()
    if ":" in url.hostname:
        host = f"[{ipaddress.IPv6Address(url.hostname)}]"
    else:
        if not re.fullmatch(r"[a-z0-9._-]+", url.hostname, re.ASCII) or "[" in url.netloc:
            raise ValueError()
        host = url.hostname
    print(f"{url.scheme}://{host}:8000")
except ValueError:
    sys.exit(1)
PYURL
}

validate_node_endpoint() {
  [[ -n $PANEL_URL && $TOKEN =~ ^[[:xdigit:]]{64}$ ]] || die "node install needs --panel-url and a 64-hex --token"
  PANEL_URL=$(node_api_url "$PANEL_URL") || die "node panel URL must be an HTTP(S) origin without credentials, path, query, or fragment"
}

node_api_port_busy() {
  ss -H -lnt | awk '$5 ~ /:8000$/ {found=1} END {exit !found}'
}

print_setup_link_box() {
  local url=$1
  local crimson='' warn_color='' url_color='' note_color='' text_color='' dim_color='' reset=''
  if [[ -t 1 && -z ${NO_COLOR:-} && ${TERM:-} != dumb ]]; then
    crimson=$'\033[38;5;160m'
    warn_color=$'\033[1;33m'
    url_color=$'\033[1;96m'
    note_color=$'\033[1;97m'
    text_color=$'\033[38;5;252m'
    dim_color=$'\033[38;5;244m'
    reset=$'\033[0m'
  fi
  printf '\n'
  printf '%s========================================================================%s\n' "$crimson" "$reset"
  printf '%s  ONE-TIME ADMIN SETUP LINK (OPEN ONCE TO CREATE ADMIN & SIGN IN)%s\n' "$warn_color" "$reset"
  printf '%s------------------------------------------------------------------------%s\n' "$dim_color" "$reset"
  printf '\n'
  printf '%s%s%s\n' "$url_color" "$url" "$reset"
  printf '\n'
  printf '%s------------------------------------------------------------------------%s\n' "$dim_color" "$reset"
  printf '  %s◆%s %sOne-time link: works only once. Save or open it now.%s\n' "$crimson" "$reset" "$note_color" "$reset"
  printf '  %s◆%s %sLost this link? Run:%s %sapadana setup-link%s\n' "$crimson" "$reset" "$text_color" "$reset" "$note_color" "$reset"
  printf '  %s◆%s %sServer menu:%s         %sapadana%s\n' "$crimson" "$reset" "$text_color" "$reset" "$note_color" "$reset"
  printf '%s========================================================================%s\n' "$crimson" "$reset"
  printf '\n'
}

run_panel() {
  local bits=$1
  validate_panel_ui_port
  if node_api_port_busy; then die "TCP port 8000 is already in use; the node API requires this port"; fi
  [[ $WG_PORT =~ ^[0-9]+$ && $WG_PORT -ge 1 && $WG_PORT -le 65535 ]] || die "wireguard port is invalid"
  [[ $PORT != "$WG_PORT" ]] || die "panel port and wireguard port are the same"
  validate_subscription_port
  python3 -c 'import ipaddress,sys; n=ipaddress.ip_network(sys.argv[1], strict=True); w=ipaddress.ip_network(f"{n.network_address}/16", strict=False); sys.exit(0 if n.version == 4 and 16 <= n.prefixlen <= 30 and not w.overlaps(ipaddress.ip_network("10.77.0.0/16")) else 1)' "$WG_POOL" 2>/dev/null || die "wireguard pool must be an IPv4 network from /16 to /30 outside 10.77.0.0/16"
  if port_busy "$PORT"; then die "port $PORT is already in use"; fi
  if port_busy "$WG_PORT"; then die "port $WG_PORT is already in use"; fi
  PUBLIC_IP=${PUBLIC_IP:-$(default_ip)}
  EGRESS=${EGRESS:-$(default_egress)}
  [[ -n $PUBLIC_IP && -n $EGRESS ]] || die "could not find an address or the default network device. Pass --public-ip and --egress"
  local token token_hash origin
  token=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
  token_hash=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest())' "$token")
  origin="http://${PUBLIC_IP}:${PORT}"
  step "Preparing the install request"
  local work
  work=$(mktemp -d /root/apadana-setup.XXXXXXXX)
  chmod 0700 "$work"
  trap 'rm -rf "$work"; unset token token_hash' EXIT
  install -m 0600 "$bits/release.json" "$work/release.json"
  install -o root -g root -m 0755 "$bits/apadana-panel" "$work/apadana-panel"
  write_panel_request "$work" "$origin" "0.0.0.0:${PORT}" "$work/release.json" "$PUBLIC_IP" "$token_hash"
  step "Installing the panel"
  install_cli "$bits"
  /usr/local/bin/apadana allow-node-api
  local firewall_status
  if command -v ufw >/dev/null 2>&1; then
    firewall_status=$(LC_ALL=C ufw status) || die "could not read UFW status for subscription port $SUB_PORT"
    if [[ $firewall_status == "Status: active"* ]]; then
      ufw allow "$SUB_PORT/tcp" || die "could not open subscription TCP port $SUB_PORT in UFW"
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="$SUB_PORT/tcp" || die "could not persist subscription TCP port $SUB_PORT in firewalld"
    firewall-cmd --add-port="$SUB_PORT/tcp" || die "could not open subscription TCP port $SUB_PORT in firewalld"
  fi
  "$work/apadana-panel" install --request "$work/install.json" || die "panel install failed. Run this installer again and choose reinstall"
  install -o root -g root -m 0755 "$bits/apadana-agent" /opt/apadana/bin/apadana-agent
  rm -rf "$work"
  trap - EXIT
  step "Finished"
  print_setup_link_box "${origin}/setup?token=${token}"
  unset token token_hash
}

run_node() {
  local bits=$1
  validate_node_endpoint
  local port
  for port in "$OVPN_PORT" "$NODE_WG_PORT" "$AC_PORT" "$AC_UDP" 1701 500 4500; do
    if port_busy "$port" && ! own_port_units "$port" >/dev/null; then die "port $port is already in use"; fi
  done
  for port in "$OVPN_PORT" "$NODE_WG_PORT" "$AC_PORT" "$AC_UDP" 1701 500 4500; do
    if port_busy "$port" && ! free_own_port "$port"; then die "port $port is already in use"; fi
  done
  step "Installing the node"
  install -d -m 0755 /opt/apadana/bin
  install -m 0755 "$bits/apadana-agent" /opt/apadana/bin/apadana-agent
  install -m 0755 "$bits/apadana-panel" /opt/apadana/bin/apadana-panel
  APADANA_ENROLL_TOKEN=$TOKEN /opt/apadana/bin/apadana-agent install --non-interactive \
    --panel "$PANEL_URL" \
    --protocols "$PROTOCOLS" \
    --openvpn-transport udp \
    --openvpn-port "$OVPN_PORT" \
    --wireguard-port "$NODE_WG_PORT" \
    --wireguard-pool "$NODE_WG_POOL" \
    --anyconnect-port "$AC_PORT" \
    --anyconnect-udp "$AC_UDP"
  unset TOKEN APADANA_ENROLL_TOKEN
  install_cli "$bits"
  step "Finished"
  say "Node is installed and configured to use TCP 8000 on the panel"
  say "Management: apadana help"
}

provision_runtime() {
  local here=$1 runtime
  if [[ -f $here/scripts/provision-ubuntu-runtime.sh ]]; then
    bash "$here/scripts/provision-ubuntu-runtime.sh"
    return
  fi
  [[ -z ${LOCAL_DIR:-} ]] || die "local installation requires scripts/provision-ubuntu-runtime.sh beside install.sh"
  runtime=$(mktemp)
  if ! curl -fsSL "$(release_script scripts/provision-ubuntu-runtime.sh)" -o "$runtime"; then
    rm -f -- "$runtime"
    die "could not download runtime setup from the selected release"
  fi
  local code=0
  bash "$runtime" || code=$?
  rm -f -- "$runtime"
  return "$code"
}

main() {
  parse_args "$@"
  if [[ -t 1 ]]; then
    draw_installer_banner
  fi
  APADANA_REF=$(release_tag "$VERSION_TAG") || exit 1
  if [[ $ROLE == panel && $DO_UNINSTALL == 0 && $DO_UPDATE == 0 ]]; then validate_panel_ui_port; fi
  check_host
  local choice
  if [[ $ROLE == panel ]] && panel_installed; then
    choice=$(existing_choice)
    case $choice in
      update) dispatch_update ;;
      reinstall) /usr/local/bin/apadana uninstall --purge --yes || true ;;
      uninstall) dispatch_uninstall ;;
      purge) DO_PURGE=1; dispatch_uninstall ;;
      *) exit 0 ;;
    esac
  fi
  if [[ $ROLE == node ]] && node_installed; then
    choice=$(existing_choice)
    case $choice in
      update) dispatch_update ;;
      reinstall) /usr/local/bin/apadana uninstall --purge --yes || true ;;
      uninstall) dispatch_uninstall ;;
      purge) DO_PURGE=1; dispatch_uninstall ;;
      *) exit 0 ;;
    esac
  fi
  if [[ $ROLE == panel && -f /etc/apadana/node-agent.json ]]; then
    die "this server is a node. Do not install the panel here"
  fi
  if [[ $ROLE == node && -f /etc/apadana/panel-api.json ]]; then
    die "this server is the panel. Do not install a node here"
  fi
  if [[ $ROLE == node ]]; then validate_node_endpoint; fi
  step "Installing runtime packages"
  local here
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  provision_runtime "$here"
  local work
  work=$(mktemp -d)
  chmod 0700 "$work"
  if [[ -f $here/scripts/apadana ]]; then
    APADANA_CLI_SOURCE=$here/scripts/apadana
  fi
  obtain_bits "$work"
  if [[ $ROLE == node ]]; then
    run_node "$RELEASE_DIR"
  else
    run_panel "$RELEASE_DIR"
  fi
  rm -rf "$work"
}

dispatch_update() {
  local work cli=/usr/local/bin/apadana rc=0
  work=$(mktemp -d)
  chmod 0700 "$work"
  obtain_bits "$work"
  if [[ -f $RELEASE_DIR/apadana ]]; then cli=$RELEASE_DIR/apadana; fi
  bash "$cli" update --local "$RELEASE_DIR" || rc=$?
  rm -rf "$work"
  exit "$rc"
}

dispatch_uninstall() {
  local cmd=(/usr/local/bin/apadana uninstall --yes)
  if [[ $DO_PURGE == 1 ]]; then cmd+=(--purge); fi
  exec "${cmd[@]}"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
