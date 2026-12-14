#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "$root/install.sh"

fail() { printf 'fail %s\n' "$*" >&2; exit 1; }

os_supported ubuntu 22.04 || fail "22.04"
os_supported ubuntu 24.04 || fail "24.04"
os_supported debian 12 || fail "debian 12"
os_supported debian 13 || fail "debian 13"
if os_supported ubuntu 20.04 || os_supported debian 11 || os_supported fedora 40; then
  fail "bad os accepted"
fi
[[ $(asset_name amd64) == apadana_linux_amd64.tar.gz ]] || fail "asset"
[[ $(asset_name arm64) == apadana_linux_arm64.tar.gz ]] || fail "arm asset"

password=$(gen_password)
[[ ${#password} == 20 ]] || fail "password length"
[[ $password =~ [A-Za-z] && $password =~ [0-9] ]] || fail "password shape"

dir=$(mktemp -d)
printf 'panel\n' > "$dir/apadana-panel"
printf 'agent\n' > "$dir/apadana-agent"
chmod 0755 "$dir/apadana-panel" "$dir/apadana-agent"
panel_hash=$(sha256sum "$dir/apadana-panel")
agent_hash=$(sha256sum "$dir/apadana-agent")
python3 - "$dir/release.json" "${panel_hash%% *}" <<'PY'
import json, pathlib, sys
path, digest = sys.argv[1:]
pathlib.Path(path).write_text(json.dumps({
    "schema_version": 1,
    "version": "1.0.0",
    "build_id": "ab" * 32,
    "commit": "cd" * 20,
    "sha256": digest,
}) + "\n", encoding="utf-8")
PY
{
  printf '%s  apadana-panel\n' "${panel_hash%% *}"
  printf '%s  apadana-agent\n' "${agent_hash%% *}"
} > "$dir/SHA256SUMS"
verify_release_dir "$dir"

(
  downloads="$dir/downloads"
  mkdir "$downloads"
  for arch in amd64 arm64; do
    tar -C "$dir" -czf "$downloads/$(asset_name "$arch")" apadana-panel apadana-agent release.json SHA256SUMS
  done
  (cd "$downloads" && sha256sum apadana_linux_amd64.tar.gz apadana_linux_arm64.tar.gz > SHA256SUMS)
  cp "$downloads/SHA256SUMS" "$dir/original-checksums"
  curl() {
    local url="${@: -1}" dest=
    while (($#)); do
      if [[ $1 == -o ]]; then dest=$2; break; fi
      shift
    done
    [[ -n $dest ]] || fail "download destination missing"
    cp "$downloads/${url##*/}" "$dest"
  }
  release_arch() { printf '%s\n' "$picked"; }
  for mode in install update; do
    (
      if [[ $mode == update ]]; then
        source "$root/scripts/apadana"
        release_arch() { printf '%s\n' "$picked"; }
        fetch() { prepare_release "$1" v1.0.0; }
      else
        fetch() { fetch_release "$1" v1.0.0; }
      fi
      for arch in amd64 arm64; do
        picked=$arch
        packed=$(asset_name "$arch")
        output="$dir/$mode-$arch"
        mkdir "$output"
        fetch "$output"
        verify_release_dir "$output/tree"
        [[ -f $output/$packed ]] || fail "selected asset missing"
        other=$(grep -Fv "  $packed" "$dir/original-checksums")
        [[ ! -e $output/${other##* } ]] || fail "downloaded other architecture"
        for bad in missing duplicate tampered; do
          output="$dir/$mode-$arch-$bad"
          mkdir "$output"
          case $bad in
            missing) printf '%s\n' "$other" > "$downloads/SHA256SUMS" ;;
            duplicate) cat "$dir/original-checksums" > "$downloads/SHA256SUMS"; grep -F "  $packed" "$dir/original-checksums" >> "$downloads/SHA256SUMS" ;;
            tampered) cp "$downloads/$packed" "$dir/pristine-archive"; cp "$dir/original-checksums" "$downloads/SHA256SUMS"; printf 'tampered\n' >> "$downloads/$packed" ;;
          esac
          if (fetch "$output") >/dev/null 2>&1; then fail "$mode accepted $bad checksum data for $arch"; fi
          [[ ! -f $output/tree/apadana-panel ]] || fail "$mode extracted unverified archive"
        done
        mv "$dir/pristine-archive" "$downloads/$packed"
        cp "$dir/original-checksums" "$downloads/SHA256SUMS"
      done
    )
  done
)

printf 'tamper\n' >> "$dir/apadana-panel"
if (verify_release_dir "$dir") >/dev/null 2>&1; then
  fail "tampered panel was accepted"
fi

work=$(mktemp -d /tmp/apadana-request.XXXXXXXX)
chmod 0700 "$work"
WG_POOL=10.77.0.0/24
WG_PORT=51821
EGRESS=eth0
hash=$(python3 -c 'print("ab"*32)')
printf '%s\n' '{}' > "$work/release.json"
write_panel_request "$work" "http://203.0.113.10:8443" "0.0.0.0:8443" "$work/release.json" "203.0.113.10" "$hash"
python3 - "$work/install.json" <<'PY'
import json, sys
body = json.load(open(sys.argv[1], encoding="utf-8"))
assert set(body) == {"operation_id", "origin", "listen_address", "subscription_port", "setup_token_hash", "release_proof_file", "wireguard"}
assert "initial_admin_file" not in body
assert body["origin"] == "http://203.0.113.10:8443"
assert body["listen_address"] == "0.0.0.0:8443"
assert body["subscription_port"] == 2099
assert body["setup_token_hash"] == "ab" * 32
wg = body["wireguard"]
assert wg["pool"] == "10.77.0.0/24"
assert wg["server_address"] == "10.77.0.1"
assert wg["listen_port"] == 51821
assert wg["endpoint"] == "203.0.113.10:51821"
assert wg["routing"] == "masquerade"
assert len(body["operation_id"]) == 36
PY
help_text=$(bash "$root/install.sh" --help)
case $help_text in
  *--admin*|*--password*|*--domain*|*--tls*) fail "removed flag still documented" ;;
esac
if (parse_args --admin bob) >/dev/null 2>&1; then
  fail "admin flag still accepted"
fi
[[ $(node_api_url http://panel.example:8443/) == http://panel.example:8000 ]] || fail "manual URL port"
[[ $(node_api_url 'https://[2001:db8::1]') == 'https://[2001:db8::1]:8000' ]] || fail "IPv6 URL"
for invalid in 'http://user:hidden@panel.example:8000' 'http://panel.example/?secret=hidden' 'https://panel.example/node'; do
  if output=$(node_api_url "$invalid" 2>&1); then fail "invalid node URL accepted"; fi
  [[ $output != *hidden* ]] || fail "URL credential leaked"
done
for reserved in 8000 08000; do
  if (parse_args panel --port "$reserved"; validate_panel_ui_port) 2>/dev/null; then fail "reserved panel port accepted"; fi
done
(parse_args panel --port 8443; validate_panel_ui_port) || fail "default UI port rejected"
(parse_args panel --sub-port 2199; port_busy() { return 1; }; validate_subscription_port; [[ $SUB_PORT == 2199 ]]) || fail "custom subscription port"
for taken in 8443 8000 51821 2099; do
  if (parse_args panel --sub-port "$taken"; port_busy() { [[ $1 == 2099 ]]; }; validate_subscription_port) 2>/dev/null; then
    fail "invalid or occupied subscription port $taken accepted"
  fi
done
DO_UPDATE=1
DO_REINSTALL=0
DO_UNINSTALL=0
[[ $(existing_choice) == update ]] || fail "update flag"
DO_UPDATE=0
DO_REINSTALL=1
[[ $(existing_choice) == reinstall ]] || fail "reinstall flag"
DO_REINSTALL=0
DO_UNINSTALL=1
[[ $(existing_choice) == uninstall ]] || fail "uninstall flag"
DO_UNINSTALL=0
ASSUME_YES=1
if (existing_choice) >/dev/null 2>&1; then
  fail "yes without a choice continued"
fi

(
  source "$root/scripts/apadana"
  calls="$dir/firewall.calls"
  ufw() {
    printf '%s\n' "$*" >>"$calls"
    if [[ $1 == status ]]; then printf '%s\n' 'Status: active'; fi
  }
  nft() { return 1; }
  ensure_node_api_firewall
  grep -qx 'allow 8000/tcp' "$calls" || fail "active UFW rule missing"
  if grep -Eq 'disable|reset|flush' "$calls"; then fail "firewall reset"; fi
)
(
  source "$root/scripts/apadana"
  calls="$dir/nft.calls"
  ufw() { printf '%s\n' 'Status: inactive'; }
  firewall-cmd() { return 1; }
  nft() {
    printf '%s\n' "$*" >>"$calls"
    if [[ $1 == list && $3 == inet ]]; then cat "$dir/nft.rule"; return 0; fi
    if [[ $1 == insert && $3 == inet ]]; then printf '%s\n' 'tcp dport 8000 accept comment "apadana-node-api"' >"$dir/nft.rule"; return 0; fi
    return 1
  }
  : >"$dir/nft.rule"
  ensure_node_api_firewall
  ensure_node_api_firewall
  [[ $(grep -c '^insert rule inet filter input tcp dport 8000 accept' "$calls") == 1 ]] || fail "nft rule is not idempotent"
)

(
  source "$root/scripts/apadana"
  calls="$dir/firewalld.calls"
  ufw() { printf '%s\n' 'Status: inactive'; }
  firewall-cmd() { printf '%s\n' "$*" >>"$calls"; }
  nft() { fail "native nft used under active firewalld"; }
  ensure_node_api_firewall
  grep -qx -- '--permanent --add-port=8000/tcp' "$calls" || fail "permanent firewalld rule missing"
  grep -qx -- '--add-port=8000/tcp' "$calls" || fail "runtime firewalld rule missing"
)
[[ $(release_tag "") == v1.0.0 ]] || fail "installer is not pinned to its release"
[[ $(release_tag v1.2.3-rc.2) == v1.2.3-rc.2 ]] || fail "explicit release tag was not kept"
for invalid in main latest 'v1/other' v1.2; do
  if (release_tag "$invalid") >/dev/null 2>&1; then fail "mutable or invalid ref accepted"; fi
done
APADANA_REF=v1.2.3
[[ $(release_script scripts/apadana) == "https://raw.githubusercontent.com/$APADANA_REPO/v1.2.3/scripts/apadana" ]] || fail "CLI tag mismatch"
[[ $(release_script scripts/provision-ubuntu-runtime.sh) == "https://raw.githubusercontent.com/$APADANA_REPO/v1.2.3/scripts/provision-ubuntu-runtime.sh" ]] || fail "runtime tag mismatch"
[[ $help_text == *'/v1.0.0/install.sh'* && $help_text != *'/main/install.sh'* ]] || fail "install help uses a mutable branch"
make_source="$dir/source"
mkdir "$make_source"
bad_local="$dir/missing-release"
mkdir "$bad_local"
if (LOCAL_DIR=$bad_local; provision_runtime "$make_source") >/dev/null 2>&1; then
  fail "local release was allowed to fetch runtime from another release"
fi
bash -n "$root/install.sh"
bash -n "$root/scripts/apadana"
bash -n "$root/scripts/provision-ubuntu-runtime.sh"
printf '%s\n' "installer tests passed"
