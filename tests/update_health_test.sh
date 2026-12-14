#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
source "$root/scripts/apadana"

fail() { printf '%s\n' "$*" >&2; exit 1; }
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT

role() { printf '%s\n' "${ROLE:-panel}"; }
sleep() { :; }
systemctl() {
  [[ $1 == is-active && $2 == --quiet ]] || return 1
  [[ $3 == "${UNIT:-apadana-panel.service}" && ${UNIT_ACTIVE:-yes} == yes ]]
}
curl() {
  printf '%s\n' "$*" >>"$fixture/curl.calls"
  if [[ ${CURL_MODE:-good} == error ]]; then return 7; fi
  if [[ ${CURL_MODE:-good} == wrong ]]; then printf '{"detail":"not found"}\n\n404'; return; fi
  if [[ ${CURL_MODE:-good} == wrong_body ]]; then printf '{"detail":"other"}\n\n405'; return; fi
  printf '{"detail":"method not allowed"}\n\n405'
}

cat >"$fixture/panel.json" <<'JSON'
{"origin":"http://example.test:7443","listen_address":"0.0.0.0:7443","path_prefix":"changed"}
JSON
health "$fixture/panel.json" || fail "healthy panel behind changed UI did not pass"
grep -Fq 'http://127.0.0.1:8000/api/v1/agent/enroll' "$fixture/curl.calls" || fail "probe did not use fixed local node endpoint"
if grep -Eq '(^| )(-k|--insecure|--location|--proxy)( |$)|example.test|/login' "$fixture/curl.calls"; then fail "probe depended on public UI or TLS bypass"; fi
for mode in error wrong wrong_body; do
  if CURL_MODE="$mode" health "$fixture/panel.json"; then fail "$mode was treated as ready"; fi
done
: >"$fixture/curl.calls"
if UNIT_ACTIVE=no health "$fixture/panel.json"; then fail "inactive process treated as ready"; fi
[[ ! -s $fixture/curl.calls ]] || fail "inactive service still probed"
ROLE=node UNIT=apadana-agent.service health "$fixture/panel.json" || fail "agent health changed"
[[ ! -s $fixture/curl.calls ]] || fail "agent health made a panel HTTP request"

cat >"$fixture/panel.json" <<'JSON'
{"origin":"https://panel.example.test:7443","listen_address":"0.0.0.0:7443","tls_certificate_file":"/etc/test-cert.pem"}
JSON
health "$fixture/panel.json" || fail "explicit HTTPS health did not pass"
grep -Fq 'https://panel.example.test:8000/api/v1/agent/enroll' "$fixture/curl.calls" || fail "HTTPS didn't preserve certificate hostname"
grep -Fq -- '--connect-to panel.example.test:8000:127.0.0.1:8000' "$fixture/curl.calls" || fail "HTTPS probe used public address"
grep -Fq -- '--cacert /etc/test-cert.pem' "$fixture/curl.calls" || fail "HTTPS probe didn't use configured trust"
if grep -Eq '(^| )(-k|--insecure)( |$)' "$fixture/curl.calls"; then fail "HTTPS verification disabled"; fi
printf '%s\n' "update health tests passed"
