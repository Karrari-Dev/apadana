#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
fail() { printf '%s\n' "$*" >&2; exit 1; }
fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT

cat >"$fixture/panel-api.json" <<'JSON'
{"origin":"http://203.0.113.10:8443","listen_address":"0.0.0.0:8443"}
JSON

(
  source "$root/scripts/apadana"
  role() { printf '%s\n' panel; }
  need_root() { :; }
  systemctl() {
    if [[ $1 == cat ]]; then return 0; fi
    if [[ $1 == is-active ]]; then printf '%s\n' active; return 0; fi
    return 0
  }
  curl() {
    printf '%s\n' "$*" >>"$fixture/curl.calls"
    if [[ ${CURL_FAIL:-no} == yes ]]; then
      printf 'curl: (22) The requested URL returned error: 400\n' >&2
      return 22
    fi
    case "$*" in
      *"$EXPECT_CONNECT"*"$EXPECT_URL"*) return 0 ;;
      *)
        printf 'curl: (22) The requested URL returned error: 400\n' >&2
        return 22
        ;;
    esac
  }

  run_case() {
    local name=$1 panel_url=$2 origin_url=$3 expect_connect=$4 expect_url=$5
    local mock_bin="$fixture/mock-${name}.sh"
    cat >"$mock_bin" <<EOF
#!/usr/bin/env bash
if [[ \${1:-} == info ]]; then
  printf 'panel: %s\n' "$panel_url"
  printf 'subscription: http://203.0.113.10:2099\n'
  printf 'admin: owner\n'
  printf 'origin: %s\n' "$origin_url"
elif [[ \${1:-} == setup-link ]]; then
  printf '%s/setup?token=tok123\n' "$panel_url"
fi
EOF
    chmod 755 "$mock_bin"
    : >"$fixture/curl.calls"
    APADANA_PANEL_BIN="$mock_bin"
    APADANA_PANEL_CONFIG="$fixture/panel-api.json"
    EXPECT_CONNECT="$expect_connect"
    EXPECT_URL="$expect_url"
    local out err
    out=$(cmd_info 2>"$fixture/stderr.log")
    err=$(cat "$fixture/stderr.log")
    [[ -z $err ]] || fail "$name produced unexpected stderr: $err"
    grep -Fq "panel: $panel_url" <<<"$out" || fail "$name missing panel URL in output"
    grep -Fq "login: up" <<<"$out" || fail "$name did not report login: up"
    grep -Fq -- "--connect-to $expect_connect" "$fixture/curl.calls" || fail "$name missing --connect-to $expect_connect"
    grep -Fq "$expect_url" "$fixture/curl.calls" || fail "$name missing $expect_url"
  }

  run_case "http" "http://203.0.113.10:8443" "http://203.0.113.10:8443" "203.0.113.10:8443:127.0.0.1:8443" "http://203.0.113.10:8443/login/"
  run_case "http_domain" "http://panel.example.test:8443/adm" "http://panel.example.test:8443" "panel.example.test:8443:127.0.0.1:8443" "http://panel.example.test:8443/adm/login/"
  run_case "https" "https://203.0.113.10:8443" "https://203.0.113.10:8443" "203.0.113.10:8443:127.0.0.1:8443" "https://203.0.113.10:8443/login/"
  run_case "https_domain" "https://fncvpn.freenetcity.top:8443/adm" "https://fncvpn.freenetcity.top:8443" "fncvpn.freenetcity.top:8443:127.0.0.1:8443" "https://fncvpn.freenetcity.top:8443/adm/login/"

  APADANA_PANEL_BIN="$fixture/mock-https_domain.sh"
  APADANA_PANEL_CONFIG="$fixture/panel-api.json"
  CURL_FAIL=yes
  down_out=$(cmd_info 2>"$fixture/down.stderr")
  down_err=$(cat "$fixture/down.stderr")
  [[ -z $down_err ]] || fail "down state leaked curl stderr: $down_err"
  grep -Fq "login: down" <<<"$down_out" || fail "down state did not report login: down"

  raw_link=$(cmd_setup_link)
  [[ $raw_link == "https://fncvpn.freenetcity.top:8443/adm/setup?token=tok123" ]] || fail "cmd_setup_link did not return raw URL: $raw_link"
  menu_link=$(cmd_setup_link_menu)
  grep -Fq "ONE-TIME ADMIN SETUP LINK" <<<"$menu_link" || fail "menu setup link missing heading"
  grep -Fxq "https://fncvpn.freenetcity.top:8443/adm/setup?token=tok123" <<<"$menu_link" || fail "menu setup link URL not on clean standalone line"
)

python3 - "$root/install.sh" <<'PY'
import os, pty, re, sys

install_sh = sys.argv[1]
url = "http://198.51.100.10:8443/setup?token=abcdef0123456789"

def run_tty(env_extra):
    pid, fd = pty.fork()
    if pid == 0:
        env = dict(os.environ)
        env.pop("NO_COLOR", None)
        env["TERM"] = "xterm-256color"
        env.update(env_extra)
        os.execvpe(
            "bash",
            ["bash", "-c", f'source "{install_sh}"; print_setup_link_box "{url}"'],
            env,
        )
    out = b""
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise SystemExit(f"tty run failed: {status}")
    return out.decode("utf-8", "replace")

tty_out = run_tty({})
if "\x1b[1;33m" not in tty_out or "\x1b[1;96m" not in tty_out or "\x1b[0m" not in tty_out:
    raise SystemExit("TTY setup link box missing ANSI highlight colors")
plain_tty = re.sub(r"\x1b\[[0-9;]*m", "", tty_out).replace("\r\n", "\n")
if "ONE-TIME ADMIN SETUP LINK" not in plain_tty or "works only once" not in plain_tty:
    raise SystemExit("TTY setup link box missing required text")
if url not in plain_tty.splitlines():
    raise SystemExit("TTY setup link URL is not on its own clean line")

no_color_out = run_tty({"NO_COLOR": "1"}).replace("\r\n", "\n")
if "\x1b[" in no_color_out:
    raise SystemExit("NO_COLOR=1 output still contained ANSI escapes")
if "ONE-TIME ADMIN SETUP LINK" not in no_color_out or url not in no_color_out.splitlines():
    raise SystemExit("NO_COLOR=1 output missing heading or standalone URL")
PY

non_tty_out=$(bash -c 'source "$1"; print_setup_link_box "$2"' _ "$root/install.sh" "http://198.51.100.10:8443/setup?token=abcdef0123456789")
if printf '%s' "$non_tty_out" | grep -Fq $'\033['; then
  fail "non-TTY output contained ANSI escapes"
fi
grep -Fq "ONE-TIME ADMIN SETUP LINK" <<<"$non_tty_out" || fail "non-TTY output missing heading"
grep -Fxq "http://198.51.100.10:8443/setup?token=abcdef0123456789" <<<"$non_tty_out" || fail "non-TTY output URL not on clean standalone line"

printf '%s\n' "panel info and setup link tests passed"
