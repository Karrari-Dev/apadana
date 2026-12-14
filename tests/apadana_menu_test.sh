#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=$root/scripts/apadana
help=$(bash "$cli")
case $help in
  *reset-admin*|*ssl-disable*|*mfa-disable*|*domain-lock-reset*|*restore*) ;;
  *) printf 'fail help\n' >&2; exit 1 ;;
esac
bash -n "$cli"
bin=$(mktemp)
cat > "$bin" <<'EOF'
#!/bin/sh
case ${1:-} in
  info)
    echo "panel: http://203.0.113.10:8443"
    echo "subscription: http://203.0.113.10:2096"
    echo "admin: owner"
    ;;
  version)
    echo "apadana-panel 1.0.0 (test)"
    ;;
  ssl-disable)
    echo "https off: ${8:-all}"
    ;;
  *)
    echo "$*"
    ;;
esac
exit 0
EOF
chmod 755 "$bin"
sudo -n env APADANA_PANEL_BIN="$bin" python3 - "$cli" <<'PY'
import os, pty, re, sys
cli = sys.argv[1]
script = open(cli).read()
if re.search(r"\$secret != \$again", script):
    raise SystemExit("unquoted password compare")
if "--password-file" not in script or "chown apadana:apadana" not in script:
    raise SystemExit("password file was not handed to the panel user")
if re.search(r"--password [\"']\$", script):
    raise SystemExit("password on the panel command line")
def run(script):
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(cli, [cli])
    os.write(fd, script)
    out = b""
    while True:
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        out += chunk
    os.waitpid(pid, 0)
    return out.decode("utf-8", "replace")
text = run(b"0\n")
if "APADANA" not in text or "Goodbye." not in text or "Setup link" not in text:
    raise SystemExit("menu header missing\n" + text)
text = run(b"6\n\n0\n")
if "panel: http://203.0.113.10:8443" not in text or "admin: owner" not in text:
    raise SystemExit("info did not use the command\n" + text)
text = run(b"7\nno\n\n0\n")
if "Type YES" not in text or "https off" in text:
    raise SystemExit("https confirm missing\n" + text)
text = run(b"7\nyes\n\n0\n")
if "https off" in text:
    raise SystemExit("lowercase yes disabled https\n" + text)
text = run(b"7\nYES\n\n0\n")
if "https off" not in text:
    raise SystemExit("https disable did not call the command\n" + text)
text = run(b"15\n\n0\n")
if "Unknown option." not in text:
    raise SystemExit("unknown option missing\n" + text)
print("menu ok")
PY
rm -f "$bin"
echo menu tests passed
