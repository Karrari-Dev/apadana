#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${APADANA_CLI:-$root/scripts/apadana}
exec unshare --user --map-root-user --mount bash -s "$cli" <<'RIG'
set -euo pipefail
cli=$1
for d in /opt /root /usr/local/bin /var/lib /etc/systemd/system /tmp; do mount -t tmpfs rig "$d"; done
source "$cli"
fail() { printf 'fail: %s\n' "$*" >&2; exit 1; }
S=/var/lib/apadana/install
mkdir -p /opt/apadana/bin /usr/local/bin "$S/nested" /etc/systemd/system
printf 'panel old\n' > /opt/apadana/bin/apadana-panel
printf 'agent old\n' > /opt/apadana/bin/apadana-agent
printf 'cli old\n' > /usr/local/bin/apadana
printf 'unit old\n' > /etc/systemd/system/apadana-panel.service
printf 'ownership old\n' > "$S/ownership.json"
printf 'material old\n' > "$S/material.json"
printf 'hidden old\n' > "$S/.hidden"
printf 'nested old\n' > "$S/nested/x"
chmod 0755 /opt/apadana/bin/* /usr/local/bin/apadana
chmod 0644 /etc/systemd/system/apadana-panel.service
chmod 0600 "$S/ownership.json" "$S/material.json" "$S/.hidden" "$S/nested/x"
chmod 0700 "$S/nested" "$S"
setfacl -m u:0:r "$S" "$S/ownership.json"
python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.apadana", b"old")' "$S"
python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.apadana", b"old")' "$S/ownership.json"
snap() { stat -c '%a %u %g' "$1"; getfacl -cp "$1" 2>/dev/null; python3 -c 'import os,sys; print(sorted((k, os.getxattr(sys.argv[1], k)) for k in os.listxattr(sys.argv[1])))' "$1"; }
tree() { (cd "$1" && find . -mindepth 1 | LC_ALL=C sort | while read -r p; do printf '%s %s %s\n' "$p" "$(stat -c '%F %a' "$p")" "$( [[ -f $p ]] && sha256sum < "$p" | cut -c1-16)"; done); }
dir_meta=$(snap "$S"); file_meta=$(snap "$S/ownership.json"); before_tree=$(tree "$S")
id_before=$(stat -c '%i %d' "$S")
panel_meta=$(snap /opt/apadana/bin/apadana-panel)
pg_tool() { printf '%s\n' "/tmp/pg/$1"; }
mkdir -p /tmp/pg
printf '#!/bin/sh\necho "SELECT 1;"\n' > /tmp/pg/pg_dump
chmod 755 /tmp/pg/pg_dump
systemctl() { return 0; }
runuser() { shift 3; "$@"; }
preimage_take || fail "snapshot failed"
exec 9< "$S"
printf 'ownership new\n' > "$S/ownership.json"
chmod 0644 "$S/ownership.json"
rm -f "$S/material.json" "$S/.hidden"
printf 'extra\n' > "$S/extra.tmp"
printf 'dot\n' > "$S/.extra-dot"
mkdir -p "$S/extra-dir/deep"
printf 'deep\n' > "$S/extra-dir/deep/y"
printf 'nested new\n' > "$S/nested/x"
chmod 0755 "$S"
setfacl -b "$S"
printf 'panel new\n' > /opt/apadana/bin/apadana-panel
rm -f /opt/apadana/bin/apadana-agent
ln -s /tmp/elsewhere /opt/apadana/bin/apadana-agent
printf 'cli new\n' > /usr/local/bin/apadana
printf 'unit changed\n' > /etc/systemd/system/apadana-panel.service
printf 'added\n' > /etc/systemd/system/apadana-extra.service
preimage_restore 0 || fail "restore failed"
exec 9<&-
id_after=$(stat -c '%i %d' "$S")
echo "install dir inode/dev before=$id_before after=$id_after"
[[ $id_before == "$id_after" ]] || fail "install directory inode/device changed: $id_before -> $id_after"
[[ $(tree "$S") == "$before_tree" ]] || { tree "$S"; fail "install directory contents not restored"; }
[[ $(snap "$S") == "$dir_meta" ]] || { snap "$S"; fail "install directory mode/owner/acl/xattr not restored"; }
[[ $(snap "$S/ownership.json") == "$file_meta" ]] || fail "ownership.json mode/acl/xattr not restored"
[[ $(cat /opt/apadana/bin/apadana-panel) == "panel old" && $(snap /opt/apadana/bin/apadana-panel) == "$panel_meta" ]] || fail "panel binary not restored"
[[ -f /opt/apadana/bin/apadana-agent && ! -L /opt/apadana/bin/apadana-agent && $(cat /opt/apadana/bin/apadana-agent) == "agent old" ]] || fail "agent binary not restored over a symlink"
[[ $(cat /usr/local/bin/apadana) == "cli old" ]] || fail "cli not restored"
[[ $(cat /etc/systemd/system/apadana-panel.service) == "unit old" ]] || fail "unit not restored"
[[ ! -e /etc/systemd/system/apadana-extra.service ]] || fail "unit added by the update was kept"
echo "case 1 directory inode kept, contents/metadata restored, files restored, added unit removed: ok"

rm -rf "$S"
ln -s /tmp "$S"
preimage_restore 0 || fail "restore over symlink failed"
[[ -d $S && ! -L $S && $(tree "$S") == "$before_tree" ]] || fail "install directory replaced by a symlink was not restored"
rm -rf "$S"
preimage_restore 0 || fail "restore of missing directory failed"
[[ -d $S && $(tree "$S") == "$before_tree" && $(snap "$S") == "$dir_meta" ]] || fail "missing install directory was not restored"
rm -rf "$S"
printf 'file\n' > "$S"
preimage_restore 0 || fail "restore over file failed"
[[ -d $S && $(tree "$S") == "$before_tree" ]] || fail "install directory replaced by a file was not restored"
echo "case 2 directory replaced by symlink/file or removed: restored: ok"

sed -i "s|^$S\t.*|$S\t|" "$PREIMAGE/files"
mkdir -p "$S"
printf 'x\n' > "$S/created"
preimage_restore 0 || fail "restore of absent target failed"
[[ ! -e $S && ! -L $S ]] || fail "directory absent before the update was kept"
printf 'x\n' > "$S"
preimage_restore 0 || fail "restore of absent target file failed"
[[ ! -e $S ]] || fail "file absent before the update was kept"
echo "case 3 target absent before the update: removed: ok"
echo "rollback inode rig ok"
RIG
