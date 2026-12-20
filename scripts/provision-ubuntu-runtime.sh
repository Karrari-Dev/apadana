#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID -eq 0 ]] || { printf '%s\n' 'Run as root.' >&2; exit 1; }
arch=$(dpkg --print-architecture)
[[ $arch == amd64 || $arch == arm64 ]] || { printf '%s\n' 'amd64 or arm64 required.' >&2; exit 1; }
os_id=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
os_version=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
case $os_id in
  ubuntu)
    [[ $os_version =~ ^[0-9]{2}\.[0-9]{2}$ ]] || { printf '%s\n' 'Ubuntu 22.04 or newer required.' >&2; exit 1; }
    year=${os_version%%.*}
    month=${os_version#*.}
    (( 10#$month >= 1 && 10#$month <= 12 && (10#$year > 22 || 10#$year == 22 && 10#$month >= 4) )) || { printf '%s\n' 'Ubuntu 22.04 or newer required.' >&2; exit 1; }
    ;;
  debian)
    [[ $os_version == 12 || $os_version == 13 ]] || { printf '%s\n' 'Debian 12 or 13 required.' >&2; exit 1; }
    ;;
  *)
    printf '%s\n' 'Ubuntu 22.04 or newer, or Debian 12 or 13, required.' >&2
    exit 1
    ;;
esac
pg_packages=(postgresql postgresql-client)
if [[ -e /var/lib/apadana/postgresql/PG_VERSION || -L /var/lib/apadana/postgresql/PG_VERSION ]]; then
  [[ -f /var/lib/apadana/postgresql/PG_VERSION && ! -L /var/lib/apadana/postgresql/PG_VERSION ]] || exit 1
  pg_major=$(cat /var/lib/apadana/postgresql/PG_VERSION)
  [[ $pg_major =~ ^[1-9][0-9]$ ]] && (( 10#$pg_major >= 14 )) || exit 1
  pg_packages=("postgresql-$pg_major" "postgresql-client-$pg_major")
fi
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends -y postgresql-common
cluster_config=/etc/postgresql-common/createcluster.conf
cluster_backup=
cluster_config_existed=false
restore_cluster_config() {
  if [[ -n $cluster_backup ]]; then
    if $cluster_config_existed; then
      cp -p -- "$cluster_backup" "$cluster_config"
    else
      rm -f -- "$cluster_config"
    fi
    rm -f -- "$cluster_backup"
    cluster_backup=
  fi
}
trap restore_cluster_config EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
existing_clusters=$(pg_lsclusters --no-header)
if [[ -z $existing_clusters && ! -e /var/lib/apadana/postgresql/PG_VERSION && ! -L /var/lib/apadana/postgresql/PG_VERSION ]]; then
  [[ ! -L $cluster_config ]] || { printf '%s\n' 'Unexpected symlink for createcluster.conf.' >&2; exit 1; }
  [[ ! -e $cluster_config || -f $cluster_config ]] || exit 1
  backup_candidate=$(mktemp /etc/postgresql-common/.apadana-createcluster.XXXXXX)
  if [[ -e $cluster_config ]]; then
    cp -p -- "$cluster_config" "$backup_candidate"
    cluster_config_existed=true
  fi
  cluster_backup=$backup_candidate
  if $cluster_config_existed; then
    sed -i '/^[[:space:]]*create_main_cluster[[:space:]]*=/d' "$cluster_config"
  fi
  printf '\n# Temporary APADANA runtime provisioning override.\ncreate_main_cluster = false\n' >> "$cluster_config"
fi
DEBIAN_FRONTEND=noninteractive apt-get install --no-install-recommends -y "${pg_packages[@]}" systemd wireguard-tools iproute2 nftables passwd util-linux openvpn ocserv xl2tpd strongswan-starter libstrongswan-standard-plugins libcharon-extra-plugins certbot
systemctl stop ocserv.service openvpn.service xl2tpd.service strongswan-starter.service >/dev/null 2>&1 || true
systemctl disable ocserv.service openvpn.service xl2tpd.service strongswan-starter.service >/dev/null 2>&1 || true
systemctl mask ocserv.service openvpn.service xl2tpd.service strongswan-starter.service >/dev/null 2>&1 || true
restore_cluster_config
printf '%s\n' 'Runtime packages installed. Run installer inspect to check trusted tools and host capabilities.'
