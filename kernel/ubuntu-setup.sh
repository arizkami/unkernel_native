#!/usr/bin/env bash
# Run inside the Ubuntu guest (as /usr/local/sbin/unkernel-setup):
#
#   unkernel-setup [MIRROR...]   e.g. unkernel-setup http://mirror1.ku.ac.th/ubuntu/
#
# Points apt at the given mirrors, tried in order with archive.ubuntu.com
# last (apt's mirror+file method moves on when one fails), then installs
# sudo, the network tools and common utilities. Pick a mirror near you from
# https://launchpad.net/ubuntu/+archivemirrors when archive.ubuntu.com is
# slow from your network. With no arguments the sources are left alone.
set -euo pipefail

PKGS=(
    sudo ca-certificates
    iputils-ping iputils-tracepath traceroute iproute2 net-tools curl wget bind9-dnsutils netcat-openbsd
    procps psmisc file less nano vim-tiny htop lsof tree diffutils patch xz-utils bzip2 zip unzip
)

if [ $# -gt 0 ]; then
    . /etc/os-release
    mkdir -p /etc/apt/mirrors
    : > /etc/apt/mirrors/ubuntu.list
    prio=1
    for m in "$@" http://archive.ubuntu.com/ubuntu/; do
        printf '%s\tpriority:%d\n' "${m%/}/" "$prio" >> /etc/apt/mirrors/ubuntu.list
        prio=$((prio + 1))
    done
    src=/etc/apt/sources.list.d/ubuntu.sources
    [ -f /etc/apt/ubuntu.sources.orig ] || cp "$src" /etc/apt/ubuntu.sources.orig
    cat > "$src" <<EOF
## Written by unkernel-setup. Mirrors are tried in the order of
## /etc/apt/mirrors/ubuntu.list. The original file: /etc/apt/ubuntu.sources.orig
Types: deb
URIs: mirror+file:/etc/apt/mirrors/ubuntu.list
Suites: $VERSION_CODENAME $VERSION_CODENAME-updates $VERSION_CODENAME-backports $VERSION_CODENAME-security
Components: main universe restricted multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
    echo "apt mirrors:"; cat /etc/apt/mirrors/ubuntu.list
fi

apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${PKGS[@]}"
echo UNKERNEL-SETUP-OK
