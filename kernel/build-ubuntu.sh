#!/usr/bin/env bash
# Builds an ext4 disk image from the Ubuntu Base tarball. No root needed:
# mkfs.ext4 -d populates the file system from a directory that was
# extracted under fakeroot, so every file keeps uid/gid 0 and its modes.
#
#   build-ubuntu.sh [RELEASE] [SIZE]      e.g. build-ubuntu.sh 26.04.1 2G
#
# Output: ~/unkernel_native/out/ubuntu.img.gz  (+ ubuntu.release)
set -euo pipefail

REL=${1:-26.04.1}
SIZE=${2:-2G}
WORK=~/unkernel_native
DL=$WORK/ubuntu-dl
OUT=$WORK/out
URL=https://cdimage.ubuntu.com/ubuntu-base/releases/$REL/release
TAR=ubuntu-base-$REL-base-amd64.tar.gz

mkdir -p "$DL" "$OUT"
cd "$DL"
if [ ! -f "$TAR" ]; then
    echo "== downloading $URL/$TAR"
    curl -fL --retry 3 -o "$TAR.part" "$URL/$TAR"
    mv "$TAR.part" "$TAR"
fi
curl -fsSL -o SHA256SUMS "$URL/SHA256SUMS"
grep " \*\?$TAR\$" SHA256SUMS | sed 's/ \*/  /' | sha256sum -c -

ROOT=$DL/root
IMG=$OUT/ubuntu.img
rm -rf "$ROOT" "$IMG" "$IMG.gz"

# Everything that must see uid 0 runs in one fakeroot session.
fakeroot -- bash -euo pipefail -c '
ROOT=$1 TAR=$2 IMG=$3 SIZE=$4 REL=$5 SETUP=$6
mkdir -p "$ROOT"
tar -xpzf "$TAR" -C "$ROOT" --numeric-owner

echo ubuntu > "$ROOT/etc/hostname"
printf "127.0.0.1 localhost\n127.0.1.1 ubuntu\n" > "$ROOT/etc/hosts"
mkdir -p "$ROOT/root" && chmod 700 "$ROOT/root"
cat > "$ROOT/etc/motd" <<EOF

  Ubuntu Base $REL on /dev/vda, run by unkernel (Linux-on-Windows).
  unkernel-setup [MIRROR...] installs sudo, network tools and common
  utilities, and points apt at nearer mirrors.

EOF
install -m 755 "$SETUP" "$ROOT/usr/local/sbin/unkernel-setup"

mkfs.ext4 -q -F -L ubuntu-root -O ^metadata_csum_seed,^orphan_file \
    -E root_owner=0:0 -d "$ROOT" "$IMG" "$SIZE"
' _ "$ROOT" "$DL/$TAR" "$IMG" "$SIZE" "$REL" "$WORK/ubuntu-setup.sh"

e2fsck -fn "$IMG" | tail -2
dumpe2fs -h "$IMG" 2>/dev/null | grep -E "^(Block count|Free blocks|Block size|Filesystem features)"
du -sh --apparent-size "$IMG"; du -sh "$IMG"

gzip -1 -c "$IMG" > "$IMG.gz"
echo "$REL" > "$OUT/ubuntu.release"
rm -rf "$ROOT" "$IMG"
ls -l "$IMG.gz"
echo UBUNTU-OK
