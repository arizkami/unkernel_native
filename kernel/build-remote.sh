#!/usr/bin/env bash
# Runs on the Linux build host (ssh code@10.201.0.2). Invoked by build.ps1.
#
# Builds the Linux kernel as a library (ARCH=lkl) for Windows x64:
#   * clang --target=x86_64-pc-cygwin  -> COFF objects with the LP64 data model
#     (the kernel needs sizeof(long) == sizeof(void *); MinGW is LLP64).
#   * mingw-w64 binutils               -> pe-x86-64 relocatable link (ld -r);
#     lld's COFF driver has no -r.
# Output: out/lkl.o, a single COFF object exporting lkl_* entry points that the
# Windows side links into a PE32+ executable with lld-link or MSVC link.exe.
set -euo pipefail

WORK="${WORK:-$HOME/unkernel_native}"
SRC="$WORK/lkl"
OUT="$WORK/out"
LKL_REPO="${LKL_REPO:-https://github.com/lkl/linux}"
LKL_REF="${LKL_REF:-master}"
JOBS="${JOBS:-$(nproc)}"

mkdir -p "$OUT"
if [ ! -f "$SRC/Makefile" ]; then
    git clone --depth 1 --branch "$LKL_REF" "$LKL_REPO" "$SRC"
fi
cd "$SRC"
echo "== unkernel patches"
python3 "$WORK/patch-lkl.py"

MINGW=x86_64-w64-mingw32-
TARGET=x86_64-pc-cygwin
MK=(make ARCH=lkl LLVM=1 "CC=clang --target=$TARGET" CLANG_TARGET_FLAGS_lkl=$TARGET
    LD=${MINGW}ld OBJCOPY=${MINGW}objcopy OBJDUMP=${MINGW}objdump
    NM=${MINGW}nm AR=${MINGW}ar STRIP=${MINGW}strip
    HOSTCC=gcc HOSTCXX=g++
    "KCFLAGS=-fno-auto-import -mno-stack-arg-probe -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-addrsig"
    -j"$JOBS")

echo "== configure (lkl defconfig + unkernel.config)"
"${MK[@]}" defconfig >/dev/null
scripts/kconfig/merge_config.sh -m -O . .config "$WORK/unkernel.config" >/dev/null
"${MK[@]}" olddefconfig >/dev/null
grep -q '^CONFIG_OUTPUT_FORMAT="pe-x86-64"' .config || {
    echo "unexpected output format: $(grep OUTPUT_FORMAT .config)" >&2; exit 1; }
grep -q '^CONFIG_64BIT=y' .config

echo "== build lkl.o with $JOBS jobs"
"${MK[@]}"

echo "== install headers"
rm -rf "$OUT/include"
"${MK[@]}" install INSTALL_PATH="$OUT" >/dev/null

# The relocatable link discards .exit.text/.modinfo but leaves their symbols
# behind as undefined entries with no relocation against them. lld-link would
# report them, so drop every undefined symbol except what the host provides.
HOST_SYMS='^(lkl_printf|lkl_bug)$'
${MINGW}nm -u lkl.o | awk -v keep="$HOST_SYMS" '$1 == "U" && $2 !~ keep { print $2 }' \
    | sort -u > "$OUT/stale-symbols.txt"
${MINGW}objcopy -R '.debug$S' --strip-symbols="$OUT/stale-symbols.txt" lkl.o "$OUT/lkl.o"
# GNU ld -r leaves weak-external TagIndex values unmapped; repair them.
python3 "$WORK/fix-coff-weak.py" "$OUT/lkl.o"
cp .config "$OUT/kernel.config"
"${MK[@]}" -s kernelrelease > "$OUT/kernelrelease"

# Syscall numbers for the C++ host (it does not use the LP64 lkl headers).
# Resolved with the preprocessor because 64-bit names alias __lkl__NR3264_*.
gen="$(mktemp -d)"
names=$(gcc -E -dM -I"$OUT/include" "$OUT/include/lkl/asm/unistd.h" \
    | awk '$1 == "#define" && $2 ~ /^__lkl__NR_[a-z]/ { print $2 }' | sort -u)
{
    echo '#include <stdio.h>'
    echo '#include <lkl/asm/unistd.h>'
    echo 'int main(void) {'
    for n in $names; do echo "  printf(\"%s %ld\\n\", \"${n#__lkl__NR_}\", (long)($n));"; done
    echo '  return 0; }'
} > "$gen/nr.c"
gcc -I"$OUT/include" -o "$gen/nr" "$gen/nr.c"
"$gen/nr" | awk '$2 >= 0' | sort -k2,2n > "$OUT/syscalls.txt"
rm -rf "$gen"
# x86-64 Linux syscall numbers (what ELF programs use), name -> nr, so the
# host can translate them to LKL's asm-generic numbers by name.
awk '$2 == "common" || $2 == "64" {print $3, $1}' arch/x86/entry/syscalls/syscall_64.tbl \
    > "$OUT/syscalls_x86_64.txt"

echo "== result"
${MINGW}objdump -f "$OUT/lkl.o" | sed -n 2,3p
${MINGW}nm "$OUT/lkl.o" | grep ' T lkl_' || true
echo "undefined (strong):"
${MINGW}nm -u "$OUT/lkl.o" | awk '$1 == "U"'
echo "syscalls: $(wc -l < "$OUT/syscalls.txt")"
cat "$OUT/kernelrelease"
echo KERNEL-OK
