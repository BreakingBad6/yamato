#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOME_DIR="${YAMATO_HOME:-$HOME/yamato-data}"
BUILD_DIR="$HOME_DIR/build"
OUT_DIR="$HOME_DIR/kernels"
TIMEOUT="${SMOKE_TIMEOUT:-300}"
if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_ERR=$'\033[31m'; C_DIM=$'\033[2m'; C_OFF=$'\033[0m'
else
    C_OK='' C_ERR='' C_DIM='' C_OFF=''
fi
FAIL=0
smoke_arch() {
    local arch="$1" kern w log qpid ok=0 i
    case "$arch" in
        mipsel) QEMU=qemu-system-mipsel MACHINE=malta CONSOLE=ttyS0 NINEP=virtio-9p-pci GCC=mipsel-linux-gnu-gcc ;;
        mipseb) QEMU=qemu-system-mips MACHINE=malta CONSOLE=ttyS0 NINEP=virtio-9p-pci GCC=mips-linux-gnu-gcc ;;
        armel) QEMU=qemu-system-arm MACHINE=virt CONSOLE=ttyAMA0 NINEP=virtio-9p-device GCC=arm-linux-gnueabi-gcc ;;
        *) echo "unknown arch $arch" >&2; return 1 ;;
    esac
    kern="$OUT_DIR/$arch/vmlinux"
    [ "$arch" = armel ] && kern="$OUT_DIR/$arch/zImage"
    [ -f "$kern" ] || { printf '%s[err ]%s missing %s, run kernels/build.sh %s first\n' "$C_ERR" "$C_OFF" "$kern" "$arch"; FAIL=$((FAIL + 1)); return 0; }
    w="$BUILD_DIR/smoke-$arch"
    rm -rf "$w"
    mkdir -p "$w/root/proc" "$w/root/sys" "$w/root/dev" "$w/root/mnt" "$w/root/tmp" "$w/share"
    echo "hello from host ($arch)" > "$w/share/marker"
    "$GCC" -static -O2 -o "$w/root/init" "$HERE/smoke/init.c"
    (cd "$w/root" && find . | cpio -o -H newc 2>/dev/null | gzip -1 > "$w/initrd.cpio.gz")
    log="$w/serial.log"
    rm -f "$log"
    printf '%s[%s]%s  booting' "$C_OK" "$arch" "$C_OFF"
    timeout "$TIMEOUT" "$QEMU" -M "$MACHINE" -m 256 -kernel "$kern" \
        -initrd "$w/initrd.cpio.gz" -append "console=$CONSOLE rdinit=/init panic=-1" \
        -fsdev "local,id=fs_smoke,path=$w/share,security_model=none" \
        -device "$NINEP,fsdev=fs_smoke,mount_tag=yamato" \
        -display none -serial "file:$log" -monitor none -no-reboot \
        </dev/null >/dev/null 2>&1 &
    qpid=$!
    for i in $(seq 1 "$TIMEOUT"); do
        if grep -q 'YAMATO-SMOKE-DONE' "$log" 2>/dev/null; then ok=1; break; fi
        if ! kill -0 "$qpid" 2>/dev/null; then break; fi
        sleep 1
    done
    kill "$qpid" 2>/dev/null || true
    wait "$qpid" 2>/dev/null || true
    if [ "$ok" = 1 ] && grep -q 'YAMATO-KERNEL-OK' "$log"; then
        printf ' %sok%s (%ss)\n' "$C_OK" "$C_OFF" "$i"
        grep -E 'YAMATO-(KERNEL|9P)-' "$log" | sed "s|^|    ${C_DIM}|; s|\$|${C_OFF}|"
        if grep -q 'YAMATO-9P-OK' "$log"; then
            printf '  %sok  %s9p%s\n' "$C_OK" "$C_OFF" "$C_OFF"
        else
            printf '  %s!!  %s9p not mounted%s\n' "$C_ERR" "$C_OFF" "$C_OFF"
            FAIL=$((FAIL + 1))
        fi
    else
        printf ' %sfailed%s\n' "$C_ERR" "$C_OFF"
        tail -40 "$log" 2>/dev/null | sed 's/^/    /'
        FAIL=$((FAIL + 1))
    fi
}
TARGETS=("$@")
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=(mipsel mipseb armel)
if [ "${TARGETS[0]}" = all ]; then TARGETS=(mipsel mipseb armel); fi
for t in "${TARGETS[@]}"; do smoke_arch "$t"; done
exit "$FAIL"
