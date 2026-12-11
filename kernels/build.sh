#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
HOME_DIR="${YAMATO_HOME:-$HOME/yamato-data}"
DL_DIR="${YAMATO_DOWNLOAD_DIR:-$SRC/downloads}"
CACHE_DIR="$HOME_DIR/cache"
SRC_DIR="$HOME_DIR/src"
BUILD_DIR="$HOME_DIR/build"
OUT_DIR="$HOME_DIR/kernels"
KERNEL_VER="6.12.121"
JOBS="${JOBS:-$(nproc)}"
SMOKE=0
TARGETS=()
for a in "$@"; do
    case "$a" in
        --smoke) SMOKE=1 ;;
        mipsel | mipseb | armel | all) TARGETS+=("$a") ;;
        *) echo "usage: $0 <mipsel|mipseb|armel|all> [--smoke]" >&2; exit 1 ;;
    esac
done
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=(all)
if [ "${TARGETS[0]}" = all ]; then TARGETS=(mipsel mipseb armel); fi
if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_ERR=$'\033[31m'; C_OFF=$'\033[0m'
else
    C_OK='' C_WARN='' C_ERR='' C_OFF=''
fi
step() { printf '\n%s==>%s %s\n' "$C_OK" "$C_OFF" "$*"; }
warn() { printf '%s[warn]%s %s\n' "$C_WARN" "$C_OFF" "$*" >&2; }
die() { printf '%s[err ]%s %s\n' "$C_ERR" "$C_OFF" "$*" >&2; exit 1; }
arch_vars() {
    case "$1" in
        mipsel) KARCH=mips CROSS=mipsel-linux-gnu- DEFCONFIG=malta_defconfig FRAGS=(common mips mipsel) QEMU=qemu-system-mipsel MACHINE=malta ;;
        mipseb) KARCH=mips CROSS=mips-linux-gnu- DEFCONFIG=malta_defconfig FRAGS=(common mips mipseb) QEMU=qemu-system-mips MACHINE=malta ;;
        armel) KARCH=arm CROSS=arm-linux-gnueabi- DEFCONFIG=multi_v7_defconfig FRAGS=(common arm) QEMU=qemu-system-arm MACHINE=virt ;;
        *) die "unknown arch $1" ;;
    esac
}
KSRC=""
kernel_src() {
    if [ -d "$SRC_DIR/linux" ]; then KSRC="$SRC_DIR/linux"; return; fi
    local tarball="$DL_DIR/linux-$KERNEL_VER.tar.xz"
    [ -f "$tarball" ] || tarball="$CACHE_DIR/linux-$KERNEL_VER.tar.xz"
    [ -f "$tarball" ] || die "linux-$KERNEL_VER.tar.xz not found, put it into $DL_DIR/"
    mkdir -p "$SRC_DIR"
    step "unpacking the kernel source"
    tar -xJf "$tarball" -C "$SRC_DIR"
    mv "$SRC_DIR/linux-$KERNEL_VER" "$SRC_DIR/linux"
    KSRC="$SRC_DIR/linux"
}
expect() {
    local cfg="$1" sym="$2" want="$3" got=-
    if grep -q "^$sym=y$" "$cfg"; then got=y
    elif grep -q "^# $sym is not set" "$cfg"; then got=n
    elif grep -q "^$sym=" "$cfg"; then got=v
    fi
    if [ "$got" = "$want" ] || { [ "$want" = y ] && [ "$got" = v ]; }; then
        printf '  %sok  %s%s\n' "$C_OK" "$sym" "$C_OFF"
    else
        printf '  %s!!  %s want %s got %s%s\n' "$C_WARN" "$sym" "$want" "$got" "$C_OFF"
        EXPECT_FAILED=$((EXPECT_FAILED + 1))
    fi
}
configure_arch() {
    local arch="$1" o frag
    arch_vars "$arch"
    o="$BUILD_DIR/linux-$arch"
    mkdir -p "$o"
    step "[$arch] $DEFCONFIG + fragments"
    make -C "$KSRC" O="$o" ARCH="$KARCH" CROSS_COMPILE="$CROSS" "$DEFCONFIG" >/dev/null
    local fragpaths=()
    for frag in "${FRAGS[@]}"; do fragpaths+=("$HERE/fragment.$frag"); done
    (cd "$KSRC" && scripts/kconfig/merge_config.sh -m -O "$o" "$o/.config" "${fragpaths[@]}" >/dev/null 2>"$o/merge.log") \
        || warn "[$arch] merge_config warned, see $o/merge.log"
    if [ "$arch" = mipseb ]; then
        sed -i 's/^CONFIG_CPU_LITTLE_ENDIAN=y$/# CONFIG_CPU_LITTLE_ENDIAN is not set/' "$o/.config"
        grep -q '^CONFIG_CPU_BIG_ENDIAN=y' "$o/.config" || echo 'CONFIG_CPU_BIG_ENDIAN=y' >> "$o/.config"
    fi
    make -C "$KSRC" O="$o" ARCH="$KARCH" CROSS_COMPILE="$CROSS" olddefconfig >/dev/null
    EXPECT_FAILED=0
    expect "$o/.config" CONFIG_VIRTIO_BLK y
    expect "$o/.config" CONFIG_VIRTIO_NET y
    expect "$o/.config" CONFIG_NET_9P_VIRTIO y
    expect "$o/.config" CONFIG_9P_FS y
    expect "$o/.config" CONFIG_DEVTMPFS y
    expect "$o/.config" CONFIG_BRIDGE y
    expect "$o/.config" CONFIG_VLAN_8021Q y
    expect "$o/.config" CONFIG_IP_NF_IPTABLES y
    expect "$o/.config" CONFIG_EXT2_FS y
    expect "$o/.config" CONFIG_SQUASHFS y
    expect "$o/.config" CONFIG_JFFS2_FS y
    expect "$o/.config" CONFIG_COMPAT_BRK y
    expect "$o/.config" CONFIG_PAGE_SIZE_4KB y
    expect "$o/.config" CONFIG_PID_NS y
    case "$arch" in
        mipsel) expect "$o/.config" CONFIG_CPU_LITTLE_ENDIAN y; expect "$o/.config" CONFIG_ATA_PIIX y ;;
        mipseb) expect "$o/.config" CONFIG_CPU_BIG_ENDIAN y; expect "$o/.config" CONFIG_ATA_PIIX y ;;
        armel) expect "$o/.config" CONFIG_VIRTIO_MMIO y; expect "$o/.config" CONFIG_SERIAL_AMBA_PL011_CONSOLE y ;;
    esac
    if [ "$EXPECT_FAILED" -ne 0 ]; then
        warn "[$arch] $EXPECT_FAILED config options did not apply, full config in $o/.config"
    fi
}
build_arch() {
    local arch="$1" o
    arch_vars "$arch"
    o="$BUILD_DIR/linux-$arch"
    step "[$arch] building ($JOBS jobs)"
    case "$arch" in
        armel)
            make -C "$KSRC" O="$o" ARCH="$KARCH" CROSS_COMPILE="$CROSS" -j"$JOBS" zImage vmlinux
            mkdir -p "$OUT_DIR/$arch"
            cp "$o/arch/arm/boot/zImage" "$OUT_DIR/$arch/zImage"
            cp "$o/vmlinux" "$OUT_DIR/$arch/vmlinux"
            ;;
        *)
            make -C "$KSRC" O="$o" ARCH="$KARCH" CROSS_COMPILE="$CROSS" -j"$JOBS" vmlinux
            mkdir -p "$OUT_DIR/$arch"
            cp "$o/vmlinux" "$OUT_DIR/$arch/vmlinux"
            ;;
    esac
    cp "$o/.config" "$OUT_DIR/$arch/config"
    ls -la "$OUT_DIR/$arch" | sed 's/^/  /'
}
kernel_src
for t in "${TARGETS[@]}"; do
    configure_arch "$t"
    build_arch "$t"
done
if [ "$SMOKE" = 1 ]; then
    "$HERE/smoke.sh" "${TARGETS[@]}"
fi
