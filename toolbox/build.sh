#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$(cd "$HERE/.." && pwd)"
HOME_DIR="${YAMATO_HOME:-$HOME/yamato-data}"
DL_DIR="${YAMATO_DOWNLOAD_DIR:-$SRC/downloads}"
CACHE_DIR="$HOME_DIR/cache"
SRC_DIR="$HOME_DIR/src"
BUILD_DIR="$HOME_DIR/build"
OUT_ROOT="$HOME_DIR/toolbox"
JOBS="${JOBS:-$(nproc)}"
VERIFY=0
GUEST_ONLY=0
TARGETS=()
for a in "$@"; do
    case "$a" in
        --guest) GUEST_ONLY=1 ;;
        --verify) VERIFY=1 ;;
        mipsel | mipseb | armel | all) TARGETS+=("$a") ;;
        *) echo "usage: $0 <mipsel|mipseb|armel|all> [--guest] [--verify]" >&2; exit 1 ;;
    esac
done
[ ${#TARGETS[@]} -gt 0 ] || TARGETS=(all)
if [ "${TARGETS[0]}" = all ]; then TARGETS=(mipsel mipseb armel); fi
if [ "$GUEST_ONLY" = 0 ] && pgrep -x yamato-emu >/dev/null 2>&1; then
    echo "a guest is running and uses the toolbox directory: yamato stop first" >&2
    exit 1
fi
BUSYBOX_TARBALL="busybox-1_36_1.tar.bz2"
BUSYBOX_DIR="busybox-1.36.1"
STRACE_TARBALL="strace-6.12.tar.xz"
STRACE_DIR="strace-6.12"
GDB_TARBALL="gdb-15.2.tar.xz"
GDB_DIR="gdb-15.2"
SOCAT_TARBALL="socat-1.8.0.0.tar.gz"
SOCAT_DIR="socat-1.8.0.0"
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
        mipsel) T=mipsel-linux-musl QEMU=qemu-mipsel-static ;;
        mipseb) T=mips-linux-musl QEMU=qemu-mips-static ;;
        armel) T=arm-linux-musleabi QEMU=qemu-arm-static ;;
        *) die "unknown arch $1" ;;
    esac
}
unpack() {
    local tarball="$1" top="$2"
    if [ -d "$SRC_DIR/$top" ]; then return; fi
    local f=""
    if [ -f "$DL_DIR/$tarball" ]; then f="$DL_DIR/$tarball"; elif [ -f "$CACHE_DIR/$tarball" ]; then f="$CACHE_DIR/$tarball"; fi
    [ -n "$f" ] || die "$tarball not found, put it into $DL_DIR/"
    mkdir -p "$SRC_DIR"
    step "unpacking $tarball"
    case "$tarball" in
        *.tar.bz2) tar -xjf "$f" -C "$SRC_DIR" ;;
        *.tar.xz) tar -xJf "$f" -C "$SRC_DIR" ;;
        *.tar.gz) tar -xzf "$f" -C "$SRC_DIR" ;;
    esac
}
build_busybox() {
    local b="$BUILD_DIR/busybox-$T-$1"
    unpack "$BUSYBOX_TARBALL" "$BUSYBOX_DIR"
    step "[$1] busybox"
    rm -rf "$b"
    cp -a "$SRC_DIR/$BUSYBOX_DIR" "$b"
    (
        cd "$b"
        make defconfig >/dev/null
        cfg() {
            if [ "$1" = y ]; then
                sed -i -e "s/^# CONFIG_$2 is not set/CONFIG_$2=y/" -e "s/^CONFIG_$2=.*/CONFIG_$2=y/" .config
            else
                sed -i -e "s/^CONFIG_$2=.*/# CONFIG_$2 is not set/" .config
            fi
        }
        cfg y STATIC
        cfg n IPTABLES
        cfg n IP6TABLES
        cfg n TC
        cfg n FEATURE_UTMP
        cfg n FEATURE_WTMP
        cfg n LAST
        cfg n WALL
        cfg n FEATURE_MOUNT_NFS
        cfg y FEATURE_IP_ROUTE
        cfg y FEATURE_IP_LINK
        cfg y FEATURE_IP_ADDRESS
        cfg y BRCTL
        cfg y HTTPD_CGI
        cfg y NC_SERVER
        cfg y NC_EXTRA
        make olddefconfig >/dev/null 2>&1 || {
            set +o pipefail
            yes "" | make oldconfig >/dev/null 2>&1
        }
        make -j"$JOBS" CROSS_COMPILE="$TC/bin/$T-" >/dev/null
    )
    mkdir -p "$OUT/bin"
    install -m 755 "$b/busybox" "$OUT/bin/busybox"
    local applet
    for applet in $("$QEMU" "$OUT/bin/busybox" --list); do
        ln -sf busybox "$OUT/bin/$applet"
    done
}
build_autotools() {
    local arch="$1" name="$2" sdir="$3"
    local b="$BUILD_DIR/$name-$T-$arch"
    shift 3
    step "[$arch] $name"
    rm -rf "$b"
    mkdir -p "$b"
    (
        cd "$b"
        "$sdir/configure" --host="$T" --prefix=/usr --disable-dependency-tracking \
            CC="$TC/bin/$T-gcc" CXX="$TC/bin/$T-g++" \
            CFLAGS="-O2" LDFLAGS="-static -no-pie" "$@" >configure.log 2>&1
        make -j"$JOBS" >make.log 2>&1
    ) || {
        warn "[$arch] $name build failed, log: $b"
        return 1
    }
}
build_strace() {
    local b
    unpack "$STRACE_TARBALL" "$STRACE_DIR"
    build_autotools "$1" strace "$SRC_DIR/$STRACE_DIR" --enable-mpers=no || return 0
    b="$BUILD_DIR/strace-$T-$1"
    install -m 755 "$b/src/strace" "$OUT/bin/strace"
}
build_gdbserver() {
    local b
    unpack "$GDB_TARBALL" "$GDB_DIR"
    step "[$1] gdbserver"
    b="$BUILD_DIR/gdbserver-$T-$1"
    rm -rf "$b"
    mkdir -p "$b"
    (
        cd "$b"
        export PATH="$TC/bin:$PATH"
        "$SRC_DIR/$GDB_DIR/configure" --host="$T" --target="$T" --disable-nls \
            --disable-gdb --disable-sim --disable-libdecnumber \
            CFLAGS="-O2" CXXFLAGS="-O2" LDFLAGS="-static -no-pie" >configure.log 2>&1
        make -j"$JOBS" all-gdbserver >make.log 2>&1
    ) || {
        warn "[$1] gdbserver build failed, log: $b"
        return 0
    }
    install -m 755 "$b/gdbserver/gdbserver" "$OUT/bin/gdbserver"
}
build_socat() {
    local b
    if [ ! -f "$DL_DIR/$SOCAT_TARBALL" ] && [ ! -f "$CACHE_DIR/$SOCAT_TARBALL" ]; then
        warn "[$1] no socat source, skipped (optional)"
        return 0
    fi
    unpack "$SOCAT_TARBALL" "$SOCAT_DIR"
    build_autotools "$1" socat "$SRC_DIR/$SOCAT_DIR" --disable-openssl --disable-libwrap --disable-readline || return 0
    b="$BUILD_DIR/socat-$T-$1"
    install -m 755 "$b/socat" "$OUT/bin/socat"
}
build_arch() {
    local arch="$1"
    arch_vars "$arch"
    TC="$HOME_DIR/toolchains/$T"
    [ -x "$TC/bin/$T-gcc" ] || die "no $T-gcc, run bootstrap.sh setup first"
    OUT="$OUT_ROOT/$arch"
    if [ "$GUEST_ONLY" = 1 ]; then
        mkdir -p "$OUT/bin" "$OUT/lib"
    else
        rm -rf "$OUT"
        mkdir -p "$OUT/bin" "$OUT/lib"
        build_busybox "$arch"
        build_strace "$arch"
        build_gdbserver "$arch"
        build_socat "$arch"
    fi
    step "[$arch] yamato's own programs (yainit / yaagent / libnvram / libyastub)"
    make -C "$SRC/guest" OUT="$OUT" CC="$TC/bin/$T-gcc" >/dev/null
    step "[$arch] boot script and default config"
    install -m 755 "$SRC/guest/yaboot.sh" "$OUT/yaboot.sh"
    install -m 644 "$SRC/guest/boot.sh" "$OUT/boot.sh"
    install -m 644 "$SRC/guest/stubs.conf" "$OUT/stubs.conf"
    mkdir -p "$OUT/nvram"
    if [ -d "$SRC/guest/nvram" ]; then cp -f "$SRC/guest/nvram/"* "$OUT/nvram/" 2>/dev/null || true; fi
    ln -sf yainit "$OUT/init"
    if [ "$VERIFY" = 1 ]; then verify_arch "$arch"; fi
    du -sh "$OUT" | sed 's/^/  /'
}
verify_arch() {
    local arch="$1"
    step "[$arch] verifying each binary with qemu-user"
    local bad=0 out
    for b in "$OUT"/bin/busybox "$OUT"/bin/strace "$OUT"/bin/gdbserver; do
        if [ ! -x "$b" ]; then
            printf '  %sMISS%s %s\n' "$C_ERR" "$C_OFF" "$b"
            bad=$((bad + 1))
            continue
        fi
        case "$b" in
            *busybox) out="$("$QEMU" "$b" 2>&1)" ;;
            *strace) out="$("$QEMU" "$b" -V 2>&1)" ;;
            *gdbserver) out="$("$QEMU" "$b" --version 2>&1)" ;;
        esac
        out="${out%%
*}"
        printf '  %sok  %s%s  %s\n' "$C_OK" "$(basename "$b")" "$C_OFF" "$out"
        if [ -z "$out" ]; then bad=$((bad + 1)); fi
    done
    if out="$("$QEMU" "$OUT/bin/busybox" sh -c 'echo nproc=$(nproc) uid=$(id -u)' 2>&1)"; then
        printf '  %sok  %sbusybox sh%s  %s\n' "$C_OK" "$C_OFF" "$C_OFF" "$out"
    else
        printf '  %s!!  %sbusybox sh does not run%s\n' "$C_ERR" "$C_OFF" "$C_OFF"
        bad=$((bad + 1))
    fi
    [ "$bad" -eq 0 ] || warn "[$arch] $bad checks failed"
}
for t in "${TARGETS[@]}"; do
    build_arch "$t"
done
