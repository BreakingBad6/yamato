#!/usr/bin/env bash
set -euo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MANIFEST="$SRC/downloads.tsv"
HOME_DIR="${YAMATO_HOME:-$HOME/yamato-data}"
DL_DIR="${YAMATO_DOWNLOAD_DIR:-$SRC/downloads}"
SRC_DIR="$HOME_DIR/src"
CACHE_DIR="$HOME_DIR/cache"
TC_DIR="$HOME_DIR/toolchains"
OPT_DIR="$HOME_DIR/opt"
BIN_DIR="$HOME_DIR/bin"
VENV="$HOME_DIR/venv"
TRIPLETS=(arm-linux-musleabi mipsel-linux-musl mips-linux-musl)
APT_PKGS=(
    qemu-system-arm qemu-system-mips qemu-user-static qemu-utils
    build-essential bc bison flex libssl-dev libelf-dev dwarves cpio kmod libncurses-dev device-tree-compiler
    gcc-arm-linux-gnueabi gcc-mips-linux-gnu gcc-mipsel-linux-gnu
    e2fsprogs fakeroot genext2fs squashfs-tools mtd-utils
    android-sdk-libsparse-utils p7zip-full unar zlib1g-dev liblzo2-dev lzop lziprecover libhyperscan-dev zstd lz4
    gdb gdb-multiarch socat tmux curl wget git python3-venv python3-dev python3-setuptools
)
if [ -t 1 ]; then
    C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_ERR=$'\033[31m'; C_OFF=$'\033[0m'
else
    C_OK='' C_WARN='' C_ERR='' C_OFF=''
fi
log()  { printf '%s\n' "$*"; }
step() { printf '\n%s==>%s %s\n' "$C_OK" "$C_OFF" "$*"; }
warn() { printf '%s[warn]%s %s\n' "$C_WARN" "$C_OFF" "$*" >&2; }
die()  { printf '%s[err ]%s %s\n' "$C_ERR" "$C_OFF" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
apt_cmd() {
    echo "sudo apt update && sudo apt install -y \\"
    local p
    for p in "${APT_PKGS[@]}"; do
        if [ "$p" = "${APT_PKGS[-1]}" ]; then echo "  $p"; else echo "  $p \\"; fi
    done
}
missing_apt() {
    local p missing=()
    for p in "${APT_PKGS[@]}"; do
        if ! dpkg -s "$p" >/dev/null 2>&1; then missing+=("$p"); fi
    done
    echo "${missing[*]:-}"
}
fetch() {
    local name="$1" url="$2"
    if [ -f "$DL_DIR/$name" ]; then echo "$DL_DIR/$name"; return 0; fi
    if [ -f "$CACHE_DIR/$name" ]; then echo "$CACHE_DIR/$name"; return 0; fi
    have curl || die "curl is needed (./bootstrap.sh apt)"
    mkdir -p "$CACHE_DIR"
    step "downloading $name"
    curl -fL --retry 3 --connect-timeout 20 -o "$CACHE_DIR/$name.part" "$url" \
        || die "download failed: $url (or put the file into $DL_DIR/ by hand)"
    mv "$CACHE_DIR/$name.part" "$CACHE_DIR/$name"
    echo "$CACHE_DIR/$name"
}
do_doctor() {
    local py=python3
    [ -x "$VENV/bin/python" ] && py="$VENV/bin/python"
    (cd "$SRC" && "$py" -m yamato.cli env "$@")
}
do_setup() {
    local missing
    missing="$(missing_apt)"
    if [ -n "$missing" ]; then
        warn "apt packages not installed: $missing"
        warn "run this first: ./bootstrap.sh apt-run"
    fi
    mkdir -p "$HOME_DIR" "$SRC_DIR" "$CACHE_DIR" "$TC_DIR" "$OPT_DIR" "$BIN_DIR"
    step "python venv ($VENV)"
    python3 --version | grep -qE 'Python 3\.(1[1-9]|[2-9][0-9])' || die "python >= 3.11 is needed"
    if [ ! -x "$VENV/bin/python" ]; then
        python3 -m venv "$VENV"
    fi
    "$VENV/bin/pip" install -q --upgrade pip || warn "pip upgrade failed, not fatal"
    if ! "$VENV/bin/pip" install -q unblob jefferson ubi_reader maturin; then
        die "pip install failed. if PyPI is unreachable, retry with a mirror, e.g.:
  PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple $0 setup"
    fi
    step "sasquatch (unblob needs it for SquashFS)"
    local deb
    deb="$(fetch sasquatch_1.0_amd64.deb \
        https://github.com/onekey-sec/sasquatch/releases/download/sasquatch-v4.5.1-6/sasquatch_1.0_amd64.deb)"
    if [ ! -x "$OPT_DIR/sasquatch/usr/bin/sasquatch" ]; then
        rm -rf "$OPT_DIR/sasquatch"
        dpkg-deb -x "$deb" "$OPT_DIR/sasquatch"
    fi
    local b
    for b in sasquatch sasquatch-v4be; do
        cat > "$BIN_DIR/$b" <<EOF
#!/bin/sh
exec "$OPT_DIR/sasquatch/usr/bin/$b" "\$@"
EOF
        chmod +x "$BIN_DIR/$b"
    done
    step "musl cross toolchains (for the guest tools)"
    local t tgz
    for t in "${TRIPLETS[@]}"; do
        if [ -x "$TC_DIR/$t/bin/$t-gcc" ]; then log "  $t already installed"; continue; fi
        tgz="$(fetch "$t-cross.tgz" "https://more.musl.cc/11.2.1/x86_64-linux-musl/$t-cross.tgz")"
        rm -rf "$TC_DIR/$t"
        mkdir -p "$TC_DIR/$t"
        tar -xzf "$tgz" -C "$TC_DIR/$t" --strip-components=1
        "$TC_DIR/$t/bin/$t-gcc" --version | head -1
    done
    step "Rust toolchain (in $HOME_DIR, an existing system cargo is left alone)"
    . "$SRC/rust-env.sh"
    if [ ! -x "$CARGO_HOME/bin/cargo" ]; then
        curl -fL --retry 3 --connect-timeout 20 -o "$CACHE_DIR/rustup-init.sh" https://sh.rustup.rs \
            || die "rustup download failed: or put the script at $CACHE_DIR/rustup-init.sh"
        sh "$CACHE_DIR/rustup-init.sh" -y --no-modify-path --profile minimal --default-toolchain stable
    fi
    cargo --version
    step "yamato itself: the Python extension and the yamato-emu supervisor (Rust)"
    (cd "$SRC/rust" && cargo build --release -p yamato-emu) || die "yamato-emu build failed"
    ln -f "$CARGO_TARGET_DIR/release/yamato-emu" "$BIN_DIR/yamato-emu"
    (cd "$SRC" && VIRTUAL_ENV="$VENV" "$VENV/bin/maturin" develop --release) || die "Python extension build failed"
    step "kernels ($HOME_DIR/kernels)"
    local want=() a
    for a in mipsel mipseb armel; do [ -f "$HOME_DIR/kernels/$a/vmlinux" ] || want+=("$a"); done
    if [ ${#want[@]} -gt 0 ]; then
        "$SRC/kernels/build.sh" "${want[@]}" --smoke
    else
        log "  all three architectures are built (after changing a kernels/ fragment run kernels/build.sh all --smoke)"
    fi
    step "toolbox ($HOME_DIR/toolbox)"
    want=()
    for a in mipsel mipseb armel; do [ -x "$HOME_DIR/toolbox/$a/bin/busybox" ] || want+=("$a"); done
    if [ ${#want[@]} -gt 0 ]; then
        "$SRC/toolbox/build.sh" "${want[@]}" --verify
    else
        "$SRC/toolbox/build.sh" all --guest
    fi
    step "self-check"
    do_doctor || true
    cat <<EOF

add this line to ~/.bashrc to run yamato from any directory:
  export PATH="$VENV/bin:$BIN_DIR:\$PATH"
EOF
    if pgrep -x yamato-emu >/dev/null 2>&1; then
        warn "a guest is still running the old build: yamato stop, then yamato run again"
    fi
}
cmd="${1:-doctor}"
[ $# -gt 0 ] && shift
case "$cmd" in
    doctor) do_doctor "$@" ;;
    setup) do_setup ;;
    apt) apt_cmd ;;
    apt-run) eval "$(apt_cmd)" ;;
    *) die "usage: $0 [doctor|setup|apt|apt-run]" ;;
esac
