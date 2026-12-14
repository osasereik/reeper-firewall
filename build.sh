#!/usr/bin/env bash
# Build Reeper Firewall and Traffic Management on Linux (Fedora).
#   ./build.sh            debug build
#   ./build.sh --release  optimised build -> target/release/reeper
#   ./build.sh --install  release build, then copy to /usr/local/bin (needs sudo)
#   ./build.sh --run      build, then launch (asks for root through pkexec)
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
    echo "cargo not found. Install Rust with:  sudo dnf install cargo rust   (or rustup)" >&2
    exit 1
fi

for tool in nft tc ip; do
    command -v "$tool" >/dev/null 2>&1 || echo "note: '$tool' not found; install with: sudo dnf install nftables iproute iproute-tc" >&2
done
command -v conntrack >/dev/null 2>&1 || echo "note: 'conntrack' not found (optional, re-marks existing connections): sudo dnf install conntrack-tools" >&2
command -v pkexec >/dev/null 2>&1 || echo "note: 'pkexec' not found; install polkit or run with: sudo -E ./target/release/reeper" >&2

release=0; install=0; run=0
for a in "$@"; do
    case "$a" in
        --release) release=1 ;;
        --install) release=1; install=1 ;;
        --run) run=1 ;;
        *) echo "unknown option: $a" >&2; exit 2 ;;
    esac
done

if [ "$release" = 1 ]; then
    cargo build --release
    bin=target/release/reeper
else
    cargo build
    bin=target/debug/reeper
fi

if [ "$install" = 1 ]; then
    sudo install -Dm755 "$bin" /usr/local/bin/reeper
    sudo install -Dm644 /dev/stdin /usr/local/share/applications/reeper.desktop <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Reeper Firewall and Traffic Management
Comment=Firewall, traffic monitor and speed limits
Exec=/usr/local/bin/reeper
Icon=security-high
Terminal=false
Categories=Network;Security;System;
DESKTOP
    echo "installed /usr/local/bin/reeper and an application-menu entry"
fi

if [ "$run" = 1 ]; then
    "$bin" &
fi
