#!/usr/bin/env bash
# Download a pinned release. Verify before requesting admin rights.
install_scanner_lists() (
    set -eu
    umask 077
    mode=${1:-install}
    case "$mode" in
        install|check) ;;
        *) echo "Usage: bash install.sh [install|check]" >&2; exit 2 ;;
    esac
    tmp=$(mktemp -d)
    trap 'rm -f -- "$tmp/ufw-scanners.py"; rmdir -- "$tmp"' EXIT
    curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
        --connect-timeout 8 --max-time 40 \
        'https://raw.githubusercontent.com/neeko8/config/8718a78233215a1a6884fd8e88b7f296e855aef4/ufw-scanners/ufw-scanners.py' \
        -o "$tmp/ufw-scanners.py"
    (cd "$tmp" && echo '79362ac07e0eea7479c0e240fe9b0bd7907f7a29f3fd3d5cbe541cbab3aa5512  ufw-scanners.py' | sha256sum -c -)
    if [ "$(id -u)" -eq 0 ]; then
        /usr/bin/python3 -I "$tmp/ufw-scanners.py" "$mode"
    else
        sudo /usr/bin/python3 -I "$tmp/ufw-scanners.py" "$mode"
    fi
)
install_scanner_lists "$@"
