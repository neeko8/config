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
        'https://raw.githubusercontent.com/neeko8/config/a06fcd282ff655b13da32289204669e4279f321b/ufw-scanners/ufw-scanners.py' \
        -o "$tmp/ufw-scanners.py"
    (cd "$tmp" && echo 'c07cb5e379faf9bba58130f9fabd14b19e7b039a4880942d21b1293df78528d2  ufw-scanners.py' | sha256sum -c -)
    if [ "$(id -u)" -eq 0 ]; then
        /usr/bin/python3 -I "$tmp/ufw-scanners.py" "$mode"
    else
        sudo /usr/bin/python3 -I "$tmp/ufw-scanners.py" "$mode"
    fi
)
install_scanner_lists "$@"
