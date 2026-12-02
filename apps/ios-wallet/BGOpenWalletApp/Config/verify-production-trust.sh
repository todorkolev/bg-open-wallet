#!/bin/sh
set -eu

[ "${CONFIGURATION:-}" = Release ] || exit 0

check_root() {
    case "$2" in
        ''|*[!A-Za-z0-9+/=]*)
            echo "error: $1 requires base64 DER production trust anchors." >&2
            exit 1
            ;;
    esac
    if ! printf '%s' "$2" | /usr/bin/openssl base64 -d -A |
        /usr/bin/openssl x509 -inform DER -text -noout |
        /usr/bin/grep -q 'CA:TRUE' ||
        ! printf '%s' "$2" | /usr/bin/openssl base64 -d -A |
        /usr/bin/openssl x509 -inform DER -noout -checkend 0 >/dev/null; then
        echo "error: $1 requires valid X.509 CA certificates." >&2
        exit 1
    fi
}

check_roots() {
    remaining=$2
    while [ "${remaining#*,}" != "$remaining" ]; do
        check_root "$1" "${remaining%%,*}"
        remaining=${remaining#*,}
    done
    check_root "$1" "$remaining"
}

check_root BGOW_LIVE_ROOT_DER_BASE64 "${BGOW_LIVE_ROOT_DER_BASE64:-}"
check_roots BGOW_READER_ROOTS_DER_BASE64 "${BGOW_READER_ROOTS_DER_BASE64:-}"
check_roots BGOW_ISSUER_ROOTS_DER_BASE64 "${BGOW_ISSUER_ROOTS_DER_BASE64:-}"
