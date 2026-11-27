#!/bin/sh
set -eu

upstream=$BGOW_SELFCARE_WALLET_PROVIDER_URL
case "$upstream" in
    http://*|https://*) authority=${upstream#*://} ;;
    *) echo "Wallet Provider upstream must use HTTP or HTTPS" >&2; exit 1 ;;
esac
case "$authority" in
    ''|*[!a-zA-Z0-9.:-]*) exit 1 ;;
esac
printf '%s\n' "$authority" | grep -Eq '^[a-zA-Z0-9.-]+(:[0-9]+)?$'

tls_config=/tmp/selfcare-upstream-tls.conf
if [ "${upstream%%:*}" = https ]; then
    ca_file=${BGOW_SELFCARE_UPSTREAM_CA_FILE:-/etc/ssl/certs/ca-certificates.crt}
    case "$ca_file" in
        /*) ;;
        *) exit 1 ;;
    esac
    case "$ca_file" in
        *[!a-zA-Z0-9/_.-]*) exit 1 ;;
    esac
    [ -r "$ca_file" ]
    cat > "$tls_config" <<TLS
proxy_ssl_verify on;
proxy_ssl_server_name on;
proxy_ssl_trusted_certificate $ca_file;
TLS
else
    : > "$tls_config"
fi
sed "s|http://svc-wp:8080|$upstream|" /etc/nginx/selfcare.conf > /tmp/selfcare.conf
exec nginx -g 'daemon off;'
