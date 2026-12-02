#!/bin/sh
set -eu

host=${BGOW_SELFCARE_HOST-selfcare.bg-open-wallet.test}
case "$host" in
    ''|*[!a-zA-Z0-9.-]*) echo "Invalid selfcare hostname" >&2; exit 1 ;;
esac
label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
if [ "${#host}" -gt 253 ] || ! printf '%s\n' "$host" | grep -Eq "^$label(\\.$label)*$"; then
    echo "Invalid selfcare hostname" >&2
    exit 1
fi
# Nginx normalizes incoming Host values to lowercase.
host=$(printf '%s' "$host" | LC_ALL=C tr 'A-Z' 'a-z')
host_pattern=$(printf '%s' "$host" | sed 's/\./[.]/g')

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
proxy_ssl_protocols TLSv1.3;
proxy_ssl_verify on;
proxy_ssl_verify_depth 2;
proxy_ssl_server_name on;
proxy_ssl_trusted_certificate $ca_file;
TLS
else
    : > "$tls_config"
fi
ingress_config=/tmp/selfcare-ingress.conf
: > "$ingress_config"
if [ -n "${BGOW_SELFCARE_TRUSTED_INGRESS_CIDR:-}" ]; then
    case "$BGOW_SELFCARE_TRUSTED_INGRESS_CIDR" in
        *[!0-9a-fA-F:./]*) exit 1 ;;
    esac
    printf '%s\n' "$BGOW_SELFCARE_TRUSTED_INGRESS_CIDR" | grep -Eq '^[0-9a-fA-F:.]+/[0-9]{1,3}$'
    # Nginx validates the address and prefix before it starts serving requests.
    printf 'set_real_ip_from %s;\nreal_ip_header X-Forwarded-For;\n' \
        "$BGOW_SELFCARE_TRUSTED_INGRESS_CIDR" > "$ingress_config"
fi
sed "s|http://svc-wp:8080|$upstream|" /etc/nginx/selfcare.conf > /tmp/selfcare.conf
sed -e "s|__SELFCARE_HOST__|$host|g" -e "s|__SELFCARE_HOST_PATTERN__|$host_pattern|g" \
    /etc/nginx/nginx.conf > /tmp/selfcare-nginx.conf
exec nginx -c /tmp/selfcare-nginx.conf -g 'daemon off;'
