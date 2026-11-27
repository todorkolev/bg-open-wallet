#!/bin/sh
set -eu
printf '%s' "$BGOW_SELFCARE_WALLET_PROVIDER_URL" | grep -Eq '^http://[a-zA-Z0-9.-]+(:[0-9]+)?$'
sed "s|http://svc-wp:8080|$BGOW_SELFCARE_WALLET_PROVIDER_URL|" /etc/nginx/selfcare.conf > /tmp/selfcare.conf
exec nginx -g 'daemon off;'
