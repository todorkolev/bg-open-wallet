FROM nginxinc/nginx-unprivileged:alpine
COPY apps/selfcare-portal/static/ /srv/bgow/selfcare/
COPY services/wallet-provider/portal-nginx.conf /etc/nginx/selfcare.conf
COPY apps/selfcare-portal/nginx.conf /etc/nginx/nginx.conf
COPY --chmod=0555 apps/selfcare-portal/entrypoint.sh /usr/local/bin/selfcare-entrypoint
ENTRYPOINT ["/usr/local/bin/selfcare-entrypoint"]
