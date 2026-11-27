#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    --set=keycloak_password="$KC_DB_PASSWORD" --set=wallet_password="$BGOW_WP_DATABASE_PASSWORD" <<'SQL'
CREATE ROLE keycloak LOGIN PASSWORD :'keycloak_password';
CREATE ROLE wallet LOGIN PASSWORD :'wallet_password';
CREATE DATABASE keycloak OWNER keycloak;
CREATE DATABASE wallet OWNER wallet;
CREATE DATABASE abca OWNER wallet;
CREATE DATABASE pid OWNER wallet;
SQL
