#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    --set=keycloak_password="$KC_DB_PASSWORD" --set=wallet_password="$BGOW_WP_DATABASE_PASSWORD" \
    --set=pid_password="$BGOW_PID_DATABASE_PASSWORD" --set=migration_password="$BGOW_DEMO_MIGRATION_PASSWORD" <<'SQL'
CREATE ROLE keycloak LOGIN PASSWORD :'keycloak_password';
CREATE ROLE demo_migration LOGIN PASSWORD :'migration_password';
CREATE ROLE wallet_runtime LOGIN PASSWORD :'wallet_password';
CREATE ROLE pid_runtime LOGIN PASSWORD :'pid_password';
CREATE DATABASE keycloak OWNER keycloak;
CREATE DATABASE wallet OWNER demo_migration;
CREATE DATABASE abca OWNER demo_migration;
CREATE DATABASE pid OWNER demo_migration;
REVOKE ALL ON DATABASE demo_admin, keycloak, wallet, abca, pid, postgres FROM PUBLIC;
GRANT CONNECT ON DATABASE wallet TO wallet_runtime;
GRANT CONNECT ON DATABASE abca, pid TO pid_runtime;

\connect wallet
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO wallet_runtime;
\connect abca
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO pid_runtime;
\connect pid
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO pid_runtime;
SQL
