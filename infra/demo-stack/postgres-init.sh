#!/bin/sh
set -eu

export PGPASSWORD=$POSTGRES_PASSWORD
psql -X -h postgres -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    --set=keycloak_password="$KC_DB_PASSWORD" --set=wallet_password="$BGOW_WP_DATABASE_PASSWORD" \
    --set=pid_activation_password="$BGOW_PID_ACTIVATION_DATABASE_PASSWORD" \
    --set=pid_status_password="$BGOW_PID_STATUS_DATABASE_PASSWORD" --set=pid_password="$BGOW_PID_DATABASE_PASSWORD" --set=migration_password="$BGOW_DEMO_MIGRATION_PASSWORD" <<'SQL'
-- Commit closed roles before CREATE DATABASE, which cannot run in a transaction.
BEGIN;
SELECT format('CREATE ROLE %I NOLOGIN', role_name)
FROM (VALUES ('keycloak'), ('demo_migration'), ('wallet_runtime'), ('pid_runtime'), ('pid_status_reader'), ('pid_activation_reader')) roles(role_name)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = role_name)
\gexec
ALTER ROLE keycloak NOLOGIN PASSWORD :'keycloak_password';
ALTER ROLE demo_migration NOLOGIN PASSWORD :'migration_password';
ALTER ROLE wallet_runtime NOLOGIN PASSWORD :'wallet_password';
ALTER ROLE pid_runtime NOLOGIN PASSWORD :'pid_password';
ALTER ROLE pid_status_reader NOLOGIN PASSWORD :'pid_status_password';
ALTER ROLE pid_activation_reader NOLOGIN PASSWORD :'pid_activation_password';
COMMIT;

SELECT format('CREATE DATABASE %I OWNER %I ALLOW_CONNECTIONS false', database_name, owner_name)
FROM (VALUES ('keycloak','keycloak'), ('wallet','demo_migration'),
             ('abca','demo_migration'), ('pid','demo_migration')) databases(database_name, owner_name)
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = database_name)
\gexec

-- A partial run may leave a newly created database closed. Admit connections
-- only in the transaction that installs the database ACLs.
BEGIN;
ALTER DATABASE keycloak OWNER TO keycloak;
ALTER DATABASE wallet OWNER TO demo_migration;
ALTER DATABASE abca OWNER TO demo_migration;
ALTER DATABASE pid OWNER TO demo_migration;
REVOKE ALL ON DATABASE demo_admin, keycloak, wallet, abca, pid, postgres, template0, template1
    FROM PUBLIC, wallet_runtime, pid_runtime, pid_status_reader, pid_activation_reader;
GRANT CONNECT ON DATABASE wallet TO wallet_runtime;
GRANT CONNECT ON DATABASE pid TO pid_runtime, pid_status_reader, pid_activation_reader;
ALTER DATABASE keycloak ALLOW_CONNECTIONS true;
ALTER DATABASE wallet ALLOW_CONNECTIONS true;
ALTER DATABASE abca ALLOW_CONNECTIONS true;
ALTER DATABASE pid ALLOW_CONNECTIONS true;
COMMIT;

\connect keycloak
REVOKE ALL ON SCHEMA public FROM PUBLIC;
\connect wallet
REVOKE ALL ON SCHEMA public FROM PUBLIC, wallet_runtime, pid_runtime, pid_status_reader, pid_activation_reader;
GRANT USAGE ON SCHEMA public TO wallet_runtime;
SELECT 1 / (has_schema_privilege('wallet_runtime', 'public', 'USAGE')
    AND NOT has_schema_privilege('wallet_runtime', 'public', 'CREATE'))::int;
\connect abca
REVOKE ALL ON SCHEMA public FROM PUBLIC;
\connect pid
REVOKE ALL ON SCHEMA public FROM PUBLIC, wallet_runtime, pid_runtime, pid_status_reader, pid_activation_reader;
GRANT USAGE ON SCHEMA public TO pid_runtime, pid_status_reader, pid_activation_reader;
SELECT 1 / (has_schema_privilege('pid_runtime', 'public', 'USAGE')
    AND NOT has_schema_privilege('pid_runtime', 'public', 'CREATE'))::int;

BEGIN;
DO $verify$
BEGIN
    IF EXISTS (
        SELECT FROM pg_database d, LATERAL aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
        WHERE a.grantee = 0 AND a.privilege_type IN ('CONNECT', 'TEMPORARY')
    ) OR EXISTS (
        SELECT FROM pg_database d CROSS JOIN (VALUES ('wallet_runtime','wallet'), ('pid_runtime','pid'), ('pid_status_reader','pid'), ('pid_activation_reader','pid')) roles(role_name, target)
        WHERE has_database_privilege(role_name, d.oid, 'CONNECT') <> (d.datname = target)
           OR has_database_privilege(role_name, d.oid, 'TEMPORARY')
           OR has_database_privilege(role_name, d.oid, 'CREATE')
    ) THEN
        RAISE EXCEPTION 'Demo database privileges failed verification';
    END IF;
END
$verify$;
ALTER ROLE keycloak LOGIN;
ALTER ROLE demo_migration LOGIN;
ALTER ROLE wallet_runtime LOGIN;
ALTER ROLE pid_runtime LOGIN;
ALTER ROLE pid_status_reader LOGIN;
ALTER ROLE pid_activation_reader LOGIN;
COMMIT;
SQL
