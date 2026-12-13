#!/usr/bin/env bash
# First-start bootstrap for one isolated PostgreSQL instance.
#
# Runs only from /docker-entrypoint-initdb.d while PGDATA is empty. It creates
# the application role/database/schema and removes PUBLIC's cross-database
# CONNECT/TEMPORARY/CREATE privileges. It never prints SQL, passwords, psql
# output or raw error text; only a safe stage name is emitted.
set -Eeuo pipefail
umask 077

stage=start
TMPLOG=$(mktemp /tmp/ipfs-bootstrap.XXXXXX)
trap 'rm -f "$TMPLOG"' EXIT

die() {
    echo "bootstrap failed: ${stage}" >&2
    exit 1
}

trap 'die' ERR

stage=validate-environment
: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${IPFS_APP_ROLE:?IPFS_APP_ROLE is required}"
: "${IPFS_APP_DB:?IPFS_APP_DB is required}"
: "${IPFS_APP_PASSWORD_FILE:?IPFS_APP_PASSWORD_FILE is required}"

[[ "$IPFS_APP_ROLE" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die
[[ "$IPFS_APP_DB" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || die

stage=read-application-secret
[[ -r "$IPFS_APP_PASSWORD_FILE" ]] || die
IFS= read -r IPFS_APP_PASSWORD < "$IPFS_APP_PASSWORD_FILE" || true
[[ -n "${IPFS_APP_PASSWORD:-}" ]] || die
export IPFS_APP_PASSWORD

run_psql() {
    local database=$1
    shift
    psql -X -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$database" "$@" \
        >/dev/null 2>"$TMPLOG"
}

stage=create-role
run_psql "$POSTGRES_DB" <<'SQL'
\getenv app_role IPFS_APP_ROLE
\getenv app_password IPFS_APP_PASSWORD
SET password_encryption = 'scram-sha-256';
SELECT format(
    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'app_role', :'app_password'
) \gexec
SQL
unset IPFS_APP_PASSWORD

stage=create-database
run_psql "$POSTGRES_DB" <<'SQL'
\getenv app_db IPFS_APP_DB
SELECT format('CREATE DATABASE %I OWNER %I', :'app_db', current_user)
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'app_db') \gexec
SQL

stage=revoke-public-acl
run_psql "$POSTGRES_DB" <<'SQL'
\getenv app_role IPFS_APP_ROLE
\getenv app_db IPFS_APP_DB
SELECT format('REVOKE CONNECT, TEMPORARY, CREATE ON DATABASE %I FROM PUBLIC', datname)
FROM pg_database \gexec
SELECT format('REVOKE CONNECT, TEMPORARY, CREATE ON DATABASE %I FROM %I', datname, :'app_role')
FROM pg_database \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', :'app_db', :'app_role') \gexec
SQL

stage=create-schema
run_psql "$IPFS_APP_DB" <<'SQL'
\getenv app_role IPFS_APP_ROLE
CREATE SCHEMA ipfs AUTHORIZATION :"app_role";
REVOKE ALL ON SCHEMA ipfs FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL

for database in "$POSTGRES_DB" template1; do
    stage="revoke-public-schema-create-${database}"
    run_psql "$database" <<'SQL'
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
done

stage=verify-role
run_psql "$POSTGRES_DB" <<'SQL'
\getenv app_role IPFS_APP_ROLE
\getenv app_db IPFS_APP_DB

SELECT count(*) AS bad_flags FROM pg_roles
WHERE rolname = :'app_role'
  AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls);
\gset
\if :bad_flags
    \echo 'bootstrap verification failed: role flags'
    \q 1
\endif

SELECT count(*) AS bad_memberships FROM pg_auth_members m
JOIN pg_roles r ON r.oid = m.member
WHERE r.rolname = :'app_role';
\gset
\if :bad_memberships
    \echo 'bootstrap verification failed: role membership'
    \q 1
\endif

SELECT count(*) AS bad_owner FROM pg_database
WHERE datname = :'app_db' AND pg_get_userbyid(datdba) <> current_user;
\gset
\if :bad_owner
    \echo 'bootstrap verification failed: database owner'
    \q 1
\endif

SELECT count(*) AS bad_connect FROM pg_database d
WHERE has_database_privilege(:'app_role', d.oid, 'CONNECT') AND d.datname <> :'app_db';
\gset
\if :bad_connect
    \echo 'bootstrap verification failed: unexpected CONNECT'
    \q 1
\endif

SELECT count(*) AS bad_temporary FROM pg_database d
WHERE has_database_privilege(:'app_role', d.oid, 'TEMPORARY');
\gset
\if :bad_temporary
    \echo 'bootstrap verification failed: TEMPORARY allowed'
    \q 1
\endif

SELECT count(*) AS bad_create FROM pg_database d
WHERE has_database_privilege(:'app_role', d.oid, 'CREATE');
\gset
\if :bad_create
    \echo 'bootstrap verification failed: database CREATE allowed'
    \q 1
\endif

SELECT count(*) AS bad_password FROM pg_authid
WHERE rolname = :'app_role'
  AND (rolpassword IS NULL OR rolpassword NOT LIKE 'SCRAM-SHA-256$%');
\gset
\if :bad_password
    \echo 'bootstrap verification failed: password is not SCRAM-SHA-256'
    \q 1
\endif
SQL

stage=verify-schema
run_psql "$IPFS_APP_DB" <<'SQL'
\getenv app_role IPFS_APP_ROLE
SELECT count(*) AS bad_owner FROM pg_namespace
WHERE nspname = 'ipfs' AND pg_get_userbyid(nspowner) <> :'app_role';
\gset
\if :bad_owner
    \echo 'bootstrap verification failed: schema owner'
    \q 1
\endif

SELECT count(*) AS bad_privileges FROM (
    SELECT has_schema_privilege(:'app_role', 'ipfs', 'USAGE') AS usage_priv,
           has_schema_privilege(:'app_role', 'ipfs', 'CREATE') AS create_priv
) AS p WHERE NOT usage_priv OR NOT create_priv;
\gset
\if :bad_privileges
    \echo 'bootstrap verification failed: schema privileges'
    \q 1
\endif
SQL

stage=complete
echo "bootstrap: complete"
