#!/bin/sh
set -eu

export PGHOST=db PGDATABASE=manulattice PGCONNECT_TIMEOUT=5
ops_password="$(cat /run/secrets/db_ops)"
export MIGRATE_PASSWORD="$(cat /run/secrets/db_migrate)"
export APP_PASSWORD="$(cat /run/secrets/db_app)"

if [ -z "$ops_password" ] || [ -z "$MIGRATE_PASSWORD" ] || [ -z "$APP_PASSWORD" ] ||
   [ "$ops_password" = "$MIGRATE_PASSWORD" ] || [ "$ops_password" = "$APP_PASSWORD" ] ||
   [ "$MIGRATE_PASSWORD" = "$APP_PASSWORD" ]; then
    echo 'Provide three distinct database passwords.' >&2
    exit 1
fi

PGPASSWORD="$ops_password" psql -X -w -U manulattice_ops -q -v ON_ERROR_STOP=1 -f /provision/db-roles.sql
PGPASSWORD="$MIGRATE_PASSWORD" psql -X -w -U manulattice_migrate -Atqc 'SELECT 1' >/dev/null
PGPASSWORD="$APP_PASSWORD" psql -X -w -U manulattice_app -Atqc 'SELECT 1' >/dev/null
echo 'Database roles, schema ownership and network credentials verified.'
