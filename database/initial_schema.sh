set -euo pipefail
cd -- "$(dirname -- "$0")/migrations"
case "$1" in
    keyforge|keyforge_test) ;;
    *) exit 2 ;;
esac
printf '%s\n' '\set ON_ERROR_STOP on' 'BEGIN;' \
    "SELECT current_database() || '_migrator' AS migrator WHERE current_database() = '$1'" \
    '\gset' 'SET LOCAL ROLE :"migrator";' 'SET LOCAL search_path = pg_catalog;' \
    "SET LOCAL lock_timeout = '15s';" \
    'SELECT pg_advisory_xact_lock(1262900047, 1);' \
    'CREATE TABLE keyforge.schema_migrations (version integer PRIMARY KEY CHECK (version > 0), checksum bytea NOT NULL CHECK (octet_length(checksum) = 32), applied_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP);'
version=0
for script in 001_initial_schema.sql 002_vault_security.sql 003_accounts.sql 004_account_view.sql 005_preferences_history.sql 006_profiles_categories.sql; do
    checksum=$(sha256sum -- "$script")
    version=$((version + 1))
    cat -- "$script"
    printf "\nINSERT INTO keyforge.schema_migrations(version,checksum) VALUES (%d,decode('%.64s','hex'));\n" "$version" "$checksum"
done
printf '%s\n' 'COMMIT;'
