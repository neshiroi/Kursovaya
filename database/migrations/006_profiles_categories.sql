DO $migration$
DECLARE
    app_role name := current_database() || '_app';
BEGIN
    ALTER TABLE keyforge.accounts
        DROP CONSTRAINT accounts_algorithm_check,
        DROP CONSTRAINT accounts_digits_check,
        DROP CONSTRAINT accounts_period_check,
        ADD CHECK (algorithm IN ('SHA1','SHA256','SHA512')),
        ADD CHECK (digits IN (6,8)),
        ADD CHECK (period=30 OR (otp_type='TOTP' AND period=60)),
        ADD COLUMN category text NOT NULL DEFAULT '' CHECK (octet_length(category)<=63);
    CREATE TABLE keyforge.categories (
        vault_id bigint NOT NULL REFERENCES keyforge.vaults(id) ON DELETE RESTRICT,
        name text NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 63 AND name ~ '[^[:space:]]'),
        proof bytea NOT NULL CHECK (octet_length(proof)=32),
        PRIMARY KEY (vault_id,name)
    );
    EXECUTE format('GRANT UPDATE (category) ON keyforge.accounts TO %I',app_role);
    EXECUTE format('GRANT SELECT,INSERT,DELETE ON keyforge.categories TO %I',app_role);
END;
$migration$;
