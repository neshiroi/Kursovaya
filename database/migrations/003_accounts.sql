DO $migration$
DECLARE
    app_role name := current_database() || '_app';
BEGIN
    ALTER TABLE keyforge.accounts
        ADD COLUMN revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
        ADD COLUMN metadata_mac bytea NOT NULL DEFAULT decode(repeat('00',32),'hex')
            CHECK (octet_length(metadata_mac) = 32),
        ADD COLUMN imported boolean NOT NULL DEFAULT false,
        DROP CONSTRAINT accounts_username_check,
        ADD CONSTRAINT accounts_username_check CHECK (imported OR username ~ '[^[:space:]]');

    IF (SELECT last_value FROM keyforge.accounts_id_seq) < 4294967296 THEN
        ALTER SEQUENCE keyforge.accounts_id_seq RESTART WITH 4294967296;
    END IF;

    CREATE TABLE keyforge.account_operations (
        operation_id uuid PRIMARY KEY,
        vault_id bigint NOT NULL REFERENCES keyforge.vaults(id) ON DELETE RESTRICT,
        account_id bigint NOT NULL CHECK (account_id > 0),
        revision numeric(20,0) NOT NULL CHECK (revision > 0),
        proof bytea NOT NULL CHECK (octet_length(proof) = 32),
        UNIQUE (vault_id,account_id,revision)
    );
    EXECUTE format('GRANT UPDATE (revision,metadata_mac) ON keyforge.accounts TO %I',app_role);
    EXECUTE format('GRANT SELECT, INSERT ON keyforge.account_operations TO %I',app_role);
END;
$migration$;
