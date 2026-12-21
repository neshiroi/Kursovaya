DO $migration$
DECLARE
    app_role name := current_database() || '_app';
BEGIN
    ALTER TABLE keyforge.vaults
        ADD COLUMN auth_revision bigint NOT NULL DEFAULT 1 CHECK (auth_revision > 0),
        ADD COLUMN failed_attempts smallint NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 6),
        ADD COLUMN retry_after timestamptz NOT NULL DEFAULT '-infinity',
        ADD COLUMN auth_checksum bytea CHECK (octet_length(auth_checksum) = 32);

    CREATE FUNCTION keyforge.credential_checksum(v keyforge.vaults)
    RETURNS bytea LANGUAGE sql STABLE SET search_path = pg_catalog
    RETURN sha256(int8send(v.id) || int8send(v.auth_revision) || v.password_hash || v.salt ||
                  v.encrypted_master_key || v.key_nonce || v.key_tag ||
                  convert_to(v.kdf_parameters::text, 'UTF8'));

    UPDATE keyforge.vaults v SET auth_checksum = keyforge.credential_checksum(v);
    ALTER TABLE keyforge.vaults ALTER COLUMN auth_checksum SET NOT NULL;

    CREATE FUNCTION keyforge.set_credential_checksum()
    RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $body$
    BEGIN
        IF TG_OP = 'UPDATE' AND NEW.auth_revision <> OLD.auth_revision + 1 THEN
            RAISE EXCEPTION 'Invalid credential revision' USING ERRCODE = '23514';
        END IF;
        NEW.auth_checksum := keyforge.credential_checksum(NEW);
        RETURN NEW;
    END;
    $body$;

    CREATE TRIGGER vault_credentials
        BEFORE INSERT OR UPDATE OF auth_revision ON keyforge.vaults
        FOR EACH ROW EXECUTE FUNCTION keyforge.set_credential_checksum();

    CREATE SEQUENCE keyforge.encryption_number AS bigint NO CYCLE;
    REVOKE ALL ON FUNCTION keyforge.credential_checksum(keyforge.vaults) FROM PUBLIC;
    REVOKE ALL ON FUNCTION keyforge.set_credential_checksum() FROM PUBLIC;
    EXECUTE format('GRANT EXECUTE ON FUNCTION keyforge.credential_checksum(keyforge.vaults) TO %I', app_role);
    EXECUTE format('GRANT UPDATE (auth_revision, failed_attempts, retry_after) ON keyforge.vaults TO %I', app_role);
    EXECUTE format('GRANT USAGE ON SEQUENCE keyforge.encryption_number TO %I', app_role);
END;
$migration$;
