DO $migration$
BEGIN
    ALTER TABLE keyforge.settings
        ADD COLUMN card_size smallint NOT NULL DEFAULT 1 CHECK (card_size BETWEEN 0 AND 2),
        ADD COLUMN default_otp text NOT NULL DEFAULT 'TOTP' CHECK (default_otp IN ('TOTP','HOTP')),
        ADD COLUMN restore_receipt uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000';
    EXECUTE format('GRANT UPDATE (card_size,default_otp,restore_receipt) ON keyforge.settings TO %I',
                   current_database() || '_app');
    ALTER TABLE keyforge.account_operations
        ADD COLUMN counter_key bytea NOT NULL DEFAULT ''::bytea,
        ADD COLUMN counter_next numeric(20,0) NOT NULL DEFAULT 0,
        ADD COLUMN counter_mac bytea NOT NULL DEFAULT ''::bytea,
        ADD CHECK ((octet_length(counter_key)=0 AND counter_next=0 AND octet_length(counter_mac)=0)
                   OR (octet_length(counter_key)=32 AND octet_length(counter_mac)=32
                       AND counter_next BETWEEN 0 AND 18446744073709551615) IS TRUE);
    CREATE INDEX account_counter_history ON keyforge.account_operations(vault_id,counter_key,counter_next DESC)
        WHERE octet_length(counter_key)=32;
END;
$migration$;
