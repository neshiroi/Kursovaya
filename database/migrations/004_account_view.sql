DO $migration$
BEGIN
    ALTER TABLE keyforge.settings
        ADD COLUMN account_view text NOT NULL DEFAULT 'grid'
        CHECK (account_view IN ('grid', 'list'));
    EXECUTE format('GRANT UPDATE (account_view) ON keyforge.settings TO %I', current_database() || '_app');
END;
$migration$;
