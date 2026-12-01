-- Database roles (SPEC 5.3). Run once per server by the bootstrap superuser; safe to run again.
-- Passwords are set by migrations/010_passwords.sh or migrations/apply.py and stand in no SQL file.
DO $$
DECLARE
    wanted record;
BEGIN
    FOR wanted IN
        SELECT * FROM (VALUES
            ('payables_owner',   'NOLOGIN NOBYPASSRLS'),
            ('payables_app',     'LOGIN NOBYPASSRLS'),
            ('payables_lookup',  'NOLOGIN BYPASSRLS'),  -- exception EX02
            ('payables_respond', 'LOGIN BYPASSRLS'),    -- exception EX03
            ('collector_ro',     'LOGIN BYPASSRLS'),    -- exception EX04
            ('harness_ro',       'LOGIN BYPASSRLS')     -- exception EX05
        ) AS r (name, attributes)
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = wanted.name) THEN
            EXECUTE format(
                'CREATE ROLE %I NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT %s',
                wanted.name, wanted.attributes);
        END IF;
    END LOOP;
END
$$;
