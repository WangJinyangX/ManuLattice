\getenv migrate_password MIGRATE_PASSWORD
\getenv app_password APP_PASSWORD

BEGIN;
SELECT pg_advisory_xact_lock(513173700);

SELECT format('CREATE ROLE manulattice_migrate LOGIN PASSWORD %L', :'migrate_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'manulattice_migrate') \gexec

SELECT format('CREATE ROLE manulattice_app LOGIN PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'manulattice_app') \gexec

SELECT format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database())
WHERE NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'app') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO manulattice_migrate, manulattice_app', current_database())
WHERE NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'app') \gexec

SELECT 'REVOKE ALL ON SCHEMA public FROM PUBLIC'
WHERE NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'app') \gexec

SELECT 'CREATE SCHEMA app AUTHORIZATION manulattice_migrate'
WHERE NOT EXISTS (SELECT FROM pg_namespace WHERE nspname = 'app') \gexec

DO $$
BEGIN
    IF EXISTS (
        SELECT FROM pg_roles r
        WHERE r.rolname IN ('manulattice_migrate', 'manulattice_app')
        AND (NOT r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls
            OR EXISTS (SELECT FROM pg_auth_members m WHERE m.member = r.oid)
            OR NOT has_database_privilege(r.rolname, current_database(), 'CONNECT')
            OR has_database_privilege(r.rolname, current_database(), 'CREATE,TEMP')
            OR has_schema_privilege(r.rolname, 'public', 'CREATE'))
    ) OR NOT EXISTS (
        SELECT FROM pg_namespace WHERE nspname = 'app' AND nspowner = 'manulattice_migrate'::regrole
    ) OR has_schema_privilege('manulattice_app', 'app', 'CREATE') THEN
        RAISE EXCEPTION 'Database role or schema permissions do not match the installation contract';
    END IF;
END $$;
COMMIT;
