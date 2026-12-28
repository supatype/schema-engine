-- supatype-cloud editorProjectRowsSQL for the prefix `postgres`: the SQL editor's rows of the
-- project's schemas. Cloud runs it at provisioning, and again after a push that declares a topic.
DO $$
DECLARE
  sch text;
  stmt text;
BEGIN
  FOR sch IN SELECT n.nspname FROM pg_namespace n
              WHERE (n.nspname = 'public'
                     OR n.nspowner IN (to_regrole('postgres_role'), to_regrole('postgres_owner')))
                AND n.nspname NOT IN ('auth', 'storage', 'realtime', 'graphql', 'graphql_public', 'cron',
                      'extensions', 'pgbouncer', 'vault', 'pgsodium', 'pgsodium_masks', 'net',
                      'supacache', 'supabase_functions', 'information_schema', 'integrations', '_supatype')
                AND n.nspname !~ '^pg_'
                AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_namespace'::regclass
                                  AND d.objid = n.oid AND d.deptype = 'e') LOOP
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO supatype_sql_editor', sch);
    FOR stmt IN
      SELECT format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %s TO supatype_sql_editor', c.oid::regclass)
        FROM pg_class c
       WHERE c.relnamespace = sch::regnamespace AND c.relowner = 'postgres_role'::regrole
         AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
         AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass
                           AND d.objid = c.oid AND d.deptype = 'e')
    LOOP
      EXECUTE stmt;
    END LOOP;
  END LOOP;
END $$;
