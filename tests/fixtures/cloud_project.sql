-- A project database as Cloud provisions it, for the database and project prefix `postgres`, run by
-- the image's superuser. The statements that decide what a push, a request, the server and Studio
-- may do, taken from supatype-cloud src/services/schema-provisioner.ts (generateProvisionSQL) and
-- project-database.ts (TOPICS_EXTENSION_SQL).

CREATE ROLE postgres_role LOGIN NOSUPERUSER BYPASSRLS CREATEDB CREATEROLE NOREPLICATION PASSWORD 'cloud';
ALTER ROLE postgres_role SET search_path = public, auth, _supatype, extensions;
ALTER ROLE postgres_role SET statement_timeout = '30s';
ALTER ROLE postgres_role SET lock_timeout = '10s';
GRANT anon, authenticated, service_role TO postgres_role;
GRANT pg_monitor TO postgres_role;

DO $$ BEGIN
  CREATE ROLE authenticator LOGIN NOINHERIT;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
ALTER ROLE authenticator WITH LOGIN NOINHERIT PASSWORD 'cloud';
GRANT anon, authenticated, service_role TO authenticator;

CREATE ROLE postgres_owner NOLOGIN NOSUPERUSER;
DO $$ BEGIN
  CREATE ROLE supatype_sql_editor;
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;
ALTER ROLE supatype_sql_editor WITH LOGIN NOSUPERUSER BYPASSRLS PASSWORD 'cloud';
GRANT postgres_owner TO supatype_sql_editor WITH INHERIT TRUE, SET FALSE;

CREATE SCHEMA IF NOT EXISTS auth;
CREATE SCHEMA IF NOT EXISTS _supatype;
CREATE SCHEMA IF NOT EXISTS extensions;
GRANT USAGE, CREATE ON SCHEMA public, _supatype TO postgres_role;
GRANT USAGE ON SCHEMA extensions, auth TO postgres_role;
-- authOwnerRoleRightsSQL: the login's rights in the image's auth schema.
REVOKE CREATE ON SCHEMA auth FROM postgres_role;
GRANT ALL ON ALL TABLES IN SCHEMA auth TO postgres_role;
GRANT ALL ON ALL SEQUENCES IN SCHEMA auth TO postgres_role;
GRANT ALL ON ALL ROUTINES IN SCHEMA auth TO postgres_role;
GRANT USAGE ON SCHEMA public, extensions, auth, _supatype TO anon, authenticated, service_role;
CREATE SCHEMA IF NOT EXISTS supatype AUTHORIZATION postgres_role;
GRANT USAGE ON SCHEMA supatype TO anon, authenticated, service_role;
GRANT SET ON PARAMETER supatype.in_rule TO postgres_role;

-- The handover: the database is the owner's, the project's schemas the engine login's.
ALTER DATABASE postgres OWNER TO postgres_owner;
ALTER SCHEMA public OWNER TO postgres_role;
ALTER SCHEMA _supatype OWNER TO postgres_role;
GRANT CREATE ON DATABASE postgres TO postgres_role;

-- TOPICS_EXTENSION_SQL: the extension is a superuser's to create.
CREATE EXTENSION IF NOT EXISTS pg_topics;
GRANT SELECT ON topic.topic_config, topic.topic_band_position TO postgres_role;
GRANT SELECT, INSERT, UPDATE ON topic.topic_offsets TO postgres_role;
GRANT INSERT ON topic.topic_groups TO postgres_role;
GRANT SELECT ON topic.topic_config, topic.topic_band_position, topic.consumer_lag TO supatype_sql_editor;
GRANT EXECUTE ON FUNCTION topic.health() TO supatype_sql_editor;

-- PG_CRON ISOLATION
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
    GRANT USAGE ON SCHEMA cron TO postgres_role;
    GRANT INSERT, SELECT, DELETE ON cron.job TO postgres_role;
    GRANT USAGE, SELECT ON SEQUENCE cron.jobid_seq TO postgres_role;
    ALTER TABLE cron.job ENABLE ROW LEVEL SECURITY;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'job' AND schemaname = 'cron'
                     AND policyname = 'postgres_cron_isolation') THEN
      CREATE POLICY postgres_cron_isolation ON cron.job FOR ALL TO postgres_role
        USING (username = 'postgres_role') WITH CHECK (username = 'postgres_role');
    END IF;
  END IF;
END $$;
