-- ============================================================
-- FORWARD MIGRATION
-- ============================================================

DO $extensions_schema$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'extensions') THEN
    CREATE SCHEMA extensions;
  END IF;
END
$extensions_schema$;
DO $extensions_schema_usage$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA extensions TO anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA extensions TO authenticated';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA extensions TO service_role';
  END IF;
END
$extensions_schema_usage$;

CREATE EXTENSION IF NOT EXISTS "pgcrypto" WITH SCHEMA extensions;

CREATE EXTENSION IF NOT EXISTS "unaccent" WITH SCHEMA extensions;

CREATE SCHEMA IF NOT EXISTS _platform;
GRANT USAGE ON SCHEMA _platform TO PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA _platform GRANT EXECUTE ON FUNCTIONS TO PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA _platform TO PUBLIC;

-- Claim readers the generated access rules call
CREATE SCHEMA IF NOT EXISTS _supatype;

-- jwt_claims(): the verified claims, or an empty object for an anonymous request.
CREATE OR REPLACE FUNCTION _supatype.jwt_claims() RETURNS jsonb AS $$
  SELECT COALESCE(
    NULLIF(current_setting('request.jwt.claims', true), '')::jsonb,
    '{}'::jsonb
  );
$$ LANGUAGE sql STABLE;

-- jwt_uid(): the caller's user id, or NULL when the request has no subject.
CREATE OR REPLACE FUNCTION _supatype.jwt_uid() RETURNS uuid AS $$
  SELECT NULLIF(_supatype.jwt_claims() ->> 'sub', '')::uuid;
$$ LANGUAGE sql STABLE;

-- jwt_role(): application role for access rules.
--
-- Reads `app_metadata.role` first, falling back to the top-level `role` claim.
-- The top-level claim is the one PostgREST uses to pick the Postgres role it
-- runs the request as, so it can only ever be anon / authenticated /
-- service_role; application roles (admin, editor, etc.) live in app_metadata,
-- which only the Auth admin API can write. Never `user_metadata`, which the
-- user can edit themselves.
CREATE OR REPLACE FUNCTION _supatype.jwt_role() RETURNS text AS $$
  SELECT COALESCE(
    _supatype.jwt_claims() -> 'app_metadata' ->> 'role',
    _supatype.jwt_claims() ->> 'role',
    'anon'
  );
$$ LANGUAGE sql STABLE;

-- jwt_claim(path): nested JWT claim by dotted path, e.g. 'app_metadata.tier'.
CREATE OR REPLACE FUNCTION _supatype.jwt_claim(claim_path text) RETURNS jsonb AS $$
  SELECT _supatype.jwt_claims() #> string_to_array(claim_path, '.');
$$ LANGUAGE sql STABLE;

-- jwt_claim_text(path): the same claim as text, for scalar comparisons.
CREATE OR REPLACE FUNCTION _supatype.jwt_claim_text(claim_path text) RETURNS text AS $$
  SELECT _supatype.jwt_claims() #>> string_to_array(claim_path, '.');
$$ LANGUAGE sql STABLE;

DO $claims_access$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA "_supatype" TO anon';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claims() TO anon';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_uid() TO anon';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_role() TO anon';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claim(text) TO anon';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claim_text(text) TO anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA "_supatype" TO authenticated';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claims() TO authenticated';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_uid() TO authenticated';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_role() TO authenticated';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claim(text) TO authenticated';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claim_text(text) TO authenticated';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA "_supatype" TO service_role';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claims() TO service_role';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_uid() TO service_role';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_role() TO service_role';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claim(text) TO service_role';
    EXECUTE 'GRANT EXECUTE ON FUNCTION "_supatype".jwt_claim_text(text) TO service_role';
  END IF;
END
$claims_access$;

-- auth.* aliases of the claim readers, for hand-written rules (project: )
CREATE SCHEMA IF NOT EXISTS auth;

DO $auth_schema_usage$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA "auth" TO anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA "auth" TO authenticated';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'service_role') THEN
    EXECUTE 'GRANT USAGE ON SCHEMA "auth" TO service_role';
  END IF;
END
$auth_schema_usage$;

DO $auth_alias$
DECLARE
  existing pg_catalog.regprocedure := pg_catalog.to_regprocedure('"auth".jwt()');
  may boolean;
BEGIN
  IF existing IS NULL THEN
    may := pg_catalog.has_schema_privilege('auth', 'CREATE');
  ELSE
    SELECT pg_catalog.pg_has_role(proowner, 'USAGE') INTO may FROM pg_catalog.pg_proc
      WHERE oid = existing::pg_catalog.oid;
  END IF;
  IF may THEN
    EXECUTE 'CREATE OR REPLACE FUNCTION auth.jwt() RETURNS jsonb AS $$
  SELECT _supatype.jwt_claims();
$$ LANGUAGE sql STABLE;';
  ELSE
    RAISE NOTICE 'skipping "auth".jwt(): another role owns it, and this one cannot replace it';
  END IF;
END
$auth_alias$;

DO $auth_alias$
DECLARE
  existing pg_catalog.regprocedure := pg_catalog.to_regprocedure('"auth".uid()');
  may boolean;
BEGIN
  IF existing IS NULL THEN
    may := pg_catalog.has_schema_privilege('auth', 'CREATE');
  ELSE
    SELECT pg_catalog.pg_has_role(proowner, 'USAGE') INTO may FROM pg_catalog.pg_proc
      WHERE oid = existing::pg_catalog.oid;
  END IF;
  IF may THEN
    EXECUTE 'CREATE OR REPLACE FUNCTION auth.uid() RETURNS uuid AS $$
  SELECT _supatype.jwt_uid();
$$ LANGUAGE sql STABLE;';
  ELSE
    RAISE NOTICE 'skipping "auth".uid(): another role owns it, and this one cannot replace it';
  END IF;
END
$auth_alias$;

DO $auth_alias$
DECLARE
  existing pg_catalog.regprocedure := pg_catalog.to_regprocedure('"auth".role()');
  may boolean;
BEGIN
  IF existing IS NULL THEN
    may := pg_catalog.has_schema_privilege('auth', 'CREATE');
  ELSE
    SELECT pg_catalog.pg_has_role(proowner, 'USAGE') INTO may FROM pg_catalog.pg_proc
      WHERE oid = existing::pg_catalog.oid;
  END IF;
  IF may THEN
    EXECUTE 'CREATE OR REPLACE FUNCTION auth.role() RETURNS text AS $$
  SELECT _supatype.jwt_role();
$$ LANGUAGE sql STABLE;';
  ELSE
    RAISE NOTICE 'skipping "auth".role(): another role owns it, and this one cannot replace it';
  END IF;
END
$auth_alias$;

DO $auth_alias$
DECLARE
  existing pg_catalog.regprocedure := pg_catalog.to_regprocedure('"auth".email()');
  may boolean;
BEGIN
  IF existing IS NULL THEN
    may := pg_catalog.has_schema_privilege('auth', 'CREATE');
  ELSE
    SELECT pg_catalog.pg_has_role(proowner, 'USAGE') INTO may FROM pg_catalog.pg_proc
      WHERE oid = existing::pg_catalog.oid;
  END IF;
  IF may THEN
    EXECUTE 'CREATE OR REPLACE FUNCTION auth.email() RETURNS text AS $$
  SELECT COALESCE(_supatype.jwt_claims() ->> ''email'', '''');
$$ LANGUAGE sql STABLE;';
  ELSE
    RAISE NOTICE 'skipping "auth".email(): another role owns it, and this one cannot replace it';
  END IF;
END
$auth_alias$;

DO $auth_alias$
DECLARE
  existing pg_catalog.regprocedure := pg_catalog.to_regprocedure('"auth".claim(text)');
  may boolean;
BEGIN
  IF existing IS NULL THEN
    may := pg_catalog.has_schema_privilege('auth', 'CREATE');
  ELSE
    SELECT pg_catalog.pg_has_role(proowner, 'USAGE') INTO may FROM pg_catalog.pg_proc
      WHERE oid = existing::pg_catalog.oid;
  END IF;
  IF may THEN
    EXECUTE 'CREATE OR REPLACE FUNCTION auth.claim(claim_path text) RETURNS jsonb AS $$
  SELECT _supatype.jwt_claim(claim_path);
$$ LANGUAGE sql STABLE;';
  ELSE
    RAISE NOTICE 'skipping "auth".claim(text): another role owns it, and this one cannot replace it';
  END IF;
END
$auth_alias$;

DO $auth_alias$
DECLARE
  existing pg_catalog.regprocedure := pg_catalog.to_regprocedure('"auth".claim_text(text)');
  may boolean;
BEGIN
  IF existing IS NULL THEN
    may := pg_catalog.has_schema_privilege('auth', 'CREATE');
  ELSE
    SELECT pg_catalog.pg_has_role(proowner, 'USAGE') INTO may FROM pg_catalog.pg_proc
      WHERE oid = existing::pg_catalog.oid;
  END IF;
  IF may THEN
    EXECUTE 'CREATE OR REPLACE FUNCTION auth.claim_text(claim_path text) RETURNS text AS $$
  SELECT _supatype.jwt_claim_text(claim_path);
$$ LANGUAGE sql STABLE;';
  ELSE
    RAISE NOTICE 'skipping "auth".claim_text(text): another role owns it, and this one cannot replace it';
  END IF;
END
$auth_alias$;

-- auth.roles(): the `roles` claim as a text array.
DO $auth_alias$
DECLARE
  existing pg_catalog.regprocedure := pg_catalog.to_regprocedure('"auth".roles()');
  may boolean;
BEGIN
  IF existing IS NULL THEN
    may := pg_catalog.has_schema_privilege('auth', 'CREATE');
  ELSE
    SELECT pg_catalog.pg_has_role(proowner, 'USAGE') INTO may FROM pg_catalog.pg_proc
      WHERE oid = existing::pg_catalog.oid;
  END IF;
  IF may THEN
    EXECUTE 'CREATE OR REPLACE FUNCTION auth.roles() RETURNS text[]
  LANGUAGE sql STABLE AS $$
    SELECT ARRAY(
      SELECT jsonb_array_elements_text(
        COALESCE(_supatype.jwt_claims() -> ''roles'', ''[]''::jsonb)
      )
    );
  $$;';
  ELSE
    RAISE NOTICE 'skipping "auth".roles(): another role owns it, and this one cannot replace it';
  END IF;
END
$auth_alias$;

BEGIN;

SELECT pg_catalog.set_config('search_path', pg_catalog.current_setting('search_path') || ', extensions, public', true)
  WHERE NOT ARRAY['extensions', 'public']::name[] <@ pg_catalog.current_schemas(false);

-- Constraint helper functions (idempotent)
CREATE SCHEMA IF NOT EXISTS _supatype;

CREATE OR REPLACE FUNCTION _supatype.richtext_text(v jsonb)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT coalesce(string_agg(t, ''), '')
  FROM jsonb_path_query(v, 'strict $.**.text ? (@.type() == "string")') AS q(j),
       LATERAL (SELECT j #>> '{}') AS s(t)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_length_max(v jsonb, n integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(char_length(value) <= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_length_min(v jsonb, n integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(char_length(value) >= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_richtext_length_max(v jsonb, n integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(char_length(_supatype.richtext_text(value::jsonb)) <= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_richtext_length_min(v jsonb, n integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(char_length(_supatype.richtext_text(value::jsonb)) >= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_items_max(v jsonb, n integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(jsonb_array_length(value::jsonb) <= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_items_min(v jsonb, n integer)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(jsonb_array_length(value::jsonb) >= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_number_max(v jsonb, n numeric)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(value::numeric <= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_number_min(v jsonb, n numeric)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(value::numeric >= n) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_temporal_max(v jsonb, n text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(value::timestamptz <= n::timestamptz) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_temporal_min(v jsonb, n text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(value::timestamptz >= n::timestamptz) FROM jsonb_each_text(v)
$fn$;

-- Drop draft views before column changes; recreated at the end of this migration.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'draft') THEN
    EXECUTE 'DROP VIEW IF EXISTS "draft"."membership"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."tag"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."assignment"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."badge"';
  END IF;
END $$;

-- [safe] Create table: membership
CREATE TABLE IF NOT EXISTS "public"."membership" (
    "org" TEXT,
    "seat" TEXT,
    "label" TEXT,
    CONSTRAINT "membership_pkey" PRIMARY KEY ("org", "seat")
);

-- [safe] Create table: tag
CREATE TABLE IF NOT EXISTS "public"."tag" (
    "id" UUID CONSTRAINT "tag_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "name" TEXT NOT NULL
);

-- [safe] Create table: assignment
CREATE TABLE IF NOT EXISTS "public"."assignment" (
    "id" UUID CONSTRAINT "assignment_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "org" TEXT NOT NULL,
    "seat_ref" TEXT
);

-- [safe] Create table: badge
CREATE TABLE IF NOT EXISTS "public"."badge" (
    "id" UUID CONSTRAINT "badge_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "membership_org" TEXT NOT NULL,
    "membership_seat" TEXT NOT NULL,
    CONSTRAINT "badge_membership_org_membership_seat_key" UNIQUE ("membership_org", "membership_seat")
);

-- [safe] Create junction table: membership_tag
CREATE TABLE IF NOT EXISTS "public"."membership_tag" (
    "membership_org" TEXT NOT NULL,
    "membership_seat" TEXT NOT NULL,
    CONSTRAINT "membership_tag_membership_org_membership_seat_fkey" FOREIGN KEY ("membership_org", "membership_seat") REFERENCES "public"."membership" ("org", "seat") ON DELETE CASCADE,
    "tag_id" UUID NOT NULL CONSTRAINT "membership_tag_tag_id_fkey" REFERENCES "public"."tag" ("id") ON DELETE CASCADE,
    CONSTRAINT "membership_tag_pkey" PRIMARY KEY ("membership_org", "membership_seat", "tag_id")
);

-- Row-level affordance functions (PostgREST computed columns)
CREATE OR REPLACE FUNCTION "public"."can_read_membership"("membership" "public"."membership", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "membership";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_membership"("public"."membership", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_membership"("public"."membership", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_membership"("membership" "public"."membership", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "membership";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_membership"("public"."membership", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_membership"("public"."membership", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_membership"("membership" "public"."membership", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "membership";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_membership"("public"."membership", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_membership"("public"."membership", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_membership"("membership" "public"."membership", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "membership";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_membership"("public"."membership", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_membership"("public"."membership", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_tag"("tag" "public"."tag", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tag";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_tag"("public"."tag", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_tag"("public"."tag", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_tag"("tag" "public"."tag", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tag";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_tag"("public"."tag", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_tag"("public"."tag", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_tag"("tag" "public"."tag", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tag";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_tag"("public"."tag", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_tag"("public"."tag", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_tag"("tag" "public"."tag", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tag";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_tag"("public"."tag", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_tag"("public"."tag", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_assignment"("assignment" "public"."assignment", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "assignment";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_assignment"("public"."assignment", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_assignment"("public"."assignment", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_assignment"("assignment" "public"."assignment", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "assignment";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_assignment"("public"."assignment", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_assignment"("public"."assignment", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_assignment"("assignment" "public"."assignment", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "assignment";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_assignment"("public"."assignment", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_assignment"("public"."assignment", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_assignment"("assignment" "public"."assignment", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "assignment";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_assignment"("public"."assignment", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_assignment"("public"."assignment", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_badge"("badge" "public"."badge", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "badge";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_badge"("public"."badge", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_badge"("public"."badge", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_badge"("badge" "public"."badge", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "badge";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_badge"("public"."badge", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_badge"("public"."badge", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_badge"("badge" "public"."badge", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "badge";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_badge"("public"."badge", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_badge"("public"."badge", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_badge"("badge" "public"."badge", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "badge";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_badge"("public"."badge", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_badge"("public"."badge", boolean) TO anon, authenticated, service_role;

-- Private realtime channels: access functions, mode, outbox and realtime_send
CREATE TABLE IF NOT EXISTS "_supatype"."realtime_outbox" (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  topic text NOT NULL,
  event text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  sender uuid,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE "_supatype"."realtime_outbox" ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON "_supatype"."realtime_outbox" FROM PUBLIC, anon;
GRANT INSERT, SELECT, DELETE ON "_supatype"."realtime_outbox" TO authenticated;
GRANT ALL ON "_supatype"."realtime_outbox" TO service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_access"(topic text)
  RETURNS TABLE (channel text, pattern text, fits boolean, param_error text, can_join boolean, can_send boolean, can_track boolean) LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '' AS $rt$
#variable_conflict use_column
BEGIN
  IF pg_catalog.char_length($1) > 255 THEN
    RETURN;
  END IF;

  RETURN;
END;
$rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_access"(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_access"(text) TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_mode"()
  RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $rt$ SELECT 'open'::text $rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_mode"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_mode"() TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_send_checks"()
  RETURNS TABLE (channel text, checks jsonb) LANGUAGE sql STABLE SET search_path = '' AS $rt$
  SELECT NULL::text, NULL::jsonb
  WHERE FALSE
$rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_send_checks"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_send_checks"() TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_dependencies"()
  RETURNS TABLE (channel text, table_schema text, table_name text) LANGUAGE sql STABLE SET search_path = '' AS $rt$
  SELECT NULL::text, NULL::text, NULL::text
  WHERE FALSE
$rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_dependencies"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_dependencies"() TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_content_ok"(channel text, event text, payload jsonb)
  RETURNS boolean LANGUAGE sql STABLE SET search_path = '' AS $rt$ SELECT TRUE $rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_content_ok"(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_content_ok"(text, text, jsonb) TO authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_send_refusal"(topic text, event text, payload jsonb)
  RETURNS text LANGUAGE sql STABLE SECURITY INVOKER SET search_path = '' AS $rt$
  SELECT CASE
      WHEN (current_user = 'service_role' OR COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user), FALSE)) THEN NULL
      WHEN a.channel IS NULL THEN
        CASE WHEN "_supatype".realtime_channel_mode() = 'declared' THEN
          $1 || ' matches no declared channel, and this project refuses broadcast and presence on undeclared channels (realtime.channels is "declared")'
        END
      WHEN NOT a.fits THEN $1 || ' does not fit ' || a.pattern || ': ' || a.param_error
      WHEN a.can_send IS NULL THEN a.channel || ' declares no send rule, so only the service role may broadcast on ' || $1
      WHEN NOT a.can_send THEN 'not allowed to broadcast on ' || $1 || ': the send rule of ' || a.channel || ' denied it'
      WHEN NOT "_supatype".realtime_channel_content_ok(a.channel, $2, $3) THEN
        'not allowed to broadcast ' || $2 || ' on ' || $1 || ': the send rule of ' || a.channel || ' refused the payload'
    END
    FROM (SELECT 1) AS one
    LEFT JOIN "_supatype".realtime_channel_access($1) AS a ON TRUE
  $rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_send_refusal"(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_send_refusal"(text, text, jsonb) TO authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_send"(topic text, event text, payload jsonb DEFAULT '{}'::jsonb)
  RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = '' AS $rt$
DECLARE
  refusal text := "_supatype".realtime_send_refusal(topic, event, payload);
BEGIN
  IF refusal IS NOT NULL THEN
    RAISE EXCEPTION '%', refusal USING ERRCODE = '42501';
  END IF;
  INSERT INTO "_supatype"."realtime_outbox" (topic, event, payload, sender)
    VALUES (topic, event, payload, "_supatype".jwt_uid());
END;
$rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_send"(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_send"(text, text, jsonb) TO authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_outbox_delete_row"()
  RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = '' AS $rt$
BEGIN
  DELETE FROM "_supatype"."realtime_outbox" WHERE id = NEW.id;
  RETURN NULL;
END;
$rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_outbox_delete_row"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_outbox_delete_row"() TO authenticated, service_role;
DO $rt_policy$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = '"_supatype"."realtime_outbox"'::regclass AND polname = 'realtime_outbox_insert') THEN
    ALTER POLICY "realtime_outbox_insert" ON "_supatype"."realtime_outbox" TO authenticated WITH CHECK ("_supatype".realtime_send_refusal(topic, event, payload) IS NULL AND sender IS NOT DISTINCT FROM (SELECT "_supatype".jwt_uid()));
  ELSE
    CREATE POLICY "realtime_outbox_insert" ON "_supatype"."realtime_outbox" AS PERMISSIVE FOR INSERT TO authenticated WITH CHECK ("_supatype".realtime_send_refusal(topic, event, payload) IS NULL AND sender IS NOT DISTINCT FROM (SELECT "_supatype".jwt_uid()));
  END IF;
END;
$rt_policy$;
DO $rt_policy$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = '"_supatype"."realtime_outbox"'::regclass AND polname = 'realtime_outbox_select') THEN
    ALTER POLICY "realtime_outbox_select" ON "_supatype"."realtime_outbox" TO authenticated USING (sender IS NOT DISTINCT FROM (SELECT "_supatype".jwt_uid()));
  ELSE
    CREATE POLICY "realtime_outbox_select" ON "_supatype"."realtime_outbox" AS PERMISSIVE FOR SELECT TO authenticated USING (sender IS NOT DISTINCT FROM (SELECT "_supatype".jwt_uid()));
  END IF;
END;
$rt_policy$;
DO $rt_policy$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = '"_supatype"."realtime_outbox"'::regclass AND polname = 'realtime_outbox_delete') THEN
    ALTER POLICY "realtime_outbox_delete" ON "_supatype"."realtime_outbox" TO authenticated USING (sender IS NOT DISTINCT FROM (SELECT "_supatype".jwt_uid()));
  ELSE
    CREATE POLICY "realtime_outbox_delete" ON "_supatype"."realtime_outbox" AS PERMISSIVE FOR DELETE TO authenticated USING (sender IS NOT DISTINCT FROM (SELECT "_supatype".jwt_uid()));
  END IF;
END;
$rt_policy$;
DO $rt_policy$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = '"_supatype"."realtime_outbox"'::regclass AND polname = 'realtime_outbox_service') THEN
    ALTER POLICY "realtime_outbox_service" ON "_supatype"."realtime_outbox" TO service_role USING (TRUE);
  ELSE
    CREATE POLICY "realtime_outbox_service" ON "_supatype"."realtime_outbox" AS PERMISSIVE FOR ALL TO service_role USING (TRUE);
  END IF;
END;
$rt_policy$;
DO $rt_trigger$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid = '"_supatype"."realtime_outbox"'::regclass AND tgname = 'realtime_outbox_delete_row'
      AND tgfoid = '"_supatype"."realtime_outbox_delete_row"'::regproc AND tgenabled = 'A' AND tgtype = 5
  ) THEN
    CREATE OR REPLACE TRIGGER "realtime_outbox_delete_row" AFTER INSERT ON "_supatype"."realtime_outbox"
      FOR EACH ROW EXECUTE FUNCTION "_supatype"."realtime_outbox_delete_row"();
    ALTER TABLE "_supatype"."realtime_outbox" ENABLE ALWAYS TRIGGER "realtime_outbox_delete_row";
  END IF;
END;
$rt_trigger$;

-- reconciled objects
CREATE SCHEMA IF NOT EXISTS "_platform";
CREATE SCHEMA IF NOT EXISTS "supatype";
ALTER TABLE "public"."assignment" ADD CONSTRAINT "assignment_org_seat_ref_fkey" FOREIGN KEY ("org", "seat_ref") REFERENCES "public"."membership" ("org", "seat") ON DELETE SET NULL ("seat_ref") ON UPDATE CASCADE;
ALTER TABLE "public"."badge" ADD CONSTRAINT "badge_membership_org_membership_seat_fkey" FOREIGN KEY ("membership_org", "membership_seat") REFERENCES "public"."membership" ("org", "seat") ON DELETE CASCADE ON UPDATE CASCADE;
CREATE OR REPLACE FUNCTION _platform.key_guard_membership()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION USING
    ERRCODE = 'P0001',
    MESSAGE = 'Cannot change org, seat on "membership": it is the record''s key',
    DETAIL = 'A record''s key stays the value it was created with',
    HINT = 'Create a new record with the new value instead',
    TABLE = 'membership',
    COLUMN = 'org';
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = '';

CREATE OR REPLACE FUNCTION _platform.set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.slugify(val TEXT)
RETURNS TEXT AS $$
BEGIN
  RETURN lower(
    regexp_replace(
      regexp_replace(
        unaccent(trim(val)),
        '[^a-zA-Z0-9\s-]', '', 'g'
      ),
      '[\s-]+', '-', 'g'
    )
  );
END;
$$ LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, extensions, public;

CREATE OR REPLACE FUNCTION _platform.studio_guard_assignment()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."assignment" AS stored WHERE stored."id" = NEW."id") THEN
      RETURN NEW;
    END IF;
    NEW."id" := gen_random_uuid();
    RETURN NEW;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" THEN
    changed := changed || 'id'::text;
  END IF;
  IF cardinality(changed) > 0 THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "assignment": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'assignment',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

CREATE OR REPLACE FUNCTION _platform.studio_guard_badge()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."badge" AS stored WHERE stored."id" = NEW."id") THEN
      RETURN NEW;
    END IF;
    NEW."id" := gen_random_uuid();
    RETURN NEW;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" THEN
    changed := changed || 'id'::text;
  END IF;
  IF cardinality(changed) > 0 THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "badge": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'badge',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

CREATE OR REPLACE FUNCTION _platform.studio_guard_tag()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."tag" AS stored WHERE stored."id" = NEW."id") THEN
      RETURN NEW;
    END IF;
    NEW."id" := gen_random_uuid();
    RETURN NEW;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" THEN
    changed := changed || 'id'::text;
  END IF;
  IF cardinality(changed) > 0 THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "tag": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'tag',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = '';

CREATE OR REPLACE TRIGGER "assignment_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."assignment"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_assignment();

CREATE OR REPLACE TRIGGER "badge_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."badge"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_badge();

CREATE OR REPLACE TRIGGER "membership_key_guard_trigger"
BEFORE UPDATE OF "org", "seat" ON "public"."membership"
FOR EACH ROW
WHEN (OLD."org" IS DISTINCT FROM NEW."org" OR OLD."seat" IS DISTINCT FROM NEW."seat") EXECUTE FUNCTION _platform.key_guard_membership();

CREATE OR REPLACE TRIGGER "tag_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."tag"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_tag();

CREATE POLICY "assignment_studio_read" ON "public"."assignment"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "assignment_studio_write" ON "public"."assignment"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "badge_studio_read" ON "public"."badge"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "badge_studio_write" ON "public"."badge"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "membership_studio_read" ON "public"."membership"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "membership_studio_write" ON "public"."membership"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "membership_tag_select" ON "public"."membership_tag"
FOR SELECT USING (
    EXISTS (SELECT 1 FROM "public"."membership" WHERE "membership"."org" = "membership_tag"."membership_org" AND "membership"."seat" = "membership_tag"."membership_seat")
    AND EXISTS (SELECT 1 FROM "public"."tag" WHERE "tag"."id" = "membership_tag"."tag_id")
  );
CREATE POLICY "membership_tag_studio_read" ON "public"."membership_tag"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "membership_tag_studio_write" ON "public"."membership_tag"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "tag_studio_read" ON "public"."tag"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "tag_studio_write" ON "public"."tag"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
ALTER TABLE "public"."assignment" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."badge" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."membership" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."membership_tag" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."tag" ENABLE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON "public"."assignment" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."assignment" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."assignment" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."badge" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."badge" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."badge" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."membership" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."membership" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."membership" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."membership_tag" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."membership_tag" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."membership_tag" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."tag" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."tag" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."tag" FROM authenticated';
  END IF;
END
$grants$;
ALTER TABLE "public"."assignment" REPLICA IDENTITY FULL;
ALTER TABLE "public"."badge" REPLICA IDENTITY FULL;
ALTER TABLE "public"."membership" REPLICA IDENTITY FULL;
ALTER TABLE "public"."membership_tag" REPLICA IDENTITY FULL;
ALTER TABLE "public"."tag" REPLICA IDENTITY FULL;

-- GraphQL relation names, as the schema declares them
DO $graphql_names$
DECLARE
  k record;
  wanted text;
BEGIN
  FOR k IN
    SELECT c.conname, c.conrelid::regclass AS rel,
           obj_description(c.oid, 'pg_constraint') AS old, d.directive
    FROM (VALUES
      ('"public"."assignment"', ARRAY['org', 'seat_ref']::text[], '@graphql({"foreign_name":"membership","local_name":"assignments"})'),
      ('"public"."badge"', ARRAY['membership_org', 'membership_seat']::text[], '@graphql({"foreign_name":"membership"})')
    ) AS d(rel, cols, directive)
    JOIN pg_constraint c ON c.conrelid = to_regclass(d.rel) AND c.contype = 'f'
     AND c.conkey = ARRAY(SELECT a.attnum FROM unnest(d.cols) WITH ORDINALITY AS u(col, ord)
                          JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attname = u.col
                          ORDER BY u.ord)
  LOOP
    SELECT concat_ws(E'\n', string_agg(l.line, E'\n' ORDER BY l.n), k.directive) INTO wanted
      FROM regexp_split_to_table(k.old, E'\n') WITH ORDINALITY AS l(line, n)
     WHERE l.line NOT LIKE '@graphql(%';
    IF wanted IS DISTINCT FROM k.old THEN
      EXECUTE format('COMMENT ON CONSTRAINT %I ON %s IS %L', k.conname, k.rel, wanted);
    END IF;
  END LOOP;
END
$graphql_names$;

COMMIT;