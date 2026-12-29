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

CREATE OR REPLACE FUNCTION _supatype.localized_matches(v jsonb, pattern text)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(value ~* pattern) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_in(v jsonb, allowed text[])
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
  SELECT bool_and(value = ANY (allowed)) FROM jsonb_each_text(v)
$fn$;

CREATE OR REPLACE FUNCTION _supatype.localized_from_text(v text, locale text)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE STRICT AS $fn$
BEGIN
  IF jsonb_typeof(v::jsonb) = 'object' THEN RETURN v::jsonb; END IF;
  RETURN jsonb_build_object(locale, v);
EXCEPTION WHEN data_exception THEN
  RETURN jsonb_build_object(locale, v);
END;
$fn$;

-- Drop draft views before column changes; recreated at the end of this migration.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'draft') THEN
    EXECUTE 'DROP VIEW IF EXISTS "draft"."users"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."categories"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."posts"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."comments"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."tags"';
  END IF;
END $$;

-- [safe] Create table: users
CREATE TABLE IF NOT EXISTS "public"."users" (
    "id" UUID CONSTRAINT "users_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "email" TEXT NOT NULL CONSTRAINT "users_email_key" UNIQUE CONSTRAINT "users_email_check" CHECK ("email" ~* '^[^@]+@[^@]+\.[^@]+$'),
    "name" TEXT NOT NULL,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: categories
CREATE TABLE IF NOT EXISTS "public"."categories" (
    "id" UUID CONSTRAINT "categories_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "name" TEXT NOT NULL CONSTRAINT "categories_name_key" UNIQUE,
    "slug" TEXT NOT NULL CONSTRAINT "categories_slug_key" UNIQUE,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: posts
CREATE TABLE IF NOT EXISTS "public"."posts" (
    "id" UUID CONSTRAINT "posts_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "title" TEXT NOT NULL,
    "slug" TEXT NOT NULL CONSTRAINT "posts_slug_key" UNIQUE,
    "content" JSONB NOT NULL,
    "author_id" UUID,
    "category_id" UUID,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS "posts_author_id_idx" ON "public"."posts" USING btree ("author_id");

-- [safe] Create table: comments
CREATE TABLE IF NOT EXISTS "public"."comments" (
    "id" UUID CONSTRAINT "comments_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "body" TEXT NOT NULL,
    "post_id" UUID,
    "author_id" UUID,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: tags
CREATE TABLE IF NOT EXISTS "public"."tags" (
    "id" UUID CONSTRAINT "tags_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "name" TEXT NOT NULL CONSTRAINT "tags_name_key" UNIQUE
);

-- Row-level affordance functions (PostgREST computed columns)
CREATE OR REPLACE FUNCTION "public"."can_read_users"("users" "public"."users", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "users";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_users"("public"."users", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_users"("public"."users", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_users"("users" "public"."users", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "users";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_users"("public"."users", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_users"("public"."users", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_users"("users" "public"."users", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "users";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_users"("public"."users", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_users"("public"."users", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_users"("users" "public"."users", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "users";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_users"("public"."users", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_users"("public"."users", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_categories"("categories" "public"."categories", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "categories";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_categories"("public"."categories", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_categories"("public"."categories", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_categories"("categories" "public"."categories", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "categories";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_categories"("public"."categories", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_categories"("public"."categories", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_categories"("categories" "public"."categories", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "categories";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_categories"("public"."categories", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_categories"("public"."categories", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_categories"("categories" "public"."categories", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "categories";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_categories"("public"."categories", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_categories"("public"."categories", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_posts"("posts" "public"."posts", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "posts";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_posts"("public"."posts", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_posts"("public"."posts", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_posts"("posts" "public"."posts", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "posts";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_posts"("public"."posts", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_posts"("public"."posts", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_posts"("posts" "public"."posts", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "posts";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_posts"("public"."posts", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_posts"("public"."posts", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_posts"("posts" "public"."posts", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "posts";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_posts"("public"."posts", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_posts"("public"."posts", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_comments"("comments" "public"."comments", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "comments";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_comments"("public"."comments", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_comments"("public"."comments", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_comments"("comments" "public"."comments", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "comments";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_comments"("public"."comments", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_comments"("public"."comments", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_comments"("comments" "public"."comments", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "comments";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_comments"("public"."comments", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_comments"("public"."comments", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_comments"("comments" "public"."comments", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "comments";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_comments"("public"."comments", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_comments"("public"."comments", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_tags"("tags" "public"."tags", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tags";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_tags"("public"."tags", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_tags"("public"."tags", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_tags"("tags" "public"."tags", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tags";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_tags"("public"."tags", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_tags"("public"."tags", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_tags"("tags" "public"."tags", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tags";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_tags"("public"."tags", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_tags"("public"."tags", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_tags"("tags" "public"."tags", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "tags";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_tags"("public"."tags", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_tags"("public"."tags", boolean) TO anon, authenticated, service_role;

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
  RETURNS TABLE (channel text, pattern text, fits boolean, param_error text, can_join boolean, can_send boolean, can_track boolean) LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $rt$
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
  RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $rt$ SELECT 'open'::text $rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_mode"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_mode"() TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_send_checks"()
  RETURNS TABLE (channel text, checks jsonb) LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $rt$
  SELECT NULL::text, NULL::jsonb
  WHERE FALSE
$rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_send_checks"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_send_checks"() TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_dependencies"()
  RETURNS TABLE (channel text, table_schema text, table_name text) LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $rt$
  SELECT NULL::text, NULL::text, NULL::text
  WHERE FALSE
$rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_dependencies"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_dependencies"() TO anon, authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_channel_content_ok"(channel text, event text, payload jsonb)
  RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $rt$ SELECT TRUE $rt$;
REVOKE ALL ON FUNCTION "_supatype"."realtime_channel_content_ok"(text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."realtime_channel_content_ok"(text, text, jsonb) TO authenticated, service_role;
CREATE OR REPLACE FUNCTION "_supatype"."realtime_send_refusal"(topic text, event text, payload jsonb)
  RETURNS text LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $rt$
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
  RETURNS void LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $rt$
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
  RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $rt$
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

-- Adding to a number in one step
CREATE SCHEMA IF NOT EXISTS "_supatype";
CREATE SCHEMA IF NOT EXISTS "supatype";
GRANT USAGE ON SCHEMA "_supatype" TO anon, authenticated, service_role;
GRANT USAGE ON SCHEMA "supatype" TO anon, authenticated, service_role;

CREATE TABLE IF NOT EXISTS _supatype.counted_models (
    "table_name" TEXT PRIMARY KEY,
    "schema_name" TEXT NOT NULL,
    "model_name" TEXT NOT NULL,
    "primary_key" TEXT NOT NULL,
    "primary_key_type" TEXT NOT NULL,
    -- Column name to the type an add to it is made as.
    "counted_columns" JSONB NOT NULL DEFAULT '{}',
    "drafts" BOOLEAN NOT NULL,
    -- What the function writes and reads through: the table, or under tier 2 its `api` view.
    "write_schema" TEXT NOT NULL,
    "write_relation" TEXT NOT NULL
);

ALTER TABLE "_supatype"."counted_models" ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON "_supatype"."counted_models" FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON "_supatype"."counted_models" TO anon, authenticated, service_role;
DO $inc_policy$
DECLARE
  stray record;
BEGIN
  FOR stray IN SELECT polname, polcmd, polpermissive FROM pg_catalog.pg_policy WHERE polrelid = '"_supatype"."counted_models"'::regclass LOOP
    IF stray.polname <> 'counted_models_reachable' OR stray.polcmd <> 'r' OR NOT stray.polpermissive THEN
      EXECUTE format('DROP POLICY %I ON %s', stray.polname, '"_supatype"."counted_models"'::regclass);
    END IF;
  END LOOP;
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = '"_supatype"."counted_models"'::regclass AND polname = 'counted_models_reachable') THEN
    ALTER POLICY "counted_models_reachable" ON "_supatype"."counted_models" TO anon, authenticated, service_role USING (pg_catalog.has_any_column_privilege((SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = "write_schema" AND c.relname = "write_relation"), 'SELECT, INSERT, UPDATE'));
  ELSE
    CREATE POLICY "counted_models_reachable" ON "_supatype"."counted_models" AS PERMISSIVE FOR SELECT TO anon, authenticated, service_role USING (pg_catalog.has_any_column_privilege((SELECT c.oid FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = "write_schema" AND c.relname = "write_relation"), 'SELECT, INSERT, UPDATE'));
  END IF;
END;
$inc_policy$;

-- `WHERE TRUE`: `supatype/postgres` preloads the safe-update guard, which refuses an
-- unqualified DELETE outright.
DELETE FROM _supatype.counted_models WHERE TRUE;
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('categories', 'public', 'Category', 'id', 'uuid', '{}'::jsonb, false, 'public', 'categories');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('comments', 'public', 'Comment', 'id', 'uuid', '{}'::jsonb, false, 'public', 'comments');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('posts', 'public', 'Post', 'id', 'uuid', '{}'::jsonb, false, 'public', 'posts');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('tags', 'public', 'Tag', 'id', 'uuid', '{}'::jsonb, false, 'public', 'tags');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('users', 'public', 'User', 'id', 'uuid', '{}'::jsonb, false, 'public', 'users');

-- Add each delta to its column in one statement, for the one row with this key.
--
-- Runs as the caller: the table's policies, column privileges and field write rules decide. A
-- statement that raises writes nothing, so an overflow in any column leaves every column as it was.
CREATE OR REPLACE FUNCTION supatype.increment(
  model_table text, record_id text, deltas jsonb, "returning" boolean DEFAULT false)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.counted_models;
    col text;
    delta jsonb;
    amount numeric;
    kind text;
    places int;
    sets text[] := ARRAY[]::text[];
    picks text[] := ARRAY[]::text[];
    changed jsonb;
    touched bigint;
    visible boolean;
  BEGIN
    -- Read as the caller: the registry's policy hides a table the caller holds nothing on.
    SELECT * INTO entry FROM _supatype.counted_models WHERE "table_name" = model_table;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'no model for table %', model_table
        USING ERRCODE = '22023',
              HINT = 'Check the table name, that the model has a single primary key, and that the caller may use the table.';
    END IF;

    -- The key's type is spliced into statements below, so it must be one the engine writes.
    IF entry."primary_key_type" <> ALL (ARRAY['smallint', 'integer', 'bigint', 'numeric', 'double precision', 'text', 'varchar', 'bpchar', 'uuid', 'boolean', 'date', 'timestamp', 'timestamptz']) THEN
      RAISE EXCEPTION 'the key of % is of a type increment does not use: %', model_table, entry."primary_key_type"
        USING ERRCODE = 'XX000';
    END IF;

    IF entry."drafts" THEN
      RAISE EXCEPTION 'model % has drafts, so its numbers change through a draft', entry."model_name"
        USING ERRCODE = '22023',
              HINT = 'Save a draft with supatype.create_draft, then publish it.';
    END IF;

    IF jsonb_typeof(deltas) IS DISTINCT FROM 'object' OR deltas = '{}'::jsonb THEN
      RAISE EXCEPTION 'increment takes a JSON object of column to number'
        USING ERRCODE = '22023',
              HINT = 'For example {"points": 5}.';
    END IF;

    FOR col, delta IN SELECT d.key, d.value FROM jsonb_each(deltas) AS d ORDER BY d.key LOOP
      IF jsonb_typeof(delta) IS DISTINCT FROM 'number' THEN
        RAISE EXCEPTION 'increment needs a number for %', col USING ERRCODE = '22023';
      END IF;
      kind := entry."counted_columns" ->> col;
      IF kind IS NULL THEN
        RAISE EXCEPTION '% is not a number column of %', col, model_table
          USING ERRCODE = '22023',
                HINT = 'Name a number column of the model, other than its primary key.';
      END IF;
      -- The type is spliced into the statement below, so it must be one the engine writes.
      IF kind !~ '^(smallint|integer|bigint|double precision|numeric(\(\d+(,\d+)?\))?)$' THEN
        RAISE EXCEPTION 'the column % of % is of a type increment does not add to: %', col, model_table, kind
          USING ERRCODE = 'XX000';
      END IF;
      amount := (delta #>> '{}')::numeric;
      -- The decimal places the column keeps: none for a whole number type, unlimited for the rest.
      places := CASE WHEN kind IN ('smallint', 'integer', 'bigint') THEN 0
                     WHEN kind LIKE 'numeric(%' THEN COALESCE((regexp_match(kind, ',(\d+)\)$'))[1]::int, 0) END;
      IF places = 0 AND amount <> trunc(amount) THEN
        RAISE EXCEPTION 'increment needs a number for %, a whole number because the column is %', col, kind
          USING ERRCODE = '22023';
      ELSIF places > 0 AND amount <> round(amount, places) THEN
        RAISE EXCEPTION 'increment needs a number for %, with at most % decimal places because the column keeps %', col, places, places
          USING ERRCODE = '22023';
      END IF;
      sets := sets || CASE WHEN kind = 'double precision'
        THEN format('%I = COALESCE(%I, 0) + ($2 ->> %L)::numeric::double precision', col, col, col)
        ELSE format('%I = (COALESCE(%I, 0)::numeric + ($2 ->> %L)::numeric)::%s', col, col, col, kind) END;
      picks := picks || format('%L, t.%I', col, col);
    END LOOP;

    -- The row is locked in a statement of its own, so the UPDATE below takes a new snapshot and adds
    -- to the latest committed value. A write through a view's INSTEAD OF trigger (a model with a
    -- field rule, under tier 2) takes no lock and re-reads nothing itself, and would lose an add.
    -- Locking as the caller keeps every answer as it was: a row the caller cannot see or change is
    -- not locked, and the UPDATE finds nothing there either.
    EXECUTE format('SELECT 1 FROM %I.%I AS t WHERE t.%I = $1::%s FOR UPDATE',
      entry."write_schema", entry."write_relation", entry."primary_key", entry."primary_key_type")
      USING record_id;

    EXECUTE format(
      'UPDATE %I.%I AS t SET %s WHERE t.%I = $1::%s RETURNING jsonb_build_object(%s)',
      entry."write_schema", entry."write_relation", array_to_string(sets, ', '),
      entry."primary_key", entry."primary_key_type", array_to_string(picks, ', '))
      INTO changed USING record_id, deltas;
    GET DIAGNOSTICS touched = ROW_COUNT;

    IF touched = 0 THEN
      EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I AS t WHERE t.%I = $1::%s)',
        entry."write_schema", entry."write_relation", entry."primary_key", entry."primary_key_type")
        INTO visible USING record_id;
      IF NOT visible THEN
        RAISE EXCEPTION 'no such record % in %', record_id, model_table USING ERRCODE = '02000';
      END IF;
      RAISE EXCEPTION 'not permitted to change % in %', record_id, model_table USING ERRCODE = '42501';
    END IF;

    -- The new value of an add is never NULL, so a NULL here is a column masked from this caller.
    FOR col IN SELECT d.key FROM jsonb_each(changed) AS d WHERE d.value = 'null'::jsonb ORDER BY d.key LOOP
      RAISE EXCEPTION 'not permitted to read % of %', col, model_table
        USING ERRCODE = '42501',
              HINT = 'A field read rule hides this column from the caller, so an add to it would change nothing they could see.';
    END LOOP;

    IF "returning" THEN
      RETURN changed;
    END IF;
    RETURN NULL;
  END;
  $fn$;

REVOKE ALL ON FUNCTION supatype.increment(text, text, jsonb, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION supatype.increment(text, text, jsonb, boolean)
  TO anon, authenticated, service_role;

-- reconciled objects
CREATE SCHEMA IF NOT EXISTS "_platform";
ALTER TABLE "public"."comments" ADD CONSTRAINT "comments_author_id_fkey" FOREIGN KEY ("author_id") REFERENCES "public"."users" ("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "public"."comments" ADD CONSTRAINT "comments_post_id_fkey" FOREIGN KEY ("post_id") REFERENCES "public"."posts" ("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "public"."posts" ADD CONSTRAINT "posts_author_id_fkey" FOREIGN KEY ("author_id") REFERENCES "public"."users" ("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "public"."posts" ADD CONSTRAINT "posts_category_id_fkey" FOREIGN KEY ("category_id") REFERENCES "public"."categories" ("id") ON DELETE SET NULL ON UPDATE CASCADE;
CREATE OR REPLACE FUNCTION _platform.normalise_posts_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."content" := CASE WHEN NEW."content" IS NULL THEN NULL WHEN NEW."content" ? 'root' THEN NEW."content" WHEN jsonb_typeof(NEW."content") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."content" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."content") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."content") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."content"::text::text)))))) END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_categories_slug()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW."slug" IS NULL OR BTRIM(NEW."slug"::TEXT) = '' THEN
    NEW."slug" = _platform.slugify(NEW."name"::TEXT);
  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW."name" IS DISTINCT FROM OLD."name" THEN
      IF OLD."slug" IS NOT DISTINCT FROM _platform.slugify(OLD."name"::TEXT) THEN
        NEW."slug" = _platform.slugify(NEW."name"::TEXT);
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_posts_slug()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW."slug" IS NULL OR BTRIM(NEW."slug"::TEXT) = '' THEN
    NEW."slug" = _platform.slugify(NEW."title"::TEXT);
  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW."title" IS DISTINCT FROM OLD."title" THEN
      IF OLD."slug" IS NOT DISTINCT FROM _platform.slugify(OLD."title"::TEXT) THEN
        NEW."slug" = _platform.slugify(NEW."title"::TEXT);
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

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
$$ LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, extensions, public, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_categories()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."categories" AS stored WHERE stored."id" = NEW."id") THEN
      RETURN NEW;
    END IF;
    NEW."created_at" := NOW();
    NEW."id" := gen_random_uuid();
    RETURN NEW;
  END IF;
  IF NEW."created_at" IS DISTINCT FROM OLD."created_at" THEN
    changed := changed || 'created_at'::text;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" THEN
    changed := changed || 'id'::text;
  END IF;
  IF cardinality(changed) > 0 THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "categories": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'categories',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_comments()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."comments" AS stored WHERE stored."id" = NEW."id") THEN
      RETURN NEW;
    END IF;
    NEW."created_at" := NOW();
    NEW."id" := gen_random_uuid();
    RETURN NEW;
  END IF;
  IF NEW."created_at" IS DISTINCT FROM OLD."created_at" THEN
    changed := changed || 'created_at'::text;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" THEN
    changed := changed || 'id'::text;
  END IF;
  IF cardinality(changed) > 0 THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "comments": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'comments',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_posts()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."posts" AS stored WHERE stored."id" = NEW."id") THEN
      RETURN NEW;
    END IF;
    NEW."created_at" := NOW();
    NEW."id" := gen_random_uuid();
    RETURN NEW;
  END IF;
  IF NEW."created_at" IS DISTINCT FROM OLD."created_at" THEN
    changed := changed || 'created_at'::text;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" THEN
    changed := changed || 'id'::text;
  END IF;
  IF cardinality(changed) > 0 THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "posts": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'posts',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_tags()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."tags" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "tags": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'tags',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_users()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."users" AS stored WHERE stored."id" = NEW."id") THEN
      RETURN NEW;
    END IF;
    NEW."created_at" := NOW();
    NEW."id" := gen_random_uuid();
    RETURN NEW;
  END IF;
  IF NEW."created_at" IS DISTINCT FROM OLD."created_at" THEN
    changed := changed || 'created_at'::text;
  END IF;
  IF NEW."id" IS DISTINCT FROM OLD."id" THEN
    changed := changed || 'id'::text;
  END IF;
  IF cardinality(changed) > 0 THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "users": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'users',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE TRIGGER "categories_slug_trigger"
BEFORE INSERT OR UPDATE ON "public"."categories"
FOR EACH ROW EXECUTE FUNCTION _platform.set_categories_slug();

CREATE OR REPLACE TRIGGER "categories_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."categories"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_categories();

CREATE OR REPLACE TRIGGER "categories_updated_at_trigger"
BEFORE UPDATE ON "public"."categories"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "comments_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."comments"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_comments();

CREATE OR REPLACE TRIGGER "comments_updated_at_trigger"
BEFORE UPDATE ON "public"."comments"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "posts_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."posts"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_posts_rich_text();

CREATE OR REPLACE TRIGGER "posts_slug_trigger"
BEFORE INSERT OR UPDATE ON "public"."posts"
FOR EACH ROW EXECUTE FUNCTION _platform.set_posts_slug();

CREATE OR REPLACE TRIGGER "posts_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."posts"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_posts();

CREATE OR REPLACE TRIGGER "posts_updated_at_trigger"
BEFORE UPDATE ON "public"."posts"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "tags_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."tags"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_tags();

CREATE OR REPLACE TRIGGER "users_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."users"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_users();

CREATE OR REPLACE TRIGGER "users_updated_at_trigger"
BEFORE UPDATE ON "public"."users"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE POLICY "categories_studio_read" ON "public"."categories"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "categories_studio_write" ON "public"."categories"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "comments_studio_read" ON "public"."comments"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "comments_studio_write" ON "public"."comments"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "posts_studio_read" ON "public"."posts"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "posts_studio_write" ON "public"."posts"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "tags_studio_read" ON "public"."tags"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "tags_studio_write" ON "public"."tags"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "users_studio_read" ON "public"."users"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "users_studio_write" ON "public"."users"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
ALTER TABLE "public"."categories" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."comments" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."posts" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."tags" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."users" ENABLE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON "public"."categories" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."categories" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."categories" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."comments" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."comments" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."comments" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."posts" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."posts" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."posts" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."tags" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."tags" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."tags" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."users" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."users" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."users" FROM authenticated';
  END IF;
END
$grants$;
ALTER TABLE "public"."categories" REPLICA IDENTITY FULL;
ALTER TABLE "public"."comments" REPLICA IDENTITY FULL;
ALTER TABLE "public"."posts" REPLICA IDENTITY FULL;
ALTER TABLE "public"."tags" REPLICA IDENTITY FULL;
ALTER TABLE "public"."users" REPLICA IDENTITY FULL;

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
      ('"public"."posts"', 'author_id', '@graphql({"foreign_name":"authorId"})'),
      ('"public"."posts"', 'category_id', '@graphql({"foreign_name":"categoryId"})'),
      ('"public"."comments"', 'post_id', '@graphql({"foreign_name":"postId"})'),
      ('"public"."comments"', 'author_id', '@graphql({"foreign_name":"authorId"})')
    ) AS d(rel, col, directive)
    JOIN pg_constraint c ON c.conrelid = to_regclass(d.rel) AND c.contype = 'f'
    JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attname = d.col
     AND c.conkey = ARRAY[a.attnum]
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