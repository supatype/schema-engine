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

CREATE EXTENSION IF NOT EXISTS "vector" WITH SCHEMA extensions;

CREATE EXTENSION IF NOT EXISTS "postgis" WITH SCHEMA extensions;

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
    EXECUTE 'DROP VIEW IF EXISTS "draft"."page"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."speaker"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."room"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."talk"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."sponsor"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."attendee"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."ticket"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."chat_message"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."_global_site_settings"';
  END IF;
END $$;

-- [safe] Create table: page
CREATE TABLE IF NOT EXISTS "public"."page" (
    "id" UUID CONSTRAINT "page_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "title" JSONB NOT NULL,
    "slug" TEXT NOT NULL CONSTRAINT "page_slug_key" UNIQUE,
    "summary" TEXT CONSTRAINT "page_summary_bounds" CHECK (char_length("summary") <= 200),
    "body" JSONB NOT NULL CONSTRAINT "page_body_bounds" CHECK (jsonb_typeof("body") = 'array' AND jsonb_array_length("body") <= 20),
    "published_at" TIMESTAMPTZ,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS "page_body_gin_idx" ON "public"."page" USING gin ("body");

-- [safe] Create table: speaker
CREATE TABLE IF NOT EXISTS "public"."speaker" (
    "id" UUID CONSTRAINT "speaker_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "name" TEXT NOT NULL,
    "slug" TEXT NOT NULL CONSTRAINT "speaker_slug_key" UNIQUE,
    "bio" JSONB,
    "headshot" JSONB,
    "links" JSONB,
    "email" TEXT CONSTRAINT "speaker_email_check" CHECK ("email" ~* '^[^@]+@[^@]+\.[^@]+$'),
    "published_at" TIMESTAMPTZ,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: room
CREATE TABLE IF NOT EXISTS "public"."room" (
    "id" UUID CONSTRAINT "room_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "name" TEXT NOT NULL,
    "capacity" INTEGER NOT NULL CONSTRAINT "room_capacity_bounds" CHECK (("capacity" >= 10) AND ("capacity" <= 2000)),
    "location" GEOGRAPHY(POINT, 4326),
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: talk
CREATE TABLE IF NOT EXISTS "public"."talk" (
    "id" UUID CONSTRAINT "talk_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "title" TEXT NOT NULL,
    "slug" TEXT NOT NULL CONSTRAINT "talk_slug_key" UNIQUE,
    "abstract" JSONB,
    "speaker_id" UUID,
    "room_id" UUID,
    "day" DATE NOT NULL,
    "starts_at" TIMESTAMPTZ NOT NULL,
    "ends_at" TIMESTAMPTZ NOT NULL,
    "length" JSONB NOT NULL,
    "embedding" vector(384),
    "published_at" TIMESTAMPTZ,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE "public"."talk" ADD CONSTRAINT "talk_starts_at_lte_ends_at" CHECK ("starts_at" <= "ends_at");

CREATE INDEX IF NOT EXISTS "talk_day_starts_at_idx" ON "public"."talk" USING btree ("day", "starts_at");

CREATE INDEX IF NOT EXISTS "talk_starts_at_idx" ON "public"."talk" USING btree ("starts_at");

-- [safe] Create table: sponsor
CREATE TABLE IF NOT EXISTS "public"."sponsor" (
    "id" UUID CONSTRAINT "sponsor_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "name" TEXT NOT NULL CONSTRAINT "sponsor_name_key" UNIQUE,
    "tier" TEXT NOT NULL CONSTRAINT "sponsor_tier_check" CHECK ("tier" IN ('platinum', 'gold', 'community')),
    "brandColor" TEXT,
    "logo" JSONB,
    "website" TEXT CONSTRAINT "sponsor_website_check" CHECK ("website" ~* '^https?://'),
    "blurb" JSONB,
    "contactPhone" TEXT,
    "published_at" TIMESTAMPTZ,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: attendee
CREATE TABLE IF NOT EXISTS "public"."attendee" (
    "id" UUID CONSTRAINT "attendee_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "displayName" TEXT NOT NULL CONSTRAINT "attendee_displayName_bounds" CHECK (char_length("displayName") <= 80),
    "avatar" JSONB,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: ticket
CREATE TABLE IF NOT EXISTS "public"."ticket" (
    "id" UUID CONSTRAINT "ticket_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "auth_user_id" UUID,
    "attendee_id" UUID,
    "reference" TEXT NOT NULL CONSTRAINT "ticket_reference_key" UNIQUE,
    "price" JSONB NOT NULL,
    "vatRate" NUMERIC(5, 2) NOT NULL,
    "pdf" JSONB,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- [safe] Create table: chat_message
CREATE TABLE IF NOT EXISTS "public"."chat_message" (
    "id" UUID CONSTRAINT "chat_message_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "room" TEXT NOT NULL,
    "body" TEXT NOT NULL CONSTRAINT "chat_message_body_bounds" CHECK (char_length("body") <= 500),
    "auth_user_id" UUID,
    "authorName" TEXT,
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE "public"."chat_message" ADD CONSTRAINT "chat_message_body_min_length" CHECK (char_length("body") >= 2);

CREATE INDEX IF NOT EXISTS "chat_message_room_idx" ON "public"."chat_message" USING btree ("room");

-- [safe] Create table: _global_site_settings
CREATE TABLE IF NOT EXISTS "public"."_global_site_settings" (
    "id" UUID CONSTRAINT "_global_site_settings_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "conferenceName" TEXT NOT NULL,
    "tagline" JSONB,
    "venue" GEOGRAPHY(POINT, 4326),
    "supportEmail" TEXT NOT NULL CONSTRAINT "_global_site_settings_supportEmail_check" CHECK ("supportEmail" ~* '^[^@]+@[^@]+\.[^@]+$'),
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS "_global_site_settings_singleton_idx" ON "public"."_global_site_settings" ((TRUE));

-- [safe] Create versions table: page_versions
CREATE TABLE IF NOT EXISTS "public"."page_versions" (
    "id" UUID CONSTRAINT "page_versions_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "record_id" UUID NOT NULL CONSTRAINT "page_versions_record_id_fkey" REFERENCES "public"."page" ("id") ON DELETE CASCADE,
    "version" INTEGER NOT NULL,
    "status" TEXT NOT NULL CONSTRAINT "page_versions_status_check" CHECK ("status" IN ('draft', 'published')),
    "data" JSONB NOT NULL,
    -- When each locale is due to go live, if it has been scheduled.
    -- Per locale rather than one `publish_at` for the row, because publishing is per locale:
    -- a single column could not say: English at nine, the translation when it lands.
    "scheduled_locales" JSONB NOT NULL DEFAULT '{}',
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT now(),
    "created_by" UUID,
    -- Which locales this version is live for, and when each went live.
    -- One key per published locale, or the single key `*` for a model with no localized
    -- column. Publication state lives here rather than on the model's row because the
    -- column differ drops columns the schema does not declare, and rather than in a table of
    -- its own because this row already carries the policies and the guard that protect it.
    "published_locales" JSONB NOT NULL DEFAULT '{}',
    CONSTRAINT "page_versions_record_id_version_key" UNIQUE ("record_id", "version")
);

CREATE INDEX IF NOT EXISTS "page_versions_record_idx" ON "public"."page_versions" ("record_id", "version" DESC);

-- [safe] Create versions table: speaker_versions
CREATE TABLE IF NOT EXISTS "public"."speaker_versions" (
    "id" UUID CONSTRAINT "speaker_versions_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "record_id" UUID NOT NULL CONSTRAINT "speaker_versions_record_id_fkey" REFERENCES "public"."speaker" ("id") ON DELETE CASCADE,
    "version" INTEGER NOT NULL,
    "status" TEXT NOT NULL CONSTRAINT "speaker_versions_status_check" CHECK ("status" IN ('draft', 'published')),
    "data" JSONB NOT NULL,
    -- When each locale is due to go live, if it has been scheduled.
    -- Per locale rather than one `publish_at` for the row, because publishing is per locale:
    -- a single column could not say: English at nine, the translation when it lands.
    "scheduled_locales" JSONB NOT NULL DEFAULT '{}',
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT now(),
    "created_by" UUID,
    -- Which locales this version is live for, and when each went live.
    -- One key per published locale, or the single key `*` for a model with no localized
    -- column. Publication state lives here rather than on the model's row because the
    -- column differ drops columns the schema does not declare, and rather than in a table of
    -- its own because this row already carries the policies and the guard that protect it.
    "published_locales" JSONB NOT NULL DEFAULT '{}',
    CONSTRAINT "speaker_versions_record_id_version_key" UNIQUE ("record_id", "version")
);

CREATE INDEX IF NOT EXISTS "speaker_versions_record_idx" ON "public"."speaker_versions" ("record_id", "version" DESC);

-- [safe] Create versions table: talk_versions
CREATE TABLE IF NOT EXISTS "public"."talk_versions" (
    "id" UUID CONSTRAINT "talk_versions_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "record_id" UUID NOT NULL CONSTRAINT "talk_versions_record_id_fkey" REFERENCES "public"."talk" ("id") ON DELETE CASCADE,
    "version" INTEGER NOT NULL,
    "status" TEXT NOT NULL CONSTRAINT "talk_versions_status_check" CHECK ("status" IN ('draft', 'published')),
    "data" JSONB NOT NULL,
    -- When each locale is due to go live, if it has been scheduled.
    -- Per locale rather than one `publish_at` for the row, because publishing is per locale:
    -- a single column could not say: English at nine, the translation when it lands.
    "scheduled_locales" JSONB NOT NULL DEFAULT '{}',
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT now(),
    "created_by" UUID,
    -- Which locales this version is live for, and when each went live.
    -- One key per published locale, or the single key `*` for a model with no localized
    -- column. Publication state lives here rather than on the model's row because the
    -- column differ drops columns the schema does not declare, and rather than in a table of
    -- its own because this row already carries the policies and the guard that protect it.
    "published_locales" JSONB NOT NULL DEFAULT '{}',
    CONSTRAINT "talk_versions_record_id_version_key" UNIQUE ("record_id", "version")
);

CREATE INDEX IF NOT EXISTS "talk_versions_record_idx" ON "public"."talk_versions" ("record_id", "version" DESC);

-- Row-level affordance functions (PostgREST computed columns)
CREATE OR REPLACE FUNCTION "public"."can_read_page"("page" "public"."page", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT "published_at" <= (SELECT now())
      FROM (SELECT ($1).*) AS "page";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_page"("public"."page", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_page"("public"."page", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_page"("page" "public"."page", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "page";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_page"("public"."page", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_page"("public"."page", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_page"("page" "public"."page", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "page";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_page"("public"."page", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_page"("public"."page", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_page"("page" "public"."page", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "page";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_page"("public"."page", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_page"("public"."page", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_speaker"("speaker" "public"."speaker", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT "published_at" <= (SELECT now())
      FROM (SELECT ($1).*) AS "speaker";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_speaker"("public"."speaker", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_speaker"("public"."speaker", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_speaker"("speaker" "public"."speaker", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "speaker";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_speaker"("public"."speaker", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_speaker"("public"."speaker", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_speaker"("speaker" "public"."speaker", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "speaker";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_speaker"("public"."speaker", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_speaker"("public"."speaker", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_speaker"("speaker" "public"."speaker", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "speaker";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_speaker"("public"."speaker", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_speaker"("public"."speaker", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_room"("room" "public"."room", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT TRUE
      FROM (SELECT ($1).*) AS "room";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_room"("public"."room", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_room"("public"."room", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_room"("room" "public"."room", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "room";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_room"("public"."room", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_room"("public"."room", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_room"("room" "public"."room", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "room";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_room"("public"."room", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_room"("public"."room", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_room"("room" "public"."room", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "room";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_room"("public"."room", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_room"("public"."room", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_talk"("talk" "public"."talk", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT "published_at" <= (SELECT now())
      FROM (SELECT ($1).*) AS "talk";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_talk"("public"."talk", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_talk"("public"."talk", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_talk"("talk" "public"."talk", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "talk";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_talk"("public"."talk", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_talk"("public"."talk", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_talk"("talk" "public"."talk", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "talk";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_talk"("public"."talk", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_talk"("public"."talk", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_talk"("talk" "public"."talk", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "talk";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_talk"("public"."talk", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_talk"("public"."talk", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_sponsor"("sponsor" "public"."sponsor", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT "published_at" <= (SELECT now())
      FROM (SELECT ($1).*) AS "sponsor";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_sponsor"("public"."sponsor", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_sponsor"("public"."sponsor", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_sponsor"("sponsor" "public"."sponsor", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "sponsor";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_sponsor"("public"."sponsor", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_sponsor"("public"."sponsor", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_sponsor"("sponsor" "public"."sponsor", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "sponsor";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_sponsor"("public"."sponsor", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_sponsor"("public"."sponsor", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_sponsor"("sponsor" "public"."sponsor", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "sponsor";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_sponsor"("public"."sponsor", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_sponsor"("public"."sponsor", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_attendee"("attendee" "public"."attendee", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) IS NOT NULL
      FROM (SELECT ($1).*) AS "attendee";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_attendee"("public"."attendee", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_attendee"("public"."attendee", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_attendee"("attendee" "public"."attendee", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) IS NOT NULL
      FROM (SELECT ($1).*) AS "attendee";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_attendee"("public"."attendee", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_attendee"("public"."attendee", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_attendee"("attendee" "public"."attendee", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) = "id"
      FROM (SELECT ($1).*) AS "attendee";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_attendee"("public"."attendee", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_attendee"("public"."attendee", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_attendee"("attendee" "public"."attendee", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) = "id"
      FROM (SELECT ($1).*) AS "attendee";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_attendee"("public"."attendee", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_attendee"("public"."attendee", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_ticket"("ticket" "public"."ticket", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) = "auth_user_id"
      FROM (SELECT ($1).*) AS "ticket";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_ticket"("public"."ticket", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_ticket"("public"."ticket", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_ticket"("ticket" "public"."ticket", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) IS NOT NULL
      FROM (SELECT ($1).*) AS "ticket";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_ticket"("public"."ticket", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_ticket"("public"."ticket", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_ticket"("ticket" "public"."ticket", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) = "auth_user_id"
      FROM (SELECT ($1).*) AS "ticket";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_ticket"("public"."ticket", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_ticket"("public"."ticket", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_ticket"("ticket" "public"."ticket", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) = "auth_user_id"
      FROM (SELECT ($1).*) AS "ticket";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_ticket"("public"."ticket", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_ticket"("public"."ticket", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_chat_message"("chat_message" "public"."chat_message", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) IS NOT NULL
      FROM (SELECT ($1).*) AS "chat_message";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_chat_message"("public"."chat_message", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_chat_message"("public"."chat_message", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_chat_message"("chat_message" "public"."chat_message", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) IS NOT NULL
      FROM (SELECT ($1).*) AS "chat_message";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_chat_message"("public"."chat_message", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_chat_message"("public"."chat_message", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_chat_message"("chat_message" "public"."chat_message", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) = "auth_user_id"
      FROM (SELECT ($1).*) AS "chat_message";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_chat_message"("public"."chat_message", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_chat_message"("public"."chat_message", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_chat_message"("chat_message" "public"."chat_message", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_uid()) = "auth_user_id"
      FROM (SELECT ($1).*) AS "chat_message";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_chat_message"("public"."chat_message", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_chat_message"("public"."chat_message", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read__global_site_settings"("_global_site_settings" "public"."_global_site_settings", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT TRUE
      FROM (SELECT ($1).*) AS "_global_site_settings";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read__global_site_settings"("public"."_global_site_settings", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read__global_site_settings"("public"."_global_site_settings", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create__global_site_settings"("_global_site_settings" "public"."_global_site_settings", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "_global_site_settings";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create__global_site_settings"("public"."_global_site_settings", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create__global_site_settings"("public"."_global_site_settings", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update__global_site_settings"("_global_site_settings" "public"."_global_site_settings", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "_global_site_settings";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update__global_site_settings"("public"."_global_site_settings", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update__global_site_settings"("public"."_global_site_settings", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete__global_site_settings"("_global_site_settings" "public"."_global_site_settings", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT (SELECT _supatype.jwt_role()) = 'editor'
      FROM (SELECT ($1).*) AS "_global_site_settings";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete__global_site_settings"("public"."_global_site_settings", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete__global_site_settings"("public"."_global_site_settings", boolean) TO anon, authenticated, service_role;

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

-- Drafts, version history and publishing
CREATE SCHEMA IF NOT EXISTS "draft";

CREATE SCHEMA IF NOT EXISTS _supatype;

-- The API roles need to *resolve* names here, because the draft policies on the model
-- tables call helpers in this schema and a policy expression runs as the caller. Without
-- it an anonymous read of a versioned model fails `42501 permission denied for schema
-- _supatype`, on published content, which is most of what a reader asks for.
--
-- USAGE alone discloses nothing: every table here still requires its own grant and none
-- is given. Functions are the exception, and the reason for the revokes below.
GRANT USAGE ON SCHEMA _supatype TO anon, authenticated, service_role;

CREATE TABLE IF NOT EXISTS _supatype.publishing_settings (
    "singleton" BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK ("singleton"),
    "configured_visibility" TEXT[] NOT NULL DEFAULT '{}',
    "override_visibility" TEXT[],
    "preview_epoch" INTEGER NOT NULL DEFAULT 1,
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO _supatype.publishing_settings ("singleton") VALUES (TRUE)
  ON CONFLICT ("singleton") DO NOTHING;

-- Only when it actually differs, so a steady-state push does not touch `updated_at` and
-- make every push look like a settings change.
UPDATE _supatype.publishing_settings
   SET "configured_visibility" = ARRAY['admin', 'developer', 'editor']::text[], "updated_at" = now()
 WHERE "singleton" AND "configured_visibility" IS DISTINCT FROM ARRAY['admin', 'developer', 'editor']::text[];


CREATE TABLE IF NOT EXISTS _supatype.preview_links (
  "id" TEXT PRIMARY KEY,
  -- A hash, never the secret. Comparison happens in the server, in constant time.
  "secret_hash" TEXT NOT NULL,
  "scope" TEXT NOT NULL CHECK ("scope" IN ('record', 'project')),
  "model" TEXT,
  "record_id" TEXT,
  "epoch" INTEGER NOT NULL,
  "created_by" UUID,
  "created_at" TIMESTAMPTZ NOT NULL DEFAULT now(),
  "expires_at" TIMESTAMPTZ NOT NULL,
  "revoked_at" TIMESTAMPTZ,
  -- A record link that names no record would be a project link wearing the wrong label, and it
  -- would resolve to a claim matching nothing.
  CONSTRAINT "preview_links_record_is_named"
    CHECK ("scope" <> 'record' OR ("model" IS NOT NULL AND "record_id" IS NOT NULL))
);

-- Listing the live links for one record, which is what the share control asks on every open.
CREATE INDEX IF NOT EXISTS "preview_links_live_for_record"
  ON _supatype.preview_links ("model", "record_id")
  WHERE "revoked_at" IS NULL;

-- The schema grants USAGE to the API roles so draft policies can resolve their helpers, and a
-- table still needs its own grant, which this never gets. Said explicitly anyway: a project that
-- runs a blanket `GRANT ALL ON ALL TABLES IN SCHEMA` would otherwise hand out the hashes.
REVOKE ALL ON _supatype.preview_links FROM PUBLIC;
REVOKE ALL ON _supatype.preview_links FROM anon, authenticated, service_role;

CREATE TABLE IF NOT EXISTS _supatype.created_records (
  "seq" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "xact" XID8 NOT NULL,
  "model_table" TEXT NOT NULL,
  "record_id" TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS "created_records_by_transaction"
  ON _supatype.created_records ("xact", "model_table", "record_id");

REVOKE ALL ON _supatype.created_records FROM PUBLIC;
REVOKE ALL ON _supatype.created_records FROM anon, authenticated, service_role;

-- The trigger behind every drafts model's `<table>_created_note`. The first argument names the
-- table's key column.
CREATE OR REPLACE FUNCTION _supatype.note_created_record() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    INSERT INTO _supatype.created_records ("xact", "model_table", "record_id")
    VALUES (pg_current_xact_id(), TG_TABLE_NAME, to_jsonb(NEW) ->> TG_ARGV[0]);
    RETURN NULL;
  END;
  $fn$;

REVOKE ALL ON FUNCTION _supatype.note_created_record() FROM PUBLIC;

-- Whether this transaction inserted the record. Asked by each `sees_draft_<table>`.
CREATE OR REPLACE FUNCTION _supatype.created_in_this_transaction(p_table text, p_record text)
  RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM _supatype.created_records c
       WHERE c."xact" = pg_current_xact_id_if_assigned()
         AND c."model_table" = p_table
         AND c."record_id" = p_record
    );
  $fn$;

-- The key of the newest row this transaction inserted into the table, for `create_record`, which
-- inserts without `RETURNING`. Only ever a key the caller's own insert produced.
CREATE OR REPLACE FUNCTION _supatype.newest_created_record(p_table text)
  RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT c."record_id" FROM _supatype.created_records c
     WHERE c."xact" = pg_current_xact_id_if_assigned() AND c."model_table" = p_table
     ORDER BY c."seq" DESC LIMIT 1;
  $fn$;

REVOKE ALL ON FUNCTION _supatype.created_in_this_transaction(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.newest_created_record(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype.newest_created_record(text) TO authenticated, service_role;

-- The caller's user id, or NULL when the request has no subject.
--
-- A thin alias for `_supatype.jwt_uid()`, which is what it now means. It was its own implementation
-- while the user id fell back to the nil UUID for a subject-less request, and that gap was a hole
-- rather than a nicety: two kinds of request legitimately have no subject, a `service_role` call
-- and a preview link, so a draft saved through Studio was stamped with the nil UUID and every other
-- subject-less caller then satisfied `created_by = auth.uid()`.
--
-- The reader answers NULL now, so this exists only to keep the policies below reading as one
-- thought. It is not a second definition to keep in step. Not `auth.uid()`, which the auth
-- server's own migrations replace.
CREATE OR REPLACE FUNCTION _supatype.caller_id() RETURNS uuid
  LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT _supatype.jwt_uid();
  $fn$;

CREATE OR REPLACE FUNCTION _supatype.draft_visibility_roles() RETURNS text[]
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT COALESCE(s."override_visibility", s."configured_visibility")
      FROM _supatype.publishing_settings s WHERE s."singleton";
  $fn$;

-- SECURITY DEFINER because `_supatype` is deliberately unreachable through the data plane: the
-- membership table is not something an API caller may read. This returns one boolean about the
-- caller themselves, so it discloses nothing they could not already infer.
--
-- A member is matched under either identity a membership row can hold, a project user or a Cloud
-- account, as every other Studio check is. A subject-less caller matches no row.
--
-- Only a request that comes through Studio, carrying the claim its gateway signs, is shown other
-- people's drafts. What a membership grants is who sees drafts in Studio. The same member signed
-- in to the app with their own token is an app user there, bound by the app's rules like anyone
-- else, and sees only their own drafts.
--
-- An absent membership table means no elevated readers rather than an error, so a deployment that
-- has never bootstrapped Studio still has working drafts, visible to their creators.
CREATE OR REPLACE FUNCTION _supatype.sees_all_drafts() RETURNS boolean
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    caller uuid := _supatype.caller_id();
  BEGIN
    IF ((SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')) IS NOT TRUE THEN
      RETURN false;
    END IF;
    RETURN EXISTS (
      SELECT 1 FROM _supatype.studio_members m
       WHERE caller IN (m.user_id, m.platform_user_id)
         AND m.role = ANY (COALESCE(_supatype.draft_visibility_roles(), ARRAY[]::text[]))
    );
  EXCEPTION WHEN undefined_table THEN
    RETURN false;
  END;
  $fn$;

CREATE OR REPLACE FUNCTION _supatype.preview_epoch() RETURNS integer
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT s."preview_epoch" FROM _supatype.publishing_settings s WHERE s."singleton";
  $fn$;

-- Whether the caller holds a live preview link covering this record.
--
-- **Expiry is not checked here, and does not need to be.** A link is a JWT signed with the project's
-- own secret, so PostgREST verifies the signature and the expiry and rejects the request before any
-- of this runs: an expired link never reaches a policy. What this adds is scope and revocation.
--
-- The claims setting is written by PostgREST from a verified token, so it is valid JSON or absent.
CREATE OR REPLACE FUNCTION _supatype.preview_allows(target_model text, target_record text)
  RETURNS boolean LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT CASE
      WHEN c.claim IS NULL THEN false
      -- A bumped epoch withdraws every link minted before it.
      WHEN (c.claim->>'epoch') IS DISTINCT FROM _supatype.preview_epoch()::text THEN false
      WHEN c.claim->>'scope' = 'project' THEN true
      WHEN c.claim->>'scope' = 'record'
        THEN c.claim->>'model' = target_model AND c.claim->>'record_id' = target_record
      ELSE false
    END
    FROM (
      SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb -> 'preview') AS claim
    ) c;
  $fn$;

CREATE OR REPLACE FUNCTION _supatype.preview_reads_version(p_table text, p_record text, p_version integer)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry record;
    newer boolean;
  BEGIN
    IF _supatype.preview_allows(p_table, p_record) IS NOT TRUE THEN
      RETURN false;
    END IF;
    SELECT m."schema_name", m."versions_table", m."primary_key_type" INTO entry
      FROM _supatype.versioned_models m WHERE m."table_name" = p_table AND m."drafts";
    IF NOT FOUND THEN
      RETURN false;
    END IF;
    EXECUTE format(
      'SELECT EXISTS (SELECT 1 FROM %I.%I v WHERE v."record_id" = $1::%s AND v."version" > $2)',
      entry."schema_name", entry."versions_table", entry."primary_key_type")
      INTO newer USING p_record, p_version;
    RETURN NOT newer;
  END;
  $fn$;

REVOKE ALL ON FUNCTION _supatype.preview_reads_version(text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype.preview_reads_version(text, text, integer)
  TO anon, authenticated, service_role;

CREATE TABLE IF NOT EXISTS _supatype.versioned_models (
    "table_name" TEXT PRIMARY KEY,
    "schema_name" TEXT NOT NULL,
    "model_name" TEXT NOT NULL,
    "versions_table" TEXT NOT NULL,
    "primary_key" TEXT NOT NULL,
    "primary_key_type" TEXT NOT NULL,
    "published_at_column" TEXT,
    -- The columns holding one value per locale, and the project's locale list. Publishing one
    -- locale merges its keys into these columns and leaves the others as they were.
    "localized_columns" TEXT[] NOT NULL DEFAULT '{}',
    "locales" TEXT[] NOT NULL DEFAULT '{}',
    "drafts" BOOLEAN NOT NULL,
    "keep" INTEGER NOT NULL
);

-- The columns a Studio editor's draft may not change (`studio_guard`). Added apart from
-- the CREATE so a registry an older engine made gains it.
ALTER TABLE _supatype.versioned_models
  ADD COLUMN IF NOT EXISTS "studio_protected" TEXT[] NOT NULL DEFAULT '{}';

-- The owner and tenant columns a scheduled publish compares at its due time.
ALTER TABLE _supatype.versioned_models
  ADD COLUMN IF NOT EXISTS "identity_columns" TEXT[] NOT NULL DEFAULT '{}';

-- What an aggregate model's versions hold beside its row, and how they are labelled
-- (`aggregate_versions`). NULL and empty for every other model.
ALTER TABLE _supatype.versioned_models
  ADD COLUMN IF NOT EXISTS "labels" TEXT,
  ADD COLUMN IF NOT EXISTS "include" JSONB NOT NULL DEFAULT '[]';

-- `WHERE TRUE` is not decoration: `supatype/postgres` preloads the safe-update guard,
-- which refuses an unqualified DELETE outright. Found by running this, not by reading it.
DELETE FROM _supatype.versioned_models WHERE TRUE;
INSERT INTO _supatype.versioned_models
  ("table_name", "schema_name", "model_name", "versions_table", "primary_key", "primary_key_type", "published_at_column", "localized_columns", "locales", "drafts", "keep", "studio_protected", "identity_columns")
VALUES ('page', 'public', 'Page', 'page_versions', 'id', 'UUID', 'published_at', ARRAY['title']::text[], ARRAY['en', 'fr']::text[], true, 20, ARRAY['created_at', 'id']::text[], ARRAY[]::text[]);
INSERT INTO _supatype.versioned_models
  ("table_name", "schema_name", "model_name", "versions_table", "primary_key", "primary_key_type", "published_at_column", "localized_columns", "locales", "drafts", "keep", "studio_protected", "identity_columns")
VALUES ('speaker', 'public', 'Speaker', 'speaker_versions', 'id', 'UUID', 'published_at', ARRAY['bio']::text[], ARRAY['en', 'fr']::text[], true, 20, ARRAY['created_at', 'id']::text[], ARRAY[]::text[]);
INSERT INTO _supatype.versioned_models
  ("table_name", "schema_name", "model_name", "versions_table", "primary_key", "primary_key_type", "published_at_column", "localized_columns", "locales", "drafts", "keep", "studio_protected", "identity_columns")
VALUES ('talk', 'public', 'Talk', 'talk_versions', 'id', 'UUID', 'published_at', ARRAY['abstract']::text[], ARRAY['en', 'fr']::text[], true, 10, ARRAY['created_at', 'id']::text[], ARRAY[]::text[]);

CREATE TABLE IF NOT EXISTS _supatype.schedule_authors (
  "versions_table" regclass NOT NULL,
  "version_id" uuid NOT NULL,
  "locale" text NOT NULL,
  "user_id" uuid,
  "identity" jsonb,
  PRIMARY KEY ("versions_table", "version_id", "locale")
);
ALTER TABLE _supatype.schedule_authors ADD COLUMN IF NOT EXISTS "identity" jsonb;
REVOKE ALL ON _supatype.schedule_authors FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION _supatype.note_schedule_author() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    had jsonb := '{}';
    has jsonb := '{}';
    row_id uuid;
    identity jsonb;
  BEGIN
    IF TG_OP <> 'INSERT' THEN
      had := OLD."scheduled_locales";
      row_id := OLD."id";
    END IF;
    IF TG_OP <> 'DELETE' THEN
      has := NEW."scheduled_locales";
      row_id := NEW."id";
      IF has IS DISTINCT FROM had AND has <> '{}'::jsonb THEN
        identity := _supatype.schedule_identity(TG_TABLE_SCHEMA, TG_TABLE_NAME, to_jsonb(NEW));
      END IF;
    END IF;
    DELETE FROM _supatype.schedule_authors a
     WHERE a."versions_table" = TG_RELID AND a."version_id" = row_id AND NOT (has ? a."locale");
    INSERT INTO _supatype.schedule_authors ("versions_table", "version_id", "locale", "user_id", "identity")
    SELECT TG_RELID, row_id, e.key, _supatype.caller_id(), identity
      FROM jsonb_each(has) e
     WHERE had -> e.key IS DISTINCT FROM e.value
    ON CONFLICT ("versions_table", "version_id", "locale")
      DO UPDATE SET "user_id" = EXCLUDED."user_id", "identity" = EXCLUDED."identity";
    RETURN NULL;
  END;
  $fn$;
REVOKE ALL ON FUNCTION _supatype.note_schedule_author() FROM PUBLIC;

CREATE OR REPLACE FUNCTION _supatype.guard_schedule_write() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    had_schedule jsonb := '{}';
    had_live jsonb := '{}';
    -- An insert's status is assigned by the table's other trigger, not taken from the caller.
    had_status text := NEW."status";
  BEGIN
    IF COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user), FALSE) OR COALESCE((SELECT _supatype.jwt_claims() ->> 'role'), '') NOT IN ('anon', 'authenticated') THEN
      RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
      had_schedule := OLD."scheduled_locales";
      had_live := OLD."published_locales";
      had_status := OLD."status";
    END IF;
    IF NEW."scheduled_locales" IS DISTINCT FROM had_schedule
       AND current_setting('supatype.scheduling', true) IS DISTINCT FROM 'on' THEN
      RAISE EXCEPTION 'scheduled_locales is written by schedule_publish and unschedule_publish'
        USING ERRCODE = '42501';
    END IF;
    IF (NEW."published_locales" IS DISTINCT FROM had_live
        OR NEW."status" IS DISTINCT FROM had_status)
       AND current_setting('supatype.publishing', true) IS DISTINCT FROM 'on' THEN
      RAISE EXCEPTION 'published_locales and status are written by publish and unpublish'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END;
  $fn$;
REVOKE ALL ON FUNCTION _supatype.guard_schedule_write() FROM PUBLIC;

CREATE OR REPLACE FUNCTION _supatype.identity_of(cols text[], row_data jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT COALESCE(jsonb_object_agg(k, row_data -> k), '{}'::jsonb)
      FROM unnest(cols) k;
  $fn$;
REVOKE ALL ON FUNCTION _supatype.identity_of(text[], jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype.identity_of(text[], jsonb) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION _supatype.schedule_identity(
  p_schema text, p_versions_table text, p_version jsonb)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    single _supatype.versioned_models;
    model_schema text;
    model_table text;
    id_cols text[];
    key_cols text[];
    key_types text[];
    key_json jsonb;
    matching text;
    live_row jsonb;
  BEGIN
    SELECT * INTO single FROM _supatype.versioned_models m
     WHERE m."schema_name" = p_schema AND m."versions_table" = p_versions_table;
    IF single."table_name" IS NOT NULL THEN
      IF cardinality(single."identity_columns") = 0 THEN
        RETURN NULL;
      END IF;
      EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
        single."schema_name", single."table_name", single."primary_key", single."primary_key_type")
        INTO live_row USING p_version ->> 'record_id';
      RETURN _supatype.identity_of(single."identity_columns", live_row);
    END IF;
    RETURN NULL;
  END;
  $fn$;
REVOKE ALL ON FUNCTION _supatype.schedule_identity(text, text, jsonb) FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS "supatype";
GRANT USAGE ON SCHEMA "supatype" TO anon, authenticated, service_role;

-- The registry row for a table, or an error naming what was asked for.
--
-- Every function below starts here, so a table name never reaches `format()` unchecked.
CREATE OR REPLACE FUNCTION _supatype.versioned_model(p_table text)
  RETURNS _supatype.versioned_models LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models;
  BEGIN
    SELECT * INTO entry FROM _supatype.versioned_models WHERE "table_name" = p_table;
    IF entry."table_name" IS NULL THEN
      RAISE EXCEPTION 'no versioned model for table %', p_table
        USING ERRCODE = '22023',
              HINT = 'Add `versions` to the model in your schema and push, or check the table name.';
    END IF;
    RETURN entry;
  END;
  $fn$;

-- Refuse a Studio editor's draft that changes a column the table's Studio guard keeps as stored:
-- an owner, a key the database made, a timestamp it stamped (`studio_protected`). The guard would
-- refuse the publish anyway; this refuses the save, so a draft that can never go live is not kept.
-- Each value is read as the column's type before it is compared, so a timestamp or UUID spelled
-- differently is not taken for a change.
CREATE OR REPLACE FUNCTION _supatype.refuse_studio_draft_change(
  entry _supatype.versioned_models, record_id text, data jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    col text;
    differs boolean;
    changed text[] := ARRAY[]::text[];
  BEGIN
    FOREACH col IN ARRAY entry."studio_protected" LOOP
      CONTINUE WHEN NOT (COALESCE(data, '{}'::jsonb) ? col);
      EXECUTE format(
        'SELECT (jsonb_populate_record(NULL::%I.%I, $1)).%I IS DISTINCT FROM t.%I
           FROM %I.%I t WHERE t.%I = $2::%s',
        entry."schema_name", entry."table_name", col, col,
        entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
        INTO differs USING jsonb_build_object(col, data -> col), record_id;
      IF differs THEN
        changed := changed || col;
      END IF;
    END LOOP;
    IF cardinality(changed) > 0 THEN
      RAISE EXCEPTION USING
        ERRCODE = 'P0001',
        MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "'
          || entry."table_name" || '": it is set by the database or by who created the record',
        HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it';
    END IF;
  END;
  $fn$;

-- Save a draft: the newest snapshot merged with the submitted fields, or the live row when there is
-- no snapshot yet.
--
-- Merging onto the newest snapshot rather than the live row is what makes successive edits
-- accumulate instead of each starting again from what is published. Reading it needs the snapshot
-- table's SELECT policy to pass, which for anyone entitled to edit the record it does: draft
-- visibility covers every Studio role precisely so that an editor cannot save over a pending draft
-- they were not shown.
CREATE OR REPLACE FUNCTION "supatype".create_draft(model_table text, record_id text, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    base jsonb;
    saved record;
  BEGIN
    IF NOT entry."drafts" THEN
      RAISE EXCEPTION 'model % keeps history but does not withhold writes, so it has no drafts', entry."model_name"
        USING ERRCODE = '22023',
              HINT = 'Write to the table directly; every change is recorded as a version.';
    END IF;

    EXECUTE format(
      'SELECT v.%I FROM %I.%I v WHERE v.%I = $1::%s ORDER BY v.%I DESC LIMIT 1',
      'data', entry."schema_name", entry."versions_table", 'record_id',
      entry."primary_key_type", 'version')
      INTO base USING record_id;

    IF base IS NULL THEN
      EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
        entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
        INTO base USING record_id;
    END IF;

    IF base IS NULL THEN
      RAISE EXCEPTION 'no such record % in %', record_id, model_table USING ERRCODE = '02000';
    END IF;

    IF _supatype.jwt_claim_text('supatype_studio') = 'write' THEN
      PERFORM _supatype.refuse_studio_draft_change(entry, record_id, data);
    END IF;

    -- `version`, `created_by` and `status` are the guard trigger's to assign.
    EXECUTE format(
      'INSERT INTO %I.%I (%I, %I) VALUES ($1::%s, $2) RETURNING %I, %I, %I',
      entry."schema_name", entry."versions_table", 'record_id', 'data',
      entry."primary_key_type", 'version', 'status', 'created_at')
      INTO saved USING record_id, base || COALESCE(data, '{}'::jsonb);

    RETURN jsonb_build_object(
      'record_id', record_id, 'version', saved."version",
      'status', saved."status", 'created_at', saved."created_at");
  END;
  $fn$;

-- Promote a version into the live row, for some or all of its locales.
--
-- **Two arguments beyond the record, both optional.** `version` defaults to the newest, so the
-- ordinary case is unchanged. `locales` defaults to every locale the project declares, so a project
-- that translates before publishing never sees this.
--
-- **Per locale, because a localized field is one `jsonb` column keyed by locale.** Publishing `en`
-- merges the `en` key of every localized column and leaves the rest of the column exactly as it was,
-- so an unpublished translation is simply *absent* from the live row. That is what makes this
-- enforceable at all: row level security cannot hide one key of a column, and nothing has to,
-- because the value was never written.
--
-- **The shared, non-localized columns go live with whichever locale is published.** They belong to
-- no locale, so the alternative is that a change to one could only ever go live by publishing every
-- translation, which would make the feature useless to the team it exists for.
--
-- The `UPDATE` runs under the caller's own rules, so the policy that already governs editing governs
-- publishing and there is nothing new to keep in step.
CREATE OR REPLACE FUNCTION "supatype".publish(
  model_table text, record_id text, version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    target record;
    want text[];
    pending text[];
    assignments text[] := ARRAY[]::text[];
    col text;
    stamp timestamptz := now();
    updated integer;
  BEGIN
    -- The version to promote: the one named, or the newest.
    IF version IS NULL THEN
      EXECUTE format(
        'SELECT v.%I AS version, v.%I AS data, v.%I AS published_locales FROM %I.%I v
          WHERE v.%I = $1::%s ORDER BY v.%I DESC LIMIT 1',
        'version', 'data', 'published_locales', entry."schema_name", entry."versions_table",
        'record_id', entry."primary_key_type", 'version')
        INTO target USING record_id;
    ELSE
      EXECUTE format(
        'SELECT v.%I AS version, v.%I AS data, v.%I AS published_locales FROM %I.%I v
          WHERE v.%I = $1::%s AND v.%I = $2',
        'version', 'data', 'published_locales', entry."schema_name", entry."versions_table",
        'record_id', entry."primary_key_type", 'version')
        INTO target USING record_id, version;
    END IF;

    IF target IS NULL THEN
      RAISE EXCEPTION 'no version to publish for % in %', record_id, model_table
        USING ERRCODE = '02000',
              HINT = 'Save a draft first, or name a version that exists.';
    END IF;

    -- `*` stands for the whole record on a model with no localized column, so the state map has one
    -- shape rather than two.
    want := COALESCE(locales, _supatype.default_locales(entry));

    -- Only the locales this version is not already live for. That is also what makes a repeat
    -- publish a refusal rather than a silent no-op, and it replaced an earlier check that looked for
    -- the newest *draft* and would fall back to an older one, putting stale content live.
    SELECT array_agg(l) INTO pending
      FROM unnest(want) AS l
     WHERE NOT (target.published_locales ? l);

    IF pending IS NULL THEN
      RAISE EXCEPTION 'version % of % in % is already live for %',
        target.version, record_id, model_table, array_to_string(want, ', ')
        USING ERRCODE = '02000',
              HINT = 'The live row already says what this version says.';
    END IF;

    -- Shared columns, taken wholesale from the snapshot. The primary key is excluded: publishing a
    -- draft must not be able to move a record's identity. So are the columns only the database
    -- writes: a generated one, and a `GENERATED ALWAYS` identity one, which an `UPDATE` may set to
    -- nothing but `DEFAULT` (it failed every publish of a model with one that was not the key).
    SELECT array_agg(format('%I = (src.r).%I', c.column_name, c.column_name))
      INTO assignments
      FROM information_schema.columns c
     WHERE c.table_schema = entry."schema_name"
       AND c.table_name = entry."table_name"
       AND c.column_name <> entry."primary_key"
       AND NOT (c.column_name = ANY (entry."localized_columns"))
       AND c.is_generated = 'NEVER'
       AND NOT (c.is_identity = 'YES' AND c.identity_generation = 'ALWAYS');
    assignments := COALESCE(assignments, ARRAY[]::text[]);

    -- Localized columns, merged key by key for the locales being published.
    -- `jsonb_each` raises on anything but an object, and a localized column the author has not
    -- filled in is JSON `null` in the snapshot rather than absent. Found by running it: every
    -- publish failed `22023` the moment the fixture gained a localized field nobody had set.
    FOREACH col IN ARRAY entry."localized_columns" LOOP
      assignments := assignments || format(
        '%I = COALESCE(%I, ''{}''::jsonb) || (
           SELECT COALESCE(jsonb_object_agg(e.key, e.value), ''{}''::jsonb)
             FROM jsonb_each(CASE WHEN jsonb_typeof($2 -> %L) = ''object''
                                  THEN $2 -> %L ELSE ''{}''::jsonb END) e
            WHERE e.key = ANY ($3))',
        col, col, col, col);
    END LOOP;

    -- The live row and the versions' publishing state are the publishing functions' to write: the
    -- tables' triggers admit these updates and nothing after them.
    PERFORM set_config('supatype.publishing', 'on', true);
    EXECUTE format(
      'UPDATE %I.%I SET %s FROM (SELECT jsonb_populate_record(NULL::%I.%I, $2) AS r) src
        WHERE %I = $1::%s',
      entry."schema_name", entry."table_name", array_to_string(assignments, ', '),
      entry."schema_name", entry."table_name",
      entry."primary_key", entry."primary_key_type")
      USING record_id, target.data, pending;
    GET DIAGNOSTICS updated = ROW_COUNT;

    IF updated = 0 THEN
      RAISE EXCEPTION 'not permitted to publish % in %', record_id, model_table
        USING ERRCODE = '42501',
              HINT = 'Publishing a record requires the same permission as editing it.';
    END IF;

    IF entry."published_at_column" IS NOT NULL THEN
      EXECUTE format('UPDATE %I.%I SET %I = COALESCE(%I, $2) WHERE %I = $1::%s',
        entry."schema_name", entry."table_name",
        entry."published_at_column", entry."published_at_column",
        entry."primary_key", entry."primary_key_type")
        USING record_id, stamp;
    END IF;

    -- Exactly one version claims a locale, so publishing takes it off every other version. Without
    -- this, "which version is live for fr" would have several answers after a restore.
    EXECUTE format(
      'UPDATE %I.%I SET %I = %I - $3, %I = CASE WHEN (%I - $3) = ''{}''::jsonb
          THEN ''draft'' ELSE ''published'' END
        WHERE %I = $1::%s AND %I <> $2 AND %I ?| $3',
      entry."schema_name", entry."versions_table",
      'published_locales', 'published_locales', 'status', 'published_locales',
      'record_id', entry."primary_key_type", 'version', 'published_locales')
      USING record_id, target.version, pending;

    EXECUTE format(
      'UPDATE %I.%I SET %I = %I || $3, %I = ''published''
        WHERE %I = $1::%s AND %I = $2',
      entry."schema_name", entry."versions_table",
      'published_locales', 'published_locales', 'status',
      'record_id', entry."primary_key_type", 'version')
      USING record_id, target.version,
            (SELECT jsonb_object_agg(l, stamp) FROM unnest(pending) AS l);
    PERFORM set_config('supatype.publishing', '', true);

    RETURN jsonb_build_object(
      'record_id', record_id, 'version', target.version,
      'status', 'published', 'locales', to_jsonb(pending));
  END;
  $fn$;

-- Take some or all locales out of publication.
--
-- Removing a locale's keys from the live columns is what actually hides it, for the same reason
-- publishing writes them: an absent translation needs no policy. The remaining locales are
-- untouched, and `published_at` is cleared only when nothing is left published, so a record with one
-- locale still live stays readable to a rule that compares `published_at`.
--
-- On a model with no localized column this is the whole record, and the content stays in the row:
-- withdrawing publication is not the same as reverting an edit, and blanking the row would lose the
-- thing a later publish would restore.
CREATE OR REPLACE FUNCTION "supatype".unpublish(
  model_table text, record_id text, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    want text[];
    assignments text[] := ARRAY[]::text[];
    col text;
    remaining boolean;
    updated integer;
  BEGIN
    want := COALESCE(locales, _supatype.default_locales(entry));

    FOREACH col IN ARRAY entry."localized_columns" LOOP
      assignments := assignments || format('%I = COALESCE(%I, ''{}''::jsonb) - $2', col, col);
    END LOOP;

    -- As in `publish`: the live row is this function's to write, until it returns.
    PERFORM set_config('supatype.publishing', 'on', true);
    IF cardinality(assignments) > 0 THEN
      EXECUTE format('UPDATE %I.%I SET %s WHERE %I = $1::%s',
        entry."schema_name", entry."table_name", array_to_string(assignments, ', '),
        entry."primary_key", entry."primary_key_type")
        USING record_id, want;
      GET DIAGNOSTICS updated = ROW_COUNT;
      IF updated = 0 THEN
        RAISE EXCEPTION 'not permitted to unpublish % in %, or no such record', record_id, model_table
          USING ERRCODE = '42501';
      END IF;
    END IF;

    EXECUTE format(
      'UPDATE %I.%I SET %I = %I - $2, %I = CASE WHEN (%I - $2) = ''{}''::jsonb
          THEN ''draft'' ELSE ''published'' END
        WHERE %I = $1::%s AND %I ?| $2',
      entry."schema_name", entry."versions_table",
      'published_locales', 'published_locales', 'status', 'published_locales',
      'record_id', entry."primary_key_type", 'published_locales')
      USING record_id, want;

    EXECUTE format(
      'SELECT EXISTS (SELECT 1 FROM %I.%I v WHERE v.%I = $1::%s AND v.%I <> ''{}''::jsonb)',
      entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type",
      'published_locales')
      INTO remaining USING record_id;

    IF entry."published_at_column" IS NOT NULL AND NOT remaining THEN
      EXECUTE format('UPDATE %I.%I SET %I = NULL WHERE %I = $1::%s',
        entry."schema_name", entry."table_name", entry."published_at_column",
        entry."primary_key", entry."primary_key_type")
        USING record_id;
      GET DIAGNOSTICS updated = ROW_COUNT;
      IF updated = 0 THEN
        RAISE EXCEPTION 'not permitted to unpublish % in %, or no such record', record_id, model_table
          USING ERRCODE = '42501';
      END IF;
    END IF;
    PERFORM set_config('supatype.publishing', '', true);

    RETURN jsonb_build_object(
      'record_id', record_id, 'status',
      CASE WHEN remaining THEN 'partially_published' ELSE 'unpublished' END,
      'locales', to_jsonb(want));
  END;
  $fn$;

-- Restore an earlier version as a **new draft**, never as an immediate publish.
--
-- Nothing goes live without publishing, so restoring is an editing act with a preview and a second
-- decision behind it, not a way to change what the world sees in one call. A model that keeps no
-- drafts has nothing to hold a draft in, so there the version is put back directly, its included
-- rows with it (`restore_to_version`).
CREATE OR REPLACE FUNCTION "supatype".restore_version(model_table text, record_id text, version integer)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    snapshot jsonb;
  BEGIN
    IF NOT entry."drafts" THEN
      RETURN "supatype".restore_to_version(model_table, record_id, version::text);
    END IF;
    EXECUTE format('SELECT v.%I FROM %I.%I v WHERE v.%I = $1::%s AND v.%I = $2',
      'data', entry."schema_name", entry."versions_table",
      'record_id', entry."primary_key_type", 'version')
      INTO snapshot USING record_id, version;

    IF snapshot IS NULL THEN
      RAISE EXCEPTION 'no version % of % in %', version, record_id, model_table
        USING ERRCODE = '02000';
    END IF;

    RETURN "supatype".create_draft(model_table, record_id, snapshot);
  END;
  $fn$;

-- The locales a call means when it names none: every locale the project declares, or the single key
-- `*` on a model with no localized column, so the state maps have one shape rather than two.
CREATE OR REPLACE FUNCTION _supatype.default_locales(entry _supatype.versioned_models)
  RETURNS text[] LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT CASE
      WHEN cardinality(entry."localized_columns") = 0 OR cardinality(entry."locales") = 0
        THEN ARRAY['*'] ELSE entry."locales" END;
  $fn$;

-- Schedule some or all of a version's locales to go live later.
--
-- **A real change from how scheduled publishing used to work.** Without versions, a schedule needed
-- no scheduler: the access rule compared `published_at <= now()`, so a future timestamp simply hid
-- the row until it arrived. That trick works only while the content is already in the live row. Once
-- publishing means copying a draft in, something has to do the copying, which is what the job below
-- is for.
--
-- `SECURITY INVOKER`, and it writes the version row, so the same `can_edit` gate that governs
-- drafting governs scheduling. Nothing is published here: this records an intent, and the job acts
-- on it.
CREATE OR REPLACE FUNCTION "supatype".schedule_publish(
  model_table text, record_id text, at timestamptz,
  version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    target integer;
    want text[];
    updated integer;
    passed boolean := false;
  BEGIN
    IF at IS NULL THEN
      RAISE EXCEPTION 'schedule_publish needs a time' USING ERRCODE = '22023';
    END IF;

    target := version;
    IF target IS NULL THEN
      EXECUTE format('SELECT v.%I FROM %I.%I v WHERE v.%I = $1::%s ORDER BY v.%I DESC LIMIT 1',
        'version', entry."schema_name", entry."versions_table",
        'record_id', entry."primary_key_type", 'version')
        INTO target USING record_id;
    END IF;

    IF target IS NULL THEN
      RAISE EXCEPTION 'no version to schedule for % in %', record_id, model_table
        USING ERRCODE = '02000', HINT = 'Save a draft first.';
    END IF;

    want := COALESCE(locales, _supatype.default_locales(entry));

    -- Answered as publishing by hand is, so a problem is reported now and not to the job log.
    BEGIN
      PERFORM set_config('supatype.publishing', 'on', true);
      EXECUTE format(
        'UPDATE %I.%I SET %I = %I - $3 WHERE %I = $1::%s AND %I = $2',
        entry."schema_name", entry."versions_table", 'published_locales', 'published_locales',
        'record_id', entry."primary_key_type", 'version')
        USING record_id, target, want;
      PERFORM "supatype".publish(model_table, record_id, target, want);
      SET CONSTRAINTS ALL IMMEDIATE;
      passed := true;
      RAISE EXCEPTION 'undo the trial publish';
    EXCEPTION WHEN OTHERS THEN
      IF NOT passed THEN
        RAISE;
      END IF;
    END;

    PERFORM set_config('supatype.scheduling', 'on', true);
    EXECUTE format(
      'UPDATE %I.%I SET %I = %I || $3 WHERE %I = $1::%s AND %I = $2',
      entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
      'record_id', entry."primary_key_type", 'version')
      USING record_id, target,
            (SELECT jsonb_object_agg(l, at) FROM unnest(want) AS l);
    GET DIAGNOSTICS updated = ROW_COUNT;
    PERFORM set_config('supatype.scheduling', '', true);

    IF updated = 0 THEN
      RAISE EXCEPTION 'not permitted to schedule % in %, or no such version', record_id, model_table
        USING ERRCODE = '42501';
    END IF;

    RETURN jsonb_build_object(
      'record_id', record_id, 'version', target, 'at', at, 'locales', to_jsonb(want));
  END;
  $fn$;

-- Withdraw a schedule without publishing anything.
CREATE OR REPLACE FUNCTION "supatype".unschedule_publish(
  model_table text, record_id text, version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    want text[] := COALESCE(locales, _supatype.default_locales(entry));
  BEGIN
    PERFORM set_config('supatype.scheduling', 'on', true);
    IF version IS NULL THEN
      EXECUTE format('UPDATE %I.%I SET %I = %I - $2 WHERE %I = $1::%s AND %I ?| $2',
        entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
        'record_id', entry."primary_key_type", 'scheduled_locales')
        USING record_id, want;
    ELSE
      EXECUTE format(
        'UPDATE %I.%I SET %I = %I - $3 WHERE %I = $1::%s AND %I = $2',
        entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
        'record_id', entry."primary_key_type", 'version')
        USING record_id, version, want;
    END IF;
    PERFORM set_config('supatype.scheduling', '', true);

    RETURN jsonb_build_object('record_id', record_id, 'locales', to_jsonb(want));
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION "supatype".schedule_publish(text, text, timestamptz, integer, text[])
  TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".unschedule_publish(text, text, integer, text[])
  TO authenticated, service_role;

-- Publish everything whose scheduled time has arrived.
--
-- `SECURITY INVOKER`: the scheduler runs it as the job's owner, so a schedule still fires when its
-- author is away. `schedule_publish` has already tried the publish as its caller. The claims name
-- whoever scheduled it, so `updatedBy` is stamped as their own publish would stamp it.
--
-- Each record is published in its own block so one failure (a constraint the draft violates, a
-- record deleted since) does not strand every other schedule behind it. The failure is reported as
-- a warning and the schedule cleared, because a schedule that cannot be honoured will not start
-- working on the next tick and retrying it every minute for ever is worse than saying so once.
CREATE OR REPLACE FUNCTION _supatype.run_due_publishes(now_at timestamptz DEFAULT now())
  RETURNS integer LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models;
    due record;
    published integer := 0;
    previous text := COALESCE(current_setting('request.jwt.claims', true), '');
    live_row jsonb;
    expected jsonb;
    current jsonb;
    allowed boolean;
  BEGIN
    FOR entry IN SELECT * FROM _supatype.versioned_models WHERE "drafts" LOOP
      FOR due IN
        EXECUTE format(
          'SELECT v.record_id, v.version, a.user_id AS author,
                  a."identity" AS identity, v."data" AS snapshot, array_agg(e.key) AS locales
             FROM %I.%I v
             CROSS JOIN LATERAL jsonb_each_text(v.scheduled_locales) e
             LEFT JOIN _supatype.schedule_authors a
               ON a.versions_table = %L::regclass AND a.version_id = v.id AND a.locale = e.key
            WHERE (e.value)::timestamptz <= $1
            GROUP BY v.record_id, v.version, a.user_id, a."identity", v."data"',
          entry."schema_name", entry."versions_table",
          format('%I.%I', entry."schema_name", entry."versions_table"))
          USING now_at
      LOOP
        allowed := true;
        IF cardinality(entry."identity_columns") > 0 THEN
          expected := COALESCE(due.identity,
            _supatype.identity_of(entry."identity_columns", due.snapshot));
          EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
            entry."schema_name", entry."table_name", entry."primary_key",
            entry."primary_key_type")
            INTO live_row USING due.record_id::text;
          current := _supatype.identity_of(entry."identity_columns", live_row);
          IF live_row IS NULL OR current IS DISTINCT FROM expected THEN
            RAISE WARNING 'scheduled publish skipped for % version % in %: owner or tenant changed',
              due.record_id, due.version, entry."table_name";
            allowed := false;
          END IF;
        END IF;
        IF allowed THEN
          BEGIN
            IF due.author IS NOT NULL THEN
            PERFORM set_config('request.jwt.claims', jsonb_build_object('sub', due.author)::text, true);
          END IF;
            PERFORM "supatype".publish(
              entry."table_name", due.record_id::text, due.version, due.locales);
            published := published + 1;
          EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'scheduled publish failed for % version % in %: %',
              due.record_id, due.version, entry."table_name", SQLERRM;
          END;
          PERFORM set_config('request.jwt.claims', previous, true);
        END IF;

        PERFORM set_config('supatype.scheduling', 'on', true);
        EXECUTE format('UPDATE %I.%I SET %I = %I - $3 WHERE %I = $1::%s AND %I = $2',
          entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
          'record_id', entry."primary_key_type", 'version')
          USING due.record_id::text, due.version, due.locales;
        PERFORM set_config('supatype.scheduling', '', true);
      END LOOP;
    END LOOP;
    RETURN published;
  END;
  $fn$;

-- Prune history beyond each model's retention.
--
-- Unbounded history is a slow leak on a busy table. Two rows are never pruned whatever the
-- retention says: the newest, which is what a draft read and a publish both work from, and any
-- version that claims a live locale, which is the only record of what the world is currently seeing.
--
-- `SECURITY DEFINER`, unlike everything else here. Retention is the system's housekeeping rather
-- than any caller's act, and the API roles hold no `DELETE` on the snapshot tables at all: history
-- is append-only to them, and this is the one thing that removes rows.
CREATE OR REPLACE FUNCTION _supatype.prune_versions()
  RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models;
    removed integer := 0;
    n integer;
  BEGIN
    FOR entry IN SELECT * FROM _supatype.versioned_models LOOP
      EXECUTE format(
        'DELETE FROM %I.%I v
          WHERE v.%I IN (
            SELECT id FROM (
              SELECT k.%I AS id,
                     row_number() OVER (PARTITION BY k.%I ORDER BY k.%I DESC) AS rank,
                     k.%I AS live,
                     k.scheduled_locales AS due
                FROM %I.%I k
            ) ranked
            WHERE ranked.rank > $1 AND ranked.live = ''{}''::jsonb
              AND ranked.due = ''{}''::jsonb
          )',
        entry."schema_name", entry."versions_table",
        'id', 'id', 'record_id', 'version', 'published_locales',
        entry."schema_name", entry."versions_table")
        USING entry."keep";
      GET DIAGNOSTICS n = ROW_COUNT;
      removed := removed + n;
    END LOOP;

    -- And the notes of transactions that have ended, which no caller can match any more.
    DELETE FROM _supatype.created_records
     WHERE pg_xact_status("xact") IS DISTINCT FROM 'in progress';
    RETURN removed;
  END;
  $fn$;

-- Expired and revoked links, cleared out once they can no longer resolve.
--
-- Kept for a week past death rather than deleted the moment they expire: "why did that link stop
-- working" is asked after the fact, and a row that says `revoked_at` answers it where an absent row
-- looks the same as a link that never existed.
CREATE OR REPLACE FUNCTION _supatype.prune_preview_links()
  RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    removed integer;
  BEGIN
    DELETE FROM _supatype.preview_links
     WHERE COALESCE("revoked_at", "expires_at") < now() - interval '7 days';
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
  END;
  $fn$;

-- Postgres grants EXECUTE on a new function to PUBLIC, so USAGE on this schema would otherwise
-- hand every role the maintenance functions: `prune_versions` is SECURITY DEFINER and deletes
-- history, and `run_due_publishes` publishes. Neither is a caller's to invoke. The API roles need
-- USAGE here only so a draft policy can resolve the helper it calls, and that helper is granted
-- deliberately, one line at a time.
REVOKE ALL ON FUNCTION _supatype.prune_versions() FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.prune_preview_links() FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.run_due_publishes(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.draft_visibility_roles() FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.versioned_model(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.sees_all_drafts() FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.preview_epoch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype.sees_all_drafts() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION _supatype.preview_allows(text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION _supatype.preview_epoch() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION _supatype.caller_id() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION _supatype.versioned_model(text) TO authenticated, service_role;

GRANT EXECUTE ON FUNCTION "supatype".create_draft(text, text, jsonb) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".publish(text, text, integer, text[]) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".unpublish(text, text, text[]) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".restore_version(text, text, integer) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION "supatype".create_record(model_table text, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    live jsonb := COALESCE(data, '{}'::jsonb);
    col text;
    columns text;
    created text;
  BEGIN
    IF NOT entry."drafts" THEN
      RAISE EXCEPTION 'model % keeps history but does not withhold writes, so it has no drafts', entry."model_name"
        USING ERRCODE = '22023',
              HINT = 'Insert into the table directly; every change is recorded as a version.';
    END IF;

    FOREACH col IN ARRAY entry."localized_columns" LOOP
      IF live ? col THEN
        live := jsonb_set(live, ARRAY[col], '{}'::jsonb);
      END IF;
    END LOOP;

    SELECT string_agg(format('%I', c.column_name), ', ')
      INTO columns
      FROM information_schema.columns c
     WHERE c.table_schema = entry."schema_name"
       AND c.table_name = entry."table_name"
       AND live ? c.column_name;

    -- No `RETURNING`: Postgres checks a returned row against the read rule as it is inserted, and
    -- an unpublished row fails a rule like `published_at <= now()` (DR8). The key comes from the
    -- note the table's `created_note` trigger wrote, which also lets this transaction see the row.
    -- Version 1 is the caller's values, written below, so the table's baseline trigger, which
    -- would snapshot the row holding no locale, stands aside for this insert.
    PERFORM set_config('supatype.creating_record', 'on', true);
    IF columns IS NULL THEN
      EXECUTE format('INSERT INTO %I.%I DEFAULT VALUES',
        entry."schema_name", entry."table_name");
    ELSE
      EXECUTE format(
        'INSERT INTO %I.%I (%s) SELECT %s FROM jsonb_populate_record(NULL::%I.%I, $1)',
        entry."schema_name", entry."table_name", columns, columns,
        entry."schema_name", entry."table_name")
        USING live;
    END IF;
    PERFORM set_config('supatype.creating_record', '', true);

    created := _supatype.newest_created_record(model_table);
    -- The table's Studio guard replaced a Studio editor's values for the protected columns on the
    -- live row, so version 1 keeps the live row's rather than the ones sent.
    IF _supatype.jwt_claim_text('supatype_studio') = 'write' THEN
      data := COALESCE(data, '{}'::jsonb) - entry."studio_protected";
    END IF;
    RETURN "supatype".create_draft(model_table, created, data);
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION "supatype".create_record(text, jsonb) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION "supatype".create_records(model_table text, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    item jsonb;
    created jsonb := '[]'::jsonb;
  BEGIN
    IF jsonb_typeof(data) IS DISTINCT FROM 'array' THEN
      RAISE EXCEPTION 'create_records takes a JSON array of records, not %', COALESCE(jsonb_typeof(data), 'null')
        USING ERRCODE = '22023',
              HINT = 'Send one object per record, or call create_record for a single one.';
    END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(data) WITH ORDINALITY ORDER BY ordinality LOOP
      created := created || jsonb_build_array("supatype".create_record(model_table, item));
    END LOOP;
    RETURN created;
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION "supatype".create_records(text, jsonb) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION "supatype".save_drafts(
  model_table text, record_ids jsonb, data jsonb, publish boolean DEFAULT false)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    id text;
    saved jsonb;
    published jsonb;
    answers jsonb := '[]'::jsonb;
  BEGIN
    IF jsonb_typeof(record_ids) IS DISTINCT FROM 'array' THEN
      RAISE EXCEPTION 'save_drafts takes a JSON array of record keys, not %', COALESCE(jsonb_typeof(record_ids), 'null')
        USING ERRCODE = '22023',
              HINT = 'Send the keys of the records to save a draft of, or call create_draft for one.';
    END IF;

    FOR id IN SELECT value FROM jsonb_array_elements_text(record_ids) WITH ORDINALITY ORDER BY ordinality LOOP
      saved := "supatype".create_draft(model_table, id, data);
      IF publish THEN
        published := "supatype".publish(model_table, id, (saved->>'version')::integer);
        saved := saved || jsonb_build_object('status', 'published', 'locales', published->'locales');
      END IF;
      answers := answers || jsonb_build_array(saved);
    END LOOP;
    RETURN answers;
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION "supatype".save_drafts(text, jsonb, jsonb, boolean) TO authenticated, service_role;

-- Aggregate versions (`aggregate_versions`).
--
-- A request header PostgREST passes through `request.headers`, by its lower-case name, or NULL.
CREATE OR REPLACE FUNCTION _supatype.version_header(p_header text)
  RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT NULLIF(NULLIF(current_setting('request.headers', true), '')::jsonb ->> p_header, '');
  $fn$;

-- A version setting: the transaction setting the server sets, or when that is unset or empty the
-- request header, so a plain REST write carries it too.
CREATE OR REPLACE FUNCTION _supatype.version_setting(p_setting text, p_header text)
  RETURNS text LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT COALESCE(NULLIF(current_setting(p_setting, true), ''), _supatype.version_header(p_header));
  $fn$;

-- `1.0.2` for a version row with a label, NULL for one without.
CREATE OR REPLACE FUNCTION _supatype.version_label(v jsonb)
  RETURNS text LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT CASE WHEN jsonb_typeof(v -> 'major') = 'number'
      THEN concat_ws('.', v ->> 'major', v ->> 'minor', v ->> 'patch') END;
  $fn$;

-- The change summary the write carries, at most 2000 characters. The setting the nested route
-- sets is plain text; the `Supatype-Change-Summary` header is base64 of the UTF-8 text, because a
-- header cannot carry line breaks or every character.
CREATE OR REPLACE FUNCTION _supatype.version_change_summary()
  RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    summary text := NULLIF(current_setting('supatype.change_summary', true), '');
    encoded text;
  BEGIN
    IF summary IS NULL THEN
      encoded := _supatype.version_header('supatype-change-summary');
      BEGIN
        summary := convert_from(decode(encoded, 'base64'), 'UTF8');
      EXCEPTION WHEN data_exception THEN
        RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_change_summary',
          HINT = 'The Supatype-Change-Summary header carries base64 of the summary''s UTF-8 text.';
      END;
    END IF;
    IF char_length(summary) > 2000 THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'change_summary_too_long',
        HINT = 'A change summary holds at most 2000 characters.';
    END IF;
    RETURN summary;
  END;
  $fn$;

-- The label after `newest`, bumped as the write asks (`patch` when it says nothing). A record's
-- first version is `1.0.0`, whatever was asked.
CREATE OR REPLACE FUNCTION _supatype.next_version_label(newest jsonb)
  RETURNS integer[] LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    bump text := COALESCE(
      _supatype.version_setting('supatype.version_bump', 'supatype-version-bump'), 'patch');
    major integer;
    minor integer;
    patch integer;
  BEGIN
    IF bump NOT IN ('major', 'minor', 'patch') THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_version_bump',
        HINT = 'Send major, minor or patch.';
    END IF;
    IF jsonb_typeof(newest -> 'major') IS DISTINCT FROM 'number' THEN
      RETURN ARRAY[1, 0, 0];
    END IF;
    major := (newest ->> 'major')::integer;
    minor := (newest ->> 'minor')::integer;
    patch := (newest ->> 'patch')::integer;
    RETURN CASE bump
      WHEN 'major' THEN ARRAY[major + 1, 0, 0]
      WHEN 'minor' THEN ARRAY[major, minor + 1, 0]
      ELSE ARRAY[major, minor, patch + 1] END;
  END;
  $fn$;

-- The newest version of a record, as `{version, major, minor, patch}`, or NULL when it has
-- none. Definer, and taking the table by name so the registry checks it: the number of a record's
-- newest version is the record's, whoever asks, and nothing else of the row is returned.
CREATE OR REPLACE FUNCTION _supatype.newest_version(p_table text, p_record text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(p_table);
    hit jsonb;
  BEGIN
    EXECUTE format('SELECT to_jsonb(v) FROM %I.%I v WHERE v.%I = $1::%s ORDER BY v.%I DESC LIMIT 1',
      entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type", 'version')
      INTO hit USING p_record;
    IF hit IS NULL THEN
      RETURN NULL;
    END IF;
    RETURN jsonb_build_object('version', hit -> 'version', 'major', hit -> 'major',
      'minor', hit -> 'minor', 'patch', hit -> 'patch');
  END;
  $fn$;

-- Refuse a write whose expected version is not the record's newest: `PT409`, which PostgREST
-- answers 409, with a JSON DETAIL the server maps by its `code`. A record with no version yet has
-- nothing to be stale against. `7` compares the integer; `1.0.1` the label, on a labelled model.
CREATE OR REPLACE FUNCTION _supatype.refuse_stale_version(
  entry _supatype.versioned_models, p_record text, newest jsonb)
  RETURNS void LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    expected text := _supatype.version_setting('supatype.expected_version', 'supatype-expected-version');
    current text;
  BEGIN
    IF expected IS NULL OR newest IS NULL THEN
      RETURN;
    END IF;
    IF expected ~ '^\d+$' THEN
      current := newest ->> 'version';
    ELSIF expected ~ '^\d+\.\d+\.\d+$' AND entry."labels" IS NOT NULL THEN
      current := _supatype.version_label(newest);
    ELSE
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_expected_version',
        HINT = 'Send the version read: its number, or its label (1.0.1) on a labelled model.';
    END IF;
    IF string_to_array(expected, '.')::numeric[] = string_to_array(current, '.')::numeric[] THEN
      RETURN;
    END IF;
    RAISE EXCEPTION USING ERRCODE = 'PT409', MESSAGE = 'version_conflict',
      DETAIL = format('{"code":"version_conflict","table":%s,"key":%s,"expected":%s,"current":%s}',
        to_json(entry."table_name")::text, to_json(p_record)::text, to_json(expected)::text,
        COALESCE(to_json(current)::text, 'null')),
      HINT = 'Read the record again and apply the change to the current version.';
  END;
  $fn$;

-- Whether the caller can read the row of `p_schema.p_table` keyed `p_record`: the table's own read
-- policy, applied as the caller. The trigger path passes the table's identity, which it knows, so
-- a caller who may not read the registry (`anon`) is answered too.
CREATE OR REPLACE FUNCTION _supatype.row_visible(
  p_schema text, p_table text, p_key text, p_type text, p_record text)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    visible boolean;
  BEGIN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I WHERE %I = $1::%s)', p_schema, p_table, p_key, p_type)
      INTO visible USING p_record;
    RETURN visible;
  END;
  $fn$;

-- [`row_visible`] for a record of a versioned model, named by its table.
CREATE OR REPLACE FUNCTION _supatype.record_visible(p_table text, p_record text)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(p_table);
  BEGIN
    RETURN _supatype.row_visible(entry."schema_name", entry."table_name", entry."primary_key",
      entry."primary_key_type", p_record);
  END;
  $fn$;

-- Refuse a caller who cannot read a record: `42501` with a JSON DETAIL the server maps by `code`.
-- A record that does not exist is refused the same way, so the answer says nothing of which.
CREATE OR REPLACE FUNCTION _supatype.refuse_hidden_record(p_schema text, p_table text, p_record text)
  RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    RAISE EXCEPTION USING ERRCODE = '42501',
      MESSAGE = format('record %s of "%s.%s" does not exist or cannot be read', p_record, p_schema, p_table),
      DETAIL = format('{"code":"record_not_visible","table":%s,"key":%s}',
        to_json(p_table)::text, to_json(p_record)::text),
      SCHEMA = p_schema, TABLE = p_table;
  END;
  $fn$;

-- Refuse a call from anywhere but a trigger. The functions that take a version run as their owner
-- and are reached through the version triggers, which check the caller first; called directly,
-- they would skip that check.
CREATE OR REPLACE FUNCTION _supatype.refuse_outside_trigger()
  RETURNS void LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    IF pg_catalog.pg_trigger_depth() < 1 THEN
      RAISE EXCEPTION USING ERRCODE = '42501',
        MESSAGE = 'a version is taken only by the version triggers, at commit';
    END IF;
  END;
  $fn$;

-- Whether a record exists, whoever can read it. Only from a trigger, which has already found the
-- caller cannot read it and must tell a record gone from one hidden.
CREATE OR REPLACE FUNCTION _supatype.record_exists(p_table text, p_record text)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(p_table);
    found_it boolean;
  BEGIN
    PERFORM _supatype.refuse_outside_trigger();
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I WHERE %I = $1::%s)', entry."schema_name",
      entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO found_it USING p_record;
    RETURN found_it;
  END;
  $fn$;

-- The newest version of each record of a model taking one version per save.
CREATE TABLE IF NOT EXISTS "_supatype"."version_heads" (
    "table_name" TEXT NOT NULL,
    "record_id" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "label" TEXT,
    PRIMARY KEY ("table_name", "record_id")
);

ALTER TABLE "_supatype"."version_heads" ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "version_heads_readable" ON "_supatype"."version_heads";
CREATE POLICY "version_heads_readable" ON "_supatype"."version_heads"
  FOR SELECT TO authenticated, service_role USING (_supatype.record_visible("table_name", "record_id"));
REVOKE ALL ON "_supatype"."version_heads" FROM PUBLIC, anon, authenticated, service_role;
GRANT SELECT ON "_supatype"."version_heads" TO authenticated, service_role;

-- The rows of each included relation of a record, keyed by relation: a hasMany's as an array in
-- key order, a hasOne's as one object or null.
CREATE OR REPLACE FUNCTION _supatype.aggregate_children(entry _supatype.versioned_models, p_record text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    inc jsonb;
    picked jsonb;
    ordering text;
    children jsonb := '{}'::jsonb;
  BEGIN
    FOR inc IN SELECT t.value FROM jsonb_array_elements(entry."include") AS t(value) LOOP
      IF inc ->> 'kind' = 'hasOne' THEN
        EXECUTE format('SELECT to_jsonb(c) FROM %I.%I c WHERE c.%I = $1::%s LIMIT 1',
          inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type")
          INTO picked USING p_record;
      ELSE
        SELECT string_agg(format('c.%I', k.name), ', ' ORDER BY k.ord) INTO ordering
          FROM jsonb_array_elements_text(inc -> 'key') WITH ORDINALITY AS k(name, ord);
        EXECUTE format(
          'SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY %s), ''[]''::jsonb) FROM %I.%I c WHERE c.%I = $1::%s',
          ordering, inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type")
          INTO picked USING p_record;
      END IF;
      children := children || jsonb_build_object(inc ->> 'field', picked);
    END LOOP;
    RETURN children;
  END;
  $fn$;

-- Which physical rows a record and its included rows are now: every write makes a new row version
-- with its own `ctid`, so two equal fingerprints in one transaction mean nothing was written
-- between them. Far cheaper than the snapshot it stands for.
CREATE OR REPLACE FUNCTION _supatype.aggregate_fingerprint(entry _supatype.versioned_models, p_record text)
  RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    inc jsonb;
    part text;
    parts text;
  BEGIN
    EXECUTE format('SELECT t.ctid::text || t.xmin::text FROM %I.%I t WHERE t.%I = $1::%s',
      entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO parts USING p_record;
    FOR inc IN SELECT t.value FROM jsonb_array_elements(entry."include") AS t(value) LOOP
      EXECUTE format(
        'SELECT string_agg(c.ctid::text || c.xmin::text, '','' ORDER BY c.ctid) FROM %I.%I c WHERE c.%I = $1::%s',
        inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type")
        INTO part USING p_record;
      parts := concat_ws('|', parts, inc ->> 'field', part);
    END LOOP;
    RETURN md5(parts);
  END;
  $fn$;

-- Record the first version of a record in this transaction: checked against the version the
-- write expected, labelled, and noted as the record's newest for `current_version`.
CREATE OR REPLACE FUNCTION _supatype.insert_aggregate_version(
  entry _supatype.versioned_models, p_record text, data jsonb, fingerprint text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    newest jsonb := _supatype.newest_version(entry."table_name", p_record);
    next_version integer := COALESCE((newest ->> 'version')::integer, 0) + 1;
    label integer[];
  BEGIN
    PERFORM _supatype.refuse_stale_version(entry, p_record, newest);
    IF entry."labels" IS NOT NULL THEN
      label := _supatype.next_version_label(newest);
    END IF;
    EXECUTE format('INSERT INTO %I.%I ("record_id", "version", "status", "data", "children",
        "change_summary", "created_by", "taken_in", "fingerprint"%s)
      VALUES ($1::%s, $2, ''published'', $3, $4, $5, $6, pg_catalog.pg_current_xact_id(), $7%s)',
      entry."schema_name", entry."versions_table",
      CASE WHEN label IS NULL THEN '' ELSE ', "major", "minor", "patch"' END,
      entry."primary_key_type", CASE WHEN label IS NULL THEN '' ELSE ', $8, $9, $10' END)
      USING p_record, next_version, data, _supatype.aggregate_children(entry, p_record),
            _supatype.version_change_summary(), _supatype.jwt_uid(), fingerprint,
            label[1], label[2], label[3];
    INSERT INTO _supatype.version_heads ("table_name", "record_id", "version", "label")
      VALUES (entry."table_name", p_record, next_version, array_to_string(label, '.'))
      ON CONFLICT ("table_name", "record_id")
      DO UPDATE SET "version" = EXCLUDED."version", "label" = EXCLUDED."label";
  END;
  $fn$;

-- Take a record's version for this transaction. The first event for it records one; a later one
-- finds it by the transaction that took it and, when the record or its included rows were written
-- since (a statement after `SET CONSTRAINTS ... IMMEDIATE`), takes it again in place, so the
-- version is the state the transaction commits. A record gone by then records nothing.
CREATE OR REPLACE FUNCTION _supatype.take_aggregate_version(p_table text, p_record text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(p_table);
    data jsonb;
    fingerprint text;
    mine jsonb;
  BEGIN
    PERFORM _supatype.refuse_outside_trigger();
    -- One save of a record at a time: a second waits here, then sees the first's version.
    PERFORM pg_advisory_xact_lock(hashtextextended(p_table || ':' || p_record, 0));
    EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
      entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO data USING p_record;
    IF data IS NULL THEN
      RETURN;
    END IF;
    fingerprint := _supatype.aggregate_fingerprint(entry, p_record);
    EXECUTE format('SELECT to_jsonb(v) FROM %I.%I v WHERE v."record_id" = $1::%s
        AND v."taken_in" = pg_catalog.pg_current_xact_id() ORDER BY v."version" DESC LIMIT 1',
      entry."schema_name", entry."versions_table", entry."primary_key_type")
      INTO mine USING p_record;
    IF mine IS NULL THEN
      PERFORM _supatype.insert_aggregate_version(entry, p_record, data, fingerprint);
    ELSIF mine ->> 'fingerprint' IS DISTINCT FROM fingerprint THEN
      EXECUTE format('UPDATE %I.%I SET "data" = $3, "children" = $4, "fingerprint" = $5
          WHERE "record_id" = $1::%s AND "version" = $2',
        entry."schema_name", entry."versions_table", entry."primary_key_type")
        USING p_record, (mine ->> 'version')::integer, data,
              _supatype.aggregate_children(entry, p_record), fingerprint;
    END IF;
  END;
  $fn$;

-- One record a trigger event names: versioned when the caller can read it, refused when it exists
-- and the caller cannot, so nobody versions, and then reads, a record hidden from them. Runs as
-- the caller, before anything that runs as the owner.
CREATE OR REPLACE FUNCTION _supatype.version_record(
  p_schema text, p_table text, p_key text, p_type text, p_record text)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    IF _supatype.row_visible(p_schema, p_table, p_key, p_type, p_record) THEN
      PERFORM _supatype.take_aggregate_version(p_table, p_record);
    ELSIF _supatype.record_exists(p_table, p_record) THEN
      PERFORM _supatype.refuse_hidden_record(p_schema, p_table, p_record);
    END IF;
  END;
  $fn$;

-- The function behind every deferred trigger, as the caller: the record of table `TG_ARGV[0]`
-- (in schema `TG_ARGV[2]`, keyed by `TG_ARGV[3]` of type `TG_ARGV[4]`) the row names through
-- column `TG_ARGV[1]`, before and after the write. A child moved to another record versions both.
CREATE OR REPLACE FUNCTION _supatype.note_aggregate_change() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    new_key text;
    old_key text;
  BEGIN
    IF TG_OP <> 'DELETE' THEN
      new_key := to_jsonb(NEW) ->> TG_ARGV[1];
    END IF;
    IF TG_OP <> 'INSERT' THEN
      old_key := to_jsonb(OLD) ->> TG_ARGV[1];
    END IF;
    IF new_key IS NOT NULL THEN
      PERFORM _supatype.version_record(TG_ARGV[2], TG_ARGV[0], TG_ARGV[3], TG_ARGV[4], new_key);
    END IF;
    IF old_key IS NOT NULL AND old_key IS DISTINCT FROM new_key THEN
      PERFORM _supatype.version_record(TG_ARGV[2], TG_ARGV[0], TG_ARGV[3], TG_ARGV[4], old_key);
    END IF;
    RETURN NULL;
  END;
  $fn$;

-- One version of a record, by its number (`7`) or on a labelled model its label (`1.0.2`), as the
-- caller may read it, with its `label`.
CREATE OR REPLACE FUNCTION _supatype.find_version(
  entry _supatype.versioned_models, p_record text, p_version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    hit jsonb;
    parts integer[];
  BEGIN
    IF p_version ~ '^\d+$' THEN
      EXECUTE format('SELECT to_jsonb(v) FROM %I.%I v WHERE v.%I = $1::%s AND v.%I = $2',
        entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type", 'version')
        INTO hit USING p_record, p_version::integer;
    ELSIF p_version ~ '^\d+\.\d+\.\d+$' AND entry."labels" IS NOT NULL THEN
      parts := string_to_array(p_version, '.')::integer[];
      EXECUTE format(
        'SELECT to_jsonb(v) FROM %I.%I v WHERE v.%I = $1::%s AND v.%I = $2 AND v.%I = $3 AND v.%I = $4
          ORDER BY v.%I DESC LIMIT 1',
        entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type",
        'major', 'minor', 'patch', 'version')
        INTO hit USING p_record, parts[1], parts[2], parts[3];
    ELSE
      RAISE EXCEPTION 'invalid version %', p_version USING ERRCODE = '22023',
        HINT = 'Name a version by its number, or its label (1.0.2) on a labelled model.';
    END IF;
    IF hit IS NULL THEN
      RAISE EXCEPTION 'no version % of % in %', p_version, p_record, entry."table_name"
        USING ERRCODE = '02000';
    END IF;
    RETURN hit || jsonb_build_object('label', _supatype.version_label(hit));
  END;
  $fn$;

-- What a history list shows of a version: everything but its content.
CREATE OR REPLACE FUNCTION _supatype.version_summary(v jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT jsonb_build_object('version', v -> 'version', 'label', _supatype.version_label(v),
      'status', v -> 'status', 'change_summary', v -> 'change_summary',
      'created_at', v -> 'created_at', 'created_by', v -> 'created_by');
  $fn$;

-- A record's versions, newest first, as the caller may read them.
CREATE OR REPLACE FUNCTION "supatype".list_versions(model_table text, record_id text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    hit jsonb;
  BEGIN
    EXECUTE format(
      'SELECT COALESCE(jsonb_agg(_supatype.version_summary(to_jsonb(v)) ORDER BY v.%I DESC), ''[]''::jsonb)
         FROM %I.%I v WHERE v.%I = $1::%s',
      'version', entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type")
      INTO hit USING record_id;
    RETURN hit;
  END;
  $fn$;

-- The record's newest version as `{version, label}`, for a form to send back as its expected
-- version, or NULL when the caller cannot read the record or it has no version yet. Read from
-- `version_heads`, whose policy is the record's own read rule applied as the caller, so nothing
-- is told about a record the caller cannot read. A model taking its versions per write, not per
-- save, keeps no heads and answers NULL: it has no expected-version check to fill.
CREATE OR REPLACE FUNCTION "supatype".current_version(model_table text, record_id text)
  RETURNS jsonb LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT jsonb_build_object('version', h."version", 'label', h."label")
      FROM _supatype.version_heads h
     WHERE h."table_name" = (_supatype.versioned_model(model_table))."table_name"
       AND h."record_id" = current_version.record_id;
  $fn$;

-- One version with its content: the record's row (`data`) and its included rows (`children`).
CREATE OR REPLACE FUNCTION "supatype".get_version(model_table text, record_id text, version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    hit jsonb := _supatype.find_version(_supatype.versioned_model(model_table), record_id, version);
  BEGIN
    RETURN _supatype.version_summary(hit) || jsonb_build_object(
      'data', hit -> 'data', 'children', COALESCE(hit -> 'children', '{}'::jsonb));
  END;
  $fn$;

-- A row's fields that differ between two snapshots of it, by name.
CREATE OR REPLACE FUNCTION _supatype.field_changes(a jsonb, b jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT COALESCE(jsonb_agg(jsonb_build_object('field', k.name, 'from', a -> k.name, 'to', b -> k.name)
                              ORDER BY k.name), '[]'::jsonb)
      FROM (SELECT jsonb_object_keys(COALESCE(a, '{}'::jsonb))
            UNION SELECT jsonb_object_keys(COALESCE(b, '{}'::jsonb))) AS k(name)
     WHERE (a -> k.name) IS DISTINCT FROM (b -> k.name);
  $fn$;

-- An included relation's rows as an array, whether a hasMany's array, a hasOne's object or none.
CREATE OR REPLACE FUNCTION _supatype.as_rows(v jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT CASE jsonb_typeof(v) WHEN 'array' THEN v
      WHEN 'object' THEN jsonb_build_array(v) ELSE '[]'::jsonb END;
  $fn$;

-- Child rows added, removed and changed between two snapshots, matched by the child's key.
CREATE OR REPLACE FUNCTION _supatype.row_changes(a jsonb, b jsonb, p_key jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $fn$
    WITH ra AS (
      SELECT r.item, (SELECT jsonb_object_agg(k.name, r.item -> k.name)
                       FROM jsonb_array_elements_text(p_key) AS k(name)) AS id
        FROM jsonb_array_elements(_supatype.as_rows(a)) AS r(item)
    ), rb AS (
      SELECT r.item, (SELECT jsonb_object_agg(k.name, r.item -> k.name)
                       FROM jsonb_array_elements_text(p_key) AS k(name)) AS id
        FROM jsonb_array_elements(_supatype.as_rows(b)) AS r(item)
    )
    SELECT jsonb_build_object(
      'added', COALESCE((SELECT jsonb_agg(rb.item ORDER BY rb.id::text) FROM rb
                          WHERE NOT EXISTS (SELECT 1 FROM ra WHERE ra.id = rb.id)), '[]'::jsonb),
      'removed', COALESCE((SELECT jsonb_agg(ra.item ORDER BY ra.id::text) FROM ra
                            WHERE NOT EXISTS (SELECT 1 FROM rb WHERE rb.id = ra.id)), '[]'::jsonb),
      'changed', COALESCE((SELECT jsonb_agg(jsonb_build_object('key', ra.id,
                                    'fields', _supatype.field_changes(ra.item, rb.item)) ORDER BY ra.id::text)
                             FROM ra JOIN rb ON rb.id = ra.id WHERE ra.item IS DISTINCT FROM rb.item), '[]'::jsonb));
  $fn$;

-- What changed between two versions of a record: its fields, and each included relation's rows.
CREATE OR REPLACE FUNCTION "supatype".diff_versions(
  model_table text, record_id text, from_version text, to_version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    a jsonb := _supatype.find_version(entry, record_id, from_version);
    b jsonb := _supatype.find_version(entry, record_id, to_version);
  BEGIN
    RETURN jsonb_build_object(
      'record_id', record_id,
      'from', COALESCE(a ->> 'label', a ->> 'version'),
      'to', COALESCE(b ->> 'label', b ->> 'version'),
      'fields', _supatype.field_changes(a -> 'data', b -> 'data'),
      'children', COALESCE((
        SELECT jsonb_object_agg(i.inc ->> 'field', _supatype.row_changes(
          a -> 'children' -> (i.inc ->> 'field'), b -> 'children' -> (i.inc ->> 'field'), i.inc -> 'key'))
          FROM jsonb_array_elements(entry."include") AS i(inc)), '{}'::jsonb));
  END;
  $fn$;

-- Put a snapshot's values back into a record's row, as the caller. Only the columns the snapshot
-- holds: a column added since keeps its value rather than becoming NULL.
CREATE OR REPLACE FUNCTION _supatype.restore_record_row(
  entry _supatype.versioned_models, p_record text, snapshot jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    assignments text;
    updated integer;
  BEGIN
    SELECT string_agg(format('%I = (src.r).%I', c.column_name, c.column_name), ', ')
      INTO assignments
      FROM information_schema.columns c
     WHERE c.table_schema = entry."schema_name" AND c.table_name = entry."table_name"
       AND c.column_name <> entry."primary_key" AND snapshot ? c.column_name
       AND c.is_generated = 'NEVER'
       AND NOT (c.is_identity = 'YES' AND c.identity_generation = 'ALWAYS');
    IF assignments IS NULL THEN
      RETURN;
    END IF;
    EXECUTE format(
      'UPDATE %I.%I SET %s FROM (SELECT jsonb_populate_record(NULL::%I.%I, $2) AS r) src WHERE %I = $1::%s',
      entry."schema_name", entry."table_name", assignments, entry."schema_name", entry."table_name",
      entry."primary_key", entry."primary_key_type")
      USING p_record, snapshot;
    GET DIAGNOSTICS updated = ROW_COUNT;
    IF updated = 0 THEN
      RAISE EXCEPTION 'not permitted to restore % in %, or no such record', p_record, entry."table_name"
        USING ERRCODE = '42501';
    END IF;
  END;
  $fn$;

-- Make an included relation's rows for a record the snapshot's, as the caller: rows the snapshot
-- does not hold are deleted, the rest are written back by their key.
CREATE OR REPLACE FUNCTION _supatype.restore_child_rows(
  entry _supatype.versioned_models, inc jsonb, p_record text, snapshot jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    snapshot_rows jsonb := _supatype.as_rows(snapshot);
    matches text;
    key_list text;
    columns text;
    updates text;
    gone text;
    expected bigint;
    deleted bigint;
  BEGIN
    SELECT string_agg(format('s.%I = c.%I', k.name, k.name), ' AND '), string_agg(format('%I', k.name), ', ')
      INTO matches, key_list FROM jsonb_array_elements_text(inc -> 'key') AS k(name);
    gone := format(
      '%I.%I c WHERE c.%I = $1::%s
         AND NOT EXISTS (SELECT 1 FROM jsonb_populate_recordset(NULL::%I.%I, $2) s WHERE %s)',
      inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type",
      inc ->> 'schema', inc ->> 'table', matches);
    -- A row the caller's delete rule spares is skipped without an error, which would leave a
    -- restore that is neither the version nor what was there: count first, and refuse a shortfall.
    EXECUTE 'SELECT count(*) FROM ' || gone INTO expected USING p_record, snapshot_rows;
    EXECUTE 'DELETE FROM ' || gone USING p_record, snapshot_rows;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    IF deleted <> expected THEN
      RAISE EXCEPTION 'not permitted to restore % in %: % of the % rows of "%" it no longer holds cannot be deleted',
        p_record, entry."table_name", expected - deleted, expected, inc ->> 'table'
        USING ERRCODE = '42501';
    END IF;
    IF jsonb_array_length(snapshot_rows) = 0 THEN
      RETURN;
    END IF;
    SELECT string_agg(format('%I', c.column_name), ', '),
           string_agg(format('%I = EXCLUDED.%I', c.column_name, c.column_name), ', ')
             FILTER (WHERE NOT ((inc -> 'key') ? c.column_name)
                       AND NOT (c.is_identity = 'YES' AND c.identity_generation = 'ALWAYS'))
      INTO columns, updates
      FROM information_schema.columns c
     WHERE c.table_schema = inc ->> 'schema' AND c.table_name = inc ->> 'table'
       AND (snapshot_rows -> 0) ? c.column_name AND c.is_generated = 'NEVER';
    EXECUTE format(
      'INSERT INTO %I.%I (%s) OVERRIDING SYSTEM VALUE
         SELECT %s FROM jsonb_populate_recordset(NULL::%I.%I, $1) ON CONFLICT (%s) DO %s',
      inc ->> 'schema', inc ->> 'table', columns, columns, inc ->> 'schema', inc ->> 'table', key_list,
      CASE WHEN updates IS NULL THEN 'NOTHING' ELSE 'UPDATE SET ' || updates END)
      USING snapshot_rows;
  END;
  $fn$;

-- Restore a version of a record that keeps no drafts: its row and each included relation's rows
-- become the snapshot's, in one transaction, as the caller, so the model's rules apply. The
-- restore is itself a new version. A caller who cannot read the record is refused before anything
-- about it is looked up. `expected_version` refuses it at commit when the record moved on, as any
-- other save; only a model taking one version per save (`include` or `labels`) checks one.
CREATE OR REPLACE FUNCTION "supatype".restore_to_version(
  model_table text, record_id text, version text, expected_version text DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, public, extensions, pg_temp AS $fn$
  DECLARE
    entry _supatype.versioned_models := _supatype.versioned_model(model_table);
    target jsonb;
    inc jsonb;
  BEGIN
    IF entry."drafts" THEN
      RAISE EXCEPTION 'model % keeps drafts, so a restore is saved as a draft', entry."model_name"
        USING ERRCODE = '22023', HINT = 'Call supatype.restore_version, then publish.';
    END IF;
    IF NOT _supatype.record_visible(model_table, record_id) THEN
      PERFORM _supatype.refuse_hidden_record(entry."schema_name", entry."table_name", record_id);
    END IF;
    IF expected_version IS NOT NULL AND entry."labels" IS NULL AND entry."include" = '[]'::jsonb THEN
      RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid_expected_version',
        HINT = 'Only a model whose versions include relations or carry labels checks an expected version.';
    END IF;
    target := _supatype.find_version(entry, record_id, version);
    IF expected_version IS NOT NULL THEN
      PERFORM set_config('supatype.expected_version', expected_version, true);
    END IF;
    PERFORM _supatype.restore_record_row(entry, record_id, target -> 'data');
    FOR inc IN SELECT t.value FROM jsonb_array_elements(entry."include") AS t(value) LOOP
      CONTINUE WHEN NOT (COALESCE(target -> 'children', '{}'::jsonb) ? (inc ->> 'field'));
      PERFORM _supatype.restore_child_rows(
        entry, inc, record_id, target -> 'children' -> (inc ->> 'field'));
    END LOOP;
    RETURN jsonb_build_object('record_id', record_id, 'restored', target -> 'version',
      'label', target -> 'label');
  END;
  $fn$;

-- What runs as the owner is nobody's to call but the version triggers'. The triggers run as the
-- writer, so whoever may write a versioned table needs to reach the two the trigger calls, and
-- each of those refuses a call from outside a trigger. The rest is reached only through them.
REVOKE ALL ON FUNCTION _supatype.aggregate_children(_supatype.versioned_models, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.aggregate_fingerprint(_supatype.versioned_models, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.insert_aggregate_version(_supatype.versioned_models, text, jsonb, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.take_aggregate_version(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.record_exists(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype.take_aggregate_version(text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION _supatype.record_exists(text, text) TO anon, authenticated, service_role;
REVOKE ALL ON FUNCTION _supatype.note_aggregate_change() FROM PUBLIC;
REVOKE ALL ON FUNCTION _supatype.newest_version(text, text) FROM PUBLIC, authenticated, service_role;

GRANT EXECUTE ON FUNCTION "supatype".list_versions(text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".current_version(text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".get_version(text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".diff_versions(text, text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION "supatype".restore_to_version(text, text, text, text) TO authenticated, service_role;

DO $versions_labels_relax$
DECLARE
  entry _supatype.versioned_models;
  col text;
BEGIN
  FOR entry IN SELECT * FROM _supatype.versioned_models WHERE "labels" IS NULL LOOP
    FOREACH col IN ARRAY ARRAY['major', 'minor', 'patch'] LOOP
      IF EXISTS (SELECT 1 FROM information_schema.columns c
                  WHERE c.table_schema = entry."schema_name" AND c.table_name = entry."versions_table"
                    AND c.column_name = col AND c.is_nullable = 'NO') THEN
        EXECUTE format('ALTER TABLE %I.%I ALTER COLUMN %I DROP NOT NULL',
          entry."schema_name", entry."versions_table", col);
      END IF;
    END LOOP;
  END LOOP;
END
$versions_labels_relax$;

CREATE OR REPLACE FUNCTION _supatype.refuse_live_edit() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    IF COALESCE((SELECT r.rolsuper FROM pg_catalog.pg_roles AS r WHERE r.rolname = current_user), FALSE)
       OR COALESCE((SELECT _supatype.jwt_claims() ->> 'role'), '') NOT IN ('anon', 'authenticated')
       OR current_setting('supatype.publishing', true) = 'on'
       OR _supatype.jwt_claim_text('supatype_studio') = 'write' THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION USING
      MESSAGE = TG_TABLE_NAME || ' has drafts: save a draft with supatype.create_draft or the client''s update, then publish',
      ERRCODE = '42501',
      HINT = 'Publish with supatype.publish, or pass { publish: true } to the client''s update to save and publish in one call.';
  END;
  $fn$;

REVOKE ALL ON FUNCTION _supatype.refuse_live_edit() FROM PUBLIC;

REVOKE ALL ON SCHEMA "draft" FROM anon;
GRANT USAGE ON SCHEMA "draft" TO authenticated, service_role;

DO $versions_rls$
BEGIN
  IF NOT (SELECT relrowsecurity FROM pg_class WHERE oid = '"public"."page_versions"'::regclass) THEN
    ALTER TABLE "public"."page_versions" ENABLE ROW LEVEL SECURITY;
  END IF;
END
$versions_rls$;

DROP POLICY IF EXISTS "page_versions_select" ON "public"."page_versions";
CREATE POLICY "page_versions_select" ON "public"."page_versions"
  FOR SELECT USING (
    ("created_by" IS NOT NULL AND "created_by" = _supatype.caller_id())
    -- Wrapped in a SELECT so it is evaluated once per statement, not once per row.
    OR (SELECT _supatype.sees_all_drafts())
    OR (_supatype.preview_allows('page', "record_id"::text) AND _supatype.preview_reads_version('page', "record_id"::text, "version"))
  );

REVOKE ALL PRIVILEGES ON "public"."page_versions" FROM anon;
REVOKE ALL PRIVILEGES ON "public"."page_versions" FROM authenticated;
GRANT SELECT ON "public"."page_versions" TO authenticated;
GRANT ALL ON "public"."page_versions" TO service_role;

CREATE OR REPLACE FUNCTION _supatype."can_edit_page"(p_record UUID)
  RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM "public"."page"
       WHERE "id" = p_record AND ((SELECT _supatype.jwt_role()) = 'editor')
    );
  $fn$;
GRANT EXECUTE ON FUNCTION _supatype."can_edit_page"(UUID) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION _supatype."sees_draft_page"(p_record text)
  RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM "public"."page_versions" v
       WHERE v."record_id"::text = p_record
         AND (
           (v."created_by" IS NOT NULL AND v."created_by" = _supatype.caller_id())
           OR (SELECT _supatype.sees_all_drafts())
           OR _supatype.preview_allows('page', v."record_id"::text)
         )
    ) OR _supatype.created_in_this_transaction('page', p_record);
  $fn$;
REVOKE ALL ON FUNCTION _supatype."sees_draft_page"(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype."sees_draft_page"(text) TO anon, authenticated, service_role;

DROP POLICY IF EXISTS "page_draft_select" ON "public"."page";
CREATE POLICY "page_draft_select" ON "public"."page"
  FOR SELECT USING (_supatype."sees_draft_page"("id"::text));

DROP TRIGGER IF EXISTS "page_created_note" ON "public"."page";
CREATE TRIGGER "page_created_note" AFTER INSERT ON "public"."page"
  FOR EACH ROW EXECUTE FUNCTION _supatype.note_created_record('id');

DROP TRIGGER IF EXISTS "page_drafts_only" ON "public"."page";
CREATE TRIGGER "page_drafts_only" BEFORE UPDATE ON "public"."page"
  FOR EACH ROW EXECUTE FUNCTION _supatype.refuse_live_edit();

DROP POLICY IF EXISTS "page_versions_insert" ON "public"."page_versions";
CREATE POLICY "page_versions_insert" ON "public"."page_versions"
  FOR INSERT WITH CHECK (_supatype."can_edit_page"("record_id"));

DROP POLICY IF EXISTS "page_versions_update" ON "public"."page_versions";
CREATE POLICY "page_versions_update" ON "public"."page_versions"
  FOR UPDATE USING (_supatype."can_edit_page"("record_id")) WITH CHECK (_supatype."can_edit_page"("record_id"));

GRANT INSERT, UPDATE ON "public"."page_versions" TO authenticated;

CREATE OR REPLACE FUNCTION _supatype."page_versions_guard"() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    IF TG_OP = 'INSERT' THEN
      -- Assigned here, not accepted from the caller. The snapshot table is exposed like any other
      -- table in the managed schema, so a direct insert has to be a draft save and nothing else:
      -- no forged published version, no renumbering over someone else's, no borrowed authorship.
      SELECT COALESCE(MAX(v."version"), 0) + 1 INTO NEW."version"
        FROM "public"."page_versions" v WHERE v."record_id" = NEW."record_id";
      NEW."created_by" := _supatype.caller_id();
      -- A version is born a draft. Publishing it is `supatype.publish`, which is a separate act with
      -- a separate permission check.
      NEW."status" := 'draft';
      RETURN NEW;
    END IF;

    -- Only the publishing state may move: `status`, `published_locales`, `scheduled_locales`. A caller
    -- who can still edit the record must not be able to rewrite what an earlier version said, or
    -- the history stops being evidence of anything.
    NEW."id" := OLD."id";
    NEW."data" := OLD."data";
    NEW."created_by" := OLD."created_by";
    NEW."created_at" := OLD."created_at";
    NEW."version" := OLD."version";
    NEW."record_id" := OLD."record_id";
    RETURN NEW;
  END;
  $fn$;

-- Firing a trigger checks nothing of the role that wrote the row, so no role needs `EXECUTE` here.
REVOKE ALL ON FUNCTION _supatype."page_versions_guard"() FROM PUBLIC;

DROP TRIGGER IF EXISTS "page_versions_guard" ON "public"."page_versions";
CREATE TRIGGER "page_versions_guard" BEFORE INSERT OR UPDATE ON "public"."page_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype."page_versions_guard"();

DROP TRIGGER IF EXISTS "supatype_schedule_write" ON "public"."page_versions";
CREATE TRIGGER "supatype_schedule_write" BEFORE INSERT OR UPDATE ON "public"."page_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype.guard_schedule_write();

DROP TRIGGER IF EXISTS "supatype_schedule_author" ON "public"."page_versions";
CREATE TRIGGER "supatype_schedule_author" AFTER INSERT OR UPDATE OR DELETE ON "public"."page_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype.note_schedule_author();

CREATE OR REPLACE FUNCTION _supatype."page_versions_baseline"() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    live jsonb := to_jsonb(NEW);
    live_at timestamptz := (live ->> 'published_at')::timestamptz;
    published jsonb := CASE WHEN live_at <= now() THEN COALESCE((SELECT jsonb_object_agg(lc.code, live_at) FROM unnest(ARRAY['en', 'fr']::text[]) AS lc(code) WHERE EXISTS (SELECT 1 FROM unnest(ARRAY['title']::text[]) AS lcol(name) WHERE (live -> lcol.name -> lc.code) NOT IN ('null'::jsonb, '""'::jsonb, '{}'::jsonb, '[]'::jsonb))), '{}'::jsonb) ELSE '{}'::jsonb END;
    scheduled jsonb := CASE WHEN live_at > now() THEN COALESCE((SELECT jsonb_object_agg(lc.code, live_at) FROM unnest(ARRAY['en', 'fr']::text[]) AS lc(code) WHERE EXISTS (SELECT 1 FROM unnest(ARRAY['title']::text[]) AS lcol(name) WHERE (live -> lcol.name -> lc.code) NOT IN ('null'::jsonb, '""'::jsonb, '{}'::jsonb, '[]'::jsonb))), '{}'::jsonb) ELSE '{}'::jsonb END;
  BEGIN
    -- `create_record` writes version 1 itself, from what the caller typed.
    IF current_setting('supatype.creating_record', true) = 'on' THEN
      RETURN NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM "public"."page_versions" v WHERE v."record_id" = NEW."id") THEN
      RETURN NULL;
    END IF;
    INSERT INTO "public"."page_versions" ("record_id", "data") VALUES (NEW."id", live);
    PERFORM set_config('supatype.publishing', 'on', true);
    UPDATE "public"."page_versions" v
       SET "published_locales" = published, "scheduled_locales" = scheduled,
           "status" = CASE WHEN published = '{}'::jsonb THEN 'draft' ELSE 'published' END
     WHERE v."record_id" = NEW."id";
    PERFORM set_config('supatype.publishing', '', true);
    RETURN NULL;
  END;
  $fn$;

REVOKE ALL ON FUNCTION _supatype."page_versions_baseline"() FROM PUBLIC;

DROP TRIGGER IF EXISTS "page_versions_baseline" ON "public"."page";
CREATE TRIGGER "page_versions_baseline" AFTER INSERT ON "public"."page"
  FOR EACH ROW EXECUTE FUNCTION _supatype."page_versions_baseline"();

DROP VIEW IF EXISTS "draft"."page";
CREATE VIEW "draft"."page" WITH (security_invoker = true) AS
SELECT (jsonb_populate_record(NULL::"public"."page", v."data")).*
  FROM (
    SELECT DISTINCT ON (pv."record_id") pv."record_id", pv."data"
      FROM "public"."page_versions" pv
     ORDER BY pv."record_id", pv."version" DESC
  ) v;
REVOKE ALL ON "draft"."page" FROM anon;
GRANT SELECT ON "draft"."page" TO authenticated, service_role;

DO $versions_rls$
BEGIN
  IF NOT (SELECT relrowsecurity FROM pg_class WHERE oid = '"public"."speaker_versions"'::regclass) THEN
    ALTER TABLE "public"."speaker_versions" ENABLE ROW LEVEL SECURITY;
  END IF;
END
$versions_rls$;

DROP POLICY IF EXISTS "speaker_versions_select" ON "public"."speaker_versions";
CREATE POLICY "speaker_versions_select" ON "public"."speaker_versions"
  FOR SELECT USING (
    ("created_by" IS NOT NULL AND "created_by" = _supatype.caller_id())
    -- Wrapped in a SELECT so it is evaluated once per statement, not once per row.
    OR (SELECT _supatype.sees_all_drafts())
    OR (_supatype.preview_allows('speaker', "record_id"::text) AND _supatype.preview_reads_version('speaker', "record_id"::text, "version"))
  );

REVOKE ALL PRIVILEGES ON "public"."speaker_versions" FROM anon;
REVOKE ALL PRIVILEGES ON "public"."speaker_versions" FROM authenticated;
GRANT SELECT ON "public"."speaker_versions" TO authenticated;
GRANT ALL ON "public"."speaker_versions" TO service_role;

CREATE OR REPLACE FUNCTION _supatype."can_edit_speaker"(p_record UUID)
  RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM "public"."speaker"
       WHERE "id" = p_record AND ((SELECT _supatype.jwt_role()) = 'editor')
    );
  $fn$;
GRANT EXECUTE ON FUNCTION _supatype."can_edit_speaker"(UUID) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION _supatype."sees_draft_speaker"(p_record text)
  RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM "public"."speaker_versions" v
       WHERE v."record_id"::text = p_record
         AND (
           (v."created_by" IS NOT NULL AND v."created_by" = _supatype.caller_id())
           OR (SELECT _supatype.sees_all_drafts())
           OR _supatype.preview_allows('speaker', v."record_id"::text)
         )
    ) OR _supatype.created_in_this_transaction('speaker', p_record);
  $fn$;
REVOKE ALL ON FUNCTION _supatype."sees_draft_speaker"(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype."sees_draft_speaker"(text) TO anon, authenticated, service_role;

DROP POLICY IF EXISTS "speaker_draft_select" ON "public"."speaker";
CREATE POLICY "speaker_draft_select" ON "public"."speaker"
  FOR SELECT USING (_supatype."sees_draft_speaker"("id"::text));

DROP TRIGGER IF EXISTS "speaker_created_note" ON "public"."speaker";
CREATE TRIGGER "speaker_created_note" AFTER INSERT ON "public"."speaker"
  FOR EACH ROW EXECUTE FUNCTION _supatype.note_created_record('id');

DROP TRIGGER IF EXISTS "speaker_drafts_only" ON "public"."speaker";
CREATE TRIGGER "speaker_drafts_only" BEFORE UPDATE ON "public"."speaker"
  FOR EACH ROW EXECUTE FUNCTION _supatype.refuse_live_edit();

DROP POLICY IF EXISTS "speaker_versions_insert" ON "public"."speaker_versions";
CREATE POLICY "speaker_versions_insert" ON "public"."speaker_versions"
  FOR INSERT WITH CHECK (_supatype."can_edit_speaker"("record_id"));

DROP POLICY IF EXISTS "speaker_versions_update" ON "public"."speaker_versions";
CREATE POLICY "speaker_versions_update" ON "public"."speaker_versions"
  FOR UPDATE USING (_supatype."can_edit_speaker"("record_id")) WITH CHECK (_supatype."can_edit_speaker"("record_id"));

GRANT INSERT, UPDATE ON "public"."speaker_versions" TO authenticated;

CREATE OR REPLACE FUNCTION _supatype."speaker_versions_guard"() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    IF TG_OP = 'INSERT' THEN
      -- Assigned here, not accepted from the caller. The snapshot table is exposed like any other
      -- table in the managed schema, so a direct insert has to be a draft save and nothing else:
      -- no forged published version, no renumbering over someone else's, no borrowed authorship.
      SELECT COALESCE(MAX(v."version"), 0) + 1 INTO NEW."version"
        FROM "public"."speaker_versions" v WHERE v."record_id" = NEW."record_id";
      NEW."created_by" := _supatype.caller_id();
      -- A version is born a draft. Publishing it is `supatype.publish`, which is a separate act with
      -- a separate permission check.
      NEW."status" := 'draft';
      RETURN NEW;
    END IF;

    -- Only the publishing state may move: `status`, `published_locales`, `scheduled_locales`. A caller
    -- who can still edit the record must not be able to rewrite what an earlier version said, or
    -- the history stops being evidence of anything.
    NEW."id" := OLD."id";
    NEW."data" := OLD."data";
    NEW."created_by" := OLD."created_by";
    NEW."created_at" := OLD."created_at";
    NEW."version" := OLD."version";
    NEW."record_id" := OLD."record_id";
    RETURN NEW;
  END;
  $fn$;

-- Firing a trigger checks nothing of the role that wrote the row, so no role needs `EXECUTE` here.
REVOKE ALL ON FUNCTION _supatype."speaker_versions_guard"() FROM PUBLIC;

DROP TRIGGER IF EXISTS "speaker_versions_guard" ON "public"."speaker_versions";
CREATE TRIGGER "speaker_versions_guard" BEFORE INSERT OR UPDATE ON "public"."speaker_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype."speaker_versions_guard"();

DROP TRIGGER IF EXISTS "supatype_schedule_write" ON "public"."speaker_versions";
CREATE TRIGGER "supatype_schedule_write" BEFORE INSERT OR UPDATE ON "public"."speaker_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype.guard_schedule_write();

DROP TRIGGER IF EXISTS "supatype_schedule_author" ON "public"."speaker_versions";
CREATE TRIGGER "supatype_schedule_author" AFTER INSERT OR UPDATE OR DELETE ON "public"."speaker_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype.note_schedule_author();

CREATE OR REPLACE FUNCTION _supatype."speaker_versions_baseline"() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    live jsonb := to_jsonb(NEW);
    live_at timestamptz := (live ->> 'published_at')::timestamptz;
    published jsonb := CASE WHEN live_at <= now() THEN COALESCE((SELECT jsonb_object_agg(lc.code, live_at) FROM unnest(ARRAY['en', 'fr']::text[]) AS lc(code) WHERE EXISTS (SELECT 1 FROM unnest(ARRAY['bio']::text[]) AS lcol(name) WHERE (live -> lcol.name -> lc.code) NOT IN ('null'::jsonb, '""'::jsonb, '{}'::jsonb, '[]'::jsonb))), '{}'::jsonb) ELSE '{}'::jsonb END;
    scheduled jsonb := CASE WHEN live_at > now() THEN COALESCE((SELECT jsonb_object_agg(lc.code, live_at) FROM unnest(ARRAY['en', 'fr']::text[]) AS lc(code) WHERE EXISTS (SELECT 1 FROM unnest(ARRAY['bio']::text[]) AS lcol(name) WHERE (live -> lcol.name -> lc.code) NOT IN ('null'::jsonb, '""'::jsonb, '{}'::jsonb, '[]'::jsonb))), '{}'::jsonb) ELSE '{}'::jsonb END;
  BEGIN
    -- `create_record` writes version 1 itself, from what the caller typed.
    IF current_setting('supatype.creating_record', true) = 'on' THEN
      RETURN NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM "public"."speaker_versions" v WHERE v."record_id" = NEW."id") THEN
      RETURN NULL;
    END IF;
    INSERT INTO "public"."speaker_versions" ("record_id", "data") VALUES (NEW."id", live);
    PERFORM set_config('supatype.publishing', 'on', true);
    UPDATE "public"."speaker_versions" v
       SET "published_locales" = published, "scheduled_locales" = scheduled,
           "status" = CASE WHEN published = '{}'::jsonb THEN 'draft' ELSE 'published' END
     WHERE v."record_id" = NEW."id";
    PERFORM set_config('supatype.publishing', '', true);
    RETURN NULL;
  END;
  $fn$;

REVOKE ALL ON FUNCTION _supatype."speaker_versions_baseline"() FROM PUBLIC;

DROP TRIGGER IF EXISTS "speaker_versions_baseline" ON "public"."speaker";
CREATE TRIGGER "speaker_versions_baseline" AFTER INSERT ON "public"."speaker"
  FOR EACH ROW EXECUTE FUNCTION _supatype."speaker_versions_baseline"();

DROP VIEW IF EXISTS "draft"."speaker";
CREATE VIEW "draft"."speaker" WITH (security_invoker = true) AS
SELECT (jsonb_populate_record(NULL::"public"."speaker", v."data")).*
  FROM (
    SELECT DISTINCT ON (pv."record_id") pv."record_id", pv."data"
      FROM "public"."speaker_versions" pv
     ORDER BY pv."record_id", pv."version" DESC
  ) v;
REVOKE ALL ON "draft"."speaker" FROM anon;
GRANT SELECT ON "draft"."speaker" TO authenticated, service_role;

DO $versions_rls$
BEGIN
  IF NOT (SELECT relrowsecurity FROM pg_class WHERE oid = '"public"."talk_versions"'::regclass) THEN
    ALTER TABLE "public"."talk_versions" ENABLE ROW LEVEL SECURITY;
  END IF;
END
$versions_rls$;

DROP POLICY IF EXISTS "talk_versions_select" ON "public"."talk_versions";
CREATE POLICY "talk_versions_select" ON "public"."talk_versions"
  FOR SELECT USING (
    ("created_by" IS NOT NULL AND "created_by" = _supatype.caller_id())
    -- Wrapped in a SELECT so it is evaluated once per statement, not once per row.
    OR (SELECT _supatype.sees_all_drafts())
    OR (_supatype.preview_allows('talk', "record_id"::text) AND _supatype.preview_reads_version('talk', "record_id"::text, "version"))
  );

REVOKE ALL PRIVILEGES ON "public"."talk_versions" FROM anon;
REVOKE ALL PRIVILEGES ON "public"."talk_versions" FROM authenticated;
GRANT SELECT ON "public"."talk_versions" TO authenticated;
GRANT ALL ON "public"."talk_versions" TO service_role;

CREATE OR REPLACE FUNCTION _supatype."can_edit_talk"(p_record UUID)
  RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM "public"."talk"
       WHERE "id" = p_record AND ((SELECT _supatype.jwt_role()) = 'editor')
    );
  $fn$;
GRANT EXECUTE ON FUNCTION _supatype."can_edit_talk"(UUID) TO authenticated, service_role;

CREATE OR REPLACE FUNCTION _supatype."sees_draft_talk"(p_record text)
  RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM "public"."talk_versions" v
       WHERE v."record_id"::text = p_record
         AND (
           (v."created_by" IS NOT NULL AND v."created_by" = _supatype.caller_id())
           OR (SELECT _supatype.sees_all_drafts())
           OR _supatype.preview_allows('talk', v."record_id"::text)
         )
    ) OR _supatype.created_in_this_transaction('talk', p_record);
  $fn$;
REVOKE ALL ON FUNCTION _supatype."sees_draft_talk"(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION _supatype."sees_draft_talk"(text) TO anon, authenticated, service_role;

DROP POLICY IF EXISTS "talk_draft_select" ON "public"."talk";
CREATE POLICY "talk_draft_select" ON "public"."talk"
  FOR SELECT USING (_supatype."sees_draft_talk"("id"::text));

DROP TRIGGER IF EXISTS "talk_created_note" ON "public"."talk";
CREATE TRIGGER "talk_created_note" AFTER INSERT ON "public"."talk"
  FOR EACH ROW EXECUTE FUNCTION _supatype.note_created_record('id');

DROP TRIGGER IF EXISTS "talk_drafts_only" ON "public"."talk";
CREATE TRIGGER "talk_drafts_only" BEFORE UPDATE ON "public"."talk"
  FOR EACH ROW EXECUTE FUNCTION _supatype.refuse_live_edit();

DROP POLICY IF EXISTS "talk_versions_insert" ON "public"."talk_versions";
CREATE POLICY "talk_versions_insert" ON "public"."talk_versions"
  FOR INSERT WITH CHECK (_supatype."can_edit_talk"("record_id"));

DROP POLICY IF EXISTS "talk_versions_update" ON "public"."talk_versions";
CREATE POLICY "talk_versions_update" ON "public"."talk_versions"
  FOR UPDATE USING (_supatype."can_edit_talk"("record_id")) WITH CHECK (_supatype."can_edit_talk"("record_id"));

GRANT INSERT, UPDATE ON "public"."talk_versions" TO authenticated;

CREATE OR REPLACE FUNCTION _supatype."talk_versions_guard"() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  BEGIN
    IF TG_OP = 'INSERT' THEN
      -- Assigned here, not accepted from the caller. The snapshot table is exposed like any other
      -- table in the managed schema, so a direct insert has to be a draft save and nothing else:
      -- no forged published version, no renumbering over someone else's, no borrowed authorship.
      SELECT COALESCE(MAX(v."version"), 0) + 1 INTO NEW."version"
        FROM "public"."talk_versions" v WHERE v."record_id" = NEW."record_id";
      NEW."created_by" := _supatype.caller_id();
      -- A version is born a draft. Publishing it is `supatype.publish`, which is a separate act with
      -- a separate permission check.
      NEW."status" := 'draft';
      RETURN NEW;
    END IF;

    -- Only the publishing state may move: `status`, `published_locales`, `scheduled_locales`. A caller
    -- who can still edit the record must not be able to rewrite what an earlier version said, or
    -- the history stops being evidence of anything.
    NEW."id" := OLD."id";
    NEW."data" := OLD."data";
    NEW."created_by" := OLD."created_by";
    NEW."created_at" := OLD."created_at";
    NEW."version" := OLD."version";
    NEW."record_id" := OLD."record_id";
    RETURN NEW;
  END;
  $fn$;

-- Firing a trigger checks nothing of the role that wrote the row, so no role needs `EXECUTE` here.
REVOKE ALL ON FUNCTION _supatype."talk_versions_guard"() FROM PUBLIC;

DROP TRIGGER IF EXISTS "talk_versions_guard" ON "public"."talk_versions";
CREATE TRIGGER "talk_versions_guard" BEFORE INSERT OR UPDATE ON "public"."talk_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype."talk_versions_guard"();

DROP TRIGGER IF EXISTS "supatype_schedule_write" ON "public"."talk_versions";
CREATE TRIGGER "supatype_schedule_write" BEFORE INSERT OR UPDATE ON "public"."talk_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype.guard_schedule_write();

DROP TRIGGER IF EXISTS "supatype_schedule_author" ON "public"."talk_versions";
CREATE TRIGGER "supatype_schedule_author" AFTER INSERT OR UPDATE OR DELETE ON "public"."talk_versions"
  FOR EACH ROW EXECUTE FUNCTION _supatype.note_schedule_author();

CREATE OR REPLACE FUNCTION _supatype."talk_versions_baseline"() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$
  DECLARE
    live jsonb := to_jsonb(NEW);
    live_at timestamptz := (live ->> 'published_at')::timestamptz;
    published jsonb := CASE WHEN live_at <= now() THEN COALESCE((SELECT jsonb_object_agg(lc.code, live_at) FROM unnest(ARRAY['en', 'fr']::text[]) AS lc(code) WHERE EXISTS (SELECT 1 FROM unnest(ARRAY['abstract']::text[]) AS lcol(name) WHERE (live -> lcol.name -> lc.code) NOT IN ('null'::jsonb, '""'::jsonb, '{}'::jsonb, '[]'::jsonb))), '{}'::jsonb) ELSE '{}'::jsonb END;
    scheduled jsonb := CASE WHEN live_at > now() THEN COALESCE((SELECT jsonb_object_agg(lc.code, live_at) FROM unnest(ARRAY['en', 'fr']::text[]) AS lc(code) WHERE EXISTS (SELECT 1 FROM unnest(ARRAY['abstract']::text[]) AS lcol(name) WHERE (live -> lcol.name -> lc.code) NOT IN ('null'::jsonb, '""'::jsonb, '{}'::jsonb, '[]'::jsonb))), '{}'::jsonb) ELSE '{}'::jsonb END;
  BEGIN
    -- `create_record` writes version 1 itself, from what the caller typed.
    IF current_setting('supatype.creating_record', true) = 'on' THEN
      RETURN NULL;
    END IF;
    IF EXISTS (SELECT 1 FROM "public"."talk_versions" v WHERE v."record_id" = NEW."id") THEN
      RETURN NULL;
    END IF;
    INSERT INTO "public"."talk_versions" ("record_id", "data") VALUES (NEW."id", live);
    PERFORM set_config('supatype.publishing', 'on', true);
    UPDATE "public"."talk_versions" v
       SET "published_locales" = published, "scheduled_locales" = scheduled,
           "status" = CASE WHEN published = '{}'::jsonb THEN 'draft' ELSE 'published' END
     WHERE v."record_id" = NEW."id";
    PERFORM set_config('supatype.publishing', '', true);
    RETURN NULL;
  END;
  $fn$;

REVOKE ALL ON FUNCTION _supatype."talk_versions_baseline"() FROM PUBLIC;

DROP TRIGGER IF EXISTS "talk_versions_baseline" ON "public"."talk";
CREATE TRIGGER "talk_versions_baseline" AFTER INSERT ON "public"."talk"
  FOR EACH ROW EXECUTE FUNCTION _supatype."talk_versions_baseline"();

DROP VIEW IF EXISTS "draft"."talk";
CREATE VIEW "draft"."talk" WITH (security_invoker = true) AS
SELECT (jsonb_populate_record(NULL::"public"."talk", v."data")).*
  FROM (
    SELECT DISTINCT ON (pv."record_id") pv."record_id", pv."data"
      FROM "public"."talk_versions" pv
     ORDER BY pv."record_id", pv."version" DESC
  ) v;
REVOKE ALL ON "draft"."talk" FROM anon;
GRANT SELECT ON "draft"."talk" TO authenticated, service_role;

-- Scheduled publishing and retention, if this database has a scheduler.
DO $cron$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
    RAISE NOTICE 'pg_cron is not installed here, so scheduled publishing and version pruning will not run on a timer. Everything else works. Call _supatype.run_due_publishes(), _supatype.prune_versions() and _supatype.prune_preview_links() from a scheduler of your own.';
    RETURN;
  END IF;

  -- Replaced rather than added to, so a push converges on one job per purpose instead of stacking a
  -- new one every time. Only this database's: `cron.job` holds every database's jobs, and another
  -- project on the cluster has jobs by the same names. `cron.schedule` records
  -- `cron.database_name`, which is not this database's name in a copy of it.
  PERFORM cron.unschedule(jobid)
     FROM cron.job
    WHERE jobname IN ('supatype-scheduled-publish', 'supatype-prune-versions')
      AND database = COALESCE(current_setting('cron.database_name', true), current_database());

  -- Every minute: the smallest useful granularity for "publish at nine", and the job does nothing
  -- but one indexed scan per versioned model when there is nothing due.
  PERFORM cron.schedule('supatype-scheduled-publish', '* * * * *',
    'SELECT _supatype.run_due_publishes()');

  -- Hourly: pruning is housekeeping, and running it every minute would spend more on the scan than
  -- it reclaims.
  -- One job for both kinds of housekeeping: they run at the same cadence and a second timer
  -- would be a second thing to notice had stopped.
  PERFORM cron.schedule('supatype-prune-versions', '0 * * * *',
    'SELECT _supatype.prune_versions(), _supatype.prune_preview_links()');
END;
$cron$;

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
VALUES ('_global_site_settings', 'public', 'SiteSettings', 'id', 'uuid', '{}'::jsonb, false, 'public', '_global_site_settings');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('attendee', 'public', 'Attendee', 'id', 'uuid', '{}'::jsonb, false, 'public', 'attendee');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('chat_message', 'public', 'ChatMessage', 'id', 'uuid', '{}'::jsonb, false, 'public', 'chat_message');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('page', 'public', 'Page', 'id', 'uuid', '{}'::jsonb, true, 'public', 'page');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('room', 'public', 'Room', 'id', 'uuid', '{"capacity":"integer"}'::jsonb, false, 'public', 'room');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('speaker', 'public', 'Speaker', 'id', 'uuid', '{}'::jsonb, true, 'public', 'speaker');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('sponsor', 'public', 'Sponsor', 'id', 'uuid', '{}'::jsonb, false, 'public', 'sponsor');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('talk', 'public', 'Talk', 'id', 'uuid', '{}'::jsonb, true, 'public', 'talk');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('ticket', 'public', 'Ticket', 'id', 'uuid', '{"vatRate":"numeric(5,2)"}'::jsonb, false, 'public', 'ticket');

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
ALTER TABLE "public"."chat_message" ADD CONSTRAINT "chat_message_auth_user_id_fkey" FOREIGN KEY ("auth_user_id") REFERENCES "auth"."users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "public"."talk" ADD CONSTRAINT "talk_room_id_fkey" FOREIGN KEY ("room_id") REFERENCES "public"."room" ("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "public"."talk" ADD CONSTRAINT "talk_speaker_id_fkey" FOREIGN KEY ("speaker_id") REFERENCES "public"."speaker" ("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "public"."ticket" ADD CONSTRAINT "ticket_attendee_id_fkey" FOREIGN KEY ("attendee_id") REFERENCES "public"."attendee" ("id") ON DELETE RESTRICT ON UPDATE CASCADE;
ALTER TABLE "public"."ticket" ADD CONSTRAINT "ticket_auth_user_id_fkey" FOREIGN KEY ("auth_user_id") REFERENCES "auth"."users" ("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE OR REPLACE FUNCTION _platform.normalise_speaker_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."bio" := CASE WHEN NEW."bio" IS NULL THEN NULL WHEN NEW."bio" ? 'root' THEN NEW."bio" WHEN jsonb_typeof(NEW."bio") <> 'object' THEN CASE WHEN NEW."bio" IS NULL THEN NULL WHEN NEW."bio" ? 'root' THEN NEW."bio" WHEN jsonb_typeof(NEW."bio") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."bio" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."bio") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."bio") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."bio"::text::text)))))) END ELSE COALESCE((SELECT jsonb_object_agg(locale.key, CASE WHEN locale.value IS NULL THEN NULL WHEN locale.value ? 'root' THEN locale.value WHEN jsonb_typeof(locale.value) = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (locale.value #>> '{}')::text)))))) WHEN jsonb_typeof(locale.value) = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(locale.value) AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', locale.value::text::text)))))) END) FROM jsonb_each(NEW."bio") AS locale), NEW."bio") END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.normalise_talk_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."abstract" := CASE WHEN NEW."abstract" IS NULL THEN NULL WHEN NEW."abstract" ? 'root' THEN NEW."abstract" WHEN jsonb_typeof(NEW."abstract") <> 'object' THEN CASE WHEN NEW."abstract" IS NULL THEN NULL WHEN NEW."abstract" ? 'root' THEN NEW."abstract" WHEN jsonb_typeof(NEW."abstract") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."abstract" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."abstract") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."abstract") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."abstract"::text::text)))))) END ELSE COALESCE((SELECT jsonb_object_agg(locale.key, CASE WHEN locale.value IS NULL THEN NULL WHEN locale.value ? 'root' THEN locale.value WHEN jsonb_typeof(locale.value) = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (locale.value #>> '{}')::text)))))) WHEN jsonb_typeof(locale.value) = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(locale.value) AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', locale.value::text::text)))))) END) FROM jsonb_each(NEW."abstract") AS locale), NEW."abstract") END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_page_slug()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW."slug" IS NULL OR BTRIM(NEW."slug"::TEXT) = '' THEN
    NEW."slug" = _platform.slugify(COALESCE(NEW."title" ->> 'en', jsonb_path_query_first(NEW."title", '$.* ? (@ != null)') #>> '{}'));
  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW."title" IS DISTINCT FROM OLD."title" THEN
      IF OLD."slug" IS NOT DISTINCT FROM _platform.slugify(COALESCE(OLD."title" ->> 'en', jsonb_path_query_first(OLD."title", '$.* ? (@ != null)') #>> '{}')) THEN
        NEW."slug" = _platform.slugify(COALESCE(NEW."title" ->> 'en', jsonb_path_query_first(NEW."title", '$.* ? (@ != null)') #>> '{}'));
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_speaker_slug()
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

CREATE OR REPLACE FUNCTION _platform.set_talk_slug()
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

CREATE OR REPLACE FUNCTION _platform.studio_guard__global_site_settings()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."_global_site_settings" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "_global_site_settings": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = '_global_site_settings',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_attendee()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."attendee" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "attendee": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'attendee',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_chat_message()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."chat_message" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "chat_message": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'chat_message',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_page()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."page" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "page": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'page',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_room()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."room" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "room": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'room',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_speaker()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."speaker" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "speaker": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'speaker',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_sponsor()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."sponsor" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "sponsor": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'sponsor',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_talk()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."talk" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "talk": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'talk',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_ticket()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."ticket" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "ticket": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'ticket',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE TRIGGER "_global_site_settings_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."_global_site_settings"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard__global_site_settings();

CREATE OR REPLACE TRIGGER "_global_site_settings_updated_at_trigger"
BEFORE UPDATE ON "public"."_global_site_settings"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "attendee_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."attendee"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_attendee();

CREATE OR REPLACE TRIGGER "attendee_updated_at_trigger"
BEFORE UPDATE ON "public"."attendee"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "chat_message_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."chat_message"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_chat_message();

CREATE OR REPLACE TRIGGER "page_slug_trigger"
BEFORE INSERT OR UPDATE ON "public"."page"
FOR EACH ROW EXECUTE FUNCTION _platform.set_page_slug();

CREATE OR REPLACE TRIGGER "page_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."page"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_page();

CREATE OR REPLACE TRIGGER "page_updated_at_trigger"
BEFORE UPDATE ON "public"."page"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "room_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."room"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_room();

CREATE OR REPLACE TRIGGER "room_updated_at_trigger"
BEFORE UPDATE ON "public"."room"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "speaker_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."speaker"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_speaker_rich_text();

CREATE OR REPLACE TRIGGER "speaker_slug_trigger"
BEFORE INSERT OR UPDATE ON "public"."speaker"
FOR EACH ROW EXECUTE FUNCTION _platform.set_speaker_slug();

CREATE OR REPLACE TRIGGER "speaker_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."speaker"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_speaker();

CREATE OR REPLACE TRIGGER "speaker_updated_at_trigger"
BEFORE UPDATE ON "public"."speaker"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "sponsor_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."sponsor"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_sponsor();

CREATE OR REPLACE TRIGGER "sponsor_updated_at_trigger"
BEFORE UPDATE ON "public"."sponsor"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "talk_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."talk"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_talk_rich_text();

CREATE OR REPLACE TRIGGER "talk_slug_trigger"
BEFORE INSERT OR UPDATE ON "public"."talk"
FOR EACH ROW EXECUTE FUNCTION _platform.set_talk_slug();

CREATE OR REPLACE TRIGGER "talk_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."talk"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_talk();

CREATE OR REPLACE TRIGGER "talk_updated_at_trigger"
BEFORE UPDATE ON "public"."talk"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE OR REPLACE TRIGGER "ticket_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."ticket"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_ticket();

CREATE OR REPLACE TRIGGER "ticket_updated_at_trigger"
BEFORE UPDATE ON "public"."ticket"
FOR EACH ROW EXECUTE FUNCTION _platform.set_updated_at();

CREATE POLICY "_global_site_settings_delete" ON "public"."_global_site_settings"
FOR DELETE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "_global_site_settings_insert" ON "public"."_global_site_settings"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "_global_site_settings_select" ON "public"."_global_site_settings"
FOR SELECT USING (
    TRUE
  );
CREATE POLICY "_global_site_settings_studio_read" ON "public"."_global_site_settings"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "_global_site_settings_studio_write" ON "public"."_global_site_settings"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "_global_site_settings_update" ON "public"."_global_site_settings"
FOR UPDATE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  ) WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "attendee_delete" ON "public"."attendee"
FOR DELETE USING (
    (SELECT _supatype.jwt_uid()) = "id"
  );
CREATE POLICY "attendee_insert" ON "public"."attendee"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_uid()) IS NOT NULL
  );
CREATE POLICY "attendee_select" ON "public"."attendee"
FOR SELECT USING (
    (SELECT _supatype.jwt_uid()) IS NOT NULL
  );
CREATE POLICY "attendee_studio_read" ON "public"."attendee"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "attendee_studio_write" ON "public"."attendee"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "attendee_update" ON "public"."attendee"
FOR UPDATE USING (
    (SELECT _supatype.jwt_uid()) = "id"
  ) WITH CHECK (
    (SELECT _supatype.jwt_uid()) = "id"
  );
CREATE POLICY "chat_message_delete" ON "public"."chat_message"
FOR DELETE USING (
    (SELECT _supatype.jwt_uid()) = "auth_user_id"
  );
CREATE POLICY "chat_message_insert" ON "public"."chat_message"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_uid()) IS NOT NULL
  );
CREATE POLICY "chat_message_select" ON "public"."chat_message"
FOR SELECT USING (
    (SELECT _supatype.jwt_uid()) IS NOT NULL
  );
CREATE POLICY "chat_message_studio_read" ON "public"."chat_message"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "chat_message_studio_write" ON "public"."chat_message"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "chat_message_update" ON "public"."chat_message"
FOR UPDATE USING (
    (SELECT _supatype.jwt_uid()) = "auth_user_id"
  ) WITH CHECK (
    (SELECT _supatype.jwt_uid()) = "auth_user_id"
  );
CREATE POLICY "page_delete" ON "public"."page"
FOR DELETE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "page_insert" ON "public"."page"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "page_select" ON "public"."page"
FOR SELECT USING (
    "published_at" <= (SELECT now())
  );
CREATE POLICY "page_studio_read" ON "public"."page"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "page_studio_write" ON "public"."page"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "page_update" ON "public"."page"
FOR UPDATE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  ) WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "page_versions_studio_read" ON "public"."page_versions"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "page_versions_studio_write" ON "public"."page_versions"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "room_delete" ON "public"."room"
FOR DELETE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "room_insert" ON "public"."room"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "room_select" ON "public"."room"
FOR SELECT USING (
    TRUE
  );
CREATE POLICY "room_studio_read" ON "public"."room"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "room_studio_write" ON "public"."room"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "room_update" ON "public"."room"
FOR UPDATE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  ) WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "speaker_delete" ON "public"."speaker"
FOR DELETE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "speaker_insert" ON "public"."speaker"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "speaker_select" ON "public"."speaker"
FOR SELECT USING (
    "published_at" <= (SELECT now())
  );
CREATE POLICY "speaker_studio_read" ON "public"."speaker"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "speaker_studio_write" ON "public"."speaker"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "speaker_update" ON "public"."speaker"
FOR UPDATE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  ) WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "speaker_versions_studio_read" ON "public"."speaker_versions"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "speaker_versions_studio_write" ON "public"."speaker_versions"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "sponsor_delete" ON "public"."sponsor"
FOR DELETE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "sponsor_insert" ON "public"."sponsor"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "sponsor_select" ON "public"."sponsor"
FOR SELECT USING (
    "published_at" <= (SELECT now())
  );
CREATE POLICY "sponsor_studio_read" ON "public"."sponsor"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "sponsor_studio_write" ON "public"."sponsor"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "sponsor_update" ON "public"."sponsor"
FOR UPDATE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  ) WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "talk_delete" ON "public"."talk"
FOR DELETE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "talk_insert" ON "public"."talk"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "talk_select" ON "public"."talk"
FOR SELECT USING (
    "published_at" <= (SELECT now())
  );
CREATE POLICY "talk_studio_read" ON "public"."talk"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "talk_studio_write" ON "public"."talk"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "talk_update" ON "public"."talk"
FOR UPDATE USING (
    (SELECT _supatype.jwt_role()) = 'editor'
  ) WITH CHECK (
    (SELECT _supatype.jwt_role()) = 'editor'
  );
CREATE POLICY "talk_versions_studio_read" ON "public"."talk_versions"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "talk_versions_studio_write" ON "public"."talk_versions"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "ticket_delete" ON "public"."ticket"
FOR DELETE USING (
    (SELECT _supatype.jwt_uid()) = "auth_user_id"
  );
CREATE POLICY "ticket_insert" ON "public"."ticket"
FOR INSERT WITH CHECK (
    (SELECT _supatype.jwt_uid()) IS NOT NULL
  );
CREATE POLICY "ticket_select" ON "public"."ticket"
FOR SELECT USING (
    (SELECT _supatype.jwt_uid()) = "auth_user_id"
  );
CREATE POLICY "ticket_studio_read" ON "public"."ticket"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "ticket_studio_write" ON "public"."ticket"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "ticket_update" ON "public"."ticket"
FOR UPDATE USING (
    (SELECT _supatype.jwt_uid()) = "auth_user_id"
  ) WITH CHECK (
    (SELECT _supatype.jwt_uid()) = "auth_user_id"
  );
CREATE POLICY "storage_speaker_headshots_del" ON "storage"."objects"
  FOR DELETE USING (
    bucket_id = 'speaker-headshots' AND ((SELECT _supatype.jwt_uid()) = owner)
  );
CREATE POLICY "storage_speaker_headshots_ins" ON "storage"."objects"
  FOR INSERT WITH CHECK (
    bucket_id = 'speaker-headshots' AND ((SELECT _supatype.jwt_uid()) IS NOT NULL)
  );
-- Declarative storage policies for bucket id (sanitized label: speaker_headshots)
CREATE POLICY "storage_speaker_headshots_sel" ON "storage"."objects"
  FOR SELECT USING (
    bucket_id = 'speaker-headshots' AND (TRUE)
  );
CREATE POLICY "storage_speaker_headshots_upd" ON "storage"."objects"
  FOR UPDATE USING (
    bucket_id = 'speaker-headshots' AND ((SELECT _supatype.jwt_uid()) = owner)
  ) WITH CHECK (
    bucket_id = 'speaker-headshots' AND ((SELECT _supatype.jwt_uid()) = owner)
  );
CREATE POLICY "storage_sponsor_assets_del" ON "storage"."objects"
  FOR DELETE USING (
    bucket_id = 'sponsor-assets' AND (FALSE)
  );
CREATE POLICY "storage_sponsor_assets_ins" ON "storage"."objects"
  FOR INSERT WITH CHECK (
    bucket_id = 'sponsor-assets' AND ((SELECT _supatype.jwt_role()) = 'sponsor')
  );
-- Declarative storage policies for bucket id (sanitized label: sponsor_assets)
CREATE POLICY "storage_sponsor_assets_sel" ON "storage"."objects"
  FOR SELECT USING (
    bucket_id = 'sponsor-assets' AND ((SELECT _supatype.jwt_role()) = 'sponsor')
  );
CREATE POLICY "storage_sponsor_assets_upd" ON "storage"."objects"
  FOR UPDATE USING (
    bucket_id = 'sponsor-assets' AND (FALSE)
  ) WITH CHECK (
    bucket_id = 'sponsor-assets' AND (FALSE)
  );
CREATE POLICY "storage_ticket_files_del" ON "storage"."objects"
  FOR DELETE USING (
    bucket_id = 'ticket-files' AND ((SELECT _supatype.jwt_uid()) = owner)
  );

-- Storage policies for model 'speaker', bucket 'speaker-headshots'

-- Storage policies for model 'sponsor', bucket 'sponsor-assets'

-- Storage policies for model 'attendee', bucket 'speaker-headshots'

-- Storage policies for model 'ticket', bucket 'ticket-files'
CREATE POLICY "storage_ticket_files_ins" ON "storage"."objects"
  FOR INSERT WITH CHECK (
    bucket_id = 'ticket-files' AND ((SELECT _supatype.jwt_uid()) IS NOT NULL)
  );
-- Declarative storage policies for bucket id (sanitized label: ticket_files)
CREATE POLICY "storage_ticket_files_sel" ON "storage"."objects"
  FOR SELECT USING (
    bucket_id = 'ticket-files' AND ((SELECT _supatype.jwt_uid()) = owner)
  );
CREATE POLICY "storage_ticket_files_upd" ON "storage"."objects"
  FOR UPDATE USING (
    bucket_id = 'ticket-files' AND ((SELECT _supatype.jwt_uid()) = owner)
  ) WITH CHECK (
    bucket_id = 'ticket-files' AND ((SELECT _supatype.jwt_uid()) = owner)
  );
ALTER TABLE "public"."_global_site_settings" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."attendee" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."chat_message" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."page" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."room" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."speaker" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."sponsor" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."talk" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."ticket" ENABLE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON "public"."_global_site_settings" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."_global_site_settings" FROM anon';
    EXECUTE 'GRANT SELECT ON "public"."_global_site_settings" TO anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."_global_site_settings" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."_global_site_settings" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."attendee" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."attendee" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."attendee" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."attendee" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."chat_message" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."chat_message" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."chat_message" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."chat_message" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."page" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."page" FROM anon';
    EXECUTE 'GRANT SELECT ON "public"."page" TO anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."page" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."page" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."room" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."room" FROM anon';
    EXECUTE 'GRANT SELECT ON "public"."room" TO anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."room" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."room" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."speaker" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."speaker" FROM anon';
    EXECUTE 'GRANT SELECT ON "public"."speaker" TO anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."speaker" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."speaker" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."sponsor" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."sponsor" FROM anon';
    EXECUTE 'GRANT SELECT ON "public"."sponsor" TO anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."sponsor" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."sponsor" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."talk" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."talk" FROM anon';
    EXECUTE 'GRANT SELECT ON "public"."talk" TO anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."talk" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."talk" TO authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."ticket" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."ticket" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."ticket" FROM authenticated';
    EXECUTE 'GRANT DELETE, INSERT, SELECT, UPDATE ON "public"."ticket" TO authenticated';
  END IF;
END
$grants$;
ALTER TABLE "public"."_global_site_settings" REPLICA IDENTITY FULL;
ALTER TABLE "public"."attendee" REPLICA IDENTITY FULL;
ALTER TABLE "public"."chat_message" REPLICA IDENTITY FULL;
ALTER TABLE "public"."page" REPLICA IDENTITY FULL;
ALTER TABLE "public"."room" REPLICA IDENTITY FULL;
ALTER TABLE "public"."speaker" REPLICA IDENTITY FULL;
ALTER TABLE "public"."sponsor" REPLICA IDENTITY FULL;
ALTER TABLE "public"."talk" REPLICA IDENTITY FULL;
ALTER TABLE "public"."ticket" REPLICA IDENTITY FULL;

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
      ('"public"."talk"', 'speaker_id', '@graphql({"foreign_name":"speaker","local_name":"talks"})'),
      ('"public"."talk"', 'room_id', '@graphql({"foreign_name":"room"})'),
      ('"public"."ticket"', 'attendee_id', '@graphql({"foreign_name":"attendee"})')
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