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

-- Blocks validators (idempotent)
CREATE SCHEMA IF NOT EXISTS _supatype;

CREATE OR REPLACE FUNCTION "_supatype"."blocks_every_blocks_plain_valid_30d1db20"(value jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $blocks$
  SELECT $1 IS NULL OR jsonb_typeof($1) = 'null' OR COALESCE((CASE WHEN jsonb_typeof($1) = 'array' THEN NOT EXISTS (SELECT 1 FROM jsonb_array_elements($1) AS e1(x) WHERE NOT COALESCE((jsonb_typeof(e1.x) = 'object' AND jsonb_typeof(e1.x -> 'type') = 'string' AND jsonb_typeof(e1.x -> 'data') = 'object' AND (e1.x ->> 'type') IN ('hero') AND (TRUE)), FALSE)) ELSE FALSE END), FALSE);
$blocks$;

CREATE OR REPLACE FUNCTION "_supatype"."blocks_every_localised_blocks_loc_valid_a53e83e3"(value jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $blocks$
  SELECT $1 IS NULL OR jsonb_typeof($1) = 'null' OR COALESCE((CASE WHEN jsonb_typeof($1) = 'object' THEN NOT EXISTS (SELECT 1 FROM jsonb_each($1) AS l1(k, v2) WHERE jsonb_typeof(l1.v2) <> 'null' AND NOT COALESCE((CASE WHEN jsonb_typeof(l1.v2) = 'array' THEN NOT EXISTS (SELECT 1 FROM jsonb_array_elements(l1.v2) AS e3(x) WHERE NOT COALESCE((jsonb_typeof(e3.x) = 'object' AND jsonb_typeof(e3.x -> 'type') = 'string' AND jsonb_typeof(e3.x -> 'data') = 'object' AND (e3.x ->> 'type') IN ('hero') AND (TRUE)), FALSE)) ELSE FALSE END), FALSE)) ELSE FALSE END), FALSE);
$blocks$;

CREATE OR REPLACE FUNCTION "_supatype"."blocks_every_required_blocks_req_valid_30d1db20"(value jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $blocks$
  SELECT $1 IS NULL OR jsonb_typeof($1) = 'null' OR COALESCE((CASE WHEN jsonb_typeof($1) = 'array' THEN NOT EXISTS (SELECT 1 FROM jsonb_array_elements($1) AS e1(x) WHERE NOT COALESCE((jsonb_typeof(e1.x) = 'object' AND jsonb_typeof(e1.x -> 'type') = 'string' AND jsonb_typeof(e1.x -> 'data') = 'object' AND (e1.x ->> 'type') IN ('hero') AND (TRUE)), FALSE)) ELSE FALSE END), FALSE);
$blocks$;

CREATE OR REPLACE FUNCTION "_supatype"."blocks_every_defaulted_blocks_def_valid_30d1db20"(value jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $blocks$
  SELECT $1 IS NULL OR jsonb_typeof($1) = 'null' OR COALESCE((CASE WHEN jsonb_typeof($1) = 'array' THEN NOT EXISTS (SELECT 1 FROM jsonb_array_elements($1) AS e1(x) WHERE NOT COALESCE((jsonb_typeof(e1.x) = 'object' AND jsonb_typeof(e1.x -> 'type') = 'string' AND jsonb_typeof(e1.x -> 'data') = 'object' AND (e1.x ->> 'type') IN ('hero') AND (TRUE)), FALSE)) ELSE FALSE END), FALSE);
$blocks$;

CREATE OR REPLACE FUNCTION "_supatype"."blocks_every_read_only_blocks_ro_valid_30d1db20"(value jsonb)
RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = pg_catalog, pg_temp AS $blocks$
  SELECT $1 IS NULL OR jsonb_typeof($1) = 'null' OR COALESCE((CASE WHEN jsonb_typeof($1) = 'array' THEN NOT EXISTS (SELECT 1 FROM jsonb_array_elements($1) AS e1(x) WHERE NOT COALESCE((jsonb_typeof(e1.x) = 'object' AND jsonb_typeof(e1.x -> 'type') = 'string' AND jsonb_typeof(e1.x -> 'data') = 'object' AND (e1.x ->> 'type') IN ('hero') AND (TRUE)), FALSE)) ELSE FALSE END), FALSE);
$blocks$;

-- Drop draft views before column changes; recreated at the end of this migration.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'draft') THEN
    EXECUTE 'DROP VIEW IF EXISTS "draft"."every"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."every_localised"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."every_required"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."every_defaulted"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."every_read_only"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."relations"';
    EXECUTE 'DROP VIEW IF EXISTS "draft"."composites"';
  END IF;
END $$;

-- [safe] Create table: every
CREATE TABLE IF NOT EXISTS "public"."every" (
    "id" UUID CONSTRAINT "every_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "text_plain" TEXT,
    "richText_plain" JSONB,
    "integer_plain" INTEGER,
    "float_plain" DOUBLE PRECISION,
    "boolean_plain" BOOLEAN,
    "datetime_plain" TIMESTAMPTZ,
    "uuid_plain" UUID,
    "email_plain" TEXT CONSTRAINT "every_email_plain_check" CHECK ("email_plain" ~* '^[^@]+@[^@]+\.[^@]+$'),
    "bigInt_plain" BIGINT,
    "bytes_plain" BYTEA,
    "smallInt_plain" SMALLINT,
    "date_plain" DATE,
    "timestamp_plain" TIMESTAMP,
    "money_plain" NUMERIC(19,4),
    "url_plain" TEXT CONSTRAINT "every_url_plain_check" CHECK ("url_plain" ~* '^https?://'),
    "ip_plain" INET,
    "cidr_plain" CIDR,
    "macaddr_plain" MACADDR,
    "interval_plain" INTERVAL,
    "tsQuery_plain" TSQUERY,
    "tsVector_plain" TSVECTOR,
    "xml_plain" XML,
    "color_plain" TEXT,
    "slug_plain" TEXT CONSTRAINT "every_slug_plain_key" UNIQUE,
    "enum_plain" TEXT CONSTRAINT "every_enum_plain_check" CHECK ("enum_plain" IN ('a', 'b', 'c')),
    "json_plain" JSONB,
    "button_plain" JSONB,
    "decimal_plain" NUMERIC(18, 4),
    "image_plain" JSONB,
    "file_plain" JSONB,
    "blocks_plain" JSONB CONSTRAINT "every_blocks_plain_bounds" CHECK ("_supatype"."blocks_every_blocks_plain_valid_30d1db20"("blocks_plain")),
    "serial_plain" SERIAL,
    "bigSerial_plain" BIGSERIAL,
    "array_plain" TEXT[],
    "geo_plain" GEOGRAPHY(POINT, 4326),
    "vector_plain" vector(8)
);

CREATE INDEX IF NOT EXISTS "every_blocks_plain_gin_idx" ON "public"."every" USING gin ("blocks_plain");

-- [safe] Create table: every_localised
CREATE TABLE IF NOT EXISTS "public"."every_localised" (
    "id" UUID CONSTRAINT "every_localised_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "text_plain" TEXT,
    "text_loc" JSONB,
    "richText_loc" JSONB,
    "integer_loc" JSONB,
    "float_loc" JSONB,
    "boolean_loc" JSONB,
    "datetime_loc" JSONB,
    "uuid_loc" JSONB,
    "email_loc" JSONB CONSTRAINT "every_localised_email_loc_check" CHECK (_supatype.localized_matches("email_loc", '^[^@]+@[^@]+\.[^@]+$')),
    "bigInt_loc" JSONB,
    "bytes_loc" JSONB,
    "smallInt_loc" JSONB,
    "date_loc" JSONB,
    "timestamp_loc" JSONB,
    "money_loc" JSONB,
    "url_loc" JSONB CONSTRAINT "every_localised_url_loc_check" CHECK (_supatype.localized_matches("url_loc", '^https?://')),
    "ip_loc" JSONB,
    "cidr_loc" JSONB,
    "macaddr_loc" JSONB,
    "interval_loc" JSONB,
    "tsQuery_loc" JSONB,
    "tsVector_loc" TSVECTOR,
    "xml_loc" JSONB,
    "color_loc" JSONB,
    "slug_loc" JSONB CONSTRAINT "every_localised_slug_loc_key" UNIQUE,
    "enum_loc" JSONB CONSTRAINT "every_localised_enum_loc_check" CHECK (_supatype.localized_in("enum_loc", ARRAY['a', 'b', 'c']::text[])),
    "json_loc" JSONB,
    "button_loc" JSONB,
    "decimal_loc" JSONB,
    "image_loc" JSONB,
    "file_loc" JSONB,
    "blocks_loc" JSONB CONSTRAINT "every_localised_blocks_loc_bounds" CHECK ("_supatype"."blocks_every_localised_blocks_loc_valid_a53e83e3"("blocks_loc"))
);

CREATE INDEX IF NOT EXISTS "every_localised_blocks_loc_gin_idx" ON "public"."every_localised" USING gin ("blocks_loc");

-- [safe] Create table: every_required
CREATE TABLE IF NOT EXISTS "public"."every_required" (
    "id" UUID CONSTRAINT "every_required_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "text_plain" TEXT,
    "text_req" TEXT NOT NULL,
    "richText_req" JSONB NOT NULL,
    "integer_req" INTEGER NOT NULL,
    "float_req" DOUBLE PRECISION NOT NULL,
    "boolean_req" BOOLEAN NOT NULL,
    "datetime_req" TIMESTAMPTZ NOT NULL,
    "uuid_req" UUID NOT NULL,
    "email_req" TEXT NOT NULL CONSTRAINT "every_required_email_req_check" CHECK ("email_req" ~* '^[^@]+@[^@]+\.[^@]+$'),
    "bigInt_req" BIGINT NOT NULL,
    "bytes_req" BYTEA NOT NULL,
    "smallInt_req" SMALLINT NOT NULL,
    "date_req" DATE NOT NULL,
    "timestamp_req" TIMESTAMP NOT NULL,
    "money_req" NUMERIC(19,4) NOT NULL,
    "url_req" TEXT NOT NULL CONSTRAINT "every_required_url_req_check" CHECK ("url_req" ~* '^https?://'),
    "ip_req" INET NOT NULL,
    "cidr_req" CIDR NOT NULL,
    "macaddr_req" MACADDR NOT NULL,
    "interval_req" INTERVAL NOT NULL,
    "tsQuery_req" TSQUERY NOT NULL,
    "tsVector_req" TSVECTOR NOT NULL,
    "xml_req" XML NOT NULL,
    "color_req" TEXT NOT NULL,
    "slug_req" TEXT NOT NULL CONSTRAINT "every_required_slug_req_key" UNIQUE,
    "enum_req" TEXT NOT NULL CONSTRAINT "every_required_enum_req_check" CHECK ("enum_req" IN ('a', 'b', 'c')),
    "json_req" JSONB NOT NULL,
    "button_req" JSONB NOT NULL,
    "decimal_req" NUMERIC(18, 4) NOT NULL,
    "image_req" JSONB NOT NULL,
    "file_req" JSONB NOT NULL,
    "blocks_req" JSONB NOT NULL CONSTRAINT "every_required_blocks_req_bounds" CHECK ("_supatype"."blocks_every_required_blocks_req_valid_30d1db20"("blocks_req")),
    "serial_req" SERIAL,
    "bigSerial_req" BIGSERIAL,
    "array_req" TEXT[] NOT NULL,
    "geo_req" GEOGRAPHY(POINT, 4326) NOT NULL,
    "vector_req" vector(8) NOT NULL
);

CREATE INDEX IF NOT EXISTS "every_required_blocks_req_gin_idx" ON "public"."every_required" USING gin ("blocks_req");

-- [safe] Create table: every_defaulted
CREATE TABLE IF NOT EXISTS "public"."every_defaulted" (
    "id" UUID CONSTRAINT "every_defaulted_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "text_plain" TEXT,
    "text_def" TEXT DEFAULT 'x',
    "richText_def" JSONB DEFAULT jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', 'x'::text)))))),
    "integer_def" INTEGER DEFAULT 1,
    "float_def" DOUBLE PRECISION DEFAULT 1.5,
    "boolean_def" BOOLEAN DEFAULT true,
    "datetime_def" TIMESTAMPTZ DEFAULT 'x',
    "uuid_def" UUID DEFAULT 'x',
    "email_def" TEXT DEFAULT 'x' CONSTRAINT "every_defaulted_email_def_check" CHECK ("email_def" ~* '^[^@]+@[^@]+\.[^@]+$'),
    "bigInt_def" BIGINT DEFAULT 1,
    "bytes_def" BYTEA DEFAULT 'x',
    "smallInt_def" SMALLINT DEFAULT 1,
    "date_def" DATE DEFAULT 'x',
    "timestamp_def" TIMESTAMP DEFAULT 'x',
    "money_def" NUMERIC(19,4) DEFAULT 1,
    "url_def" TEXT DEFAULT 'x' CONSTRAINT "every_defaulted_url_def_check" CHECK ("url_def" ~* '^https?://'),
    "ip_def" INET DEFAULT 'x',
    "cidr_def" CIDR DEFAULT 'x',
    "macaddr_def" MACADDR DEFAULT 'x',
    "interval_def" INTERVAL DEFAULT 'x',
    "tsQuery_def" TSQUERY DEFAULT 'x',
    "tsVector_def" TSVECTOR,
    "xml_def" XML DEFAULT 'x',
    "color_def" TEXT DEFAULT 'x',
    "slug_def" TEXT CONSTRAINT "every_defaulted_slug_def_key" UNIQUE,
    "enum_def" TEXT CONSTRAINT "every_defaulted_enum_def_check" CHECK ("enum_def" IN ('a', 'b', 'c')) DEFAULT 'x',
    "json_def" JSONB DEFAULT '"x"'::jsonb,
    "button_def" JSONB DEFAULT '"x"'::jsonb,
    "decimal_def" NUMERIC(18, 4) DEFAULT 1,
    "image_def" JSONB,
    "file_def" JSONB,
    "blocks_def" JSONB CONSTRAINT "every_defaulted_blocks_def_bounds" CHECK ("_supatype"."blocks_every_defaulted_blocks_def_valid_30d1db20"("blocks_def")),
    "serial_def" SERIAL,
    "bigSerial_def" BIGSERIAL,
    "array_def" TEXT[] DEFAULT 'x',
    "geo_def" GEOGRAPHY(POINT, 4326) DEFAULT ST_GeogFromText('x'),
    "vector_def" vector(8) DEFAULT 'x'
);

CREATE INDEX IF NOT EXISTS "every_defaulted_blocks_def_gin_idx" ON "public"."every_defaulted" USING gin ("blocks_def");

-- [safe] Create table: every_read_only
CREATE TABLE IF NOT EXISTS "public"."every_read_only" (
    "id" UUID CONSTRAINT "every_read_only_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "text_plain" TEXT,
    "text_ro" TEXT,
    "richText_ro" JSONB,
    "integer_ro" INTEGER,
    "float_ro" DOUBLE PRECISION,
    "boolean_ro" BOOLEAN,
    "datetime_ro" TIMESTAMPTZ,
    "uuid_ro" UUID,
    "email_ro" TEXT CONSTRAINT "every_read_only_email_ro_check" CHECK ("email_ro" ~* '^[^@]+@[^@]+\.[^@]+$'),
    "bigInt_ro" BIGINT,
    "bytes_ro" BYTEA,
    "smallInt_ro" SMALLINT,
    "date_ro" DATE,
    "timestamp_ro" TIMESTAMP,
    "money_ro" NUMERIC(19,4),
    "url_ro" TEXT CONSTRAINT "every_read_only_url_ro_check" CHECK ("url_ro" ~* '^https?://'),
    "ip_ro" INET,
    "cidr_ro" CIDR,
    "macaddr_ro" MACADDR,
    "interval_ro" INTERVAL,
    "tsQuery_ro" TSQUERY,
    "tsVector_ro" TSVECTOR,
    "xml_ro" XML,
    "color_ro" TEXT,
    "slug_ro" TEXT CONSTRAINT "every_read_only_slug_ro_key" UNIQUE,
    "enum_ro" TEXT CONSTRAINT "every_read_only_enum_ro_check" CHECK ("enum_ro" IN ('a', 'b', 'c')),
    "json_ro" JSONB,
    "button_ro" JSONB,
    "decimal_ro" NUMERIC(18, 4),
    "image_ro" JSONB,
    "file_ro" JSONB,
    "blocks_ro" JSONB CONSTRAINT "every_read_only_blocks_ro_bounds" CHECK ("_supatype"."blocks_every_read_only_blocks_ro_valid_30d1db20"("blocks_ro")),
    "serial_ro" SERIAL,
    "bigSerial_ro" BIGSERIAL,
    "array_ro" TEXT[],
    "geo_ro" GEOGRAPHY(POINT, 4326),
    "vector_ro" vector(8)
);

CREATE INDEX IF NOT EXISTS "every_read_only_blocks_ro_gin_idx" ON "public"."every_read_only" USING gin ("blocks_ro");

-- [safe] Create table: relations
CREATE TABLE IF NOT EXISTS "public"."relations" (
    "id" UUID CONSTRAINT "relations_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "owner_id" UUID
);

-- [safe] Create table: composites
CREATE TABLE IF NOT EXISTS "public"."composites" (
    "id" UUID CONSTRAINT "composites_pkey" PRIMARY KEY DEFAULT gen_random_uuid(),
    "created_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "updated_at" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    "status" TEXT NOT NULL DEFAULT 'draft' CONSTRAINT "composites_status_check" CHECK ("status" IN ('draft', 'published', 'scheduled', 'archived')),
    "published_at" TIMESTAMPTZ,
    "scheduled_at" TIMESTAMPTZ,
    "deleted_at" TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS "composites_deleted_at_idx" ON "public"."composites" USING btree ("deleted_at");

-- [safe] Create junction table: relations_every
CREATE TABLE IF NOT EXISTS "public"."relations_every" (
    "relations_id" UUID NOT NULL CONSTRAINT "relations_every_relations_id_fkey" REFERENCES "public"."relations" ("id") ON DELETE CASCADE,
    "every_id" UUID NOT NULL CONSTRAINT "relations_every_every_id_fkey" REFERENCES "public"."every" ("id") ON DELETE CASCADE,
    CONSTRAINT "relations_every_pkey" PRIMARY KEY ("relations_id", "every_id")
);

-- Row-level affordance functions (PostgREST computed columns)
CREATE OR REPLACE FUNCTION "public"."can_read_every"("every" "public"."every", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_every"("public"."every", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_every"("public"."every", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_every"("every" "public"."every", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_every"("public"."every", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_every"("public"."every", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_every"("every" "public"."every", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_every"("public"."every", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_every"("public"."every", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_every"("every" "public"."every", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_every"("public"."every", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_every"("public"."every", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_every_localised"("every_localised" "public"."every_localised", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_localised";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_every_localised"("public"."every_localised", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_every_localised"("public"."every_localised", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_every_localised"("every_localised" "public"."every_localised", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_localised";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_every_localised"("public"."every_localised", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_every_localised"("public"."every_localised", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_every_localised"("every_localised" "public"."every_localised", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_localised";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_every_localised"("public"."every_localised", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_every_localised"("public"."every_localised", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_every_localised"("every_localised" "public"."every_localised", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_localised";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_every_localised"("public"."every_localised", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_every_localised"("public"."every_localised", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_every_required"("every_required" "public"."every_required", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_required";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_every_required"("public"."every_required", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_every_required"("public"."every_required", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_every_required"("every_required" "public"."every_required", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_required";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_every_required"("public"."every_required", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_every_required"("public"."every_required", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_every_required"("every_required" "public"."every_required", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_required";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_every_required"("public"."every_required", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_every_required"("public"."every_required", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_every_required"("every_required" "public"."every_required", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_required";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_every_required"("public"."every_required", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_every_required"("public"."every_required", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_every_defaulted"("every_defaulted" "public"."every_defaulted", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_defaulted";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_every_defaulted"("public"."every_defaulted", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_every_defaulted"("public"."every_defaulted", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_every_defaulted"("every_defaulted" "public"."every_defaulted", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_defaulted";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_every_defaulted"("public"."every_defaulted", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_every_defaulted"("public"."every_defaulted", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_every_defaulted"("every_defaulted" "public"."every_defaulted", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_defaulted";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_every_defaulted"("public"."every_defaulted", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_every_defaulted"("public"."every_defaulted", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_every_defaulted"("every_defaulted" "public"."every_defaulted", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_defaulted";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_every_defaulted"("public"."every_defaulted", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_every_defaulted"("public"."every_defaulted", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_every_read_only"("every_read_only" "public"."every_read_only", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_read_only";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_every_read_only"("public"."every_read_only", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_every_read_only"("public"."every_read_only", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_every_read_only"("every_read_only" "public"."every_read_only", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_read_only";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_every_read_only"("public"."every_read_only", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_every_read_only"("public"."every_read_only", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_every_read_only"("every_read_only" "public"."every_read_only", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_read_only";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_every_read_only"("public"."every_read_only", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_every_read_only"("public"."every_read_only", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_every_read_only"("every_read_only" "public"."every_read_only", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "every_read_only";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_every_read_only"("public"."every_read_only", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_every_read_only"("public"."every_read_only", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_relations"("relations" "public"."relations", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "relations";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_relations"("public"."relations", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_relations"("public"."relations", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_relations"("relations" "public"."relations", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "relations";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_relations"("public"."relations", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_relations"("public"."relations", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_relations"("relations" "public"."relations", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "relations";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_relations"("public"."relations", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_relations"("public"."relations", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_relations"("relations" "public"."relations", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "relations";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_relations"("public"."relations", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_relations"("public"."relations", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_read_composites"("composites" "public"."composites", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "composites";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_read_composites"("public"."composites", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_read_composites"("public"."composites", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_create_composites"("composites" "public"."composites", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "composites";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_create_composites"("public"."composites", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_create_composites"("public"."composites", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_update_composites"("composites" "public"."composites", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "composites";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_update_composites"("public"."composites", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_update_composites"("public"."composites", boolean) TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "public"."can_delete_composites"("composites" "public"."composites", "not_in_graphql" boolean DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE AS $can$
    SELECT FALSE
      FROM (SELECT ($1).*) AS "composites";
  $can$;
REVOKE ALL ON FUNCTION "public"."can_delete_composites"("public"."composites", boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "public"."can_delete_composites"("public"."composites", boolean) TO anon, authenticated, service_role;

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
VALUES ('composites', 'public', 'Composites', 'id', 'uuid', '{}'::jsonb, false, 'public', 'composites');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('every', 'public', 'Every', 'id', 'uuid', '{"bigInt_plain":"bigint","decimal_plain":"numeric(18,4)","float_plain":"double precision","integer_plain":"integer","money_plain":"numeric(19,4)","smallInt_plain":"smallint"}'::jsonb, false, 'public', 'every');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('every_defaulted', 'public', 'EveryDefaulted', 'id', 'uuid', '{"bigInt_def":"bigint","decimal_def":"numeric(18,4)","float_def":"double precision","integer_def":"integer","money_def":"numeric(19,4)","smallInt_def":"smallint"}'::jsonb, false, 'public', 'every_defaulted');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('every_localised', 'public', 'EveryLocalised', 'id', 'uuid', '{}'::jsonb, false, 'public', 'every_localised');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('every_read_only', 'public', 'EveryReadOnly', 'id', 'uuid', '{"bigInt_ro":"bigint","decimal_ro":"numeric(18,4)","float_ro":"double precision","integer_ro":"integer","money_ro":"numeric(19,4)","smallInt_ro":"smallint"}'::jsonb, false, 'public', 'every_read_only');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('every_required', 'public', 'EveryRequired', 'id', 'uuid', '{"bigInt_req":"bigint","decimal_req":"numeric(18,4)","float_req":"double precision","integer_req":"integer","money_req":"numeric(19,4)","smallInt_req":"smallint"}'::jsonb, false, 'public', 'every_required');
INSERT INTO _supatype.counted_models
  ("table_name", "schema_name", "model_name", "primary_key", "primary_key_type", "counted_columns", "drafts", "write_schema", "write_relation")
VALUES ('relations', 'public', 'Relations', 'id', 'uuid', '{}'::jsonb, false, 'public', 'relations');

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
ALTER TABLE "public"."relations" ADD CONSTRAINT "relations_owner_id_fkey" FOREIGN KEY ("owner_id") REFERENCES "public"."every" ("id") ON DELETE RESTRICT ON UPDATE CASCADE;
CREATE OR REPLACE FUNCTION _platform.normalise_every_defaulted_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."richText_def" := CASE WHEN NEW."richText_def" IS NULL THEN NULL WHEN NEW."richText_def" ? 'root' THEN NEW."richText_def" WHEN jsonb_typeof(NEW."richText_def") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."richText_def" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."richText_def") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."richText_def") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."richText_def"::text::text)))))) END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.normalise_every_localised_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."richText_loc" := CASE WHEN NEW."richText_loc" IS NULL THEN NULL WHEN NEW."richText_loc" ? 'root' THEN NEW."richText_loc" WHEN jsonb_typeof(NEW."richText_loc") <> 'object' THEN CASE WHEN NEW."richText_loc" IS NULL THEN NULL WHEN NEW."richText_loc" ? 'root' THEN NEW."richText_loc" WHEN jsonb_typeof(NEW."richText_loc") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."richText_loc" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."richText_loc") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."richText_loc") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."richText_loc"::text::text)))))) END ELSE COALESCE((SELECT jsonb_object_agg(locale.key, CASE WHEN locale.value IS NULL THEN NULL WHEN locale.value ? 'root' THEN locale.value WHEN jsonb_typeof(locale.value) = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (locale.value #>> '{}')::text)))))) WHEN jsonb_typeof(locale.value) = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(locale.value) AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', locale.value::text::text)))))) END) FROM jsonb_each(NEW."richText_loc") AS locale), NEW."richText_loc") END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.normalise_every_read_only_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."richText_ro" := CASE WHEN NEW."richText_ro" IS NULL THEN NULL WHEN NEW."richText_ro" ? 'root' THEN NEW."richText_ro" WHEN jsonb_typeof(NEW."richText_ro") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."richText_ro" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."richText_ro") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."richText_ro") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."richText_ro"::text::text)))))) END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.normalise_every_required_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."richText_req" := CASE WHEN NEW."richText_req" IS NULL THEN NULL WHEN NEW."richText_req" ? 'root' THEN NEW."richText_req" WHEN jsonb_typeof(NEW."richText_req") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."richText_req" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."richText_req") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."richText_req") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."richText_req"::text::text)))))) END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.normalise_every_rich_text()
RETURNS TRIGGER AS $$
BEGIN
  NEW."richText_plain" := CASE WHEN NEW."richText_plain" IS NULL THEN NULL WHEN NEW."richText_plain" ? 'root' THEN NEW."richText_plain" WHEN jsonb_typeof(NEW."richText_plain") = 'string' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', (NEW."richText_plain" #>> '{}')::text)))))) WHEN jsonb_typeof(NEW."richText_plain") = 'array' THEN jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', COALESCE((SELECT string_agg(CASE jsonb_typeof(elem) WHEN 'string' THEN elem #>> '{}' ELSE elem::text END, E'\n') FROM jsonb_array_elements(NEW."richText_plain") AS elem), '')::text)))))) ELSE jsonb_build_object('root', jsonb_build_object('type', 'root', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'paragraph', 'version', 1, 'direction', 'ltr', 'format', '', 'indent', 0, 'children', jsonb_build_array(jsonb_build_object('type', 'text', 'version', 1, 'detail', 0, 'format', 0, 'mode', 'normal', 'style', '', 'text', NEW."richText_plain"::text::text)))))) END;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_every_defaulted_slug_def()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW."slug_def" IS NULL OR BTRIM(NEW."slug_def"::TEXT) = '' THEN
    NEW."slug_def" = _platform.slugify(NEW."text_plain"::TEXT);
  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW."text_plain" IS DISTINCT FROM OLD."text_plain" THEN
      IF OLD."slug_def" IS NOT DISTINCT FROM _platform.slugify(OLD."text_plain"::TEXT) THEN
        NEW."slug_def" = _platform.slugify(NEW."text_plain"::TEXT);
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_every_localised_slug_loc()
RETURNS TRIGGER AS $$
DECLARE
  source jsonb := jsonb_build_object('en', NEW."text_plain"::TEXT);
  was jsonb;
  slugs jsonb := COALESCE(NEW."slug_loc", '{}'::jsonb);
  locale text;
BEGIN
  IF jsonb_typeof(source) IS DISTINCT FROM 'object' OR jsonb_typeof(slugs) <> 'object' THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    was := jsonb_build_object('en', OLD."text_plain"::TEXT);
  END IF;
  FOR locale IN SELECT jsonb_object_keys(source) LOOP
    IF source ->> locale IS NOT NULL AND (
      COALESCE(BTRIM(slugs ->> locale), '') = ''
      OR (TG_OP = 'UPDATE'
          AND source ->> locale IS DISTINCT FROM was ->> locale
          AND OLD."slug_loc" ->> locale = _platform.slugify(was ->> locale))
    ) THEN
      slugs := slugs || jsonb_build_object(locale, _platform.slugify(source ->> locale));
    END IF;
  END LOOP;
  IF slugs <> '{}'::jsonb THEN
    NEW."slug_loc" := slugs;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_every_read_only_slug_ro()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW."slug_ro" IS NULL OR BTRIM(NEW."slug_ro"::TEXT) = '' THEN
    NEW."slug_ro" = _platform.slugify(NEW."text_plain"::TEXT);
  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW."text_plain" IS DISTINCT FROM OLD."text_plain" THEN
      IF OLD."slug_ro" IS NOT DISTINCT FROM _platform.slugify(OLD."text_plain"::TEXT) THEN
        NEW."slug_ro" = _platform.slugify(NEW."text_plain"::TEXT);
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_every_required_slug_req()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW."slug_req" IS NULL OR BTRIM(NEW."slug_req"::TEXT) = '' THEN
    NEW."slug_req" = _platform.slugify(NEW."text_plain"::TEXT);
  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW."text_plain" IS DISTINCT FROM OLD."text_plain" THEN
      IF OLD."slug_req" IS NOT DISTINCT FROM _platform.slugify(OLD."text_plain"::TEXT) THEN
        NEW."slug_req" = _platform.slugify(NEW."text_plain"::TEXT);
      END IF;
    END IF;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION _platform.set_every_slug_plain()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW."slug_plain" IS NULL OR BTRIM(NEW."slug_plain"::TEXT) = '' THEN
    NEW."slug_plain" = _platform.slugify(NEW."text_plain"::TEXT);
  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW."text_plain" IS DISTINCT FROM OLD."text_plain" THEN
      IF OLD."slug_plain" IS NOT DISTINCT FROM _platform.slugify(OLD."text_plain"::TEXT) THEN
        NEW."slug_plain" = _platform.slugify(NEW."text_plain"::TEXT);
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

CREATE OR REPLACE FUNCTION _platform.studio_guard_composites()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."composites" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "composites": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: created_at, id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'composites',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_every()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."every" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "every": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'every',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_every_defaulted()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."every_defaulted" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "every_defaulted": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'every_defaulted',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_every_localised()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."every_localised" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "every_localised": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'every_localised',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_every_read_only()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."every_read_only" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "every_read_only": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'every_read_only',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_every_required()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."every_required" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "every_required": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'every_required',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION _platform.studio_guard_relations()
RETURNS TRIGGER AS $$
DECLARE
  changed text[] := ARRAY[]::text[];
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF EXISTS (SELECT 1 FROM "public"."relations" AS stored WHERE stored."id" = NEW."id") THEN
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
      MESSAGE = 'Studio cannot change ' || array_to_string(changed, ', ') || ' on "relations": it is set by the database or by who created the record',
      DETAIL = 'Studio keeps these columns as stored: id',
      HINT = 'Send the stored value or leave the column out, or use elevated mode if your role allows it',
      TABLE = 'relations',
      COLUMN = changed[1];
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE TRIGGER "composites_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."composites"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_composites();

CREATE OR REPLACE TRIGGER "every_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."every"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_every_rich_text();

CREATE OR REPLACE TRIGGER "every_slug_plain_trigger"
BEFORE INSERT OR UPDATE ON "public"."every"
FOR EACH ROW EXECUTE FUNCTION _platform.set_every_slug_plain();

CREATE OR REPLACE TRIGGER "every_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."every"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_every();

CREATE OR REPLACE TRIGGER "every_defaulted_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_defaulted"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_every_defaulted_rich_text();

CREATE OR REPLACE TRIGGER "every_defaulted_slug_def_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_defaulted"
FOR EACH ROW EXECUTE FUNCTION _platform.set_every_defaulted_slug_def();

CREATE OR REPLACE TRIGGER "every_defaulted_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_defaulted"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_every_defaulted();

CREATE OR REPLACE TRIGGER "every_localised_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_localised"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_every_localised_rich_text();

CREATE OR REPLACE TRIGGER "every_localised_slug_loc_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_localised"
FOR EACH ROW EXECUTE FUNCTION _platform.set_every_localised_slug_loc();

CREATE OR REPLACE TRIGGER "every_localised_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_localised"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_every_localised();

CREATE OR REPLACE TRIGGER "every_read_only_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_read_only"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_every_read_only_rich_text();

CREATE OR REPLACE TRIGGER "every_read_only_slug_ro_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_read_only"
FOR EACH ROW EXECUTE FUNCTION _platform.set_every_read_only_slug_ro();

CREATE OR REPLACE TRIGGER "every_read_only_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_read_only"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_every_read_only();

CREATE OR REPLACE TRIGGER "every_required_rich_text_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_required"
FOR EACH ROW EXECUTE FUNCTION _platform.normalise_every_required_rich_text();

CREATE OR REPLACE TRIGGER "every_required_slug_req_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_required"
FOR EACH ROW EXECUTE FUNCTION _platform.set_every_required_slug_req();

CREATE OR REPLACE TRIGGER "every_required_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."every_required"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_every_required();

CREATE OR REPLACE TRIGGER "relations_studio_guard_trigger"
BEFORE INSERT OR UPDATE ON "public"."relations"
FOR EACH ROW
WHEN (_supatype.jwt_claim_text('supatype_studio') = 'write') EXECUTE FUNCTION _platform.studio_guard_relations();

CREATE POLICY "composites_studio_read" ON "public"."composites"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "composites_studio_write" ON "public"."composites"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_studio_read" ON "public"."every"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_studio_write" ON "public"."every"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_defaulted_studio_read" ON "public"."every_defaulted"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_defaulted_studio_write" ON "public"."every_defaulted"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_localised_studio_read" ON "public"."every_localised"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_localised_studio_write" ON "public"."every_localised"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_read_only_studio_read" ON "public"."every_read_only"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_read_only_studio_write" ON "public"."every_read_only"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_required_studio_read" ON "public"."every_required"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "every_required_studio_write" ON "public"."every_required"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "relations_studio_read" ON "public"."relations"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "relations_studio_write" ON "public"."relations"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "relations_every_select" ON "public"."relations_every"
FOR SELECT USING (
    EXISTS (SELECT 1 FROM "public"."relations" WHERE "relations"."id" = "relations_every"."relations_id")
    AND EXISTS (SELECT 1 FROM "public"."every" WHERE "every"."id" = "relations_every"."every_id")
  );
CREATE POLICY "relations_every_studio_read" ON "public"."relations_every"
AS PERMISSIVE FOR SELECT USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) IN ('read', 'write')
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
CREATE POLICY "relations_every_studio_write" ON "public"."relations_every"
AS PERMISSIVE FOR ALL USING (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  ) WITH CHECK (
    (SELECT _supatype.jwt_claim_text('supatype_studio')) = 'write'
    AND current_setting('supatype.in_rule', true) IS DISTINCT FROM 'on'
  );
ALTER TABLE "public"."composites" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."every" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."every_defaulted" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."every_localised" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."every_read_only" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."every_required" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."relations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "public"."relations_every" ENABLE ROW LEVEL SECURITY;
REVOKE ALL PRIVILEGES ON "public"."composites" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."composites" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."composites" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."every" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_bigSerial_plain_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_bigSerial_plain_seq" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."every_defaulted" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_defaulted" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_defaulted" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_defaulted_bigSerial_def_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_defaulted_bigSerial_def_seq" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_defaulted_serial_def_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_defaulted_serial_def_seq" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."every_localised" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_localised" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_localised" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."every_read_only" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_read_only" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_read_only" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_read_only_bigSerial_ro_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_read_only_bigSerial_ro_seq" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_read_only_serial_ro_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_read_only_serial_ro_seq" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."every_required" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_required" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_required" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_required_bigSerial_req_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_required_bigSerial_req_seq" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_required_serial_req_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_required_serial_req_seq" FROM authenticated';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_serial_plain_seq" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."every_serial_plain_seq" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."relations" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."relations" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."relations" FROM authenticated';
  END IF;
END
$grants$;
REVOKE ALL PRIVILEGES ON "public"."relations_every" FROM PUBLIC;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."relations_every" FROM anon';
  END IF;
END
$grants$;
DO $grants$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    EXECUTE 'REVOKE ALL PRIVILEGES ON "public"."relations_every" FROM authenticated';
  END IF;
END
$grants$;
ALTER TABLE "public"."composites" REPLICA IDENTITY FULL;
ALTER TABLE "public"."every" REPLICA IDENTITY FULL;
ALTER TABLE "public"."every_defaulted" REPLICA IDENTITY FULL;
ALTER TABLE "public"."every_localised" REPLICA IDENTITY FULL;
ALTER TABLE "public"."every_read_only" REPLICA IDENTITY FULL;
ALTER TABLE "public"."every_required" REPLICA IDENTITY FULL;
ALTER TABLE "public"."relations" REPLICA IDENTITY FULL;
ALTER TABLE "public"."relations_every" REPLICA IDENTITY FULL;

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
      ('"public"."relations"', 'owner_id', '@graphql({"foreign_name":"owner"})')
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