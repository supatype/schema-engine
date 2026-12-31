//! The registry, helpers and RPC functions of a model keyed on more than one field.
//!
//! Emitted only when the schema has such a model ([`has_composite_versions`]). The six RPC
//! functions share their names with the one-field ones and differ by the type of their second
//! argument: `record_key jsonb` where the text-keyed ones take `record_id text`. PostgREST picks
//! between overloads by the names of the JSON arguments it is sent, so `{model_table, record_key}`
//! reaches these and `{model_table, record_id}` reaches the others.
//!
//! The bodies are the one-field bodies with the key match rewritten: `v.record_id = $1::type`
//! becomes `key_match(entry, 'v', 'record_')`, and `$1` is now the key object.

use super::composite_versions::{composite_key, composite_models, COMPOSITE_KEY_TYPES};
use super::schedule_checks::{self, AUTHOR_JOIN};
use super::versions::{write_search_path, HELPER_SCHEMA, PUBLISHING_SETTING, RPC_SCHEMA};
use crate::function_path::PINNED_PATH;
use crate::parser::accessors::{db_table_name, versions_of, versions_table_name};
use crate::parser::ast::SchemaAst;
use crate::sql_quote::{quote_ident, quote_literal};

/// The table every composite versioned model is registered in.
pub const REGISTRY: &str = "versioned_composite_models";

/// A `text[]` literal, or an empty one.
fn text_array(values: &[String]) -> String {
    super::versions::text_array(values)
}

/// The whole composite layer: the registry, the helpers, and the RPC overloads.
pub fn composite_layer_sql(ast: &SchemaAst, schema: &str) -> String {
    let mut out = registry_sql(ast, schema);
    out.push_str(&helpers_sql());
    out.push_str(&rpc_overloads_sql(schema));
    out.push_str(&shared_bodies_sql(schema));
    out
}

// ─── The registry ─────────────────────────────────────────────────────────────

/// `_supatype.versioned_composite_models`, replaced wholesale on every push as
/// `versioned_models` is.
fn registry_sql(ast: &SchemaAst, schema: &str) -> String {
    let mut out = format!(
        "CREATE TABLE IF NOT EXISTS {helper}.{REGISTRY} (\n    \
         \"table_name\" TEXT PRIMARY KEY,\n    \
         \"schema_name\" TEXT NOT NULL,\n    \
         \"model_name\" TEXT NOT NULL,\n    \
         \"versions_table\" TEXT NOT NULL,\n    \
         \"key_columns\" TEXT[] NOT NULL,\n    \
         \"key_types\" TEXT[] NOT NULL,\n    \
         \"published_at_column\" TEXT,\n    \
         \"localized_columns\" TEXT[] NOT NULL DEFAULT '{{}}',\n    \
         \"locales\" TEXT[] NOT NULL DEFAULT '{{}}',\n    \
         \"drafts\" BOOLEAN NOT NULL,\n    \
         \"keep\" INTEGER NOT NULL,\n    \
         \"studio_protected\" TEXT[] NOT NULL DEFAULT '{{}}',\n    \
         \"identity_columns\" TEXT[] NOT NULL DEFAULT '{{}}'\n\
         );\n\n\
         ALTER TABLE {helper}.{REGISTRY}\n  \
         ADD COLUMN IF NOT EXISTS \"identity_columns\" TEXT[] NOT NULL DEFAULT '{{}}';\n\n\
         -- `WHERE TRUE` is not decoration: see the one-field registry.\n\
         DELETE FROM {helper}.{REGISTRY} WHERE TRUE;\n",
        helper = HELPER_SCHEMA,
    );
    for model in composite_models(ast) {
        out.push_str(&registry_row_sql(ast, schema, model));
    }
    out.push('\n');
    out
}

fn registry_row_sql(ast: &SchemaAst, schema: &str, model: &crate::parser::ast::ModelAst) -> String {
    let table = db_table_name(model);
    let options = versions_of(model).expect("filtered to versioned models");
    let key = composite_key(model);
    let columns: Vec<String> = key.iter().map(|k| k.column.clone()).collect();
    let types: Vec<String> = key.iter().map(|k| k.cast.clone()).collect();
    let published_at = if model
        .fields
        .contains_key(super::versions::PUBLISHED_AT_COLUMN)
    {
        quote_literal(super::versions::PUBLISHED_AT_COLUMN)
    } else {
        "NULL".to_string()
    };
    let protected = super::studio_guard::StudioGuard::of(model)
        .map(|g| g.columns())
        .unwrap_or_default();
    format!(
        "INSERT INTO {helper}.{REGISTRY}\n  \
         (\"table_name\", \"schema_name\", \"model_name\", \"versions_table\", \"key_columns\", \
         \"key_types\", \"published_at_column\", \"localized_columns\", \"locales\", \"drafts\", \
         \"keep\", \"studio_protected\", \"identity_columns\")\n\
         VALUES ({table_lit}, {schema_lit}, {model_lit}, {versions_lit}, {columns}, {types}, \
         {published_at}, {localized}, {locales}, {drafts}, {keep}, {protected}, {identity});\n",
        helper = HELPER_SCHEMA,
        table_lit = quote_literal(table),
        schema_lit = quote_literal(schema),
        model_lit = quote_literal(&model.name),
        versions_lit = quote_literal(&versions_table_name(table)),
        columns = text_array(&columns),
        types = text_array(&types),
        localized = text_array(&super::versions::localized_columns(model)),
        locales = text_array(&ast.locales),
        drafts = options.drafts,
        keep = options.keep,
        protected = text_array(&protected),
        identity = text_array(&super::versions::identity_columns(model)),
    )
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

/// The functions every composite RPC function starts from, and the trigger and claim check the
/// per-model objects call. `EXECUTE` goes to the two roles that call the RPC functions: they are
/// `SECURITY INVOKER`, so what they call runs as the caller.
fn helpers_sql() -> String {
    let mut out = lookup_helpers_sql();
    out.push_str(&builder_helpers_sql());
    out.push_str(&claim_helpers_sql());
    out.push_str(&helper_grants_sql());
    out
}

/// The `key_types` allowlist as a SQL array, for the functions that splice one.
fn key_type_list() -> String {
    let quoted: Vec<String> = COMPOSITE_KEY_TYPES
        .iter()
        .map(|t| quote_literal(t))
        .collect();
    format!("ARRAY[{}]", quoted.join(", "))
}

/// The registry row for a composite table, the check that a key type is one the engine writes, and
/// the two refusals a record named the wrong way gets.
fn lookup_helpers_sql() -> String {
    let helper = HELPER_SCHEMA;
    let types = key_type_list();
    format!(
        r#"-- A key type is spliced into statements with `%s`, so every function that splices one asks
-- here first: the registry is written by the engine, and this holds even if a row is not.
CREATE OR REPLACE FUNCTION {helper}.key_cast_type(p_type text) RETURNS text
  LANGUAGE plpgsql IMMUTABLE SET search_path = {PINNED_PATH} AS $fn$
  BEGIN
    IF NOT COALESCE(p_type = ANY ({types}), false) THEN
      RAISE EXCEPTION 'the key type % is not one a composite key may have', p_type
        USING ERRCODE = 'XX000';
    END IF;
    RETURN p_type;
  END;
  $fn$;

-- "org and seat": the key columns as a sentence, for the messages.
CREATE OR REPLACE FUNCTION {helper}.key_names(entry {helper}.{REGISTRY}) RETURNS text
  LANGUAGE sql IMMUTABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT CASE WHEN cardinality(entry."key_columns") < 2
      THEN array_to_string(entry."key_columns", '')
      ELSE array_to_string(entry."key_columns"[1:cardinality(entry."key_columns") - 1], ', ')
           || ' and ' || entry."key_columns"[cardinality(entry."key_columns")] END;
  $fn$;

-- The registry row for a composite table, or an error naming what was asked for. A table of
-- one-field key is refused by name, so a caller sending `record_key` to it is told so.
CREATE OR REPLACE FUNCTION {helper}.versioned_composite_model(p_table text)
  RETURNS {helper}.{REGISTRY} LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY};
    single {helper}.versioned_models;
    t text;
  BEGIN
    SELECT * INTO entry FROM {helper}.{REGISTRY} WHERE "table_name" = p_table;
    IF entry."table_name" IS NULL THEN
      SELECT * INTO single FROM {helper}.versioned_models WHERE "table_name" = p_table;
      IF single."table_name" IS NOT NULL THEN
        RAISE EXCEPTION 'model % is keyed on one field (%), so a record is named by record_id, not record_key',
          single."model_name", single."primary_key"
          USING ERRCODE = '22023';
      END IF;
      RAISE EXCEPTION 'no versioned model for table %', p_table
        USING ERRCODE = '22023',
              HINT = 'Add `versions` to the model in your schema and push, or check the table name.';
    END IF;
    FOREACH t IN ARRAY entry."key_types" LOOP
      PERFORM {helper}.key_cast_type(t);
    END LOOP;
    RETURN entry;
  END;
  $fn$;

-- Whether the table is a composite versioned model, for the shared functions that take either kind.
CREATE OR REPLACE FUNCTION {helper}.is_composite_model(p_table text) RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
    SELECT EXISTS (SELECT 1 FROM {helper}.{REGISTRY} WHERE "table_name" = p_table);
  $fn$;

-- Called by `versioned_model` when it finds no one-field model: a composite one is refused by name.
CREATE OR REPLACE FUNCTION {helper}.refuse_composite_record_id(p_table text) RETURNS void
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY};
  BEGIN
    SELECT * INTO entry FROM {helper}.{REGISTRY} WHERE "table_name" = p_table;
    IF entry."table_name" IS NOT NULL THEN
      RAISE EXCEPTION 'model % is keyed on % fields (%), so a record is named by record_key, not record_id',
        entry."model_name", cardinality(entry."key_columns"), array_to_string(entry."key_columns", ', ')
        USING ERRCODE = '22023',
              HINT = 'Send record_key as an object of ' || {helper}.key_names(entry) || '.';
    END IF;
  END;
  $fn$;

"#
    )
}

/// The functions that build the pieces of a statement from a registry row. Each returns SQL text
/// reading the key object as `$1`.
fn builder_helpers_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"-- `alias."<prefix><col>" = ($1 ->> '<col>')::<type> AND ...`: `record_` for the snapshot
-- table, the empty prefix for the model's own.
CREATE OR REPLACE FUNCTION {helper}.key_match(entry {helper}.{REGISTRY}, alias text, prefix text)
  RETURNS text LANGUAGE sql STABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT string_agg(
             format('%s.%I = ($1 ->> %L)::%s', alias, prefix || k.col, k.col,
                    {helper}.key_cast_type(entry."key_types"[k.n])),
             ' AND ' ORDER BY k.n)
      FROM unnest(entry."key_columns") WITH ORDINALITY k(col, n);
  $fn$;

-- `"record_org", "record_seat"`: the columns of one kind, in key order.
CREATE OR REPLACE FUNCTION {helper}.key_columns(entry {helper}.{REGISTRY}, prefix text)
  RETURNS text LANGUAGE sql STABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT string_agg(format('%I', prefix || k.col), ', ' ORDER BY k.n)
      FROM unnest(entry."key_columns") WITH ORDINALITY k(col, n);
  $fn$;

-- `($1 ->> 'org')::text, ($1 ->> 'seat')::integer`: the key object as typed values.
CREATE OR REPLACE FUNCTION {helper}.key_values(entry {helper}.{REGISTRY})
  RETURNS text LANGUAGE sql STABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT string_agg(
             format('($1 ->> %L)::%s', k.col, {helper}.key_cast_type(entry."key_types"[k.n])),
             ', ' ORDER BY k.n)
      FROM unnest(entry."key_columns") WITH ORDINALITY k(col, n);
  $fn$;

-- `jsonb_build_object('org', alias."record_org", ...)`: the normalised key of a snapshot row.
CREATE OR REPLACE FUNCTION {helper}.key_object(entry {helper}.{REGISTRY}, alias text)
  RETURNS text LANGUAGE sql STABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT 'jsonb_build_object(' || string_agg(
             format('%L, %s.%I', k.col, alias, 'record_' || k.col), ', ' ORDER BY k.n) || ')'
      FROM unnest(entry."key_columns") WITH ORDINALITY k(col, n);
  $fn$;

-- The key object as the columns hold it: numbers for integer types, strings for text and uuid,
-- which is how PostgREST renders them. What a function answers with and an error names.
CREATE OR REPLACE FUNCTION {helper}.normalised_key(entry {helper}.{REGISTRY}, record_key jsonb)
  RETURNS jsonb LANGUAGE plpgsql STABLE SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    normal jsonb;
  BEGIN
    EXECUTE 'SELECT jsonb_build_object(' || (
      SELECT string_agg(
               format('%L, ($1 ->> %L)::%s', k.col, k.col, {helper}.key_cast_type(entry."key_types"[k.n])),
               ', ' ORDER BY k.n)
        FROM unnest(entry."key_columns") WITH ORDINALITY k(col, n)) || ')'
      INTO normal USING record_key;
    RETURN normal;
  END;
  $fn$;

"#
    )
}

/// The claim check, the created-record note and the preview claim.
fn claim_helpers_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"-- Whether `record_key` names a record of the model: an object of exactly its key fields, each a
-- string or a number the column's type reads. Runs first in every function that takes a key.
CREATE OR REPLACE FUNCTION {helper}.check_record_key(entry {helper}.{REGISTRY}, record_key jsonb)
  RETURNS void LANGUAGE plpgsql STABLE SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    missing text[];
    extra text[];
    col text;
    kind text;
    i integer;
  BEGIN
    IF jsonb_typeof(record_key) IS DISTINCT FROM 'object' THEN
      RAISE EXCEPTION 'record_key for % must be a JSON object of its key fields (%), not %',
        entry."model_name", array_to_string(entry."key_columns", ', '),
        COALESCE(jsonb_typeof(record_key), 'null')
        USING ERRCODE = '22023';
    END IF;

    SELECT array_agg(k.col ORDER BY k.n) INTO missing
      FROM unnest(entry."key_columns") WITH ORDINALITY k(col, n) WHERE NOT (record_key ? k.col);
    IF missing IS NOT NULL THEN
      RAISE EXCEPTION 'record_key for % is missing %', entry."model_name", array_to_string(missing, ', ')
        USING ERRCODE = '22023',
              HINT = 'A record of ' || entry."model_name" || ' is named by '
                     || {helper}.key_names(entry) || ' together.';
    END IF;

    SELECT array_agg(k ORDER BY k) INTO extra
      FROM jsonb_object_keys(record_key) k WHERE k <> ALL (entry."key_columns");
    IF extra IS NOT NULL THEN
      RAISE EXCEPTION 'record_key for % names %, which %; its key fields are %',
        entry."model_name", array_to_string(extra, ', '),
        CASE WHEN cardinality(extra) = 1 THEN 'is not a key field' ELSE 'are not key fields' END,
        array_to_string(entry."key_columns", ', ')
        USING ERRCODE = '22023';
    END IF;

    FOR i IN 1 .. cardinality(entry."key_columns") LOOP
      col := entry."key_columns"[i];
      kind := jsonb_typeof(record_key -> col);
      IF kind NOT IN ('string', 'number') THEN
        RAISE EXCEPTION 'record_key.% for % must be a string or a number, not %', col, entry."model_name", kind
          USING ERRCODE = '22023';
      END IF;
      BEGIN
        EXECUTE format('SELECT ($1 ->> %L)::%s', col, {helper}.key_cast_type(entry."key_types"[i]))
          USING record_key;
      EXCEPTION WHEN invalid_text_representation OR numeric_value_out_of_range THEN
        RAISE EXCEPTION 'record_key.% for % is not a valid %: %', col, entry."model_name",
          entry."key_types"[i], to_json(record_key ->> col)::text
          USING ERRCODE = '22P02';
      END;
    END LOOP;
  END;
  $fn$;

-- The trigger behind a composite drafts model's `<table>_created_note`: the same note as a one-field
-- key's, with the key as the object of the columns the trigger names. jsonb text is canonical, so
-- it matches `jsonb_build_object(...)::text` built from the typed row.
CREATE OR REPLACE FUNCTION {helper}.note_created_record_key() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  BEGIN
    INSERT INTO {helper}.created_records ("xact", "model_table", "record_id")
    VALUES (pg_current_xact_id(), TG_TABLE_NAME,
            (SELECT jsonb_object_agg(k, to_jsonb(NEW) -> k) FROM unnest(TG_ARGV) k)::text);
    RETURN NULL;
  END;
  $fn$;

-- Whether the caller holds a live preview link covering this record: `preview_allows`, for a link
-- that names the record by its key object. A link must name every key field and no other.
CREATE OR REPLACE FUNCTION {helper}.preview_allows_key(target_model text, target_key jsonb)
  RETURNS boolean LANGUAGE sql STABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT CASE
      WHEN c.claim IS NULL THEN false
      WHEN (c.claim->>'epoch') IS DISTINCT FROM {helper}.preview_epoch()::text THEN false
      WHEN c.claim->>'scope' = 'project' THEN true
      WHEN c.claim->>'scope' = 'record' THEN
        CASE WHEN c.claim->>'model' = target_model
              AND jsonb_typeof(c.claim->'record_key') = 'object'
              AND jsonb_typeof(target_key) = 'object'
          THEN (SELECT count(*) FROM jsonb_object_keys(c.claim->'record_key'))
               = (SELECT count(*) FROM jsonb_object_keys(target_key))
               AND NOT EXISTS (
                 SELECT 1 FROM jsonb_object_keys(target_key) k
                  WHERE (c.claim->'record_key'->>k) IS DISTINCT FROM (target_key->>k))
          ELSE false END
      ELSE false
    END
    FROM (
      SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb -> 'preview') AS claim
    ) c;
  $fn$;

-- `preview_reads_version` for a record named by its key object: a link covers the record and no
-- newer version exists. Definer, and `false` to anyone without such a link.
CREATE OR REPLACE FUNCTION {helper}.preview_reads_version_key(
  p_table text, p_record jsonb, p_version integer)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY};
    newer boolean;
  BEGIN
    IF {helper}.preview_allows_key(p_table, p_record) IS NOT TRUE THEN
      RETURN false;
    END IF;
    SELECT * INTO entry FROM {helper}.{REGISTRY} m WHERE m."table_name" = p_table AND m."drafts";
    IF NOT FOUND THEN
      RETURN false;
    END IF;
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I v WHERE %s AND v."version" > $2)',
      entry."schema_name", entry."versions_table", {helper}.key_match(entry, 'v', 'record_'))
      INTO newer USING p_record, p_version;
    RETURN NOT newer;
  END;
  $fn$;

-- Refuse a Studio editor's draft that changes a column the table's Studio guard keeps as stored.
-- As the one-field function, with the record named by its key object.
CREATE OR REPLACE FUNCTION {helper}.refuse_studio_draft_change(
  entry {helper}.{REGISTRY}, record_key jsonb, data jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    col text;
    differs boolean;
    changed text[] := ARRAY[]::text[];
  BEGIN
    FOREACH col IN ARRAY entry."studio_protected" LOOP
      CONTINUE WHEN NOT (COALESCE(data, '{{}}'::jsonb) ? col);
      EXECUTE format(
        'SELECT (jsonb_populate_record(NULL::%I.%I, $2)).%I IS DISTINCT FROM t.%I
           FROM %I.%I t WHERE %s',
        entry."schema_name", entry."table_name", col, col,
        entry."schema_name", entry."table_name", {helper}.key_match(entry, 't', ''))
        INTO differs USING record_key, jsonb_build_object(col, data -> col);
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

"#
    )
}

/// Who may call what. `PUBLIC` loses its default `EXECUTE` on all of them first.
fn helper_grants_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        "REVOKE ALL ON FUNCTION {helper}.key_cast_type(text) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.key_names({helper}.{REGISTRY}) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.versioned_composite_model(text) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.is_composite_model(text) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.refuse_composite_record_id(text) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.key_match({helper}.{REGISTRY}, text, text) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.key_columns({helper}.{REGISTRY}, text) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.key_values({helper}.{REGISTRY}) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.key_object({helper}.{REGISTRY}, text) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.normalised_key({helper}.{REGISTRY}, jsonb) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.check_record_key({helper}.{REGISTRY}, jsonb) FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.note_created_record_key() FROM PUBLIC;\n\
         REVOKE ALL ON FUNCTION {helper}.refuse_studio_draft_change({helper}.{REGISTRY}, jsonb, jsonb) FROM PUBLIC;\n\
         GRANT EXECUTE ON FUNCTION {helper}.key_cast_type(text) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.key_names({helper}.{REGISTRY}) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.versioned_composite_model(text) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.is_composite_model(text) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.key_match({helper}.{REGISTRY}, text, text) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.key_columns({helper}.{REGISTRY}, text) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.key_values({helper}.{REGISTRY}) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.key_object({helper}.{REGISTRY}, text) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.normalised_key({helper}.{REGISTRY}, jsonb) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.check_record_key({helper}.{REGISTRY}, jsonb) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.refuse_studio_draft_change({helper}.{REGISTRY}, jsonb, jsonb) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {helper}.preview_allows_key(text, jsonb) TO anon, authenticated, service_role;\n\
         REVOKE ALL ON FUNCTION {helper}.preview_reads_version_key(text, jsonb, integer) FROM PUBLIC;\n\
         GRANT EXECUTE ON FUNCTION {helper}.preview_reads_version_key(text, jsonb, integer) TO anon, authenticated, service_role;\n\n",
    )
}

// ─── The RPC overloads ────────────────────────────────────────────────────────

/// `supatype.create_draft`, `publish`, `unpublish`, `restore_version`, `schedule_publish` and
/// `unschedule_publish`, taking `record_key jsonb`.
fn rpc_overloads_sql(schema: &str) -> String {
    let write_path = write_search_path(schema);
    let mut out = create_draft_sql(&write_path);
    out.push_str(&publish_sql(&write_path));
    out.push_str(&unpublish_sql(&write_path));
    out.push_str(&restore_version_sql(&write_path));
    out.push_str(&schedule_sql(&write_path));
    out.push_str(&rpc_grants_sql());
    out
}

fn create_draft_sql(write_path: &str) -> String {
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    let studio = quote_literal(super::rls::STUDIO_CLAIM);
    format!(
        r#"-- Save a draft of a record named by its key object. See the one-field `create_draft`.
CREATE OR REPLACE FUNCTION {rpc_q}.create_draft(model_table text, record_key jsonb, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY} := {helper}.versioned_composite_model(model_table);
    base jsonb;
    saved record;
    normal jsonb;
  BEGIN
    PERFORM {helper}.check_record_key(entry, record_key);
    normal := {helper}.normalised_key(entry, record_key);
    IF NOT entry."drafts" THEN
      RAISE EXCEPTION 'model % keeps history but does not withhold writes, so it has no drafts', entry."model_name"
        USING ERRCODE = '22023',
              HINT = 'Write to the table directly; every change is recorded as a version.';
    END IF;

    EXECUTE format(
      'SELECT v.%I FROM %I.%I v WHERE %s ORDER BY v.%I DESC LIMIT 1',
      'data', entry."schema_name", entry."versions_table",
      {helper}.key_match(entry, 'v', 'record_'), 'version')
      INTO base USING record_key;

    IF base IS NULL THEN
      EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE %s',
        entry."schema_name", entry."table_name", {helper}.key_match(entry, 't', ''))
        INTO base USING record_key;
    END IF;

    IF base IS NULL THEN
      RAISE EXCEPTION 'no such record % in %', normal::text, model_table USING ERRCODE = '02000';
    END IF;

    IF {helper}.jwt_claim_text({studio}) = 'write' THEN
      PERFORM {helper}.refuse_studio_draft_change(entry, record_key, data);
    END IF;

    -- `version`, `created_by` and `status` are the guard trigger's to assign.
    EXECUTE format(
      'INSERT INTO %I.%I (%s, %I) VALUES (%s, $2) RETURNING %I, %I, %I',
      entry."schema_name", entry."versions_table",
      {helper}.key_columns(entry, 'record_'), 'data', {helper}.key_values(entry),
      'version', 'status', 'created_at')
      INTO saved USING record_key, base || COALESCE(data, '{{}}'::jsonb);

    RETURN jsonb_build_object(
      'record_key', normal, 'version', saved."version",
      'status', saved."status", 'created_at', saved."created_at");
  END;
  $fn$;

"#
    )
}

fn publish_sql(write_path: &str) -> String {
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    let publishing = quote_literal(PUBLISHING_SETTING);
    format!(
        r#"-- Promote a version into the live row, for some or all of its locales. See the one-field `publish`.
CREATE OR REPLACE FUNCTION {rpc_q}.publish(
  model_table text, record_key jsonb, version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY} := {helper}.versioned_composite_model(model_table);
    snapshot_match text := {helper}.key_match(entry, 'v', 'record_');
    live_match text := {helper}.key_match(entry, 't', '');
    normal jsonb;
    target record;
    want text[];
    pending text[];
    assignments text[] := ARRAY[]::text[];
    col text;
    stamp timestamptz := now();
    updated integer;
  BEGIN
    PERFORM {helper}.check_record_key(entry, record_key);
    normal := {helper}.normalised_key(entry, record_key);

    IF version IS NULL THEN
      EXECUTE format(
        'SELECT v.%I AS version, v.%I AS data, v.%I AS published_locales FROM %I.%I v
          WHERE %s ORDER BY v.%I DESC LIMIT 1',
        'version', 'data', 'published_locales', entry."schema_name", entry."versions_table",
        snapshot_match, 'version')
        INTO target USING record_key;
    ELSE
      EXECUTE format(
        'SELECT v.%I AS version, v.%I AS data, v.%I AS published_locales FROM %I.%I v
          WHERE %s AND v.%I = $2',
        'version', 'data', 'published_locales', entry."schema_name", entry."versions_table",
        snapshot_match, 'version')
        INTO target USING record_key, version;
    END IF;

    IF target IS NULL THEN
      RAISE EXCEPTION 'no version to publish for % in %', normal::text, model_table
        USING ERRCODE = '02000',
              HINT = 'Save a draft first, or name a version that exists.';
    END IF;

    want := COALESCE(locales, {helper}.default_locales(entry));

    SELECT array_agg(l) INTO pending
      FROM unnest(want) AS l
     WHERE NOT (target.published_locales ? l);

    IF pending IS NULL THEN
      RAISE EXCEPTION 'version % of % in % is already live for %',
        target.version, normal::text, model_table, array_to_string(want, ', ')
        USING ERRCODE = '02000',
              HINT = 'The live row already says what this version says.';
    END IF;

    -- Shared columns, taken wholesale from the snapshot. The key columns are excluded: publishing
    -- a draft must not be able to move a record's identity.
    SELECT array_agg(format('%I = (src.r).%I', c.column_name, c.column_name))
      INTO assignments
      FROM information_schema.columns c
     WHERE c.table_schema = entry."schema_name"
       AND c.table_name = entry."table_name"
       AND NOT (c.column_name = ANY (entry."key_columns"))
       AND NOT (c.column_name = ANY (entry."localized_columns"))
       AND c.is_generated = 'NEVER'
       AND NOT (c.is_identity = 'YES' AND c.identity_generation = 'ALWAYS');
    assignments := COALESCE(assignments, ARRAY[]::text[]);

    FOREACH col IN ARRAY entry."localized_columns" LOOP
      assignments := assignments || format(
        '%I = COALESCE(%I, ''{{}}''::jsonb) || (
           SELECT COALESCE(jsonb_object_agg(e.key, e.value), ''{{}}''::jsonb)
             FROM jsonb_each(CASE WHEN jsonb_typeof($2 -> %L) = ''object''
                                  THEN $2 -> %L ELSE ''{{}}''::jsonb END) e
            WHERE e.key = ANY ($3))',
        col, col, col, col);
    END LOOP;

    PERFORM set_config({publishing}, 'on', true);
    EXECUTE format(
      'UPDATE %I.%I t SET %s FROM (SELECT jsonb_populate_record(NULL::%I.%I, $2) AS r) src
        WHERE %s',
      entry."schema_name", entry."table_name", array_to_string(assignments, ', '),
      entry."schema_name", entry."table_name", live_match)
      USING record_key, target.data, pending;
    GET DIAGNOSTICS updated = ROW_COUNT;

    IF updated = 0 THEN
      RAISE EXCEPTION 'not permitted to publish % in %', normal::text, model_table
        USING ERRCODE = '42501',
              HINT = 'Publishing a record requires the same permission as editing it.';
    END IF;

    IF entry."published_at_column" IS NOT NULL THEN
      EXECUTE format('UPDATE %I.%I t SET %I = COALESCE(t.%I, $2) WHERE %s',
        entry."schema_name", entry."table_name",
        entry."published_at_column", entry."published_at_column",
        live_match)
        USING record_key, stamp;
    END IF;

    -- Exactly one version claims a locale, so publishing takes it off every other version.
    EXECUTE format(
      'UPDATE %I.%I v SET %I = %I - $3, %I = CASE WHEN (%I - $3) = ''{{}}''::jsonb
          THEN ''draft'' ELSE ''published'' END
        WHERE %s AND v.%I <> $2 AND v.%I ?| $3',
      entry."schema_name", entry."versions_table",
      'published_locales', 'published_locales', 'status', 'published_locales',
      snapshot_match, 'version', 'published_locales')
      USING record_key, target.version, pending;

    EXECUTE format(
      'UPDATE %I.%I v SET %I = %I || $3, %I = ''published''
        WHERE %s AND v.%I = $2',
      entry."schema_name", entry."versions_table",
      'published_locales', 'published_locales', 'status',
      snapshot_match, 'version')
      USING record_key, target.version,
            (SELECT jsonb_object_agg(l, stamp) FROM unnest(pending) AS l);
    PERFORM set_config({publishing}, '', true);

    RETURN jsonb_build_object(
      'record_key', normal, 'version', target.version,
      'status', 'published', 'locales', to_jsonb(pending));
  END;
  $fn$;

"#
    )
}

fn unpublish_sql(write_path: &str) -> String {
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    let publishing = quote_literal(PUBLISHING_SETTING);
    format!(
        r#"-- Take some or all locales out of publication. See the one-field `unpublish`.
CREATE OR REPLACE FUNCTION {rpc_q}.unpublish(
  model_table text, record_key jsonb, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY} := {helper}.versioned_composite_model(model_table);
    snapshot_match text := {helper}.key_match(entry, 'v', 'record_');
    live_match text := {helper}.key_match(entry, 't', '');
    normal jsonb;
    want text[];
    assignments text[] := ARRAY[]::text[];
    col text;
    remaining boolean;
    updated integer;
  BEGIN
    PERFORM {helper}.check_record_key(entry, record_key);
    normal := {helper}.normalised_key(entry, record_key);
    want := COALESCE(locales, {helper}.default_locales(entry));

    FOREACH col IN ARRAY entry."localized_columns" LOOP
      assignments := assignments || format('%I = COALESCE(%I, ''{{}}''::jsonb) - $2', col, col);
    END LOOP;

    PERFORM set_config({publishing}, 'on', true);
    IF cardinality(assignments) > 0 THEN
      EXECUTE format('UPDATE %I.%I t SET %s WHERE %s',
        entry."schema_name", entry."table_name", array_to_string(assignments, ', '),
        live_match)
        USING record_key, want;
      GET DIAGNOSTICS updated = ROW_COUNT;
      IF updated = 0 THEN
        RAISE EXCEPTION 'not permitted to unpublish % in %, or no such record', normal::text, model_table
          USING ERRCODE = '42501';
      END IF;
    END IF;

    EXECUTE format(
      'UPDATE %I.%I v SET %I = %I - $2, %I = CASE WHEN (%I - $2) = ''{{}}''::jsonb
          THEN ''draft'' ELSE ''published'' END
        WHERE %s AND v.%I ?| $2',
      entry."schema_name", entry."versions_table",
      'published_locales', 'published_locales', 'status', 'published_locales',
      snapshot_match, 'published_locales')
      USING record_key, want;

    EXECUTE format(
      'SELECT EXISTS (SELECT 1 FROM %I.%I v WHERE %s AND v.%I <> ''{{}}''::jsonb)',
      entry."schema_name", entry."versions_table",
      snapshot_match, 'published_locales')
      INTO remaining USING record_key;

    IF entry."published_at_column" IS NOT NULL AND NOT remaining THEN
      EXECUTE format('UPDATE %I.%I t SET %I = NULL WHERE %s',
        entry."schema_name", entry."table_name", entry."published_at_column",
        live_match)
        USING record_key;
      GET DIAGNOSTICS updated = ROW_COUNT;
      IF updated = 0 THEN
        RAISE EXCEPTION 'not permitted to unpublish % in %, or no such record', normal::text, model_table
          USING ERRCODE = '42501';
      END IF;
    END IF;
    PERFORM set_config({publishing}, '', true);

    RETURN jsonb_build_object(
      'record_key', normal, 'status',
      CASE WHEN remaining THEN 'partially_published' ELSE 'unpublished' END,
      'locales', to_jsonb(want));
  END;
  $fn$;

"#
    )
}

fn restore_version_sql(write_path: &str) -> String {
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    format!(
        r#"-- Restore an earlier version as a new draft. See the one-field `restore_version`.
CREATE OR REPLACE FUNCTION {rpc_q}.restore_version(model_table text, record_key jsonb, version integer)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY} := {helper}.versioned_composite_model(model_table);
    snapshot jsonb;
  BEGIN
    PERFORM {helper}.check_record_key(entry, record_key);
    EXECUTE format('SELECT v.%I FROM %I.%I v WHERE %s AND v.%I = $2',
      'data', entry."schema_name", entry."versions_table",
      {helper}.key_match(entry, 'v', 'record_'), 'version')
      INTO snapshot USING record_key, version;

    IF snapshot IS NULL THEN
      RAISE EXCEPTION 'no version % of % in %', version,
        {helper}.normalised_key(entry, record_key)::text, model_table
        USING ERRCODE = '02000';
    END IF;

    RETURN {rpc_q}.create_draft(model_table, record_key, snapshot);
  END;
  $fn$;

"#
    )
}

/// Takes the locales off the version being tried, so the trial covers one it is already live for.
const CLEAR_PUBLICATION: &str = r#"EXECUTE format(
        'UPDATE %I.%I v SET %I = %I - $3 WHERE %s AND v.%I = $2',
        entry."schema_name", entry."versions_table", 'published_locales', 'published_locales',
        snapshot_match, 'version')
        USING record_key, target, want;"#;

/// The composite `schedule_publish`'s write, kept out of the template below.
const SET_SCHEDULE: &str = r#"EXECUTE format(
      'UPDATE %I.%I v SET %I = %I || $3 WHERE %s AND v.%I = $2',
      entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
      snapshot_match, 'version')
      USING record_key, target,
            (SELECT jsonb_object_agg(l, at) FROM unnest(want) AS l);
    GET DIAGNOSTICS updated = ROW_COUNT;"#;

/// The composite `unschedule_publish`'s write.
const CLEAR_SCHEDULE: &str = r#"IF version IS NULL THEN
      EXECUTE format('UPDATE %I.%I v SET %I = %I - $2 WHERE %s AND v.%I ?| $2',
        entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
        {helper}.key_match(entry, 'v', 'record_'), 'scheduled_locales')
        USING record_key, want;
    ELSE
      EXECUTE format(
        'UPDATE %I.%I v SET %I = %I - $3 WHERE %s AND v.%I = $2',
        entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
        {helper}.key_match(entry, 'v', 'record_'), 'version')
        USING record_key, version, want;
    END IF;"#;

fn schedule_sql(write_path: &str) -> String {
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    let trial_publish = schedule_checks::trial_publish_sql(&rpc_q, "record_key", CLEAR_PUBLICATION);
    let write_schedule = schedule_checks::as_scheduling(SET_SCHEDULE);
    let withdraw_schedule =
        schedule_checks::as_scheduling(&CLEAR_SCHEDULE.replace("{helper}", helper));
    format!(
        r#"-- Schedule some or all of a version's locales to go live later. See the one-field function.
CREATE OR REPLACE FUNCTION {rpc_q}.schedule_publish(
  model_table text, record_key jsonb, at timestamptz,
  version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY} := {helper}.versioned_composite_model(model_table);
    snapshot_match text := {helper}.key_match(entry, 'v', 'record_');
    normal jsonb;
    target integer;
    want text[];
    updated integer;
    passed boolean := false;
  BEGIN
    PERFORM {helper}.check_record_key(entry, record_key);
    normal := {helper}.normalised_key(entry, record_key);
    IF at IS NULL THEN
      RAISE EXCEPTION 'schedule_publish needs a time' USING ERRCODE = '22023';
    END IF;

    target := version;
    IF target IS NULL THEN
      EXECUTE format('SELECT v.%I FROM %I.%I v WHERE %s ORDER BY v.%I DESC LIMIT 1',
        'version', entry."schema_name", entry."versions_table",
        snapshot_match, 'version')
        INTO target USING record_key;
    END IF;

    IF target IS NULL THEN
      RAISE EXCEPTION 'no version to schedule for % in %', normal::text, model_table
        USING ERRCODE = '02000', HINT = 'Save a draft first.';
    END IF;

    want := COALESCE(locales, {helper}.default_locales(entry));

    -- Answered as publishing by hand is. See the one-field function.
    {trial_publish}

    {write_schedule}

    IF updated = 0 THEN
      RAISE EXCEPTION 'not permitted to schedule % in %, or no such version', normal::text, model_table
        USING ERRCODE = '42501';
    END IF;

    RETURN jsonb_build_object(
      'record_key', normal, 'version', target, 'at', at, 'locales', to_jsonb(want));
  END;
  $fn$;

-- Withdraw a schedule without publishing anything.
CREATE OR REPLACE FUNCTION {rpc_q}.unschedule_publish(
  model_table text, record_key jsonb, version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY} := {helper}.versioned_composite_model(model_table);
    want text[] := COALESCE(locales, {helper}.default_locales(entry));
  BEGIN
    PERFORM {helper}.check_record_key(entry, record_key);
    {withdraw_schedule}

    RETURN jsonb_build_object(
      'record_key', {helper}.normalised_key(entry, record_key), 'locales', to_jsonb(want));
  END;
  $fn$;

"#
    )
}

fn rpc_grants_sql() -> String {
    let rpc_q = quote_ident(RPC_SCHEMA);
    format!(
        "GRANT EXECUTE ON FUNCTION {rpc_q}.create_draft(text, jsonb, jsonb) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {rpc_q}.publish(text, jsonb, integer, text[]) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {rpc_q}.unpublish(text, jsonb, text[]) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {rpc_q}.restore_version(text, jsonb, integer) TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {rpc_q}.schedule_publish(text, jsonb, timestamptz, integer, text[])\n  \
         TO authenticated, service_role;\n\
         GRANT EXECUTE ON FUNCTION {rpc_q}.unschedule_publish(text, jsonb, integer, text[])\n  \
         TO authenticated, service_role;\n\n"
    )
}

// ─── The shared functions' composite halves ───────────────────────────────────

/// What the shared functions (`create_record`, `save_drafts`, `run_due_publishes` and
/// `prune_versions`) hand a composite model to. Their own signatures cannot change, so on a schema
/// with a composite model they call these when the table is one.
fn shared_bodies_sql(schema: &str) -> String {
    let write_path = write_search_path(schema);
    let mut out = default_locales_sql();
    out.push_str(&create_composite_record_sql(&write_path));
    out.push_str(&save_composite_drafts_sql());
    out.push_str(&due_publishes_sql(&write_path));
    out.push_str(&prune_composite_sql());
    out
}

/// The locales a call means when it names none, for a composite model. As the one-field overload.
fn default_locales_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.default_locales(entry {helper}.{REGISTRY})
  RETURNS text[] LANGUAGE sql IMMUTABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT CASE
      WHEN cardinality(entry."localized_columns") = 0 OR cardinality(entry."locales") = 0
        THEN ARRAY['*'] ELSE entry."locales" END;
  $fn$;

"#
    )
}

/// `create_record` for a composite model: the insert of the one-field function, and a key read back
/// from the note the `created_note` trigger wrote as an object.
fn create_composite_record_sql(write_path: &str) -> String {
    let setting = quote_literal(super::baseline_versions::CREATING_RECORD_SETTING);
    let studio = quote_literal(super::rls::STUDIO_CLAIM);
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.create_composite_record(model_table text, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY} := {helper}.versioned_composite_model(model_table);
    live jsonb := COALESCE(data, '{{}}'::jsonb);
    col text;
    columns text;
    created jsonb;
  BEGIN
    IF NOT entry."drafts" THEN
      RAISE EXCEPTION 'model % keeps history but does not withhold writes, so it has no drafts', entry."model_name"
        USING ERRCODE = '22023',
              HINT = 'Insert into the table directly; every change is recorded as a version.';
    END IF;

    FOREACH col IN ARRAY entry."localized_columns" LOOP
      IF live ? col THEN
        live := jsonb_set(live, ARRAY[col], '{{}}'::jsonb);
      END IF;
    END LOOP;

    SELECT string_agg(format('%I', c.column_name), ', ')
      INTO columns
      FROM information_schema.columns c
     WHERE c.table_schema = entry."schema_name"
       AND c.table_name = entry."table_name"
       AND live ? c.column_name;

    -- No `RETURNING`: see the one-field `create_record`. The key comes from the note the table's
    -- `created_note` trigger wrote, which also lets this transaction see the row.
    PERFORM set_config({setting}, 'on', true);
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
    PERFORM set_config({setting}, '', true);

    created := {helper}.newest_created_record(model_table)::jsonb;
    IF {helper}.jwt_claim_text({studio}) = 'write' THEN
      data := COALESCE(data, '{{}}'::jsonb) - entry."studio_protected";
    END IF;
    RETURN {rpc_q}.create_draft(model_table, created, data);
  END;
  $fn$;

REVOKE ALL ON FUNCTION {helper}.create_composite_record(text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {helper}.create_composite_record(text, jsonb) TO authenticated, service_role;

"#
    )
}

/// `save_drafts` for a composite model: each element of `record_ids` is a key object.
fn save_composite_drafts_sql() -> String {
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.save_composite_drafts(
  model_table text, record_ids jsonb, data jsonb, publish boolean DEFAULT false)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    item jsonb;
    saved jsonb;
    published jsonb;
    answers jsonb := '[]'::jsonb;
  BEGIN
    IF jsonb_typeof(record_ids) IS DISTINCT FROM 'array' THEN
      RAISE EXCEPTION 'save_drafts takes a JSON array of record keys, not %', COALESCE(jsonb_typeof(record_ids), 'null')
        USING ERRCODE = '22023',
              HINT = 'Send the keys of the records to save a draft of, or call create_draft for one.';
    END IF;

    FOR item IN SELECT value FROM jsonb_array_elements(record_ids) WITH ORDINALITY ORDER BY ordinality LOOP
      saved := {rpc_q}.create_draft(model_table, item, data);
      IF publish THEN
        published := {rpc_q}.publish(model_table, item, (saved->>'version')::integer);
        saved := saved || jsonb_build_object('status', 'published', 'locales', published->'locales');
      END IF;
      answers := answers || jsonb_build_array(saved);
    END LOOP;
    RETURN answers;
  END;
  $fn$;

REVOKE ALL ON FUNCTION {helper}.save_composite_drafts(text, jsonb, jsonb, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {helper}.save_composite_drafts(text, jsonb, jsonb, boolean) TO authenticated, service_role;

"#
    )
}

/// `run_due_publishes` for the composite registry: what the shared function adds to its count.
fn due_publishes_sql(write_path: &str) -> String {
    let (helper, rpc_q) = (HELPER_SCHEMA, quote_ident(RPC_SCHEMA));
    let claim_author = schedule_checks::claim_author_sql();
    let restore_claims = schedule_checks::restore_claims_sql();
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.run_due_composite_publishes(now_at timestamptz)
  RETURNS integer LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY};
    due record;
    published integer := 0;
    previous text := COALESCE(current_setting('request.jwt.claims', true), '');
    live_row jsonb;
    expected jsonb;
    current jsonb;
    allowed boolean;
  BEGIN
    FOR entry IN SELECT * FROM {helper}.{REGISTRY} WHERE "drafts" LOOP
      FOR due IN
        EXECUTE format(
          'SELECT %s AS record_key, v.version, a.user_id AS author,
                  a."identity" AS identity, v."data" AS snapshot, array_agg(e.key) AS locales
             FROM %I.%I v
             CROSS JOIN LATERAL jsonb_each_text(v.scheduled_locales) e
             {AUTHOR_JOIN}
            WHERE (e.value)::timestamptz <= $1
            GROUP BY %s, v.version, a.user_id, a."identity", v."data"',
          {helper}.key_object(entry, 'v'), entry."schema_name", entry."versions_table",
          format('%I.%I', entry."schema_name", entry."versions_table"),
          {helper}.key_columns(entry, 'record_'))
          USING now_at
      LOOP
        allowed := true;
        IF cardinality(entry."identity_columns") > 0 THEN
          expected := COALESCE(due.identity,
            {helper}.identity_of(entry."identity_columns", due.snapshot));
          EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE %s',
            entry."schema_name", entry."table_name", {helper}.key_match(entry, 't', ''))
            INTO live_row USING due.record_key;
          current := {helper}.identity_of(entry."identity_columns", live_row);
          IF live_row IS NULL OR current IS DISTINCT FROM expected THEN
            RAISE WARNING 'scheduled publish skipped for % version % in %: owner or tenant changed',
              due.record_key, due.version, entry."table_name";
            allowed := false;
          END IF;
        END IF;
        IF allowed THEN
          BEGIN
            {claim_author}
            PERFORM {rpc_q}.publish(entry."table_name", due.record_key, due.version, due.locales);
            published := published + 1;
          EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'scheduled publish failed for % version % in %: %',
              due.record_key, due.version, entry."table_name", SQLERRM;
          END;
          {restore_claims}
        END IF;

        PERFORM set_config('supatype.scheduling', 'on', true);
        EXECUTE format('UPDATE %I.%I v SET %I = %I - $3 WHERE %s AND v.%I = $2',
          entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
          {helper}.key_match(entry, 'v', 'record_'), 'version')
          USING due.record_key, due.version, due.locales;
        PERFORM set_config('supatype.scheduling', '', true);
      END LOOP;
    END LOOP;
    RETURN published;
  END;
  $fn$;

REVOKE ALL ON FUNCTION {helper}.run_due_composite_publishes(timestamptz) FROM PUBLIC;

"#
    )
}

/// `prune_versions` for the composite registry: what the shared function adds to its count.
fn prune_composite_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.prune_composite_versions()
  RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    entry {helper}.{REGISTRY};
    removed integer := 0;
    n integer;
  BEGIN
    FOR entry IN SELECT * FROM {helper}.{REGISTRY} LOOP
      EXECUTE format(
        'DELETE FROM %I.%I v
          WHERE v.%I IN (
            SELECT id FROM (
              SELECT k.%I AS id,
                     row_number() OVER (PARTITION BY %s ORDER BY k.%I DESC) AS rank,
                     k.%I AS live,
                     k.scheduled_locales AS due
                FROM %I.%I k
            ) ranked
            WHERE ranked.rank > $1 AND ranked.live = ''{{}}''::jsonb
              AND ranked.due = ''{{}}''::jsonb
          )',
        entry."schema_name", entry."versions_table",
        'id', 'id', {helper}.key_columns(entry, 'record_'), 'version', 'published_locales',
        entry."schema_name", entry."versions_table")
        USING entry."keep";
      GET DIAGNOSTICS n = ROW_COUNT;
      removed := removed + n;
    END LOOP;
    RETURN removed;
  END;
  $fn$;

REVOKE ALL ON FUNCTION {helper}.prune_composite_versions() FROM PUBLIC;

"#
    )
}
