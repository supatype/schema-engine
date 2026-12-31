//! Scheduling a publish gives the answer publishing by hand gives.
//!
//! The scheduling functions publish the version as the caller and roll it back, so a problem is
//! reported to whoever sets the time rather than to the job log when it arrives. Only they write
//! `scheduled_locales` for an API role, as only the publishing functions write
//! `published_locales` and `status`. Who scheduled each locale is kept, so the timer's publish
//! stamps `updatedBy` as their own would have.

use super::auth_functions::{CURRENT_USER_IS_SUPERUSER, JWT_ROLE_CLAIM};
use super::versions::{HELPER_SCHEMA, PUBLISHING_SETTING};
use crate::function_path::PINNED_PATH;
use crate::sql_quote::{quote_ident, quote_qualified};

/// The setting the scheduling functions hold while they write `scheduled_locales`.
const SCHEDULING_SETTING: &str = "supatype.scheduling";

const GUARD: &str = "supatype_schedule_write";
const AUTHOR: &str = "supatype_schedule_author";

/// The record of who scheduled what, and the trigger and helper functions every snapshot table
/// takes.
pub(super) fn shared_sql(composite: bool) -> String {
    format!(
        "{}{}{}{}{}",
        authors_table_sql(),
        author_function_sql(),
        guard_function_sql(),
        identity_function_sql(),
        schedule_identity_function_sql(composite)
    )
}

/// The table has no grants: only the definer trigger writes it, and the timer reads it. The
/// owner or tenant values the record had when its schedule was set are stored beside its author,
/// so the timer can tell whether the record moved before the schedule came due.
fn authors_table_sql() -> String {
    format!(
        r#"CREATE TABLE IF NOT EXISTS {helper}.schedule_authors (
  "versions_table" regclass NOT NULL,
  "version_id" uuid NOT NULL,
  "locale" text NOT NULL,
  "user_id" uuid,
  "identity" jsonb,
  PRIMARY KEY ("versions_table", "version_id", "locale")
);
ALTER TABLE {helper}.schedule_authors ADD COLUMN IF NOT EXISTS "identity" jsonb;
REVOKE ALL ON {helper}.schedule_authors FROM PUBLIC, anon, authenticated;

"#,
        helper = HELPER_SCHEMA,
    )
}

fn author_function_sql() -> String {
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.note_schedule_author() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    had jsonb := '{{}}';
    has jsonb := '{{}}';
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
      IF has IS DISTINCT FROM had AND has <> '{{}}'::jsonb THEN
        identity := {helper}.schedule_identity(TG_TABLE_SCHEMA, TG_TABLE_NAME, to_jsonb(NEW));
      END IF;
    END IF;
    DELETE FROM {helper}.schedule_authors a
     WHERE a."versions_table" = TG_RELID AND a."version_id" = row_id AND NOT (has ? a."locale");
    INSERT INTO {helper}.schedule_authors ("versions_table", "version_id", "locale", "user_id", "identity")
    SELECT TG_RELID, row_id, e.key, {helper}.caller_id(), identity
      FROM jsonb_each(has) e
     WHERE had -> e.key IS DISTINCT FROM e.value
    ON CONFLICT ("versions_table", "version_id", "locale")
      DO UPDATE SET "user_id" = EXCLUDED."user_id", "identity" = EXCLUDED."identity";
    RETURN NULL;
  END;
  $fn$;
REVOKE ALL ON FUNCTION {helper}.note_schedule_author() FROM PUBLIC;

"#,
        helper = HELPER_SCHEMA,
    )
}

/// Reads the role claim so the writer is the same API role inside a SECURITY DEFINER view trigger
/// as it is writing the table directly.
fn guard_function_sql() -> String {
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.guard_schedule_write() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    had_schedule jsonb := '{{}}';
    had_live jsonb := '{{}}';
    -- An insert's status is assigned by the table's other trigger, not taken from the caller.
    had_status text := NEW."status";
  BEGIN
    IF {CURRENT_USER_IS_SUPERUSER} OR {JWT_ROLE_CLAIM} NOT IN ('anon', 'authenticated') THEN
      RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' THEN
      had_schedule := OLD."scheduled_locales";
      had_live := OLD."published_locales";
      had_status := OLD."status";
    END IF;
    IF NEW."scheduled_locales" IS DISTINCT FROM had_schedule
       AND current_setting('{SCHEDULING_SETTING}', true) IS DISTINCT FROM 'on' THEN
      RAISE EXCEPTION 'scheduled_locales is written by schedule_publish and unschedule_publish'
        USING ERRCODE = '42501';
    END IF;
    IF (NEW."published_locales" IS DISTINCT FROM had_live
        OR NEW."status" IS DISTINCT FROM had_status)
       AND current_setting('{PUBLISHING_SETTING}', true) IS DISTINCT FROM 'on' THEN
      RAISE EXCEPTION 'published_locales and status are written by publish and unpublish'
        USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END;
  $fn$;
REVOKE ALL ON FUNCTION {helper}.guard_schedule_write() FROM PUBLIC;

"#,
        helper = HELPER_SCHEMA,
    )
}

/// The named owner and tenant values of one row, as JSON. Empty columns give an empty object.
fn identity_function_sql() -> String {
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.identity_of(cols text[], row_data jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT COALESCE(jsonb_object_agg(k, row_data -> k), '{{}}'::jsonb)
      FROM unnest(cols) k;
  $fn$;
REVOKE ALL ON FUNCTION {helper}.identity_of(text[], jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {helper}.identity_of(text[], jsonb) TO authenticated, service_role;

"#,
        helper = HELPER_SCHEMA,
    )
}

/// The owner and tenant values of the record a version belongs to, read from the live row. Used by
/// the schedule trigger, which runs as the definer so the caller needs no grant on its table.
///
/// The composite lookup is emitted only when the schema has a composite versioned model, so a
/// schema of one-field keys renders no composite object.
fn schedule_identity_function_sql(composite: bool) -> String {
    let composite_lookup = if composite {
        composite_identity_lookup_sql()
    } else {
        String::new()
    };
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.schedule_identity(
  p_schema text, p_versions_table text, p_version jsonb)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    single {helper}.versioned_models;
    model_schema text;
    model_table text;
    id_cols text[];
    key_cols text[];
    key_types text[];
    key_json jsonb;
    matching text;
    live_row jsonb;
  BEGIN
{composite_lookup}    SELECT * INTO single FROM {helper}.versioned_models m
     WHERE m."schema_name" = p_schema AND m."versions_table" = p_versions_table;
    IF single."table_name" IS NOT NULL THEN
      IF cardinality(single."identity_columns") = 0 THEN
        RETURN NULL;
      END IF;
      EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
        single."schema_name", single."table_name", single."primary_key", single."primary_key_type")
        INTO live_row USING p_version ->> 'record_id';
      RETURN {helper}.identity_of(single."identity_columns", live_row);
    END IF;
    RETURN NULL;
  END;
  $fn$;
REVOKE ALL ON FUNCTION {helper}.schedule_identity(text, text, jsonb) FROM PUBLIC;

"#,
        helper = HELPER_SCHEMA,
        composite_lookup = composite_lookup,
    )
}

fn composite_identity_lookup_sql() -> String {
    format!(
        r#"    IF to_regclass('{HELPER_SCHEMA}.versioned_composite_models') IS NOT NULL THEN
      EXECUTE 'SELECT "schema_name", "table_name", "identity_columns", "key_columns", "key_types"
                 FROM {HELPER_SCHEMA}.versioned_composite_models
                WHERE "schema_name" = $1 AND "versions_table" = $2'
        INTO model_schema, model_table, id_cols, key_cols, key_types
        USING p_schema, p_versions_table;
      IF model_table IS NOT NULL AND cardinality(id_cols) > 0 THEN
        SELECT jsonb_object_agg(k, p_version -> ('record_' || k))
          INTO key_json FROM unnest(key_cols) k;
        SELECT string_agg(format('t.%I = ($1 ->> %L)::%s', k.col, k.col,
                   {HELPER_SCHEMA}.key_cast_type(k.typ)), ' AND ' ORDER BY k.n)
          INTO matching
          FROM unnest(key_cols, key_types) WITH ORDINALITY AS k(col, typ, n);
        EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE %s',
          model_schema, model_table, matching)
          INTO live_row USING key_json;
        RETURN {HELPER_SCHEMA}.identity_of(id_cols, live_row);
      END IF;
    END IF;
"#
    )
}

/// The two triggers on one snapshot table.
pub(super) fn triggers_sql(schema: &str, versions_table: &str) -> String {
    format!(
        "DROP TRIGGER IF EXISTS {guard} ON {table};\n\
         CREATE TRIGGER {guard} BEFORE INSERT OR UPDATE ON {table}\n  \
         FOR EACH ROW EXECUTE FUNCTION {helper}.guard_schedule_write();\n\n\
         DROP TRIGGER IF EXISTS {author} ON {table};\n\
         CREATE TRIGGER {author} AFTER INSERT OR UPDATE OR DELETE ON {table}\n  \
         FOR EACH ROW EXECUTE FUNCTION {helper}.note_schedule_author();\n\n",
        guard = quote_ident(GUARD),
        author = quote_ident(AUTHOR),
        table = quote_qualified(schema, versions_table),
        helper = HELPER_SCHEMA,
    )
}

/// Publish `target` for `want` as the caller, then undo it, so a schedule is refused with the
/// error publishing by hand gives. Deferred constraints are checked once the publish is done, as a
/// commit checks them, since the rollback would otherwise discard them unchecked. Every locale
/// asked for is tried: `clear_publication` takes them off `target` first, so one it is live for
/// now may be scheduled to return. Declares nothing: the caller has `passed`.
pub(super) fn trial_publish_sql(rpc_q: &str, record: &str, clear_publication: &str) -> String {
    format!(
        "BEGIN\n      \
         PERFORM set_config('{PUBLISHING_SETTING}', 'on', true);\n      \
         {clear_publication}\n      \
         PERFORM {rpc_q}.publish(model_table, {record}, target, want);\n      \
         SET CONSTRAINTS ALL IMMEDIATE;\n      \
         passed := true;\n      \
         RAISE EXCEPTION 'undo the trial publish';\n    \
         EXCEPTION WHEN OTHERS THEN\n      \
         IF NOT passed THEN\n        RAISE;\n      END IF;\n    \
         END;"
    )
}

/// `statement`, run as one of the scheduling functions' own writes.
pub(super) fn as_scheduling(statement: &str) -> String {
    format!(
        "PERFORM set_config('{SCHEDULING_SETTING}', 'on', true);\n    \
         {statement}\n    \
         PERFORM set_config('{SCHEDULING_SETTING}', '', true);"
    )
}

/// Join each due locale of snapshot row `v` to whoever scheduled it, as `a`. A `%L` for the
/// snapshot table's name is filled by the caller's `format`.
pub(super) const AUTHOR_JOIN: &str = "LEFT JOIN _supatype.schedule_authors a\n               \
     ON a.versions_table = %L::regclass AND a.version_id = v.id AND a.locale = e.key";

/// The claims the timer publishes a due schedule under: its scheduler's id, or what was there.
/// `previous` is a text variable of the calling function.
pub(super) fn claim_author_sql() -> &'static str {
    "IF due.author IS NOT NULL THEN\n            \
     PERFORM set_config('request.jwt.claims', jsonb_build_object('sub', due.author)::text, true);\n          \
     END IF;"
}

/// Put the claims back after a due publish.
pub(super) fn restore_claims_sql() -> &'static str {
    "PERFORM set_config('request.jwt.claims', previous, true);"
}
