//! Scheduling a publish gives the answer publishing by hand gives.
//!
//! The scheduling functions publish the version as the caller and roll it back, so a problem is
//! reported to whoever sets the time rather than to the job log when it arrives. Only they write
//! `scheduled_locales` for an API role, as only the publishing functions write
//! `published_locales` and `status`. Who scheduled each locale is kept, so the timer's publish
//! stamps `updatedBy` as their own would have.

use super::versions::{HELPER_SCHEMA, PUBLISHING_SETTING};
use crate::function_path::PINNED_PATH;
use crate::sql_quote::{quote_ident, quote_qualified};

/// The setting the scheduling functions hold while they write `scheduled_locales`.
const SCHEDULING_SETTING: &str = "supatype.scheduling";

const GUARD: &str = "supatype_schedule_write";
const AUTHOR: &str = "supatype_schedule_author";

/// The record of who scheduled what, and the two trigger functions every snapshot table takes.
pub(super) fn shared_sql() -> String {
    format!(
        "{}{}{}",
        authors_table_sql(),
        author_function_sql(),
        guard_function_sql()
    )
}

/// The table has no grants: only the definer trigger writes it, and the timer reads it.
fn authors_table_sql() -> String {
    format!(
        r#"CREATE TABLE IF NOT EXISTS {helper}.schedule_authors (
  "versions_table" regclass NOT NULL,
  "version_id" uuid NOT NULL,
  "locale" text NOT NULL,
  "user_id" uuid,
  PRIMARY KEY ("versions_table", "version_id", "locale")
);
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
  BEGIN
    IF TG_OP <> 'INSERT' THEN
      had := OLD."scheduled_locales";
      row_id := OLD."id";
    END IF;
    IF TG_OP <> 'DELETE' THEN
      has := NEW."scheduled_locales";
      row_id := NEW."id";
    END IF;
    DELETE FROM {helper}.schedule_authors a
     WHERE a."versions_table" = TG_RELID AND a."version_id" = row_id AND NOT (has ? a."locale");
    INSERT INTO {helper}.schedule_authors ("versions_table", "version_id", "locale", "user_id")
    SELECT TG_RELID, row_id, e.key, {helper}.caller_id()
      FROM jsonb_each(has) e
     WHERE had -> e.key IS DISTINCT FROM e.value
    ON CONFLICT ("versions_table", "version_id", "locale")
      DO UPDATE SET "user_id" = EXCLUDED."user_id";
    RETURN NULL;
  END;
  $fn$;
REVOKE ALL ON FUNCTION {helper}.note_schedule_author() FROM PUBLIC;

"#,
        helper = HELPER_SCHEMA,
    )
}

/// `SECURITY INVOKER`, so `current_user` is the writer: an API role writing the table, against the
/// table's owner in the timer and in the baseline trigger.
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
    IF current_user NOT IN ('anon', 'authenticated') THEN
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
pub(super) fn author_join_sql() -> String {
    format!(
        "LEFT JOIN {HELPER_SCHEMA}.schedule_authors a\n               \
         ON a.versions_table = %L::regclass AND a.version_id = v.id AND a.locale = e.key"
    )
}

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
