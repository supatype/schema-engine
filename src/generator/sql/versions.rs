//! Drafts, version history and publishing, for the models that declare `versions`.
//!
//! **The model's table stays the published state.** Snapshots live in a companion
//! `<table>_versions` table, one of which may be a newer draft, so constraints, foreign keys,
//! indexes, access rules and realtime on the model's own table are untouched: it is still an
//! ordinary table holding one row per document. That is what lets a published version stay live
//! while a newer unpublished one exists, which a `status` column cannot do, because a single row
//! holds one copy of the content.
//!
//! Four pieces, in the order a migration needs them:
//!
//! 1. **The versions table**, created like a junction table: engine-owned, recorded in the ledger,
//!    `IF NOT EXISTS`. Its shape is fixed and does not vary with the model, so it is emitted
//!    by an operation of its own rather than diffed column by column.
//! 2. **Helpers** in `_supatype`, reading the caller's membership and any preview claim.
//! 3. **`draft.<table>` views** with `security_invoker`, reconstructing the model's column shape out
//!    of the snapshot so a client stays typed even though storage is JSONB.
//! 4. **`supatype.publish` and friends**, `SECURITY INVOKER`, so the policy that already governs
//!    editing governs publishing.
//!
//! **Who sees a draft is not the model's `read` rule and not its `update` rule.** It is the record's
//! creator, plus the Studio roles the project nominates, plus the bearer of a signed preview link.
//! Tracking `read` would make every unpublished edit world-readable on a `Public` model; tracking
//! `update` breaks in both directions, hiding a draft from the developer debugging it on an
//! `Owner<>` model and exposing every draft to every signed-in user on a `LoggedIn` one.

use super::aggregate_versions;
use super::auth_functions::{CURRENT_USER_IS_SUPERUSER, JWT_ROLE_CLAIM};
use super::baseline_versions::{BaselineModel, CREATING_RECORD_SETTING};
use super::composite_functions;
pub use super::composite_versions::has_composite_versions;
use super::composite_versions::{self, KeyColumn};
use super::schedule_checks::{self, AUTHOR_JOIN};
use crate::differ::ForeignKeyPlacement;
use crate::function_path::{pinned_path, PINNED_PATH};
use crate::parser::accessors::{db_table_name, versions_of, versions_table_name};
use crate::parser::ast::{ModelAst, PublishingAst, SchemaAst};
use crate::sql_quote::{do_block, dollar_tag_among, quote_ident, quote_literal, quote_qualified};
use crate::state::migration_history::studio_member_held_by_sql;
use anyhow::{bail, Result};
use std::collections::BTreeSet;

/// Schema holding one draft view per versioned model, selected with `Accept-Profile: draft`.
///
/// Its own schema rather than a suffix on the table name, so a draft carries the same table name and
/// the same row type as what it is a draft of. Also stated in the CLI (which puts it on
/// `PGRST_DB_SCHEMA`) and in `@supatype/client` (which sends the header).
pub const DRAFT_SCHEMA: &str = "draft";

/// Schema holding the publish functions. On the exposed list, so they are reachable over RPC.
pub const RPC_SCHEMA: &str = "supatype";

/// Schema holding the helpers the policies call. Never exposed to the API.
pub const HELPER_SCHEMA: &str = "_supatype";

/// The dollar tag of the block that turns on row-level security on a snapshot table where it is
/// off. Statement attribution recognises the block by it.
pub const RLS_ON_TAG: &str = "versions_rls";

/// The setting `publish` and `unpublish` turn on around their writes to the live row, which a
/// drafts model's `drafts_only` trigger admits (`drafts_only_function_sql`).
pub const PUBLISHING_SETTING: &str = "supatype.publishing";

/// Every model that declares `versions`, in declaration order.
pub fn versioned_models(ast: &SchemaAst) -> Vec<&ModelAst> {
    ast.models
        .iter()
        .filter(|m| versions_of(m).is_some())
        .collect()
}

/// Every snapshot table this schema owns, for the differ's "tables we know about" set.
///
/// Without this the removed-table pass drops them on the next push: they are Supatype's by their
/// ledger rows, so the ownership gate is no protection, and the drop takes every version with it.
pub fn versions_tables(ast: &SchemaAst) -> Vec<String> {
    versioned_models(ast)
        .iter()
        .map(|m| versions_table_name(db_table_name(m)))
        .collect()
}

/// Refuse a versioned model that also masks a column.
///
/// The CLI refuses this too, where the message can name the file. Repeated here because the engine
/// is reachable directly: a snapshot is opaque `jsonb`, so neither masking tier can see inside it,
/// and a schema whose restrictions have a hole in them must not be applied.
pub fn assert_no_versions_with_field_rules(ast: &SchemaAst) -> Result<()> {
    let offenders: Vec<String> = ast
        .models
        .iter()
        .filter(|m| versions_of(m).is_some())
        .filter(|m| {
            !crate::parser::accessors::platform_access(m)
                .fields
                .is_empty()
        })
        .map(|m| m.name.clone())
        .collect();

    if offenders.is_empty() {
        return Ok(());
    }
    bail!(
        "Model(s) {} declare both `versions` and per-column `access.fields`, which cannot both be \
         enforced.\n\nNothing was applied. A version snapshot is opaque JSONB: the masking that \
         rewrites references to a real column cannot see inside it, so a masked value would be \
         readable in the versions table by anyone who can read a draft.\n\nDrop one: keep the field \
         rules, or version a model that does not mask a column.",
        offenders.join(", ")
    );
}

/// The publishing config, or an error naming what the caller failed to send.
///
/// Deliberately not defaulted. The visibility list is a security boundary, and a default applied
/// silently is how a project that widened its setting gets the narrow policy anyway: the exact
/// failure shape this repo has hit before, where a setting reads as applied and is not.
fn require_publishing(ast: &SchemaAst) -> Result<&PublishingAst> {
    match ast.publishing.as_ref() {
        Some(publishing) => Ok(publishing),
        None => bail!(
            "This schema has versioned model(s) but the push carried no `publishing` config, so \
             there is no draft-visibility setting to compile into their policies.\n\nNothing was \
             applied. Rather than fall back on a default, which would quietly narrow or widen who \
             can read unpublished content, this is an error: the caller has to state it. A CLI new \
             enough to send `versions` sends this beside it."
        ),
    }
}

// ─── The snapshot table ───────────────────────────────────────────────────────

/// `CREATE TABLE` for one model's snapshot table.
///
/// Fixed shape: it does not vary with the model, only the `record_id` type does, which follows the
/// model's own primary key. `ON DELETE CASCADE` because a version of a deleted record is not history
/// worth keeping, it is a snapshot of something that no longer exists and whose foreign key would
/// dangle.
pub fn create_versions_table_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    record_id_type: &str,
    primary_key: &str,
    foreign_key: ForeignKeyPlacement,
) -> String {
    let index = versions_record_index_name(versions_table);
    let pk_name = crate::managed::primary_key_name(versions_table);
    let fk_name = crate::managed::foreign_key_name(versions_table, "record_id");
    let record_version_key = versions_record_key_name(versions_table);
    // Left to the reconcile when the model's key is not in place yet (a table made again because
    // its key changed shape): it adds the key once the model's table has it.
    let reference = if foreign_key.is_inline() {
        format!(
            " CONSTRAINT {} REFERENCES {}.{} ({}) ON DELETE CASCADE",
            quote_ident(&fk_name),
            quote_ident(schema),
            quote_ident(table),
            quote_ident(primary_key)
        )
    } else {
        String::new()
    };
    format!(
        "CREATE TABLE IF NOT EXISTS {schema_q}.{versions_q} (\n    \
         \"id\" UUID CONSTRAINT {pk_name_q} PRIMARY KEY DEFAULT gen_random_uuid(),\n    \
         \"record_id\" {record_id_type} NOT NULL{reference},\n    \
         {state}\
         CONSTRAINT {record_version_key_q} UNIQUE (\"record_id\", \"version\")\n\
         );\n\n\
         CREATE INDEX IF NOT EXISTS {index_q} ON {schema_q}.{versions_q} (\"record_id\", \"version\" DESC);",
        schema_q = quote_ident(schema),
        versions_q = quote_ident(versions_table),
        index_q = quote_ident(&index),
        pk_name_q = quote_ident(&pk_name),
        state = snapshot_state_columns_sql(versions_table),
        record_version_key_q = quote_ident(&record_version_key),
    )
}

/// The columns every snapshot table has after its record columns, `version` through
/// `published_locales`, one per line and ready to be followed by the table's constraints. The one
/// text for a one-field key and a composite one.
pub(super) fn snapshot_state_columns_sql(versions_table: &str) -> String {
    let status_check = crate::managed::type_check_name(versions_table, "status");
    format!(
        "\"version\" INTEGER NOT NULL,\n    \
         \"status\" TEXT NOT NULL CONSTRAINT {status_check_q} CHECK ({status_check_expr}),\n    \
         \"data\" JSONB NOT NULL,\n    \
         -- When each locale is due to go live, if it has been scheduled.\n    \
         -- Per locale rather than one `publish_at` for the row, because publishing is per locale:\n    \
         -- a single column could not say: English at nine, the translation when it lands.\n    \
         \"scheduled_locales\" JSONB NOT NULL DEFAULT '{{}}',\n    \
         \"created_at\" TIMESTAMPTZ NOT NULL DEFAULT now(),\n    \
         \"created_by\" UUID,\n    \
         -- Which locales this version is live for, and when each went live.\n    \
         -- One key per published locale, or the single key `*` for a model with no localized\n    \
         -- column. Publication state lives here rather than on the model's row because the\n    \
         -- column differ drops columns the schema does not declare, and rather than in a table of\n    \
         -- its own because this row already carries the policies and the guard that protect it.\n    \
         \"published_locales\" JSONB NOT NULL DEFAULT '{{}}',\n    ",
        status_check_q = quote_ident(&status_check),
        status_check_expr = super::type_checks::versions_status_check_expr(),
    )
}

pub use crate::managed::{versions_record_index_name, versions_record_key_name};

/// The statement [`create_versions_table_sql`] ends with, on its own, for the desired object set.
pub fn versions_record_index_sql(schema: &str, versions_table: &str) -> String {
    format!(
        "CREATE INDEX IF NOT EXISTS {} ON {}.{} (\"record_id\", \"version\" DESC);",
        quote_ident(&versions_record_index_name(versions_table)),
        quote_ident(schema),
        quote_ident(versions_table),
    )
}

// ─── Settings and helpers ─────────────────────────────────────────────────────

/// The one-row settings table, and the helpers every draft policy calls.
///
/// **Two visibility columns, not one.** `configured_visibility` is written by the push from
/// `supatype.config.ts`; `override_visibility` is written by Studio and wins when it is set. A single
/// column would mean each writer clobbering the other: a push would silently undo an operator's
/// override, or an override would make the file in git a lie. `COALESCE` states the precedence in
/// one place instead.
///
/// `preview_epoch` is how a signed link is withdrawn. A signed token cannot be recalled, only
/// outwaited, so every link carries the epoch it was minted under and bumping the counter
/// invalidates every outstanding link at once.
fn settings_sql(publishing: &PublishingAst) -> String {
    let roles = if publishing.draft_visibility.is_empty() {
        "ARRAY[]::text[]".to_string()
    } else {
        format!(
            "ARRAY[{}]::text[]",
            publishing
                .draft_visibility
                .iter()
                .map(|r| quote_literal(r))
                .collect::<Vec<_>>()
                .join(", ")
        )
    };

    format!(
        "CREATE SCHEMA IF NOT EXISTS {helper};\n\n\
         -- The API roles need to *resolve* names here, because the draft policies on the model\n\
         -- tables call helpers in this schema and a policy expression runs as the caller. Without\n\
         -- it an anonymous read of a versioned model fails `42501 permission denied for schema\n\
         -- _supatype`, on published content, which is most of what a reader asks for.\n\
         --\n\
         -- USAGE alone discloses nothing: every table here still requires its own grant and none\n\
         -- is given. Functions are the exception, and the reason for the revokes below.\n\
         GRANT USAGE ON SCHEMA {helper} TO anon, authenticated, service_role;\n\n\
         CREATE TABLE IF NOT EXISTS {helper}.publishing_settings (\n    \
         \"singleton\" BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (\"singleton\"),\n    \
         \"configured_visibility\" TEXT[] NOT NULL DEFAULT '{{}}',\n    \
         \"override_visibility\" TEXT[],\n    \
         \"preview_epoch\" INTEGER NOT NULL DEFAULT 1,\n    \
         \"updated_at\" TIMESTAMPTZ NOT NULL DEFAULT now()\n\
         );\n\n\
         INSERT INTO {helper}.publishing_settings (\"singleton\") VALUES (TRUE)\n  \
         ON CONFLICT (\"singleton\") DO NOTHING;\n\n\
         -- Only when it actually differs, so a steady-state push does not touch `updated_at` and\n\
         -- make every push look like a settings change.\n\
         UPDATE {helper}.publishing_settings\n   \
         SET \"configured_visibility\" = {roles}, \"updated_at\" = now()\n \
         WHERE \"singleton\" AND \"configured_visibility\" IS DISTINCT FROM {roles};\n\n\
         {links}{fresh}{helpers}",
        helper = HELPER_SCHEMA,
        links = preview_links_sql(),
        fresh = created_records_sql(),
        helpers = visibility_helpers_sql(),
    )
}

/// The rows each running transaction has inserted into a drafts model's table, and the helpers that
/// note and ask about them (DR8).
///
/// # Why
///
/// A creator sees an unpublished record through a version they wrote. A brand new record has none
/// yet, and writing version 1 needs the record to be visible to its author (the snapshot table's
/// insert policy asks `can_edit_<table>`, which reads the row as the caller). So an editor calling
/// the API, with no Studio role that shows every draft, could not create a record on a model whose
/// read rule hides unpublished rows: `create_record` failed `42501 new row violates row-level
/// security policy`. This makes a row visible to the transaction that inserted it, for that
/// transaction only, which is enough to write version 1; from then on the version keeps it visible
/// to its author.
///
/// # Why it is safe
///
/// * **Only rows actually inserted.** The note is written by an `AFTER INSERT` row trigger, which
///   fires for a row that was inserted and for nothing else: not for an `ON CONFLICT DO NOTHING`
///   that met someone else's record, not for the `DO UPDATE` arm of an upsert, not for a cascade.
///   A `BEFORE` trigger would fire for all of those, and an insert that conflicted with a hidden
///   record would have shown it to whoever guessed its key.
/// * **Only the inserting transaction.** A note matches `pg_current_xact_id_if_assigned()`, and
///   transaction ids are never reused, so a note outlives its transaction harmlessly until
///   `prune_versions` clears it. A read-only transaction has no id and matches nothing.
/// * **Nothing to forge.** The table is granted to nobody and the only writer is the trigger. The
///   note says a row exists that its own transaction just wrote: nothing the caller did not supply.
///
/// # What it does not do
///
/// Admit the row to the `RETURNING` of the insert itself. Postgres checks `RETURNING` against the
/// SELECT policies as the row is inserted, before any `AFTER` trigger has run, so a plain
/// `POST /posts` asking for the row back on a hidden model is still refused. `create_record` inserts
/// without `RETURNING` and reads the key from the note instead.
fn created_records_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"
CREATE TABLE IF NOT EXISTS {helper}.created_records (
  "seq" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  "xact" XID8 NOT NULL,
  "model_table" TEXT NOT NULL,
  "record_id" TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS "created_records_by_transaction"
  ON {helper}.created_records ("xact", "model_table", "record_id");

REVOKE ALL ON {helper}.created_records FROM PUBLIC;
REVOKE ALL ON {helper}.created_records FROM anon, authenticated, service_role;

-- The trigger behind every drafts model's `<table>_created_note`. The first argument names the
-- table's key column.
CREATE OR REPLACE FUNCTION {helper}.note_created_record() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  BEGIN
    INSERT INTO {helper}.created_records ("xact", "model_table", "record_id")
    VALUES (pg_current_xact_id(), TG_TABLE_NAME, to_jsonb(NEW) ->> TG_ARGV[0]);
    RETURN NULL;
  END;
  $fn$;

REVOKE ALL ON FUNCTION {helper}.note_created_record() FROM PUBLIC;
{readers}"#,
        readers = created_records_readers_sql(),
    )
}

/// The two questions asked of [`created_records_sql`]'s notes, both about the caller's own
/// transaction only.
fn created_records_readers_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"
-- Whether this transaction inserted the record. Asked by each `sees_draft_<table>`.
CREATE OR REPLACE FUNCTION {helper}.created_in_this_transaction(p_table text, p_record text)
  RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
    SELECT EXISTS (
      SELECT 1 FROM {helper}.created_records c
       WHERE c."xact" = pg_current_xact_id_if_assigned()
         AND c."model_table" = p_table
         AND c."record_id" = p_record
    );
  $fn$;

-- The key of the newest row this transaction inserted into the table, for `create_record`, which
-- inserts without `RETURNING`. Only ever a key the caller's own insert produced.
CREATE OR REPLACE FUNCTION {helper}.newest_created_record(p_table text)
  RETURNS text LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
    SELECT c."record_id" FROM {helper}.created_records c
     WHERE c."xact" = pg_current_xact_id_if_assigned() AND c."model_table" = p_table
     ORDER BY c."seq" DESC LIMIT 1;
  $fn$;

REVOKE ALL ON FUNCTION {helper}.created_in_this_transaction(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {helper}.newest_created_record(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {helper}.newest_created_record(text) TO authenticated, service_role;
"#
    )
}

/// The record behind one preview link.
///
/// # Why this table exists at all
///
/// It did not, and revoking meant bumping `preview_epoch`, which withdraws *every* outstanding link
/// at once. Sending one link to the wrong person therefore broke every other link in the project.
/// The objection to keeping a table was that it would be a database of secrets to protect, and that
/// objection is answered rather than accepted: a link is an id and a secret, and only a hash of the
/// secret is stored. Losing this table discloses nothing, because nothing here can open a draft.
///
/// The id is deliberately not secret. That is what makes a link listable and revocable: Studio can
/// say who minted one and when it expires without ever holding the credential a second time.
///
/// # What the database does not do with it
///
/// Nothing. No policy reads this table and no generated helper touches it. A link is exchanged for a
/// short-lived JWT by the server, and that JWT is what the policies see, so authorization still
/// happens exactly where it did before. This is bookkeeping, and it is here rather than in the
/// server's own storage so that a project's links travel with the project.
///
/// `epoch` is stamped at mint so the global counter still works as the panic button: bumping it
/// strands every row here as well as every token already issued.
fn preview_links_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"
CREATE TABLE IF NOT EXISTS {helper}.preview_links (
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
  ON {helper}.preview_links ("model", "record_id")
  WHERE "revoked_at" IS NULL;

-- The schema grants USAGE to the API roles so draft policies can resolve their helpers, and a
-- table still needs its own grant, which this never gets. Said explicitly anyway: a project that
-- runs a blanket `GRANT ALL ON ALL TABLES IN SCHEMA` would otherwise hand out the hashes.
REVOKE ALL ON {helper}.preview_links FROM PUBLIC;
REVOKE ALL ON {helper}.preview_links FROM anon, authenticated, service_role;
"#
    )
}

/// The four functions a draft policy calls, all `STABLE` so one statement evaluates them once.
fn visibility_helpers_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"
-- The caller's user id, or NULL when the request has no subject.
--
-- A thin alias for `{helper}.jwt_uid()`, which is what it now means. It was its own implementation
-- while the user id fell back to the nil UUID for a subject-less request, and that gap was a hole
-- rather than a nicety: two kinds of request legitimately have no subject, a `service_role` call
-- and a preview link, so a draft saved through Studio was stamped with the nil UUID and every other
-- subject-less caller then satisfied `created_by = auth.uid()`.
--
-- The reader answers NULL now, so this exists only to keep the policies below reading as one
-- thought. It is not a second definition to keep in step. Not `auth.uid()`, which the auth
-- server's own migrations replace.
CREATE OR REPLACE FUNCTION {helper}.caller_id() RETURNS uuid
  LANGUAGE sql STABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT {helper}.jwt_uid();
  $fn$;

CREATE OR REPLACE FUNCTION {helper}.draft_visibility_roles() RETURNS text[]
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
    SELECT COALESCE(s."override_visibility", s."configured_visibility")
      FROM {helper}.publishing_settings s WHERE s."singleton";
  $fn$;

-- SECURITY DEFINER because `{helper}` is deliberately unreachable through the data plane: the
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
CREATE OR REPLACE FUNCTION {helper}.sees_all_drafts() RETURNS boolean
  LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    caller uuid := {helper}.caller_id();
  BEGIN
    IF ({through_studio}) IS NOT TRUE THEN
      RETURN false;
    END IF;
    RETURN EXISTS (
      SELECT 1 FROM {helper}.studio_members m
       WHERE {held_by_caller}
         AND m.role = ANY (COALESCE({helper}.draft_visibility_roles(), ARRAY[]::text[]))
    );
  EXCEPTION WHEN undefined_table THEN
    RETURN false;
  END;
  $fn$;

CREATE OR REPLACE FUNCTION {helper}.preview_epoch() RETURNS integer
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
    SELECT s."preview_epoch" FROM {helper}.publishing_settings s WHERE s."singleton";
  $fn$;

-- Whether the caller holds a live preview link covering this record.
--
-- **Expiry is not checked here, and does not need to be.** A link is a JWT signed with the project's
-- own secret, so PostgREST verifies the signature and the expiry and rejects the request before any
-- of this runs: an expired link never reaches a policy. What this adds is scope and revocation.
--
-- The claims setting is written by PostgREST from a verified token, so it is valid JSON or absent.
CREATE OR REPLACE FUNCTION {helper}.preview_allows(target_model text, target_record text)
  RETURNS boolean LANGUAGE sql STABLE SET search_path = {PINNED_PATH} AS $fn$
    SELECT CASE
      WHEN c.claim IS NULL THEN false
      -- A bumped epoch withdraws every link minted before it.
      WHEN (c.claim->>'epoch') IS DISTINCT FROM {helper}.preview_epoch()::text THEN false
      WHEN c.claim->>'scope' = 'project' THEN true
      WHEN c.claim->>'scope' = 'record'
        THEN c.claim->>'model' = target_model AND c.claim->>'record_id' = target_record
      ELSE false
    END
    FROM (
      SELECT (nullif(current_setting('request.jwt.claims', true), '')::jsonb -> 'preview') AS claim
    ) c;
  $fn$;
{newest}"#,
        newest = preview_reads_version_sql(),
        held_by_caller = studio_member_held_by_sql("m", "caller"),
        through_studio = super::rls::studio_reader_sql(),
    )
}

/// Whether a preview link reads one version of a record: the link covers the record and no newer
/// version exists. A function because the snapshot table's own policy cannot read that table, and
/// `SECURITY DEFINER` for the same reason. It answers `false` to anyone without a link covering the
/// record, so it tells nobody else how many versions there are.
fn preview_reads_version_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"
CREATE OR REPLACE FUNCTION {helper}.preview_reads_version(p_table text, p_record text, p_version integer)
  RETURNS boolean LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    entry record;
    newer boolean;
  BEGIN
    IF {helper}.preview_allows(p_table, p_record) IS NOT TRUE THEN
      RETURN false;
    END IF;
    SELECT m."schema_name", m."versions_table", m."primary_key_type" INTO entry
      FROM {helper}.versioned_models m WHERE m."table_name" = p_table AND m."drafts";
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

REVOKE ALL ON FUNCTION {helper}.preview_reads_version(text, text, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {helper}.preview_reads_version(text, text, integer)
  TO anon, authenticated, service_role;
"#
    )
}

// ─── The versions table's own access ──────────────────────────────────────────

/// Who reads a model's snapshot rows besides Studio.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HistoryReaders {
    /// A model keeping drafts: whoever made a version, and a preview link for the newest one.
    Drafts,
    /// Whoever may read the record reads its published versions (`aggregate_versions`).
    Record,
    /// Whoever made the version.
    Author,
}

/// RLS and grants on one model's snapshot table.
///
/// **One SELECT policy and no write policies.** Drafts are written through the generated functions,
/// never by a direct `POST /posts_versions`, so `anon` and `authenticated` are granted `SELECT` and
/// nothing else: a privilege that is not held cannot be reasoned around.
///
/// **A preview link opens drafts and nothing else.** It reads the newest version of a record on a
/// model keeping drafts, which is what `draft.<table>` shows, and no earlier one: a sentence taken
/// out before the link was sent stays out. A model keeping no drafts has nothing unpublished to
/// show, so its policy does not mention preview links at all.
///
/// On a model keeping drafts the policy references no other table, deliberately. The obvious
/// phrasing, "whoever can see the record", would join the model's table, whose own draft-aware
/// policy would want to join back here, and Postgres answers a cycle like that with `infinite
/// recursion detected in policy for relation`. Everything this needs is on the version row itself.
///
/// **A model keeping no drafts, keyed on one field, whose readers no edit can change, shows its
/// history to whoever may read the record** (`record_readers`): its own policy never reads this
/// table, so there is no cycle, and `record_visible` asks the record's read rule as the caller.
/// Its read rule reads only fixed columns (`aggregate_versions::readers_fixed`): a record moved
/// to new readers by an edit would show them versions from before it was theirs. Only published versions: a draft
/// left from when the model kept drafts was never released. Whoever made a version reads it only
/// while they may read the record, since an aggregate version holds others' rows. Restoring is still
/// a save, under the record's update rule. A version of an aggregate model holds child rows too; the push admits an
/// include only when its rows are readable by exactly the record's readers
/// (`aggregate_versions::included`).
///
/// **Not `FORCE ROW LEVEL SECURITY`**, unlike the model tables. The publish functions write this
/// table as its owner, and the API roles are never its owner, so forcing would break the owner path
/// without narrowing anything a caller can reach.
fn versions_table_access_sql(
    schema: &str,
    model_table: &str,
    versions_table: &str,
    key: &[KeyColumn],
    history: HistoryReaders,
) -> String {
    let policy = crate::managed::policy_name(versions_table, "select");
    let preview = if history == HistoryReaders::Drafts {
        format!("\n    OR {}", preview_version_sql(model_table, key))
    } else {
        String::new()
    };
    // Who reads a version besides Studio and a preview link: the record's readers, its published
    // versions only and only while they may read the record; else whoever made the version.
    let readers = if history == HistoryReaders::Record {
        format!(
            "(\"status\" = 'published' AND {HELPER_SCHEMA}.record_visible({}, \"record_id\"::text))",
            quote_literal(model_table)
        )
    } else {
        format!("(\"created_by\" IS NOT NULL AND \"created_by\" = {HELPER_SCHEMA}.caller_id())")
    };
    format!(
        "{rls_on}\n\
         DROP POLICY IF EXISTS {policy_q} ON {schema_q}.{versions_q};\n\
         CREATE POLICY {policy_q} ON {schema_q}.{versions_q}\n  \
         FOR SELECT USING (\n    \
         {readers}\n    \
         -- Wrapped in a SELECT so it is evaluated once per statement, not once per row.\n    \
         OR (SELECT {helper}.sees_all_drafts()){preview}\n  \
         );\n\n\
         REVOKE ALL PRIVILEGES ON {schema_q}.{versions_q} FROM anon;\n\
         REVOKE ALL PRIVILEGES ON {schema_q}.{versions_q} FROM authenticated;\n\
         GRANT SELECT ON {schema_q}.{versions_q} TO authenticated;\n\
         GRANT ALL ON {schema_q}.{versions_q} TO service_role;\n\n",
        schema_q = quote_ident(schema),
        versions_q = quote_ident(versions_table),
        policy_q = quote_ident(&policy),
        helper = HELPER_SCHEMA,
        rls_on = rls_on_sql(schema, versions_table),
    )
}

/// Whether a preview link reads a version row of a drafts model: the link covers the record, asked
/// by the one id or by the object of key columns, and the version is the record's newest. The first
/// test is inlined and fails for every other caller, so only a link holder pays for the second.
fn preview_version_sql(model_table: &str, key: &[KeyColumn]) -> String {
    let table = quote_literal(model_table);
    let (covers, newest) = if key.is_empty() {
        (
            format!("{HELPER_SCHEMA}.preview_allows({table}, \"record_id\"::text)"),
            format!(
                "{HELPER_SCHEMA}.preview_reads_version({table}, \"record_id\"::text, \"version\")"
            ),
        )
    } else {
        (
            composite_versions::preview_allows_row(model_table, key, ""),
            composite_versions::preview_reads_version_row(model_table, key),
        )
    };
    format!("({covers} AND {newest})")
}

/// `ENABLE ROW LEVEL SECURITY` on `schema.table` only where it is off (LK7): the statement takes
/// the table's ACCESS EXCLUSIVE lock before it looks, and the layer runs on every push.
fn rls_on_sql(schema: &str, table: &str) -> String {
    let target = quote_qualified(schema, table);
    let body = format!(
        "\nBEGIN\n  \
         IF NOT (SELECT relrowsecurity FROM pg_class WHERE oid = {}::regclass) THEN\n    \
         ALTER TABLE {target} ENABLE ROW LEVEL SECURITY;\n  \
         END IF;\nEND\n",
        quote_literal(&target),
    );
    format!("{}\n", do_block(RLS_ON_TAG, &body))
}

// ─── The draft schema ─────────────────────────────────────────────────────────

/// `CREATE SCHEMA` and grants for the draft schema.
///
/// **Never `anon`.** A draft schema readable without credentials would make every unpublished edit
/// world-readable on a model whose `read` rule is `Public`, and publishing would stop meaning
/// anything. A caller with no account reads a draft by holding a signed preview link, which carries
/// `role: authenticated` and no subject.
/// Drop every draft view, so the column operations that follow are not blocked by one.
///
/// The views are rebuilt at the end of the same migration by [`render_versions_layer`], which runs
/// last on purpose: it reads the snapshot tables the operations create. That ordering is right for
/// creating them and wrong for keeping them, because a view holds a dependency on every column it
/// selects, and `jsonb_populate_record(NULL::public.post, ...)` selects all of them.
///
/// So removing a field from a versioned model failed, in Postgres' words rather than ours:
///
/// ```text
/// cannot drop column probe of table post because other objects depend on it
/// ```
///
/// Nothing in that names drafts, the view, or the `versions` block in the schema that caused it.
/// The migration had already been applied up to that statement, so the push failed part-done.
///
/// `IF EXISTS` on both the schema check and the view: this runs on the first push for a model that
/// has just become versioned, where neither exists yet.
pub fn drop_draft_views_sql(ast: &SchemaAst, changed: &BTreeSet<String>) -> String {
    // Every model the operations change, not only the ones with drafts now: a model that had
    // drafts and stopped, or stopped keeping versions at all, still has the view, and its history
    // table cannot be dropped while the view reads it (nothing cascades, plan 3.3). The drop is
    // `IF EXISTS`, so a model that never had one costs a no-op. A model they leave alone keeps its
    // view: dropping it takes ACCESS EXCLUSIVE on a view the API reads (LK7).
    let tables: Vec<&str> = ast
        .models
        .iter()
        .map(|m| m.table_name())
        .filter(|t| changed.contains(*t) || changed.contains(&versions_table_name(t)))
        .collect();
    if tables.is_empty() {
        return String::new();
    }
    format!(
        "-- Drop draft views before column changes; recreated at the end of this migration.\n{}",
        drop_views_in_schema_sql(DRAFT_SCHEMA, &tables)
    )
}

/// `DROP VIEW IF EXISTS` for each of `tables` in `schema`, guarded on the schema rather than
/// assuming it: a plain `DROP VIEW IF EXISTS draft.x` still raises when `draft` itself is absent,
/// which is every first push.
pub fn drop_views_in_schema_sql(schema: &str, tables: &[&str]) -> String {
    let mut body = format!(
        "\nBEGIN\n  IF EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = {}) THEN\n",
        quote_literal(schema)
    );
    for table in tables {
        let drop = format!("DROP VIEW IF EXISTS {}", quote_qualified(schema, table));
        body.push_str(&format!("    EXECUTE {};\n", quote_literal(&drop)));
    }
    body.push_str("  END IF;\nEND ");
    format!("{}\n\n", do_block("", &body))
}

fn draft_schema_preamble() -> String {
    format!(
        "REVOKE ALL ON SCHEMA {draft} FROM anon;\n\
         GRANT USAGE ON SCHEMA {draft} TO authenticated, service_role;\n\n",
        draft = quote_ident(DRAFT_SCHEMA),
    )
}

/// One model's draft view.
///
/// **Reads the snapshot table alone, not a join back to the model's table.** The design note had it
/// joining the table so that "a draft cannot be read by someone who could not read the record", and
/// that is wrong in exactly the case the feature exists for: on a blog whose `read` rule is
/// `published_at <= now()`, an unpublished record is not readable, so the join would return nothing
/// for every draft anyone wanted to preview. Visibility lives in one place instead, on the snapshot
/// table's policy.
///
/// `jsonb_populate_record` restores the model's column shape, so a draft has the same row type as
/// the table and the client stays typed even though storage is JSONB. Referencing a table's
/// composite type needs no privilege on the table, which is what keeps this working under tier-2
/// masking, where the API roles hold nothing on the base tables.
///
/// `DISTINCT ON` takes the newest version per record, which is what the `(record_id, version DESC)`
/// index exists for.
///
/// Dropped and recreated rather than `CREATE OR REPLACE`, which refuses anything but appending
/// columns: a renamed or removed field would break every later push.
fn draft_view_sql(schema: &str, table: &str, versions_table: &str) -> String {
    format!(
        "DROP VIEW IF EXISTS {draft}.{table_q};\n\
         CREATE VIEW {draft}.{table_q} WITH (security_invoker = true) AS\n\
         SELECT (jsonb_populate_record(NULL::{schema_q}.{table_q}, v.\"data\")).*\n  \
         FROM (\n    \
         SELECT DISTINCT ON (pv.\"record_id\") pv.\"record_id\", pv.\"data\"\n      \
         FROM {schema_q}.{versions_q} pv\n     \
         ORDER BY pv.\"record_id\", pv.\"version\" DESC\n  \
         ) v;\n\
         REVOKE ALL ON {draft}.{table_q} FROM anon;\n\
         GRANT SELECT ON {draft}.{table_q} TO authenticated, service_role;\n\n",
        draft = quote_ident(DRAFT_SCHEMA),
        schema_q = quote_ident(schema),
        table_q = quote_ident(table),
        versions_q = quote_ident(versions_table),
    )
}

/// The whole versions layer, re-asserted on every push.
///
/// Every statement is `IF NOT EXISTS`, `CREATE OR REPLACE`, or a drop and recreate, so re-emission
/// costs a parse and settles the question for every push rather than some of them. That is the
/// lesson from the auth-helper gate: a definition emitted only when the diff happens to carry a
/// related operation drifts from the policies that call it, and nothing notices.
pub fn render_versions_layer(ast: &SchemaAst, schema: &str) -> Result<String> {
    let models = versioned_models(ast);
    if models.is_empty() {
        return Ok(String::new());
    }
    assert_no_versions_with_field_rules(ast)?;
    composite_versions::assert_versions_keys_supported(ast)?;
    aggregate_versions::assert_aggregates_supported(ast)?;
    let publishing = require_publishing(ast)?;
    // Everything composite is emitted only when a model needs it, so a schema of one-field keys
    // renders what it always has. The shared functions then take their composite-aware bodies.
    let composite = has_composite_versions(ast);

    let mut out = String::from("CREATE SCHEMA IF NOT EXISTS ");
    out.push_str(&quote_ident(DRAFT_SCHEMA));
    out.push_str(";\n\n");
    out.push_str(&settings_sql(publishing));
    out.push('\n');
    out.push_str(&registry_sql(ast, schema));
    if composite {
        out.push_str(&composite_functions::composite_layer_sql(ast, schema));
    }
    out.push_str(&schedule_checks::shared_sql(composite));
    out.push_str(&rpc_functions_sql(schema, composite));
    out.push_str(&create_record_sql(schema, composite));
    out.push_str(&create_records_sql());
    out.push_str(&save_drafts_sql(composite));
    out.push_str(&aggregate_versions::shared_functions_sql(schema));
    out.push_str(&aggregate_versions::relax_labels_sql());
    out.push_str(&drafts_only_function_sql());
    out.push_str(&draft_schema_preamble());
    let names = crate::managed::ObjectNames::for_schema(ast);

    for model in &models {
        out.push_str(&render_model_layer(ast, schema, model, &names));
    }

    // Last, because both jobs call functions defined above them.
    out.push_str(&cron_jobs_sql());

    Ok(out)
}

/// One versioned model's policies, triggers and draft view.
///
/// A model keyed on more than one field takes the composite form of each piece, which names every
/// key column; a one-field key takes the one it always has.
fn render_model_layer(
    ast: &SchemaAst,
    schema: &str,
    model: &ModelAst,
    names: &crate::managed::ObjectNames,
) -> String {
    let table = db_table_name(model);
    let versions_table = versions_table_name(table);
    let key = composite_versions::composite_key(model);
    let composite = composite_versions::is_composite_versioned(model);
    let key = if composite { key } else { Vec::new() };
    let drafts = versions_of(model).is_some_and(|v| v.drafts);

    // Every versioned model gets a read policy. Whom it admits depends on what the model keeps.
    let history = if drafts {
        HistoryReaders::Drafts
    } else if key.is_empty() && aggregate_versions::readers_fixed(ast, model) {
        HistoryReaders::Record
    } else {
        HistoryReaders::Author
    };
    let mut out = versions_table_access_sql(schema, table, &versions_table, &key, history);
    if drafts {
        out.push_str(&drafts_model_layer(ast, schema, model, names, &key));
    } else if aggregate_versions::is_aggregate(model) {
        out.push_str(&aggregate_versions::model_layer_sql(ast, schema, model));
    } else {
        out.push_str(&audit_model_layer(schema, model, names, &key));
    }
    out
}

/// The pieces of a drafts model: who edits and sees, the triggers that hold the live row for
/// publishing, the baseline of version 1, and the draft view.
fn drafts_model_layer(
    ast: &SchemaAst,
    schema: &str,
    model: &ModelAst,
    names: &crate::managed::ObjectNames,
    key: &[KeyColumn],
) -> String {
    let table = db_table_name(model);
    let versions_table = versions_table_name(table);
    let (primary_key, _) = model_primary_key(model);
    let mut out = String::new();
    // The `can_edit` function comes before the policies that call it: a policy naming a
    // function that does not exist is refused at `CREATE POLICY`, not at evaluation time.
    if key.is_empty() {
        out.push_str(&can_edit_function_sql(ast, model, schema, names));
        out.push_str(&draft_aware_select_policy_sql(
            schema,
            table,
            &versions_table,
            &primary_key,
            names,
        ));
        out.push_str(&created_note_trigger_sql(
            schema,
            table,
            &primary_key,
            names,
        ));
    } else {
        let can_edit = names.can_edit_function(table);
        out.push_str(&composite_versions::can_edit_function_sql(
            schema,
            table,
            key,
            &update_rule_expr(ast, model, schema),
            &can_edit,
        ));
        out.push_str(&composite_versions::draft_aware_select_policy_sql(
            schema,
            table,
            &versions_table,
            key,
            names,
        ));
        out.push_str(&composite_versions::created_note_trigger_sql(
            schema,
            table,
            key,
            &names.created_note_trigger(table),
        ));
    }
    out.push_str(&drafts_only_trigger_sql(schema, table, names));
    out.push_str(&versions_write_access_sql(
        schema,
        table,
        &versions_table,
        names,
        key,
    ));
    // After the guard, which numbers and stamps the version the trigger writes.
    if let Some(baseline) = BaselineModel::of(model, ast) {
        let name = names.versions_baseline(table, &versions_table);
        out.push_str(&baseline.trigger_sql(schema, &name));
    }
    if key.is_empty() {
        out.push_str(&draft_view_sql(schema, table, &versions_table));
    } else {
        out.push_str(&composite_versions::draft_view_sql(
            schema,
            table,
            &versions_table,
            key,
        ));
    }
    out
}

/// The pieces of a model that keeps history without withholding writes.
///
/// The table is written directly and each write leaves a snapshot, so there is no pending version
/// to read, no draft view, and nothing for a caller to compose by hand: the snapshot table stays
/// read-only to the API.
///
/// A model that drafted before has the write policies still. They are the reconcile's to drop
/// (Phase 4.7b), before the `can_edit` function they call; the write privilege is the layer's to
/// take back until grants are on the ledger.
fn audit_model_layer(
    schema: &str,
    model: &ModelAst,
    names: &crate::managed::ObjectNames,
    key: &[KeyColumn],
) -> String {
    let table = db_table_name(model);
    let versions_table = &versions_table_name(table);
    let mut out = format!(
        "REVOKE INSERT, UPDATE ON {schema_q}.{versions_q} FROM authenticated;\n\n",
        schema_q = quote_ident(schema),
        versions_q = quote_ident(versions_table),
    );
    if key.is_empty() {
        let (primary_key, _) = model_primary_key(model);
        out.push_str(&audit_trigger_sql(
            schema,
            table,
            versions_table,
            &primary_key,
            names,
        ));
    } else {
        out.push_str(&composite_versions::audit_trigger_sql(
            schema,
            table,
            versions_table,
            key,
            &names.versions_audit(table, versions_table),
        ));
    }
    out
}

// ─── The registry ─────────────────────────────────────────────────────────────

/// The versioned models, as a table the generated functions and the pruning job can read.
///
/// The functions take a table name as a parameter (`supatype.publish('posts', $1)`) rather than
/// being generated one per model, so PostgREST exposes four RPC endpoints instead of four per model.
/// That means dynamic SQL, and dynamic SQL means the table name has to be checked against something
/// rather than interpolated: this is that something. A name not in here is refused before any
/// `format()` runs.
///
/// Replaced wholesale on every push, so a model that stops declaring `versions` stops being
/// publishable. Deleting the row does not drop the snapshot table, which the differ handles as a
/// destructive operation needing `--force`: losing history should take a deliberate act.
pub fn registry_sql(ast: &SchemaAst, schema: &str) -> String {
    let mut out = format!(
        "CREATE TABLE IF NOT EXISTS {helper}.versioned_models (\n    \
         \"table_name\" TEXT PRIMARY KEY,\n    \
         \"schema_name\" TEXT NOT NULL,\n    \
         \"model_name\" TEXT NOT NULL,\n    \
         \"versions_table\" TEXT NOT NULL,\n    \
         \"primary_key\" TEXT NOT NULL,\n    \
         \"primary_key_type\" TEXT NOT NULL,\n    \
         \"published_at_column\" TEXT,\n    \
         -- The columns holding one value per locale, and the project's locale list. Publishing one\n    \
         -- locale merges its keys into these columns and leaves the others as they were.\n    \
         \"localized_columns\" TEXT[] NOT NULL DEFAULT '{{}}',\n    \
         \"locales\" TEXT[] NOT NULL DEFAULT '{{}}',\n    \
         \"drafts\" BOOLEAN NOT NULL,\n    \
         \"keep\" INTEGER NOT NULL\n\
         );\n\n\
         -- The columns a Studio editor's draft may not change (`studio_guard`). Added apart from\n\
         -- the CREATE so a registry an older engine made gains it.\n\
         ALTER TABLE {helper}.versioned_models\n  \
         ADD COLUMN IF NOT EXISTS \"studio_protected\" TEXT[] NOT NULL DEFAULT '{{}}';\n\n\
         -- The owner and tenant columns a scheduled publish compares at its due time.\n\
         ALTER TABLE {helper}.versioned_models\n  \
         ADD COLUMN IF NOT EXISTS \"identity_columns\" TEXT[] NOT NULL DEFAULT '{{}}';\n\n\
         {aggregate_columns}\
         -- `WHERE TRUE` is not decoration: `supatype/postgres` preloads the safe-update guard,\n\
         -- which refuses an unqualified DELETE outright. Found by running this, not by reading it.\n\
         DELETE FROM {helper}.versioned_models WHERE TRUE;\n",
        helper = HELPER_SCHEMA,
        aggregate_columns = aggregate_versions::registry_columns_sql(),
    );

    let locales = text_array(&ast.locales);

    // A model keyed on several fields is registered in its own table, not here, so the functions
    // that read this one cannot reach it.
    for model in composite_versions::single_key_models(ast) {
        let table = db_table_name(model);
        let versions = versions_table_name(table);
        let options = versions_of(model).expect("filtered to versioned models");
        let (primary_key, primary_key_type) = model_primary_key(model);
        // Publishing stamps this column. A model without one is still publishable, in the sense that
        // a draft is promoted into the live row, just with nothing recording the moment.
        let published_at = if model.fields.contains_key(PUBLISHED_AT_COLUMN) {
            quote_literal(PUBLISHED_AT_COLUMN)
        } else {
            "NULL".to_string()
        };
        // Only an aggregate model names its labels and includes, so every other registers as it
        // always has.
        let (extra_columns, extra_values) = aggregate_versions::registry_extra(ast, model, schema);

        out.push_str(&format!(
            "INSERT INTO {helper}.versioned_models\n  \
             (\"table_name\", \"schema_name\", \"model_name\", \"versions_table\", \
             \"primary_key\", \"primary_key_type\", \"published_at_column\", \
             \"localized_columns\", \"locales\", \"drafts\", \"keep\", \"studio_protected\", \
             \"identity_columns\"{extra_columns})\n\
             VALUES ({table_lit}, {schema_lit}, {model_lit}, {versions_lit}, {pk_lit}, \
             {pk_type_lit}, {published_at}, {localized}, {locales}, {drafts}, {keep}, \
             {protected}, {identity}{extra_values});\n",
            helper = HELPER_SCHEMA,
            table_lit = quote_literal(table),
            schema_lit = quote_literal(schema),
            model_lit = quote_literal(&model.name),
            versions_lit = quote_literal(&versions),
            pk_lit = quote_literal(&primary_key),
            pk_type_lit = quote_literal(&primary_key_type),
            localized = text_array(&localized_columns(model)),
            drafts = options.drafts,
            keep = options.keep,
            protected = text_array(
                &super::studio_guard::StudioGuard::of(model)
                    .map(|g| g.columns())
                    .unwrap_or_default()
            ),
            identity = text_array(&identity_columns(model)),
        ));
    }
    out.push('\n');
    out
}

/// A `text[]` literal, or an empty one.
pub(super) fn text_array(values: &[String]) -> String {
    if values.is_empty() {
        return "ARRAY[]::text[]".to_string();
    }
    format!(
        "ARRAY[{}]::text[]",
        values
            .iter()
            .map(|v| quote_literal(v))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// The columns that say whose row this is: its tenant column and the columns its `Owner` rules
/// compare. A scheduled publish keeps these as they were when its schedule was set, and skips the
/// publish if they changed before it came due.
pub(super) fn identity_columns(model: &ModelAst) -> Vec<String> {
    let mut columns: Vec<String> = crate::parser::tenancy::of(model)
        .map(|tenancy| tenancy.column.clone())
        .into_iter()
        .collect();
    let access = crate::parser::accessors::platform_access(model);
    let rules = [
        access.read.as_ref(),
        access.create.as_ref(),
        access.update.as_ref(),
        access.update_check.as_ref(),
        access.delete.as_ref(),
    ];
    let fields = access
        .fields
        .values()
        .flat_map(|field| [field.read.as_ref(), field.write.as_ref()]);
    for rule in rules.into_iter().flatten().chain(fields.flatten()) {
        collect_owner_columns(model, rule, &mut columns);
    }
    columns.sort();
    columns.dedup();
    columns
}

fn collect_owner_columns(
    model: &ModelAst,
    rule: &crate::parser::ast::AccessRule,
    out: &mut Vec<String>,
) {
    use crate::parser::ast::AccessRule;
    match rule {
        AccessRule::Owner { field } => {
            out.push(crate::parser::accessors::resolve_owner_column(model, field));
        }
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            for inner in rules {
                collect_owner_columns(model, inner, out);
            }
        }
        AccessRule::Not { rule } => collect_owner_columns(model, rule, out),
        _ => {}
    }
}

/// The model's columns that hold one value per locale.
///
/// A localized field is a single `jsonb` column keyed by locale, which is what makes per-locale
/// publishing possible at all: publishing one locale merges that key and leaves the rest of the
/// column alone, so an unpublished translation is simply absent from the live row and needs no
/// policy to hide it.
pub(crate) fn localized_columns(model: &ModelAst) -> Vec<String> {
    model
        .fields
        .iter()
        .filter(|(_, field)| crate::parser::accessors::is_localized(field))
        .flat_map(|(name, field)| crate::parser::accessors::column_names_for(name, field))
        .filter(|name| !name.is_empty())
        .collect()
}

/// The column publishing stamps, when the model has it.
pub(crate) const PUBLISHED_AT_COLUMN: &str = "published_at";

/// The model's primary key column and its Postgres type.
///
/// Falls back to `id UUID`, which is what every scaffolded model has. A model with no primary key
/// cannot be versioned meaningfully and will have failed earlier for reasons that name the real
/// problem.
pub(crate) fn model_primary_key(model: &ModelAst) -> (String, String) {
    model
        .fields
        .iter()
        .find(|(_, field)| crate::differ::column_diff::field_is_primary_key(field))
        .map(|(name, field)| {
            (
                name.clone(),
                crate::differ::column_diff::field_pg_type(field),
            )
        })
        .unwrap_or_else(|| ("id".to_string(), "UUID".to_string()))
}

// ─── Per-model edit authority ─────────────────────────────────────────────────

/// The expression the model's own `update` rule renders to, which `can_edit_<table>` asks of a
/// row: `FALSE` for a model with no such rule.
fn update_rule_expr(ast: &SchemaAst, model: &ModelAst, schema: &str) -> String {
    match crate::parser::accessors::platform_access(model)
        .update
        .as_ref()
    {
        Some(rule) => crate::generator::sql::rls::access_rule_to_expr(ast, model, rule, schema),
        None => "FALSE".to_string(),
    }
}

/// `_supatype.can_edit_<table>(record)`: does the model's own `update` rule admit this caller?
///
/// **`SECURITY INVOKER`**, so row level security on the model's table applies and nothing here sees
/// past it. That is what makes it safe to expose the four RPC functions to `authenticated`: they are
/// invoker too, so a caller's own rules govern from end to end and no part of this feature runs with
/// borrowed privilege.
///
/// It works on an unpublished record because the model's table also carries the draft-aware SELECT
/// policy below. Without that, a creator could not see their own unpublished row and so could not
/// edit it, which is the one case the feature exists for.
///
/// A model with **no** `update` rule renders `FALSE`. No rule means no writers through the API, and
/// drafting is a write: granting it here would invent an entitlement the schema withholds.
fn can_edit_function_sql(
    ast: &SchemaAst,
    model: &ModelAst,
    schema: &str,
    names: &crate::managed::ObjectNames,
) -> String {
    let table = db_table_name(model);
    let (primary_key, primary_key_type) = model_primary_key(model);
    let expr = update_rule_expr(ast, model, schema);
    let name = names.can_edit_function(table);
    let (schema_q, table_q, pk_q) = (
        quote_ident(schema),
        quote_ident(table),
        quote_ident(&primary_key),
    );
    let tag = dollar_tag_among(&[&schema_q, &table_q, &pk_q, &expr], "fn");
    format!(
        "CREATE OR REPLACE FUNCTION {helper}.{fn_q}(p_record {pk_type})\n  \
         RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS ${tag}$\n    \
         SELECT EXISTS (\n      \
         SELECT 1 FROM {schema_q}.{table_q}\n       \
         WHERE {pk_q} = p_record AND ({expr})\n    \
         );\n  \
         ${tag}$;\n\
         GRANT EXECUTE ON FUNCTION {helper}.{fn_q}({pk_type}) TO authenticated, service_role;\n\n",
        helper = HELPER_SCHEMA,
        fn_q = quote_ident(&name),
        pk_type = primary_key_type,
    )
}

/// The trigger that notes each row a drafts model's table gains, for the transaction that inserted
/// it. See [`created_records_sql`] for why it is `AFTER`, not `BEFORE`.
fn created_note_trigger_sql(
    schema: &str,
    table: &str,
    primary_key: &str,
    names: &crate::managed::ObjectNames,
) -> String {
    let trigger = names.created_note_trigger(table);
    format!(
        "DROP TRIGGER IF EXISTS {trigger_q} ON {schema_q}.{table_q};\n\
         CREATE TRIGGER {trigger_q} AFTER INSERT ON {schema_q}.{table_q}\n  \
         FOR EACH ROW EXECUTE FUNCTION {helper}.note_created_record({pk_lit});\n\n",
        helper = HELPER_SCHEMA,
        trigger_q = quote_ident(&trigger),
        schema_q = quote_ident(schema),
        table_q = quote_ident(table),
        pk_lit = quote_literal(primary_key),
    )
}

/// The trigger that keeps a drafts model's live row for publishing: see
/// [`drafts_only_function_sql`]. `BEFORE UPDATE ... FOR EACH ROW`, so it refuses a row the caller
/// is actually changing, the conflicting arm of an upsert included, and leaves an insert alone.
fn drafts_only_trigger_sql(
    schema: &str,
    table: &str,
    names: &crate::managed::ObjectNames,
) -> String {
    let trigger = names.drafts_only_trigger(table);
    format!(
        "DROP TRIGGER IF EXISTS {trigger_q} ON {schema_q}.{table_q};\n\
         CREATE TRIGGER {trigger_q} BEFORE UPDATE ON {schema_q}.{table_q}\n  \
         FOR EACH ROW EXECUTE FUNCTION {helper}.refuse_live_edit();\n\n",
        helper = HELPER_SCHEMA,
        trigger_q = quote_ident(&trigger),
        schema_q = quote_ident(schema),
        table_q = quote_ident(table),
    )
}

/// The extra SELECT policy that lets the right people read an unpublished row, and the helper it
/// asks.
///
/// **The helper is `SECURITY DEFINER`, and that is the whole point of it.** The policy asks a
/// question about drafts, and answering it means reading the snapshot table, which `anon`
/// deliberately holds no privilege on. Written inline, as an `EXISTS` over that table, the policy
/// therefore failed for every anonymous caller with
/// `42501 permission denied for table <table>_versions`, on ordinary reads of *published* content.
/// A blog served nothing to the public.
///
/// Row level security is not what withholds drafts here; the predicate inside is. So the helper may
/// read the table on the caller's behalf and return one boolean, which discloses nothing beyond what
/// the policy would have.
///
/// Found by serving a real page: every test until then ran as the table's owner, which holds the
/// privilege the policy needs, so the whole suite passed against a database no anonymous reader
/// could use.
///
/// The policy itself is permissive, so it ORs with the model's own read rule rather than narrowing
/// it. Without it, a blog whose `read` rule is `published_at <= now()` hides every unpublished
/// record from its own author, and reading, editing and publishing all operate on a row nobody can
/// see.
fn draft_aware_select_policy_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    primary_key: &str,
    names: &crate::managed::ObjectNames,
) -> String {
    let policy = crate::managed::policy_name(table, "draft_select");
    let helper_fn = names.sees_draft_function(table);
    let (schema_q, versions_q, table_lit) = (
        quote_ident(schema),
        quote_ident(versions_table),
        quote_literal(table),
    );
    let tag = dollar_tag_among(&[&schema_q, &versions_q, &table_lit], "fn");
    format!(
        "CREATE OR REPLACE FUNCTION {helper}.{fn_q}(p_record text)\n  \
         RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = {PINNED_PATH} AS ${tag}$\n    \
         SELECT EXISTS (\n      \
         SELECT 1 FROM {schema_q}.{versions_q} v\n       \
         WHERE v.\"record_id\"::text = p_record\n         \
         AND (\n           \
         (v.\"created_by\" IS NOT NULL AND v.\"created_by\" = {helper}.caller_id())\n           \
         OR (SELECT {helper}.sees_all_drafts())\n           \
         OR {helper}.preview_allows({table_lit}, v.\"record_id\"::text)\n         \
         )\n    \
         ) OR {helper}.created_in_this_transaction({table_lit}, p_record);\n  \
         ${tag}$;\n\
         REVOKE ALL ON FUNCTION {helper}.{fn_q}(text) FROM PUBLIC;\n\
         GRANT EXECUTE ON FUNCTION {helper}.{fn_q}(text) TO anon, authenticated, service_role;\n\n\
         DROP POLICY IF EXISTS {policy_q} ON {schema_q}.{table_q};\n\
         CREATE POLICY {policy_q} ON {schema_q}.{table_q}\n  \
         FOR SELECT USING ({helper}.{fn_q}({pk_q}::text));\n\n",
        helper = HELPER_SCHEMA,
        fn_q = quote_ident(&helper_fn),
        policy_q = quote_ident(&policy),
        table_q = quote_ident(table),
        pk_q = quote_ident(primary_key),
    )
}

// ─── Writing the snapshot table ───────────────────────────────────────────────

/// Write access to one snapshot table: policies, grants and the two triggers that hold its shape.
///
/// `authenticated` is granted `INSERT` and `UPDATE`, gated on `can_edit_<table>`, and **not**
/// `DELETE`: history is append-only, and pruning is the retention job's work, which runs as the
/// owner.
///
/// The grants matter less than the triggers, because PostgREST exposes the snapshot table like any
/// other in the managed schema, so a caller can `POST /posts_versions` directly. Rather than try to
/// prevent that, the triggers make it harmless:
///
/// * **On insert**, `version`, `created_by` and `status` are assigned here and whatever the caller
///   submitted for them is discarded. So a direct insert is a draft save and cannot be a forged
///   published version, a version renumbered over someone else's, or a snapshot attributed to
///   another author.
/// * **On update**, only the publishing state may change: `status`, `published_locales` and
///   `scheduled_locales`. `data` and `created_by` are restored
///   from the stored row, so history cannot be rewritten by whoever can still edit the record.
fn versions_write_access_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    names: &crate::managed::ObjectNames,
    key: &[KeyColumn],
) -> String {
    let can_edit = format!(
        "{HELPER_SCHEMA}.{}",
        quote_ident(&names.can_edit_function(table))
    );
    let guard = names.versions_guard(table, versions_table);
    let schedule_triggers = schedule_checks::triggers_sql(schema, versions_table);
    if !key.is_empty() {
        return format!(
            "{}{}{schedule_triggers}",
            composite_versions::versions_write_policies_sql(schema, versions_table, key, &can_edit),
            composite_versions::versions_guard_trigger_sql(schema, versions_table, key, &guard),
        );
    }
    let insert_policy = crate::managed::policy_name(versions_table, "insert");
    let update_policy = crate::managed::policy_name(versions_table, "update");

    format!(
        "DROP POLICY IF EXISTS {insert_q} ON {schema_q}.{versions_q};\n\
         CREATE POLICY {insert_q} ON {schema_q}.{versions_q}\n  \
         FOR INSERT WITH CHECK ({can_edit}(\"record_id\"));\n\n\
         DROP POLICY IF EXISTS {update_q} ON {schema_q}.{versions_q};\n\
         CREATE POLICY {update_q} ON {schema_q}.{versions_q}\n  \
         FOR UPDATE USING ({can_edit}(\"record_id\")) WITH CHECK ({can_edit}(\"record_id\"));\n\n\
         GRANT INSERT, UPDATE ON {schema_q}.{versions_q} TO authenticated;\n\n\
         {trigger}{schedule_triggers}",
        insert_q = quote_ident(&insert_policy),
        update_q = quote_ident(&update_policy),
        schema_q = quote_ident(schema),
        versions_q = quote_ident(versions_table),
        trigger = versions_guard_trigger_sql(schema, versions_table, &guard),
    )
}

/// The trigger that assigns a version row's own fields and refuses to let history be rewritten.
///
/// **`SECURITY DEFINER`**, and only for the version number. `MAX(version)` under the caller's own
/// row level security counts the versions the *caller* can see, and a signed-in user with no Studio
/// membership sees only their own drafts: their next version number would collide with someone
/// else's and the insert would fail with `23505` on `(record_id, version)`. Numbering is a property
/// of the record, not of who is looking at it.
///
/// It bypasses nothing else. A `BEFORE` trigger runs before the executor evaluates the insert's
/// `WITH CHECK`, so the policy still decides whether the write happens; this only fills in fields on
/// the row being written, and every reference is schema-qualified under a pinned `search_path`.
fn versions_guard_trigger_sql(schema: &str, versions_table: &str, guard: &str) -> String {
    let (schema_q, versions_q) = (quote_ident(schema), quote_ident(versions_table));
    let tag = dollar_tag_among(&[&schema_q, &versions_q], "fn");
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.{guard_q}() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS ${tag}$
  BEGIN
    IF TG_OP = 'INSERT' THEN
      -- Assigned here, not accepted from the caller. The snapshot table is exposed like any other
      -- table in the managed schema, so a direct insert has to be a draft save and nothing else:
      -- no forged published version, no renumbering over someone else's, no borrowed authorship.
      SELECT COALESCE(MAX(v."version"), 0) + 1 INTO NEW."version"
        FROM {schema_q}.{versions_q} v WHERE v."record_id" = NEW."record_id";
      NEW."created_by" := {helper}.caller_id();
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
  ${tag}$;

-- Firing a trigger checks nothing of the role that wrote the row, so no role needs `EXECUTE` here.
REVOKE ALL ON FUNCTION {helper}.{guard_q}() FROM PUBLIC;

DROP TRIGGER IF EXISTS {guard_q} ON {schema_q}.{versions_q};
CREATE TRIGGER {guard_q} BEFORE INSERT OR UPDATE ON {schema_q}.{versions_q}
  FOR EACH ROW EXECUTE FUNCTION {helper}.{guard_q}();

"#,
        helper = HELPER_SCHEMA,
        guard_q = quote_ident(guard),
    )
}

/// The trigger that records every write as a version, for a model that keeps history without
/// withholding writes.
///
/// `versions: { drafts: false }` is the audit-trail case: writes go straight to the table as they
/// always did, and each one leaves a snapshot behind. Without this the model would get a snapshot
/// table that nothing ever writes to, because `create_draft` is the only other writer and it refuses
/// a model with drafts off.
///
/// `AFTER`, so a write that fails a constraint or a policy leaves no version claiming it happened.
/// `SECURITY DEFINER` because the caller holds no privilege on the snapshot table on this path: they
/// are not drafting, they are writing the table, and the history is the system's record rather than
/// theirs to compose.
fn audit_trigger_sql(
    schema: &str,
    table: &str,
    versions_table: &str,
    primary_key: &str,
    names: &crate::managed::ObjectNames,
) -> String {
    let audit = names.versions_audit(table, versions_table);
    let (schema_q, versions_q, pk_q) = (
        quote_ident(schema),
        quote_ident(versions_table),
        quote_ident(primary_key),
    );
    let tag = dollar_tag_among(&[&schema_q, &versions_q, &pk_q], "fn");
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.{audit_q}() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS ${tag}$
  DECLARE
    next_version integer;
  BEGIN
    SELECT COALESCE(MAX(v."version"), 0) + 1 INTO next_version
      FROM {schema_q}.{versions_q} v WHERE v."record_id" = NEW.{pk_q};
    INSERT INTO {schema_q}.{versions_q}
      ("record_id", "version", "status", "data", "created_by")
    VALUES (NEW.{pk_q}, next_version, 'published', to_jsonb(NEW), {helper}.jwt_uid());
    RETURN NULL;
  END;
  ${tag}$;

-- Firing a trigger checks nothing of the role that wrote the row, so no role needs `EXECUTE` here.
REVOKE ALL ON FUNCTION {helper}.{audit_q}() FROM PUBLIC;

DROP TRIGGER IF EXISTS {audit_q} ON {schema_q}.{table_q};
CREATE TRIGGER {audit_q} AFTER INSERT OR UPDATE ON {schema_q}.{table_q}
  FOR EACH ROW EXECUTE FUNCTION {helper}.{audit_q}();

"#,
        helper = HELPER_SCHEMA,
        audit_q = quote_ident(&audit),
        table_q = quote_ident(table),
    )
}

// ─── The publish functions ────────────────────────────────────────────────────

/// `supatype.create_draft`, `publish`, `unpublish` and `restore_version`.
///
/// One set for every model, taking the table name as a parameter and checked against the registry,
/// so PostgREST exposes four endpoints rather than four per model.
///
/// **All four are `SECURITY INVOKER`.** Every write they make is a write the caller could have made
/// themselves: an insert into the snapshot table, gated by that table's policy, and an update of the
/// model's row, gated by the model's own `update` rule. Nothing runs with borrowed privilege, so
/// there is no second permission model to keep in step with the first, which was the whole reason
/// to generate these rather than write them in application code.
/// The search path a function that writes a user's table must run under.
///
/// **Not `pg_catalog` alone, and that distinction cost a real schema.** That is right for SQL that
/// only ever names its own objects, and every reference in these functions is fully qualified, but
/// the `UPDATE` they perform fires the *user's* triggers, and those inherit it. A generated slug
/// trigger calling `unaccent(...)` unqualified, which is how it is written and how it works for an
/// ordinary write, then fails with `function unaccent(text) does not exist` and takes the publish
/// with it.
///
/// A write made on the caller's behalf has to run in the environment their own write would, so this
/// is what PostgREST gives an ordinary request, with the managed schema named explicitly and `pg_temp` last.
pub(super) fn write_search_path(schema: &str) -> String {
    if schema == "public" {
        return pinned_path!("public", "extensions").to_string();
    }
    format!(
        "pg_catalog, {}, public, extensions, pg_temp",
        quote_ident(schema)
    )
}

/// The lines a shared function gains when the schema has a model keyed on several fields, each
/// empty when it has none. They sit on lines of their own, so a schema without one renders exactly
/// the text it always did.
struct CompositeGates {
    /// In `versioned_model`: refuse a composite table by name before saying there is no such model.
    refusal: String,
    /// In `run_due_publishes`: add what the composite registry published.
    due: String,
    /// In `prune_versions`: add what the composite registry pruned.
    prune: String,
}

impl CompositeGates {
    fn new(composite: bool) -> CompositeGates {
        if !composite {
            return CompositeGates {
                refusal: String::new(),
                due: String::new(),
                prune: String::new(),
            };
        }
        let helper = HELPER_SCHEMA;
        CompositeGates {
            refusal: format!("      PERFORM {helper}.refuse_composite_record_id(p_table);\n"),
            due: format!(
                "    published := published + {helper}.run_due_composite_publishes(now_at);\n"
            ),
            prune: format!("    removed := removed + {helper}.prune_composite_versions();\n\n"),
        }
    }
}

/// Takes the locales off the version being tried, so the trial covers one it is already live for.
const CLEAR_PUBLICATION: &str = r#"EXECUTE format(
        'UPDATE %I.%I SET %I = %I - $3 WHERE %I = $1::%s AND %I = $2',
        entry."schema_name", entry."versions_table", 'published_locales', 'published_locales',
        'record_id', entry."primary_key_type", 'version')
        USING record_id, target, want;"#;

/// `schedule_publish`'s write, kept out of the template below.
const SET_SCHEDULE: &str = r#"EXECUTE format(
      'UPDATE %I.%I SET %I = %I || $3 WHERE %I = $1::%s AND %I = $2',
      entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
      'record_id', entry."primary_key_type", 'version')
      USING record_id, target,
            (SELECT jsonb_object_agg(l, at) FROM unnest(want) AS l);
    GET DIAGNOSTICS updated = ROW_COUNT;"#;

/// `unschedule_publish`'s write.
const CLEAR_SCHEDULE: &str = r#"IF version IS NULL THEN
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
    END IF;"#;

fn rpc_functions_sql(schema: &str, composite: bool) -> String {
    let write_path = write_search_path(schema);
    let helper = HELPER_SCHEMA;
    let rpc_q = quote_ident(RPC_SCHEMA);
    let publishing = quote_literal(PUBLISHING_SETTING);
    let studio = quote_literal(super::rls::STUDIO_CLAIM);
    let gates = CompositeGates::new(composite);
    let trial_publish = schedule_checks::trial_publish_sql(&rpc_q, "record_id", CLEAR_PUBLICATION);
    let write_schedule = schedule_checks::as_scheduling(SET_SCHEDULE);
    let withdraw_schedule = schedule_checks::as_scheduling(CLEAR_SCHEDULE);
    let claim_author = schedule_checks::claim_author_sql();
    let restore_claims = schedule_checks::restore_claims_sql();
    let (composite_refusal, composite_due, composite_prune) =
        (gates.refusal, gates.due, gates.prune);
    format!(
        r#"CREATE SCHEMA IF NOT EXISTS {rpc_q};
GRANT USAGE ON SCHEMA {rpc_q} TO anon, authenticated, service_role;

-- The registry row for a table, or an error naming what was asked for.
--
-- Every function below starts here, so a table name never reaches `format()` unchecked.
CREATE OR REPLACE FUNCTION {helper}.versioned_model(p_table text)
  RETURNS {helper}.versioned_models LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    entry {helper}.versioned_models;
  BEGIN
    SELECT * INTO entry FROM {helper}.versioned_models WHERE "table_name" = p_table;
    IF entry."table_name" IS NULL THEN
{composite_refusal}      RAISE EXCEPTION 'no versioned model for table %', p_table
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
CREATE OR REPLACE FUNCTION {helper}.refuse_studio_draft_change(
  entry {helper}.versioned_models, record_id text, data jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    col text;
    differs boolean;
    changed text[] := ARRAY[]::text[];
  BEGIN
    FOREACH col IN ARRAY entry."studio_protected" LOOP
      CONTINUE WHEN NOT (COALESCE(data, '{{}}'::jsonb) ? col);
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
CREATE OR REPLACE FUNCTION {rpc_q}.create_draft(model_table text, record_id text, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models := {helper}.versioned_model(model_table);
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

    IF {helper}.jwt_claim_text({studio}) = 'write' THEN
      PERFORM {helper}.refuse_studio_draft_change(entry, record_id, data);
    END IF;

    -- `version`, `created_by` and `status` are the guard trigger's to assign.
    EXECUTE format(
      'INSERT INTO %I.%I (%I, %I) VALUES ($1::%s, $2) RETURNING %I, %I, %I',
      entry."schema_name", entry."versions_table", 'record_id', 'data',
      entry."primary_key_type", 'version', 'status', 'created_at')
      INTO saved USING record_id, base || COALESCE(data, '{{}}'::jsonb);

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
CREATE OR REPLACE FUNCTION {rpc_q}.publish(
  model_table text, record_id text, version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models := {helper}.versioned_model(model_table);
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
    want := COALESCE(locales, {helper}.default_locales(entry));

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
        '%I = COALESCE(%I, ''{{}}''::jsonb) || (
           SELECT COALESCE(jsonb_object_agg(e.key, e.value), ''{{}}''::jsonb)
             FROM jsonb_each(CASE WHEN jsonb_typeof($2 -> %L) = ''object''
                                  THEN $2 -> %L ELSE ''{{}}''::jsonb END) e
            WHERE e.key = ANY ($3))',
        col, col, col, col);
    END LOOP;

    -- The live row and the versions' publishing state are the publishing functions' to write: the
    -- tables' triggers admit these updates and nothing after them.
    PERFORM set_config({publishing}, 'on', true);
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
      'UPDATE %I.%I SET %I = %I - $3, %I = CASE WHEN (%I - $3) = ''{{}}''::jsonb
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
    PERFORM set_config({publishing}, '', true);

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
CREATE OR REPLACE FUNCTION {rpc_q}.unpublish(
  model_table text, record_id text, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models := {helper}.versioned_model(model_table);
    want text[];
    assignments text[] := ARRAY[]::text[];
    col text;
    remaining boolean;
    updated integer;
  BEGIN
    want := COALESCE(locales, {helper}.default_locales(entry));

    FOREACH col IN ARRAY entry."localized_columns" LOOP
      assignments := assignments || format('%I = COALESCE(%I, ''{{}}''::jsonb) - $2', col, col);
    END LOOP;

    -- As in `publish`: the live row is this function's to write, until it returns.
    PERFORM set_config({publishing}, 'on', true);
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
      'UPDATE %I.%I SET %I = %I - $2, %I = CASE WHEN (%I - $2) = ''{{}}''::jsonb
          THEN ''draft'' ELSE ''published'' END
        WHERE %I = $1::%s AND %I ?| $2',
      entry."schema_name", entry."versions_table",
      'published_locales', 'published_locales', 'status', 'published_locales',
      'record_id', entry."primary_key_type", 'published_locales')
      USING record_id, want;

    EXECUTE format(
      'SELECT EXISTS (SELECT 1 FROM %I.%I v WHERE v.%I = $1::%s AND v.%I <> ''{{}}''::jsonb)',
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
    PERFORM set_config({publishing}, '', true);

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
CREATE OR REPLACE FUNCTION {rpc_q}.restore_version(model_table text, record_id text, version integer)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models := {helper}.versioned_model(model_table);
    snapshot jsonb;
  BEGIN
    IF NOT entry."drafts" THEN
      RETURN {rpc_q}.restore_to_version(model_table, record_id, version::text);
    END IF;
    EXECUTE format('SELECT v.%I FROM %I.%I v WHERE v.%I = $1::%s AND v.%I = $2',
      'data', entry."schema_name", entry."versions_table",
      'record_id', entry."primary_key_type", 'version')
      INTO snapshot USING record_id, version;

    IF snapshot IS NULL THEN
      RAISE EXCEPTION 'no version % of % in %', version, record_id, model_table
        USING ERRCODE = '02000';
    END IF;

    RETURN {rpc_q}.create_draft(model_table, record_id, snapshot);
  END;
  $fn$;

-- The locales a call means when it names none: every locale the project declares, or the single key
-- `*` on a model with no localized column, so the state maps have one shape rather than two.
CREATE OR REPLACE FUNCTION {helper}.default_locales(entry {helper}.versioned_models)
  RETURNS text[] LANGUAGE sql IMMUTABLE SET search_path = {PINNED_PATH} AS $fn$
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
CREATE OR REPLACE FUNCTION {rpc_q}.schedule_publish(
  model_table text, record_id text, at timestamptz,
  version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models := {helper}.versioned_model(model_table);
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

    want := COALESCE(locales, {helper}.default_locales(entry));

    -- Answered as publishing by hand is, so a problem is reported now and not to the job log.
    {trial_publish}

    {write_schedule}

    IF updated = 0 THEN
      RAISE EXCEPTION 'not permitted to schedule % in %, or no such version', record_id, model_table
        USING ERRCODE = '42501';
    END IF;

    RETURN jsonb_build_object(
      'record_id', record_id, 'version', target, 'at', at, 'locales', to_jsonb(want));
  END;
  $fn$;

-- Withdraw a schedule without publishing anything.
CREATE OR REPLACE FUNCTION {rpc_q}.unschedule_publish(
  model_table text, record_id text, version integer DEFAULT NULL, locales text[] DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models := {helper}.versioned_model(model_table);
    want text[] := COALESCE(locales, {helper}.default_locales(entry));
  BEGIN
    {withdraw_schedule}

    RETURN jsonb_build_object('record_id', record_id, 'locales', to_jsonb(want));
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION {rpc_q}.schedule_publish(text, text, timestamptz, integer, text[])
  TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION {rpc_q}.unschedule_publish(text, text, integer, text[])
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
CREATE OR REPLACE FUNCTION {helper}.run_due_publishes(now_at timestamptz DEFAULT now())
  RETURNS integer LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models;
    due record;
    published integer := 0;
    previous text := COALESCE(current_setting('request.jwt.claims', true), '');
    live_row jsonb;
    expected jsonb;
    current jsonb;
    allowed boolean;
  BEGIN
    FOR entry IN SELECT * FROM {helper}.versioned_models WHERE "drafts" LOOP
      FOR due IN
        EXECUTE format(
          'SELECT v.record_id, v.version, a.user_id AS author,
                  a."identity" AS identity, v."data" AS snapshot, array_agg(e.key) AS locales
             FROM %I.%I v
             CROSS JOIN LATERAL jsonb_each_text(v.scheduled_locales) e
             {AUTHOR_JOIN}
            WHERE (e.value)::timestamptz <= $1
            GROUP BY v.record_id, v.version, a.user_id, a."identity", v."data"',
          entry."schema_name", entry."versions_table",
          format('%I.%I', entry."schema_name", entry."versions_table"))
          USING now_at
      LOOP
        allowed := true;
        IF cardinality(entry."identity_columns") > 0 THEN
          expected := COALESCE(due.identity,
            {helper}.identity_of(entry."identity_columns", due.snapshot));
          EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
            entry."schema_name", entry."table_name", entry."primary_key",
            entry."primary_key_type")
            INTO live_row USING due.record_id::text;
          current := {helper}.identity_of(entry."identity_columns", live_row);
          IF live_row IS NULL OR current IS DISTINCT FROM expected THEN
            RAISE WARNING 'scheduled publish skipped for % version % in %: owner or tenant changed',
              due.record_id, due.version, entry."table_name";
            allowed := false;
          END IF;
        END IF;
        IF allowed THEN
          BEGIN
            {claim_author}
            PERFORM {rpc_q}.publish(
              entry."table_name", due.record_id::text, due.version, due.locales);
            published := published + 1;
          EXCEPTION WHEN OTHERS THEN
            RAISE WARNING 'scheduled publish failed for % version % in %: %',
              due.record_id, due.version, entry."table_name", SQLERRM;
          END;
          {restore_claims}
        END IF;

        PERFORM set_config('supatype.scheduling', 'on', true);
        EXECUTE format('UPDATE %I.%I SET %I = %I - $3 WHERE %I = $1::%s AND %I = $2',
          entry."schema_name", entry."versions_table", 'scheduled_locales', 'scheduled_locales',
          'record_id', entry."primary_key_type", 'version')
          USING due.record_id::text, due.version, due.locales;
        PERFORM set_config('supatype.scheduling', '', true);
      END LOOP;
    END LOOP;
{composite_due}    RETURN published;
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
CREATE OR REPLACE FUNCTION {helper}.prune_versions()
  RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    entry {helper}.versioned_models;
    removed integer := 0;
    n integer;
  BEGIN
    FOR entry IN SELECT * FROM {helper}.versioned_models LOOP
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
            WHERE ranked.rank > $1 AND ranked.live = ''{{}}''::jsonb
              AND ranked.due = ''{{}}''::jsonb
          )',
        entry."schema_name", entry."versions_table",
        'id', 'id', 'record_id', 'version', 'published_locales',
        entry."schema_name", entry."versions_table")
        USING entry."keep";
      GET DIAGNOSTICS n = ROW_COUNT;
      removed := removed + n;
    END LOOP;

{composite_prune}    -- And the notes of transactions that have ended, which no caller can match any more.
    DELETE FROM {helper}.created_records
     WHERE pg_xact_status("xact") IS DISTINCT FROM 'in progress';
    RETURN removed;
  END;
  $fn$;

-- Expired and revoked links, cleared out once they can no longer resolve.
--
-- Kept for a week past death rather than deleted the moment they expire: "why did that link stop
-- working" is asked after the fact, and a row that says `revoked_at` answers it where an absent row
-- looks the same as a link that never existed.
CREATE OR REPLACE FUNCTION {helper}.prune_preview_links()
  RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    removed integer;
  BEGIN
    DELETE FROM {helper}.preview_links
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
REVOKE ALL ON FUNCTION {helper}.prune_versions() FROM PUBLIC;
REVOKE ALL ON FUNCTION {helper}.prune_preview_links() FROM PUBLIC;
REVOKE ALL ON FUNCTION {helper}.run_due_publishes(timestamptz) FROM PUBLIC;
REVOKE ALL ON FUNCTION {helper}.draft_visibility_roles() FROM PUBLIC;
REVOKE ALL ON FUNCTION {helper}.versioned_model(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {helper}.sees_all_drafts() FROM PUBLIC;
REVOKE ALL ON FUNCTION {helper}.preview_epoch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {helper}.sees_all_drafts() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION {helper}.preview_allows(text, text) TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION {helper}.preview_epoch() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION {helper}.caller_id() TO anon, authenticated, service_role;
GRANT EXECUTE ON FUNCTION {helper}.versioned_model(text) TO authenticated, service_role;

GRANT EXECUTE ON FUNCTION {rpc_q}.create_draft(text, text, jsonb) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION {rpc_q}.publish(text, text, integer, text[]) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION {rpc_q}.unpublish(text, text, text[]) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION {rpc_q}.restore_version(text, text, integer) TO authenticated, service_role;

"#
    )
}

/// The database `cron.schedule` records for a job scheduled from this one: `cron.database_name`,
/// whichever database the call is made in. Where pg_cron runs here that is this database; in a
/// copy of it (a branch, a template copy, a restore under a new name) it is still the original's
/// name, so looking jobs up by `current_database()` found none of those a push had just made
/// (A2-N1). Jobs scheduled for other databases with `cron.schedule_in_database` carry their own
/// database's name, and stay apart. Introspection and the drop of a job look them up the same way.
pub fn cron_job_database() -> String {
    format!(
        "COALESCE(current_setting({}, true), current_database())",
        quote_literal(CRON_DATABASE_SETTING)
    )
}

/// The pg_cron setting naming the database its jobs run in.
const CRON_DATABASE_SETTING: &str = "cron.database_name";

/// The two scheduled jobs, when this database can run them.
///
/// **Degrades rather than refuses**, the same tier split as field masking and `pg_net`. `pg_cron`
/// needs `shared_preload_libraries` and a restart, which is not something a managed provider will
/// do, so a database without it gets the whole feature except the clock: drafts, publishing,
/// history, restore and preview all work, and a scheduled publish sits waiting until something calls
/// `_supatype.run_due_publishes()`. That is deliberately callable by hand, so an operator with a
/// cron of their own, or a worker, can drive it.
///
/// The gate is `pg_extension`, not `pg_available_extensions`: available means the files are on disk,
/// installed means it works here. `pg_cron` also lives in exactly one database per cluster, so being
/// available is no promise that `cron.schedule` exists in *this* one.
///
/// `IF NOT EXISTS` on the extension and an upsert on the schedule, so re-emission on every push is
/// free and a changed schedule converges rather than accumulating jobs.
fn cron_jobs_sql() -> String {
    let db = cron_job_database();
    format!(
        r#"-- Scheduled publishing and retention, if this database has a scheduler.
DO $cron$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
    RAISE NOTICE 'pg_cron is not installed here, so scheduled publishing and version pruning will not run on a timer. Everything else works. Call {HELPER_SCHEMA}.run_due_publishes(), {HELPER_SCHEMA}.prune_versions() and {HELPER_SCHEMA}.prune_preview_links() from a scheduler of your own.';
    RETURN;
  END IF;

  -- Replaced rather than added to, so a push converges on one job per purpose instead of stacking a
  -- new one every time. Only this database's: `cron.job` holds every database's jobs, and another
  -- project on the cluster has jobs by the same names. `cron.schedule` records
  -- `cron.database_name`, which is not this database's name in a copy of it.
  PERFORM cron.unschedule(jobid)
     FROM cron.job
    WHERE jobname IN ('supatype-scheduled-publish', 'supatype-prune-versions')
      AND database = {db};

  -- Every minute: the smallest useful granularity for "publish at nine", and the job does nothing
  -- but one indexed scan per versioned model when there is nothing due.
  PERFORM cron.schedule('supatype-scheduled-publish', '* * * * *',
    'SELECT {HELPER_SCHEMA}.run_due_publishes()');

  -- Hourly: pruning is housekeeping, and running it every minute would spend more on the scan than
  -- it reclaims.
  -- One job for both kinds of housekeeping: they run at the same cadence and a second timer
  -- would be a second thing to notice had stopped.
  PERFORM cron.schedule('supatype-prune-versions', '0 * * * *',
    'SELECT {HELPER_SCHEMA}.prune_versions(), {HELPER_SCHEMA}.prune_preview_links()');
END;
$cron$;

"#
    )
}

/// `supatype.create_record`: a new record of a model with drafts, as its first draft.
///
/// The live row is the target of the snapshot table's foreign key, so it has to exist, but it is
/// made holding no locale: every localized column the caller filled in is written as `{}`, and what
/// they typed goes into version 1. Publishing a locale is then the only way any translation reaches
/// the live row, as it is for every later edit. Studio used to insert the live row with the whole
/// form and draft it after, so a record created with an English and a German title put the German
/// live the moment English was published.
///
/// Only the columns the caller names are inserted, so the table's defaults fill the rest (the key
/// and timestamps), and `create_draft` then snapshots the row it made with the caller's values on
/// top. `SECURITY INVOKER` like the rest: the insert is the caller's own, under the model's create
/// rule. It does not read the new row back, so a caller whose read rule hides unpublished rows can
/// still create one (DR8, see [`created_records_sql`]).
fn create_record_sql(schema: &str, composite: bool) -> String {
    let write_path = write_search_path(schema);
    let setting = quote_literal(CREATING_RECORD_SETTING);
    let studio = quote_literal(super::rls::STUDIO_CLAIM);
    let helper = HELPER_SCHEMA;
    let rpc_q = quote_ident(RPC_SCHEMA);
    // A schema with a composite model hands that model's records to the composite function, so the
    // one-field registry is only asked about the rest.
    let (entry_init, gate) = if composite {
        (
            String::new(),
            format!(
                "    IF {helper}.is_composite_model(model_table) THEN\n      \
                 RETURN {helper}.create_composite_record(model_table, data);\n    END IF;\n    \
                 entry := {helper}.versioned_model(model_table);\n"
            ),
        )
    } else {
        (
            format!(" := {helper}.versioned_model(model_table)"),
            String::new(),
        )
    };
    format!(
        r#"CREATE OR REPLACE FUNCTION {rpc_q}.create_record(model_table text, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.versioned_models{entry_init};
    live jsonb := COALESCE(data, '{{}}'::jsonb);
    col text;
    columns text;
    created text;
  BEGIN
{gate}    IF NOT entry."drafts" THEN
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

    -- No `RETURNING`: Postgres checks a returned row against the read rule as it is inserted, and
    -- an unpublished row fails a rule like `published_at <= now()` (DR8). The key comes from the
    -- note the table's `created_note` trigger wrote, which also lets this transaction see the row.
    -- Version 1 is the caller's values, written below, so the table's baseline trigger, which
    -- would snapshot the row holding no locale, stands aside for this insert.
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

    created := {helper}.newest_created_record(model_table);
    -- The table's Studio guard replaced a Studio editor's values for the protected columns on the
    -- live row, so version 1 keeps the live row's rather than the ones sent.
    IF {helper}.jwt_claim_text({studio}) = 'write' THEN
      data := COALESCE(data, '{{}}'::jsonb) - entry."studio_protected";
    END IF;
    RETURN {rpc_q}.create_draft(model_table, created, data);
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION {rpc_q}.create_record(text, jsonb) TO authenticated, service_role;

"#
    )
}

/// `supatype.create_records`: several new records of a model with drafts, all or none.
///
/// One call is one statement and so one transaction: if any record is refused (its create rule,
/// a constraint, a bad value), none of them is created. The client sends a multi-row `insert` on a
/// drafts model here, because a call to [`create_record_sql`]'s function per row would no longer be
/// all or nothing, and PostgREST cannot batch an RPC: given an array body for `create_record` it ran
/// only the first object and answered as if that were all.
///
/// `data` is a JSON array of the objects `create_record` takes, rather than `jsonb[]`, so the
/// signature matches `create_record`'s and a PostgREST caller sends a plain JSON array. Each element
/// goes through `create_record` itself, so the caller's rules, the localized columns written as `{}`,
/// version 1 and the created-in-this-transaction visibility are exactly those of one record, and the
/// key of each comes from its own insert's note. The answer is `create_record`'s for each element,
/// in the order given.
fn create_records_sql() -> String {
    let rpc_q = quote_ident(RPC_SCHEMA);
    format!(
        r#"CREATE OR REPLACE FUNCTION {rpc_q}.create_records(model_table text, data jsonb)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {PINNED_PATH} AS $fn$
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
      created := created || jsonb_build_array({rpc_q}.create_record(model_table, item));
    END LOOP;
    RETURN created;
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION {rpc_q}.create_records(text, jsonb) TO authenticated, service_role;

"#
    )
}

/// `supatype.save_drafts`: an edit of some records of a drafts model, as a new draft of each, and
/// optionally published in the same call.
///
/// This is what the client's `update` sends on a drafts model. One call is one transaction, so a
/// record that is refused (its update rule, a key that names no record) takes the others with it,
/// and `publish` puts each new version live under the caller's own rules, as `publish` always does,
/// so history records what went live. Each record goes through `create_draft`, which merges `data`
/// onto the newest version or the live row, as Studio's save does.
///
/// `record_ids` is a JSON array of keys, as the client reads them back from the table, so a numeric
/// key and a UUID one travel the same way. The answer is `create_draft`'s for each record, in the
/// order given, with `status` `published` and the locales it went live for when it was published.
fn save_drafts_sql(composite: bool) -> String {
    let rpc_q = quote_ident(RPC_SCHEMA);
    let helper = HELPER_SCHEMA;
    // A composite model's record ids are key objects, which its own function reads.
    let gate = if composite {
        format!(
            "    IF {helper}.is_composite_model(model_table) THEN\n      \
             RETURN {helper}.save_composite_drafts(model_table, record_ids, data, publish);\n    \
             END IF;\n"
        )
    } else {
        String::new()
    };
    format!(
        r#"CREATE OR REPLACE FUNCTION {rpc_q}.save_drafts(
  model_table text, record_ids jsonb, data jsonb, publish boolean DEFAULT false)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {PINNED_PATH} AS $fn$
  DECLARE
    id text;
    saved jsonb;
    published jsonb;
    answers jsonb := '[]'::jsonb;
  BEGIN
{gate}    IF jsonb_typeof(record_ids) IS DISTINCT FROM 'array' THEN
      RAISE EXCEPTION 'save_drafts takes a JSON array of record keys, not %', COALESCE(jsonb_typeof(record_ids), 'null')
        USING ERRCODE = '22023',
              HINT = 'Send the keys of the records to save a draft of, or call create_draft for one.';
    END IF;

    FOR id IN SELECT value FROM jsonb_array_elements_text(record_ids) WITH ORDINALITY ORDER BY ordinality LOOP
      saved := {rpc_q}.create_draft(model_table, id, data);
      IF publish THEN
        published := {rpc_q}.publish(model_table, id, (saved->>'version')::integer);
        saved := saved || jsonb_build_object('status', 'published', 'locales', published->'locales');
      END IF;
      answers := answers || jsonb_build_array(saved);
    END LOOP;
    RETURN answers;
  END;
  $fn$;

GRANT EXECUTE ON FUNCTION {rpc_q}.save_drafts(text, jsonb, jsonb, boolean) TO authenticated, service_role;

"#
    )
}

/// `_supatype.refuse_live_edit()`, the function behind every drafts model's `drafts_only` trigger.
///
/// **A drafts model's live row changes only by publishing.** The table's UPDATE policy is the
/// model's own `update` rule, which `publish` needs, so a signed-in editor's `PATCH /posts` or
/// GraphQL update mutation used to pass it and write the live row at once, recording no version.
/// The trigger refuses that, naming drafts and publishing, for the two API roles only:
///
/// * **`publish` and `unpublish`** turn [`PUBLISHING_SETTING`] on around their own writes and off
///   again before returning, so a direct update later in the same transaction is still refused.
/// * **The service role and the table's owner** are not API callers: the scheduler, a push, a
///   referential cascade (run as the owner) and a server holding the service key keep writing.
/// * **A Studio editor** (the gateway-signed `write` claim) keeps Studio's data browser, which edits
///   a cell with a direct update. Studio's content screens save through `create_draft`.
///
/// **Why a trigger.** Revoking `UPDATE` would refuse `publish` too, which runs as the caller so the
/// model's rule governs it; a restrictive policy would refuse silently, as zero rows updated. The
/// role comes from the token's claim, so a SECURITY DEFINER view trigger sees the same API caller.
///
/// The setting is a workflow guard, not a permission: a caller who could set it could only make
/// an edit their `update` rule already admits. The API offers no way to set it.
fn drafts_only_function_sql() -> String {
    let helper = HELPER_SCHEMA;
    format!(
        r#"CREATE OR REPLACE FUNCTION {helper}.refuse_live_edit() RETURNS trigger
  LANGUAGE plpgsql SECURITY INVOKER SET search_path = {PINNED_PATH} AS $fn$
  BEGIN
    IF {CURRENT_USER_IS_SUPERUSER}
       OR {JWT_ROLE_CLAIM} NOT IN ('anon', 'authenticated')
       OR current_setting({publishing}, true) = 'on'
       OR {helper}.jwt_claim_text({studio}) = 'write' THEN
      RETURN NEW;
    END IF;
    RAISE EXCEPTION USING
      MESSAGE = TG_TABLE_NAME || {refusal},
      ERRCODE = '42501',
      HINT = {hint};
  END;
  $fn$;

REVOKE ALL ON FUNCTION {helper}.refuse_live_edit() FROM PUBLIC;

"#,
        publishing = quote_literal(PUBLISHING_SETTING),
        studio = quote_literal(super::rls::STUDIO_CLAIM),
        refusal = quote_literal(&format!(
            " has drafts: save a draft with {RPC_SCHEMA}.create_draft or the client's update, then publish"
        )),
        hint = quote_literal(&format!(
            "Publish with {RPC_SCHEMA}.publish, or pass {{ publish: true }} to the client's update to save and publish in one call."
        )),
    )
}
