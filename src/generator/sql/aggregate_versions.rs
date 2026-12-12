//! Aggregate versions: one version per record per transaction, holding the record's row and the
//! rows of the relations it includes, with an optional semver label, a change summary and a
//! stale-save check (write rules plan, sections 8.6 to 8.8).
//!
//! A model whose `versions` lists `include` or `labels` takes its versions here instead of from the
//! per-row audit trigger. A `CONSTRAINT TRIGGER ... DEFERRABLE INITIALLY DEFERRED` on the model's
//! table and on each included child table notes which records a transaction touched, and at commit
//! the first event for each record takes its version; the rest find the record already done in the
//! transaction-local `supatype.versioned` setting. So one save is one version whatever path wrote
//! it: REST, the nested route, MCP, Studio or SQL.
//!
//! The functions an app reads history through (`list_versions`, `current_version`, `get_version`,
//! `diff_versions`, `restore_to_version`) work for every versioned model keyed on one field that
//! keeps no drafts; a model without `include` simply has no child rows in them.
//!
//! The SQL is written as templates with `@helper@`, `@rpc@` and `@write_path@` filled in, rather
//! than `format!` strings, because the function bodies are full of JSON braces.

use anyhow::{bail, Result};

use super::versions::{model_primary_key, write_search_path, HELPER_SCHEMA, RPC_SCHEMA};
use crate::managed::make_object_name;
use crate::parser::accessors::{
    named_inverse_column, platform_access, primary_key_columns, relation_columns, versions_of,
    versions_table_name,
};
use crate::parser::ast::{
    FieldAst, ModelAst, RelationCardinality, RelationFieldAst, SchemaAst, VersionLabels,
};
use crate::sql_quote::{do_block, quote_ident, quote_literal, quote_qualified};

/// The dollar tag of the block that adds a snapshot table's aggregate columns. Statement
/// attribution leaves it out of the desired set: the columns are the layer's, not the ledger's.
pub const COLUMNS_TAG: &str = "versions_aggregate_columns";

/// The dollar tag of the block that lets a snapshot table whose model stopped labelling take
/// unlabelled versions again.
pub const RELAX_TAG: &str = "versions_labels_relax";

/// Whether `model` takes its versions at commit, holding child rows or labels.
pub fn is_aggregate(model: &ModelAst) -> bool {
    versions_of(model).is_some_and(|v| v.is_aggregate())
}

/// One relation whose rows are part of each version of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Included {
    /// The relation's field name on the parent, which keys it in `children`.
    pub field: String,
    /// `hasMany` or `hasOne`.
    pub kind: &'static str,
    /// The child's table.
    pub table: String,
    /// The child's column holding the parent's key: its link, or for a shared key its own key.
    pub link: String,
    /// The child's key columns, which order a hasMany's rows and match rows across versions.
    pub key: Vec<String>,
}

impl Included {
    /// The registry's description of it, as the generated functions read it.
    fn registry_json(&self, schema: &str) -> serde_json::Value {
        serde_json::json!({
            "field": self.field,
            "kind": self.kind,
            "schema": schema,
            "table": self.table,
            "link": self.link,
            "key": self.key,
        })
    }
}

/// The relations `model` includes, resolved to their child tables, or a refusal naming the first
/// that cannot be versioned with it.
pub fn included(ast: &SchemaAst, model: &ModelAst) -> Result<Vec<Included>> {
    let Some(versions) = versions_of(model) else {
        return Ok(Vec::new());
    };
    versions
        .include
        .iter()
        .map(|name| include_of(ast, model, name))
        .collect()
}

fn include_of(ast: &SchemaAst, model: &ModelAst, name: &str) -> Result<Included> {
    let refuse = |why: &str| -> Result<Included> {
        bail!(
            "Model '{}': `versions.include` names '{name}', {why}. Nothing was applied.",
            model.name
        )
    };
    let Some(FieldAst::Relation(rel)) = model.fields.get(name) else {
        return refuse("which is not a relation of the model");
    };
    let kind = match rel.cardinality {
        RelationCardinality::HasMany => "hasMany",
        RelationCardinality::HasOne => "hasOne",
        _ => return refuse("which is not a HasMany or HasOne relation"),
    };
    let Some(child) = ast.models.iter().find(|m| m.name == rel.target) else {
        return refuse("whose target is not a model of the schema");
    };
    if !platform_access(child).fields.is_empty() {
        return refuse(
            "whose model has per-column read rules, which a snapshot (opaque JSONB) cannot enforce",
        );
    }
    let Some(link) = child_link(model, rel, child) else {
        return refuse(
            "but its model has no single one-column RelatedTo back to this one to link the rows by",
        );
    };
    Ok(Included {
        field: name.to_string(),
        kind,
        table: child.table_name().to_string(),
        link,
        key: primary_key_columns(child),
    })
}

/// The child's column that holds the parent's key: the one the relation names, or the child's one
/// belongsTo to the parent. `None` when there is none, or several and the relation names none.
fn child_link(parent: &ModelAst, rel: &RelationFieldAst, child: &ModelAst) -> Option<String> {
    let links: Vec<String> = child
        .fields
        .iter()
        .filter_map(|(name, field)| match field {
            FieldAst::Relation(back)
                if back.target == parent.name
                    && matches!(back.cardinality, RelationCardinality::BelongsTo) =>
            {
                match relation_columns(name, back).as_slice() {
                    [(column, _)] => Some(column.clone()),
                    _ => None,
                }
            }
            _ => None,
        })
        .collect();
    match (named_inverse_column(rel), links.as_slice()) {
        (Some(named), _) if links.iter().any(|l| l == named) => Some(named.to_string()),
        (None, [only]) => Some(only.clone()),
        _ => None,
    }
}

/// Refuse what the aggregate layer cannot serve: drafts beside `include` or `labels`, a model
/// keyed on several fields, and an include that cannot be resolved. The CLI refuses these too,
/// where the message can name the file; the engine is reachable directly.
pub fn assert_aggregates_supported(ast: &SchemaAst) -> Result<()> {
    for model in ast.models.iter().filter(|m| is_aggregate(m)) {
        if versions_of(model).is_some_and(|v| v.drafts) {
            bail!(
                "Model '{}': `versions.include` and `versions.labels` need `drafts: false`: a draft \
                 holds no children and has no label until it is published. Nothing was applied.",
                model.name
            );
        }
        if primary_key_columns(model).len() != 1 {
            bail!(
                "Model '{}': `versions.include` and `versions.labels` need a model keyed on one \
                 field. Nothing was applied.",
                model.name
            );
        }
        included(ast, model)?;
    }
    Ok(())
}

// ─── The registry ─────────────────────────────────────────────────────────────

/// The registry columns this layer reads, added apart from the `CREATE` so a registry an older
/// engine made gains them.
pub fn registry_columns_sql() -> String {
    format!(
        "-- What an aggregate model's versions hold beside its row, and how they are labelled\n\
         -- (`aggregate_versions`). NULL and empty for every other model.\n\
         ALTER TABLE {HELPER_SCHEMA}.versioned_models\n  \
         ADD COLUMN IF NOT EXISTS \"labels\" TEXT,\n  \
         ADD COLUMN IF NOT EXISTS \"include\" JSONB NOT NULL DEFAULT '[]';\n\n"
    )
}

/// `, "labels", "include"` and their values for an aggregate model's registry row, or nothing for
/// any other, so a schema without one registers exactly what it did before.
pub fn registry_extra(ast: &SchemaAst, model: &ModelAst, schema: &str) -> (String, String) {
    if !is_aggregate(model) {
        return (String::new(), String::new());
    }
    let labels = match versions_of(model).and_then(|v| v.labels) {
        Some(VersionLabels::Semver) => quote_literal("semver"),
        None => "NULL".to_string(),
    };
    let include: Vec<serde_json::Value> = included(ast, model)
        .unwrap_or_default()
        .iter()
        .map(|i| i.registry_json(schema))
        .collect();
    let include = quote_literal(&serde_json::Value::Array(include).to_string());
    (
        ", \"labels\", \"include\"".to_string(),
        format!(", {labels}, {include}::jsonb"),
    )
}

// ─── One model ────────────────────────────────────────────────────────────────

/// The snapshot table's aggregate columns, and for a labelled model its label, backfilled.
///
/// One block that looks before it alters, because the layer runs on every push and an
/// `ALTER TABLE` takes the table's ACCESS EXCLUSIVE lock before it checks `IF NOT EXISTS` (LK7).
/// An existing table gaining labels numbers each record's versions `1.0.0`, `1.0.1`, ... in
/// order, the patch bumps a version with no stated bump would have had.
pub fn versions_columns_sql(schema: &str, versions_table: &str, labelled: bool) -> String {
    let target = quote_qualified(schema, versions_table);
    let (schema_lit, table_lit) = (quote_literal(schema), quote_literal(versions_table));
    let has = |column: &str, nullable: Option<&str>| {
        format!(
            "EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = {schema_lit} \
             AND c.table_name = {table_lit} AND c.column_name = {}{})",
            quote_literal(column),
            nullable
                .map(|n| format!(" AND c.is_nullable = {}", quote_literal(n)))
                .unwrap_or_default()
        )
    };
    let mut body = format!(
        "\nBEGIN\n  IF NOT {} THEN\n    ALTER TABLE {target} ADD COLUMN \"change_summary\" TEXT;\n  END IF;\n  \
         IF NOT {} THEN\n    ALTER TABLE {target} ADD COLUMN \"children\" JSONB NOT NULL DEFAULT '{{}}';\n  END IF;\n",
        has("change_summary", None),
        has("children", None),
    );
    if labelled {
        body.push_str(&labels_sql(&target, &has));
    }
    body.push_str("END\n");
    format!("{}\n\n", do_block(COLUMNS_TAG, &body))
}

/// The label columns, their backfill and `NOT NULL`, inside [`versions_columns_sql`]'s block.
fn labels_sql(target: &str, has: &dyn Fn(&str, Option<&str>) -> String) -> String {
    let mut out = String::new();
    for column in ["major", "minor", "patch"] {
        out.push_str(&format!(
            "  IF NOT {} THEN\n    ALTER TABLE {target} ADD COLUMN {} INTEGER;\n  END IF;\n",
            has(column, None),
            quote_ident(column)
        ));
    }
    out.push_str(&format!(
        "  IF {} THEN\n    \
         UPDATE {target} v SET \"major\" = 1, \"minor\" = 0, \"patch\" = n.rank - 1\n      \
         FROM (SELECT k.\"id\", row_number() OVER (PARTITION BY k.\"record_id\" ORDER BY k.\"version\") AS rank\n              \
         FROM {target} k) n\n     \
         WHERE n.\"id\" = v.\"id\" AND v.\"major\" IS NULL;\n    \
         ALTER TABLE {target} ALTER COLUMN \"major\" SET NOT NULL, ALTER COLUMN \"minor\" SET NOT NULL,\n      \
         ALTER COLUMN \"patch\" SET NOT NULL;\n  END IF;\n",
        has("patch", Some("YES")),
    ));
    out
}

/// The name of the deferred trigger on `table` that versions records of `parent`.
pub fn trigger_name(table: &str, parent: &str) -> String {
    if table == parent {
        make_object_name(table, None, "versions_aggregate")
    } else {
        make_object_name(table, Some(parent), "versions")
    }
}

/// One deferred trigger: on `table`, noting the record of `parent` its row names through `link`.
fn constraint_trigger_sql(schema: &str, table: &str, parent: &str, link: &str) -> String {
    let name = quote_ident(&trigger_name(table, parent));
    let target = quote_qualified(schema, table);
    format!(
        "DROP TRIGGER IF EXISTS {name} ON {target};\n\
         CREATE CONSTRAINT TRIGGER {name} AFTER INSERT OR UPDATE OR DELETE ON {target}\n  \
         DEFERRABLE INITIALLY DEFERRED FOR EACH ROW\n  \
         EXECUTE FUNCTION {HELPER_SCHEMA}.note_aggregate_change({}, {});\n\n",
        quote_literal(parent),
        quote_literal(link),
    )
}

/// The deferred triggers of one aggregate model: on its own table, keyed by its key, and on each
/// included child table, keyed by the child's link.
pub fn model_triggers_sql(ast: &SchemaAst, schema: &str, model: &ModelAst) -> String {
    let table = model.table_name();
    let (key, _) = model_primary_key(model);
    let mut out = constraint_trigger_sql(schema, table, table, &key);
    for include in included(ast, model).unwrap_or_default() {
        out.push_str(&constraint_trigger_sql(
            schema,
            &include.table,
            table,
            &include.link,
        ));
    }
    out
}

/// One aggregate model's layer: no write access to its snapshot table for the API roles, its
/// aggregate columns, and its deferred triggers.
pub fn model_layer_sql(ast: &SchemaAst, schema: &str, model: &ModelAst) -> String {
    let versions_table = versions_table_name(model.table_name());
    let labelled = versions_of(model).is_some_and(|v| v.labels.is_some());
    format!(
        "REVOKE INSERT, UPDATE ON {} FROM authenticated;\n\n{}{}",
        quote_qualified(schema, &versions_table),
        versions_columns_sql(schema, &versions_table, labelled),
        model_triggers_sql(ast, schema, model),
    )
}

// ─── The shared functions ─────────────────────────────────────────────────────

/// `template` with the helper and RPC schemas and the write path filled in.
fn fill(template: &str, schema: &str) -> String {
    template
        .replace("@helper@", HELPER_SCHEMA)
        .replace("@rpc@", &quote_ident(RPC_SCHEMA))
        .replace("@write_path@", &write_search_path(schema))
}

/// Every function the aggregate layer and app-facing history need, for a schema with a versioned
/// model keyed on one field. After the registry, whose row type they take.
pub fn shared_functions_sql(schema: &str) -> String {
    [
        SETTINGS_SQL,
        NEWEST_SQL,
        TAKE_SQL,
        HISTORY_SQL,
        DIFF_SQL,
        RESTORE_SQL,
        GRANTS_SQL,
    ]
    .iter()
    .map(|t| fill(t, schema))
    .collect()
}

/// The block that lets each snapshot table of a model that no longer labels its versions take an
/// unlabelled one: its label columns, if it has them, stop being `NOT NULL`. The labels already
/// recorded stay. After the registry rows, which say which models label.
pub fn relax_labels_sql() -> String {
    let body = fill(RELAX_BODY, "public");
    format!("{}\n\n", do_block(RELAX_TAG, &body))
}

const RELAX_BODY: &str = r#"
DECLARE
  entry @helper@.versioned_models;
  col text;
BEGIN
  FOR entry IN SELECT * FROM @helper@.versioned_models WHERE "labels" IS NULL LOOP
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
"#;

const SETTINGS_SQL: &str = r#"-- Aggregate versions (`aggregate_versions`).
--
-- A request header PostgREST passes through `request.headers`, by its lower-case name, or NULL.
CREATE OR REPLACE FUNCTION @helper@.version_header(p_header text)
  RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $fn$
    SELECT NULLIF(NULLIF(current_setting('request.headers', true), '')::jsonb ->> p_header, '');
  $fn$;

-- A version setting: the transaction setting the server sets, or when that is unset or empty the
-- request header, so a plain REST write carries it too.
CREATE OR REPLACE FUNCTION @helper@.version_setting(p_setting text, p_header text)
  RETURNS text LANGUAGE sql STABLE SET search_path = '' AS $fn$
    SELECT COALESCE(NULLIF(current_setting(p_setting, true), ''), @helper@.version_header(p_header));
  $fn$;

-- `1.0.2` for a version row with a label, NULL for one without.
CREATE OR REPLACE FUNCTION @helper@.version_label(v jsonb)
  RETURNS text LANGUAGE sql IMMUTABLE SET search_path = '' AS $fn$
    SELECT CASE WHEN jsonb_typeof(v -> 'major') = 'number'
      THEN concat_ws('.', v ->> 'major', v ->> 'minor', v ->> 'patch') END;
  $fn$;

-- The change summary the write carries, at most 2000 characters. The setting the nested route
-- sets is plain text; the `Supatype-Change-Summary` header is base64 of the UTF-8 text, because a
-- header cannot carry line breaks or every character.
CREATE OR REPLACE FUNCTION @helper@.version_change_summary()
  RETURNS text LANGUAGE plpgsql STABLE SET search_path = '' AS $fn$
  DECLARE
    summary text := NULLIF(current_setting('supatype.change_summary', true), '');
    encoded text;
  BEGIN
    IF summary IS NULL THEN
      encoded := @helper@.version_header('supatype-change-summary');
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
CREATE OR REPLACE FUNCTION @helper@.next_version_label(newest jsonb)
  RETURNS integer[] LANGUAGE plpgsql STABLE SET search_path = '' AS $fn$
  DECLARE
    bump text := COALESCE(
      @helper@.version_setting('supatype.version_bump', 'supatype-version-bump'), 'patch');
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

"#;

const NEWEST_SQL: &str = r#"-- The newest version of a record, as `{version, major, minor, patch}`, or NULL when it has
-- none. Definer, and taking the table by name so the registry checks it: the number of a record's
-- newest version is the record's, whoever asks, and nothing else of the row is returned.
CREATE OR REPLACE FUNCTION @helper@.newest_version(p_table text, p_record text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(p_table);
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
CREATE OR REPLACE FUNCTION @helper@.refuse_stale_version(
  entry @helper@.versioned_models, p_record text, newest jsonb)
  RETURNS void LANGUAGE plpgsql STABLE SET search_path = '' AS $fn$
  DECLARE
    expected text := @helper@.version_setting('supatype.expected_version', 'supatype-expected-version');
    current text;
  BEGIN
    IF expected IS NULL OR newest IS NULL THEN
      RETURN;
    END IF;
    IF expected ~ '^\d+$' THEN
      current := newest ->> 'version';
    ELSIF expected ~ '^\d+\.\d+\.\d+$' AND entry."labels" IS NOT NULL THEN
      current := @helper@.version_label(newest);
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

"#;

const TAKE_SQL: &str = r#"-- The rows of each included relation of a record, keyed by relation: a hasMany's as an array in
-- key order, a hasOne's as one object or null.
CREATE OR REPLACE FUNCTION @helper@.aggregate_children(entry @helper@.versioned_models, p_record text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $fn$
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

-- Take one version of a record, once per transaction: the first event for it does the work and
-- the rest return. Runs at commit, from the deferred triggers. A record gone by then records
-- nothing; its versions go with it.
CREATE OR REPLACE FUNCTION @helper@.take_aggregate_version(p_table text, p_record text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(p_table);
    marker text := p_table || ':' || p_record;
    done jsonb := COALESCE(NULLIF(current_setting('supatype.versioned', true), ''), '[]')::jsonb;
    data jsonb;
    newest jsonb;
    label integer[];
    columns text := '"record_id", "version", "status", "data", "children", "change_summary", "created_by"';
    placeholders text := '$1::%s, $2, ''published'', $3, $4, $5, $6';
  BEGIN
    IF done ? marker THEN
      RETURN;
    END IF;
    PERFORM set_config('supatype.versioned', (done || to_jsonb(marker))::text, true);
    -- One save of a record at a time: a second waits here, then sees the first's version.
    PERFORM pg_advisory_xact_lock(hashtextextended(marker, 0));
    EXECUTE format('SELECT to_jsonb(t) FROM %I.%I t WHERE t.%I = $1::%s',
      entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO data USING p_record;
    IF data IS NULL THEN
      RETURN;
    END IF;
    newest := @helper@.newest_version(p_table, p_record);
    PERFORM @helper@.refuse_stale_version(entry, p_record, newest);
    IF entry."labels" IS NOT NULL THEN
      label := @helper@.next_version_label(newest);
      columns := columns || ', "major", "minor", "patch"';
      placeholders := placeholders || ', $7, $8, $9';
    END IF;
    EXECUTE format('INSERT INTO %I.%I (' || columns || ') VALUES (' || placeholders || ')',
      entry."schema_name", entry."versions_table", entry."primary_key_type")
      USING p_record, COALESCE((newest ->> 'version')::integer, 0) + 1, data,
            @helper@.aggregate_children(entry, p_record), @helper@.version_change_summary(),
            @helper@.jwt_uid(), label[1], label[2], label[3];
  END;
  $fn$;

-- The function behind every deferred trigger: the record of `TG_ARGV[0]` the row names through
-- column `TG_ARGV[1]`, before and after the write. A child moved to another record versions both.
CREATE OR REPLACE FUNCTION @helper@.note_aggregate_change() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $fn$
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
      PERFORM @helper@.take_aggregate_version(TG_ARGV[0], new_key);
    END IF;
    IF old_key IS NOT NULL AND old_key IS DISTINCT FROM new_key THEN
      PERFORM @helper@.take_aggregate_version(TG_ARGV[0], old_key);
    END IF;
    RETURN NULL;
  END;
  $fn$;

"#;

const HISTORY_SQL: &str = r#"-- One version of a record, by its number (`7`) or on a labelled model its label (`1.0.2`), as the
-- caller may read it, with its `label`.
CREATE OR REPLACE FUNCTION @helper@.find_version(
  entry @helper@.versioned_models, p_record text, p_version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '' AS $fn$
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
    RETURN hit || jsonb_build_object('label', @helper@.version_label(hit));
  END;
  $fn$;

-- What a history list shows of a version: everything but its content.
CREATE OR REPLACE FUNCTION @helper@.version_summary(v jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = '' AS $fn$
    SELECT jsonb_build_object('version', v -> 'version', 'label', @helper@.version_label(v),
      'status', v -> 'status', 'change_summary', v -> 'change_summary',
      'created_at', v -> 'created_at', 'created_by', v -> 'created_by');
  $fn$;

-- A record's versions, newest first, as the caller may read them.
CREATE OR REPLACE FUNCTION @rpc@.list_versions(model_table text, record_id text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '' AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(model_table);
    hit jsonb;
  BEGIN
    EXECUTE format(
      'SELECT COALESCE(jsonb_agg(@helper@.version_summary(to_jsonb(v)) ORDER BY v.%I DESC), ''[]''::jsonb)
         FROM %I.%I v WHERE v.%I = $1::%s',
      'version', entry."schema_name", entry."versions_table", 'record_id', entry."primary_key_type")
      INTO hit USING record_id;
    RETURN hit;
  END;
  $fn$;

-- The record's newest version as `{version, label}`, for a form to send back as its expected
-- version, or NULL when the caller cannot see the record or it has no version yet. The record is
-- looked up as the caller, so the number is only told for a record the caller may read.
CREATE OR REPLACE FUNCTION @rpc@.current_version(model_table text, record_id text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '' AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(model_table);
    visible boolean;
    newest jsonb;
  BEGIN
    EXECUTE format('SELECT EXISTS (SELECT 1 FROM %I.%I WHERE %I = $1::%s)',
      entry."schema_name", entry."table_name", entry."primary_key", entry."primary_key_type")
      INTO visible USING record_id;
    newest := CASE WHEN visible THEN @helper@.newest_version(model_table, record_id) END;
    IF newest IS NULL THEN
      RETURN NULL;
    END IF;
    RETURN jsonb_build_object('version', newest -> 'version', 'label', @helper@.version_label(newest));
  END;
  $fn$;

-- One version with its content: the record's row (`data`) and its included rows (`children`).
CREATE OR REPLACE FUNCTION @rpc@.get_version(model_table text, record_id text, version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '' AS $fn$
  DECLARE
    hit jsonb := @helper@.find_version(@helper@.versioned_model(model_table), record_id, version);
  BEGIN
    RETURN @helper@.version_summary(hit) || jsonb_build_object(
      'data', hit -> 'data', 'children', COALESCE(hit -> 'children', '{}'::jsonb));
  END;
  $fn$;

"#;

const DIFF_SQL: &str = r#"-- A row's fields that differ between two snapshots of it, by name.
CREATE OR REPLACE FUNCTION @helper@.field_changes(a jsonb, b jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = '' AS $fn$
    SELECT COALESCE(jsonb_agg(jsonb_build_object('field', k.name, 'from', a -> k.name, 'to', b -> k.name)
                              ORDER BY k.name), '[]'::jsonb)
      FROM (SELECT jsonb_object_keys(COALESCE(a, '{}'::jsonb))
            UNION SELECT jsonb_object_keys(COALESCE(b, '{}'::jsonb))) AS k(name)
     WHERE (a -> k.name) IS DISTINCT FROM (b -> k.name);
  $fn$;

-- An included relation's rows as an array, whether a hasMany's array, a hasOne's object or none.
CREATE OR REPLACE FUNCTION @helper@.as_rows(v jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = '' AS $fn$
    SELECT CASE jsonb_typeof(v) WHEN 'array' THEN v
      WHEN 'object' THEN jsonb_build_array(v) ELSE '[]'::jsonb END;
  $fn$;

-- Child rows added, removed and changed between two snapshots, matched by the child's key.
CREATE OR REPLACE FUNCTION @helper@.row_changes(a jsonb, b jsonb, p_key jsonb)
  RETURNS jsonb LANGUAGE sql IMMUTABLE SET search_path = '' AS $fn$
    WITH ra AS (
      SELECT r.item, (SELECT jsonb_object_agg(k.name, r.item -> k.name)
                       FROM jsonb_array_elements_text(p_key) AS k(name)) AS id
        FROM jsonb_array_elements(@helper@.as_rows(a)) AS r(item)
    ), rb AS (
      SELECT r.item, (SELECT jsonb_object_agg(k.name, r.item -> k.name)
                       FROM jsonb_array_elements_text(p_key) AS k(name)) AS id
        FROM jsonb_array_elements(@helper@.as_rows(b)) AS r(item)
    )
    SELECT jsonb_build_object(
      'added', COALESCE((SELECT jsonb_agg(rb.item ORDER BY rb.id::text) FROM rb
                          WHERE NOT EXISTS (SELECT 1 FROM ra WHERE ra.id = rb.id)), '[]'::jsonb),
      'removed', COALESCE((SELECT jsonb_agg(ra.item ORDER BY ra.id::text) FROM ra
                            WHERE NOT EXISTS (SELECT 1 FROM rb WHERE rb.id = ra.id)), '[]'::jsonb),
      'changed', COALESCE((SELECT jsonb_agg(jsonb_build_object('key', ra.id,
                                    'fields', @helper@.field_changes(ra.item, rb.item)) ORDER BY ra.id::text)
                             FROM ra JOIN rb ON rb.id = ra.id WHERE ra.item IS DISTINCT FROM rb.item), '[]'::jsonb));
  $fn$;

-- What changed between two versions of a record: its fields, and each included relation's rows.
CREATE OR REPLACE FUNCTION @rpc@.diff_versions(
  model_table text, record_id text, from_version text, to_version text)
  RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY INVOKER SET search_path = '' AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(model_table);
    a jsonb := @helper@.find_version(entry, record_id, from_version);
    b jsonb := @helper@.find_version(entry, record_id, to_version);
  BEGIN
    RETURN jsonb_build_object(
      'record_id', record_id,
      'from', COALESCE(a ->> 'label', a ->> 'version'),
      'to', COALESCE(b ->> 'label', b ->> 'version'),
      'fields', @helper@.field_changes(a -> 'data', b -> 'data'),
      'children', COALESCE((
        SELECT jsonb_object_agg(i.inc ->> 'field', @helper@.row_changes(
          a -> 'children' -> (i.inc ->> 'field'), b -> 'children' -> (i.inc ->> 'field'), i.inc -> 'key'))
          FROM jsonb_array_elements(entry."include") AS i(inc)), '{}'::jsonb));
  END;
  $fn$;

"#;

const RESTORE_SQL: &str = r#"-- Put a snapshot's values back into a record's row, as the caller. Only the columns the snapshot
-- holds: a column added since keeps its value rather than becoming NULL.
CREATE OR REPLACE FUNCTION @helper@.restore_record_row(
  entry @helper@.versioned_models, p_record text, snapshot jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = @write_path@ AS $fn$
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
CREATE OR REPLACE FUNCTION @helper@.restore_child_rows(
  entry @helper@.versioned_models, inc jsonb, p_record text, snapshot jsonb)
  RETURNS void LANGUAGE plpgsql SECURITY INVOKER SET search_path = @write_path@ AS $fn$
  DECLARE
    snapshot_rows jsonb := @helper@.as_rows(snapshot);
    matches text;
    key_list text;
    columns text;
    updates text;
  BEGIN
    SELECT string_agg(format('s.%I = c.%I', k.name, k.name), ' AND '), string_agg(format('%I', k.name), ', ')
      INTO matches, key_list FROM jsonb_array_elements_text(inc -> 'key') AS k(name);
    EXECUTE format(
      'DELETE FROM %I.%I c WHERE c.%I = $1::%s
         AND NOT EXISTS (SELECT 1 FROM jsonb_populate_recordset(NULL::%I.%I, $2) s WHERE %s)',
      inc ->> 'schema', inc ->> 'table', inc ->> 'link', entry."primary_key_type",
      inc ->> 'schema', inc ->> 'table', matches)
      USING p_record, snapshot_rows;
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
-- restore is itself a new version. `expected_version` refuses it when the record moved on.
CREATE OR REPLACE FUNCTION @rpc@.restore_to_version(
  model_table text, record_id text, version text, expected_version text DEFAULT NULL)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = @write_path@ AS $fn$
  DECLARE
    entry @helper@.versioned_models := @helper@.versioned_model(model_table);
    target jsonb;
    inc jsonb;
  BEGIN
    IF entry."drafts" THEN
      RAISE EXCEPTION 'model % keeps drafts, so a restore is saved as a draft', entry."model_name"
        USING ERRCODE = '22023', HINT = 'Call supatype.restore_version, then publish.';
    END IF;
    target := @helper@.find_version(entry, record_id, version);
    IF expected_version IS NOT NULL THEN
      PERFORM set_config('supatype.expected_version', expected_version, true);
    END IF;
    PERFORM @helper@.refuse_stale_version(
      entry, record_id, @helper@.newest_version(model_table, record_id));
    PERFORM @helper@.restore_record_row(entry, record_id, target -> 'data');
    FOR inc IN SELECT t.value FROM jsonb_array_elements(entry."include") AS t(value) LOOP
      CONTINUE WHEN NOT (COALESCE(target -> 'children', '{}'::jsonb) ? (inc ->> 'field'));
      PERFORM @helper@.restore_child_rows(
        entry, inc, record_id, target -> 'children' -> (inc ->> 'field'));
    END LOOP;
    RETURN jsonb_build_object('record_id', record_id, 'restored', target -> 'version',
      'label', target -> 'label');
  END;
  $fn$;

"#;

const GRANTS_SQL: &str = r#"-- The trigger path runs as its owner and is nobody's to call: a direct call could snapshot a record
-- its caller cannot read into a version row they can.
REVOKE ALL ON FUNCTION @helper@.aggregate_children(@helper@.versioned_models, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.take_aggregate_version(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.note_aggregate_change() FROM PUBLIC;
REVOKE ALL ON FUNCTION @helper@.newest_version(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION @helper@.newest_version(text, text) TO authenticated, service_role;

GRANT EXECUTE ON FUNCTION @rpc@.list_versions(text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.current_version(text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.get_version(text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.diff_versions(text, text, text, text) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION @rpc@.restore_to_version(text, text, text, text) TO authenticated, service_role;

"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_placeholder_is_filled() {
        let sql = shared_functions_sql("public");
        assert!(!sql.contains('@'), "an unfilled placeholder: {sql}");
        assert!(sql.contains("_supatype.take_aggregate_version"));
        assert!(sql.contains("\"supatype\".restore_to_version"));
        assert!(!relax_labels_sql().contains('@'));
    }

    #[test]
    fn the_conflict_is_the_contract_s_error() {
        let sql = shared_functions_sql("public");
        assert!(
            sql.contains("ERRCODE = 'PT409', MESSAGE = 'version_conflict'"),
            "{sql}"
        );
        assert!(
            sql.contains(
                r#"'{"code":"version_conflict","table":%s,"key":%s,"expected":%s,"current":%s}'"#
            ),
            "{sql}"
        );
        assert!(sql.contains(
            "HINT = 'Read the record again and apply the change to the current version.'"
        ));
        for code in [
            "invalid_version_bump",
            "invalid_expected_version",
            "change_summary_too_long",
        ] {
            assert!(
                sql.contains(&format!("ERRCODE = '22023', MESSAGE = '{code}'")),
                "{code}"
            );
        }
    }

    #[test]
    fn the_settings_fall_back_to_the_lower_case_headers() {
        let sql = shared_functions_sql("public");
        for (setting, header) in [
            ("supatype.version_bump", "supatype-version-bump"),
            ("supatype.expected_version", "supatype-expected-version"),
        ] {
            assert!(
                sql.contains(&format!("version_setting('{setting}', '{header}')")),
                "{setting}"
            );
        }
        assert!(sql.contains("current_setting('request.headers', true)"));
    }

    #[test]
    fn the_summary_header_is_decoded_from_base64_and_the_setting_is_plain_text() {
        let sql = shared_functions_sql("public");
        assert!(sql.contains("NULLIF(current_setting('supatype.change_summary', true), '')"));
        assert!(sql.contains("version_header('supatype-change-summary')"));
        assert!(sql.contains("convert_from(decode(encoded, 'base64'), 'UTF8')"));
        assert!(sql.contains("MESSAGE = 'invalid_change_summary'"));
    }

    #[test]
    fn a_trigger_is_deferred_and_names_its_record_by_the_link() {
        let sql = constraint_trigger_sql("public", "interface_field", "interface", "interface_id");
        assert!(sql.contains(
            "CREATE CONSTRAINT TRIGGER \"interface_field_interface_versions\" AFTER INSERT OR UPDATE OR DELETE ON \"public\".\"interface_field\""
        ), "{sql}");
        assert!(sql.contains("DEFERRABLE INITIALLY DEFERRED FOR EACH ROW"));
        assert!(sql.contains("note_aggregate_change('interface', 'interface_id')"));
        assert_eq!(
            trigger_name("interface", "interface"),
            "interface_versions_aggregate"
        );
    }

    #[test]
    fn the_label_columns_are_backfilled_before_they_become_required() {
        let sql = versions_columns_sql("public", "interface_versions", true);
        let backfill = sql
            .find("UPDATE \"public\".\"interface_versions\" v")
            .expect("a backfill");
        let required = sql.find("SET NOT NULL").expect("NOT NULL");
        assert!(backfill < required, "{sql}");
        assert!(sql.contains("\"patch\" = n.rank - 1"));
        let unlabelled = versions_columns_sql("public", "interface_versions", false);
        assert!(!unlabelled.contains("\"major\""), "{unlabelled}");
        assert!(unlabelled.contains("\"children\" JSONB NOT NULL DEFAULT '{}'"));
    }
}
