//! `supatype.increment`: adding to a number column in one step, for every project.
//!
//! A read followed by a write loses an add whenever two callers meet, so the add is one `UPDATE`
//! whose right-hand side reads the stored value (`SET col = COALESCE(col, 0) + delta`). The function
//! is generic, like the publishing functions: it takes the table and the record's key as
//! parameters, so PostgREST exposes one endpoint rather than one per model.
//!
//! **Emitted for every project**, not only one with a versioned model: the layer in `versions.rs`
//! is empty without one, so this is a layer of its own, re-asserted on every push.
//!
//! # Safety
//!
//! * **`SECURITY INVOKER`.** The table's own policies, column privileges and field write rules
//!   decide everything; nothing here runs with borrowed privilege.
//! * **The table and the columns come from a registry** ([`REGISTRY`]), replaced wholesale on every
//!   push, never from the caller's text. The key is a parameter cast to the registered key type.
//! * **The registry is read as the caller too.** The API roles may select from it, under a policy
//!   that shows a row only to a caller holding a privilege on the relation it writes through. No
//!   function reads it as its owner, so a caller learns nothing about a table it cannot reach, and
//!   to such a caller that table is not a model at all.
//! * **Which relation is written** is the registry's `write_relation`: the table itself, or under
//!   tier 2 masking (no `supatype_mask`, so API roles hold nothing on the base tables) the generated
//!   `api` view. The push knows the tier; the function does not have to.
//!
//! # A masked column
//!
//! Both masking tiers discard a write to a column the caller may not read, and answer success:
//! tier 1 keeps the stored value, and so does tier 2's write trigger. Left alone, an add to such a
//! column would report success and change nothing. The new value of an add is never NULL
//! (`COALESCE(col, 0) + delta`), so a column that comes back NULL from the statement's own
//! `RETURNING` is one the caller could not read, in either tier, and is refused.

use super::versions::{write_search_path, HELPER_SCHEMA, RPC_SCHEMA};
use crate::differ::FieldMaskingTier;
use crate::parser::accessors::{
    column_names_for, database_fills, db_table_name, relation_columns, scalar_marked_foreign_key,
};
use crate::parser::ast::{FieldAst, ModelAst, RelationCardinality, SchemaAst};
use crate::sql_quote::{do_block, quote_ident, quote_literal};
use std::collections::{BTreeMap, BTreeSet};

/// The registry table, in the helper schema.
pub const REGISTRY: &str = "counted_models";

/// The registry's one policy: which rows a caller sees.
pub const POLICY: &str = "counted_models_reachable";

/// The tag of the block that makes or alters [`POLICY`]. The ledger leaves it alone as it does the
/// realtime outbox's policies: an engine-owned object in the helper schema.
pub const POLICY_TAG: &str = "inc_policy";

/// The function itself, in the platform schema.
pub const FUNCTION: &str = "increment";

/// The roles that call the function and read the registry.
const CALLERS: &str = "anon, authenticated, service_role";

/// The Postgres types an add can be made to, as the registry spells them and the function casts to.
/// `numeric` is the fifth, with or without the precision and scale it keeps.
const NUMBER_TYPES: [&str; 4] = ["smallint", "integer", "bigint", "double precision"];

/// The types a key may be cast to, as the registry spells them: the plain type, never with a length or
/// a scale. A cast to `varchar(8)` or `numeric(10, 2)` cuts a longer key down or rounds it without
/// an error, so a key that is not the column's would find a different row. `bpchar` and `varchar`
/// without a length hold any length. A model keyed on any other type is not counted.
const KEY_TYPES: [&str; 13] = [
    "smallint",
    "integer",
    "bigint",
    "numeric",
    "double precision",
    "text",
    "varchar",
    "bpchar",
    "uuid",
    "boolean",
    "date",
    "timestamp",
    "timestamptz",
];

/// The whole layer: the registry with its policy, and the function with its grants.
pub fn render_increment_layer(ast: &SchemaAst, schema: &str, tier: FieldMaskingTier) -> String {
    render_layer(&ast.models, schema, tier)
}

/// The layer of a project with no models: an empty registry, and the function. What a rollback of a
/// project's first push leaves, since the tables it made are gone.
pub fn render_empty_increment_layer(schema: &str) -> String {
    render_layer(&[], schema, FieldMaskingTier::None)
}

fn render_layer(models: &[ModelAst], schema: &str, tier: FieldMaskingTier) -> String {
    let mut out = schemas_sql();
    out.push_str(&registry_sql(models, schema, tier));
    out.push_str(&function_sql(schema));
    out
}

/// The two schemas the function lives in and reads, and the API roles' right to resolve names in
/// them. Both are made on every push already; saying so here keeps this layer whole on its own.
fn schemas_sql() -> String {
    let (helper, rpc) = (quote_ident(HELPER_SCHEMA), quote_ident(RPC_SCHEMA));
    format!(
        "CREATE SCHEMA IF NOT EXISTS {helper};\n\
         CREATE SCHEMA IF NOT EXISTS {rpc};\n\
         GRANT USAGE ON SCHEMA {helper} TO anon, authenticated, service_role;\n\
         GRANT USAGE ON SCHEMA {rpc} TO anon, authenticated, service_role;\n\n"
    )
}

/// The Postgres type a field is added to as, with the length or scale it keeps (`numeric(10,2)`), or
/// nothing for a field that is not a number. A serial is not one: the database numbers it.
fn number_type(field: &FieldAst) -> Option<String> {
    let is_number = matches!(
        field,
        FieldAst::Integer(_)
            | FieldAst::SmallInt(_)
            | FieldAst::BigInt(_)
            | FieldAst::Float(_)
            | FieldAst::Decimal(_)
            | FieldAst::Money(_)
    );
    if !is_number {
        return None;
    }
    let pg_type = crate::differ::column_diff::field_pg_type(field).to_lowercase();
    let pg_type: String = pg_type.split_whitespace().collect::<Vec<_>>().join(" ");
    let pg_type = pg_type.replace(", ", ",");
    let base = pg_type.split('(').next().unwrap_or_default().trim();
    (base == "numeric" || NUMBER_TYPES.contains(&base)).then_some(pg_type)
}

/// The columns that are some relation's foreign key on this model: adding to one re-points the row.
/// A scalar that is also a relation's key is the documented `author` + `author_id` pattern.
fn foreign_key_columns(model: &ModelAst) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (name, field) in &model.fields {
        let FieldAst::Relation(rel) = field else {
            continue;
        };
        if matches!(rel.cardinality, RelationCardinality::BelongsTo) {
            // The columns the relation owns, then every column that links it: for a target with a
            // composite key that includes a column the model shares with its own fields.
            out.extend(column_names_for(name, field));
            out.extend(
                relation_columns(name, rel)
                    .into_iter()
                    .map(|(column, _)| column),
            );
        }
    }
    out
}

/// Whether a number field is one an add makes sense for. Not one the database numbers or computes
/// (serial, identity, generated), one the engine fills in itself (`server_generated`), or one that
/// names a row of another table (`foreign_keys`, and a field annotated as a foreign key).
fn is_countable(field: &FieldAst, columns: &[String], foreign_keys: &BTreeSet<String>) -> bool {
    let filled =
        crate::parser::ast::scalar_of(field).is_some_and(|f| f.annotations.db.server_generated);
    let annotated = filled || scalar_marked_foreign_key(field);
    !database_fills(field) && !annotated && !columns.iter().any(|c| foreign_keys.contains(c))
}

/// The model's number columns by name, with the type each is added to as. The key is left out (it
/// is what finds the row) and so is every column [`is_countable`] refuses.
fn counted_columns(model: &ModelAst, primary_key: &str) -> BTreeMap<String, String> {
    let foreign_keys = foreign_key_columns(model);
    let mut out = BTreeMap::new();
    for (name, field) in &model.fields {
        let columns = column_names_for(name, field);
        let Some(kind) =
            number_type(field).filter(|_| is_countable(field, &columns, &foreign_keys))
        else {
            continue;
        };
        for column in columns {
            if !column.is_empty() && column != primary_key {
                out.insert(column, kind.clone());
            }
        }
    }
    out
}

/// The type a key is cast to: its type without the length or scale, in the registry's spelling, or
/// nothing for a type the function does not cast to ([`KEY_TYPES`]).
fn key_type(field: &FieldAst) -> Option<String> {
    let pg_type = crate::differ::column_diff::field_pg_type(field).to_lowercase();
    let base = pg_type.split('(').next().unwrap_or_default().trim();
    let canonical = match base {
        "char" | "character" => "bpchar",
        "character varying" => "varchar",
        "int" | "int4" => "integer",
        "int2" => "smallint",
        "int8" => "bigint",
        "decimal" => "numeric",
        "timestamp with time zone" => "timestamptz",
        "timestamp without time zone" => "timestamp",
        other => other,
    };
    // A text field is a `TEXT` column whatever type it names, so a key that names a number is not
    // one the function can compare to it.
    let text_like = matches!(canonical, "text" | "varchar" | "bpchar");
    let fits = KEY_TYPES.contains(&canonical) && (text_like || !matches!(field, FieldAst::Text(_)));
    fits.then(|| canonical.to_string())
}

/// A model's single primary key column and its type; nothing for a model with none, a composite
/// one (which `increment` could not match to exactly one row), or a key of a type it cannot cast
/// to safely.
fn single_primary_key(model: &ModelAst) -> Option<(String, String)> {
    let mut keys = model
        .fields
        .iter()
        .filter(|(_, field)| crate::differ::column_diff::field_is_primary_key(field));
    let (name, field) = keys.next()?;
    if keys.next().is_some() {
        return None;
    }
    let column = column_names_for(name, field).into_iter().next()?;
    Some((column, key_type(field)?))
}

/// One `INSERT` of the registry, for `model`, or nothing when it has no single key.
fn registry_row(model: &ModelAst, schema: &str, tier: FieldMaskingTier) -> Option<String> {
    let (primary_key, primary_key_type) = single_primary_key(model)?;
    let table = db_table_name(model);
    let drafts = crate::parser::accessors::versions_of(model).is_some_and(|v| v.drafts);
    let (write_schema, write_relation) = match tier {
        FieldMaskingTier::Views => (super::field_views::VIEW_SCHEMA, table),
        FieldMaskingTier::None | FieldMaskingTier::Extension => (schema, table),
    };
    let columns = serde_json::to_string(&counted_columns(model, &primary_key))
        .expect("a map of strings serialises");
    Some(format!(
        "INSERT INTO {helper}.{registry}\n  \
         (\"table_name\", \"schema_name\", \"model_name\", \"primary_key\", \"primary_key_type\", \
         \"counted_columns\", \"drafts\", \"write_schema\", \"write_relation\")\n\
         VALUES ({table_lit}, {schema_lit}, {model_lit}, {pk_lit}, {pk_type_lit}, \
         {columns_lit}::jsonb, {drafts}, {write_schema_lit}, {write_relation_lit});\n",
        helper = HELPER_SCHEMA,
        registry = REGISTRY,
        table_lit = quote_literal(table),
        schema_lit = quote_literal(schema),
        model_lit = quote_literal(&model.name),
        pk_lit = quote_literal(&primary_key),
        pk_type_lit = quote_literal(&primary_key_type),
        columns_lit = quote_literal(&columns),
        write_schema_lit = quote_literal(write_schema),
        write_relation_lit = quote_literal(write_relation),
    ))
}

/// The registry of models the function may change, replaced wholesale on every push, so a model
/// that is removed stops being countable and a tier change moves the relation written through.
fn registry_sql(models: &[ModelAst], schema: &str, tier: FieldMaskingTier) -> String {
    let mut out = format!(
        "CREATE TABLE IF NOT EXISTS {helper}.{registry} (\n    \
         \"table_name\" TEXT PRIMARY KEY,\n    \
         \"schema_name\" TEXT NOT NULL,\n    \
         \"model_name\" TEXT NOT NULL,\n    \
         \"primary_key\" TEXT NOT NULL,\n    \
         \"primary_key_type\" TEXT NOT NULL,\n    \
         -- Column name to the type an add to it is made as.\n    \
         \"counted_columns\" JSONB NOT NULL DEFAULT '{{}}',\n    \
         \"drafts\" BOOLEAN NOT NULL,\n    \
         -- What the function writes and reads through: the table, or under tier 2 its `api` view.\n    \
         \"write_schema\" TEXT NOT NULL,\n    \
         \"write_relation\" TEXT NOT NULL\n\
         );\n\n\
         {access}\n\
         -- `WHERE TRUE`: `supatype/postgres` preloads the safe-update guard, which refuses an\n\
         -- unqualified DELETE outright.\n\
         DELETE FROM {helper}.{registry} WHERE TRUE;\n",
        helper = HELPER_SCHEMA,
        registry = REGISTRY,
        access = registry_access_sql(),
    );
    // In table order: the rows are part of what the push records for the registry, so the order
    // the schema declares its models in must not read as a change.
    let mut models: Vec<&ModelAst> = models.iter().collect();
    models.sort_by_key(|m| db_table_name(m));
    for model in models {
        out.extend(registry_row(model, schema, tier));
    }
    out.push('\n');
    out
}

/// Who reads the registry: the API roles, each seeing only the rows for a relation it holds a
/// privilege on. The relation is found through the catalog rather than `to_regclass`, which raises
/// for a schema the caller has no `USAGE` on instead of answering that it cannot reach it.
///
/// The registry is the engine's. Every grant it holds besides `SELECT` is revoked, and the policy
/// is put right whatever was done to it by hand: a policy of that name that is not a permissive
/// `FOR SELECT` is dropped and made again, and so is any other policy on the table, since an extra
/// permissive one would show a caller rows the policy hides. All of it is the owner's, in the push's
/// own transaction, where the table stays locked until commit so no caller sees it unprotected.
/// A policy that is right is altered in place and never dropped, as the realtime outbox's are.
fn registry_access_sql() -> String {
    let table = format!("{}.{}", quote_ident(HELPER_SCHEMA), quote_ident(REGISTRY));
    format!(
        "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;\n\
         REVOKE ALL ON {table} FROM PUBLIC, {CALLERS};\n\
         GRANT SELECT ON {table} TO {CALLERS};\n\
         {policy}\n",
        policy = do_block(POLICY_TAG, &policy_block(&table)),
    )
}

/// The body of the block that makes [`POLICY`] right: see [`registry_access_sql`].
fn policy_block(table: &str) -> String {
    let using = "pg_catalog.has_any_column_privilege((SELECT c.oid FROM pg_catalog.pg_class c \
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = \"write_schema\" AND c.relname = \"write_relation\"), \
                 'SELECT, INSERT, UPDATE')";
    let (rel, name) = (quote_literal(table), quote_ident(POLICY));
    format!(
        "\nDECLARE\n  stray record;\nBEGIN\n  \
         FOR stray IN SELECT polname, polcmd, polpermissive FROM pg_catalog.pg_policy \
         WHERE polrelid = {rel}::regclass LOOP\n    \
         IF stray.polname <> {name_lit} OR stray.polcmd <> 'r' OR NOT stray.polpermissive THEN\n      \
         EXECUTE format('DROP POLICY %I ON %s', stray.polname, {rel}::regclass);\n    \
         END IF;\n  END LOOP;\n  \
         IF EXISTS (SELECT 1 FROM pg_catalog.pg_policy WHERE polrelid = {rel}::regclass \
         AND polname = {name_lit}) THEN\n    ALTER POLICY {name} ON {table} TO {CALLERS} USING ({using});\n  \
         ELSE\n    CREATE POLICY {name} ON {table} AS PERMISSIVE FOR SELECT TO {CALLERS} USING ({using});\n  \
         END IF;\nEND;\n",
        name_lit = quote_literal(POLICY),
    )
}

/// The function, and who may call it.
fn function_sql(schema: &str) -> String {
    format!(
        "{head}{lookup}{checks}{write}{tail}",
        head = function_head(schema),
        lookup = function_lookup(),
        checks = function_column_checks(),
        write = function_write(),
        tail = function_tail(),
    )
}

/// The function's name, its parameters and what it declares.
fn function_head(schema: &str) -> String {
    format!(
        r#"-- Add each delta to its column in one statement, for the one row with this key.
--
-- Runs as the caller: the table's policies, column privileges and field write rules decide. A
-- statement that raises writes nothing, so an overflow in any column leaves every column as it was.
CREATE OR REPLACE FUNCTION {rpc}.{function}(
  model_table text, record_id text, deltas jsonb, "returning" boolean DEFAULT false)
  RETURNS jsonb LANGUAGE plpgsql SECURITY INVOKER SET search_path = {write_path} AS $fn$
  DECLARE
    entry {helper}.{registry};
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
"#,
        helper = HELPER_SCHEMA,
        registry = REGISTRY,
        rpc = RPC_SCHEMA,
        function = FUNCTION,
        write_path = write_search_path(schema),
    )
}

/// The registry's row for the table, and what it and the call as a whole must be.
fn function_lookup() -> String {
    format!(
        r#"    -- Read as the caller: the registry's policy hides a table the caller holds nothing on.
    SELECT * INTO entry FROM {helper}.{registry} WHERE "table_name" = model_table;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'no model for table %', model_table
        USING ERRCODE = '22023',
              HINT = 'Check the table name, that the model has a single primary key, and that the caller may use the table.';
    END IF;

    -- The key's type is spliced into statements below, so it must be one the engine writes.
    IF entry."primary_key_type" <> ALL (ARRAY[{key_types}]) THEN
      RAISE EXCEPTION 'the key of % is of a type increment does not use: %', model_table, entry."primary_key_type"
        USING ERRCODE = 'XX000';
    END IF;

    IF entry."drafts" THEN
      RAISE EXCEPTION 'model % has drafts, so its numbers change through a draft', entry."model_name"
        USING ERRCODE = '22023',
              HINT = 'Save a draft with supatype.create_draft, then publish it.';
    END IF;

    IF jsonb_typeof(deltas) IS DISTINCT FROM 'object' OR deltas = '{{}}'::jsonb THEN
      RAISE EXCEPTION 'increment takes a JSON object of column to number'
        USING ERRCODE = '22023',
              HINT = 'For example {{"points": 5}}.';
    END IF;

"#,
        helper = HELPER_SCHEMA,
        registry = REGISTRY,
        key_types = sql_list(&KEY_TYPES),
    )
}

/// The loop over the named columns: each must be a number column, and the number one the column
/// takes. The sum is made in `numeric` and cast to the column's type, so it is the sum that has to
/// fit, not the delta; a double precision column adds as it is.
fn function_column_checks() -> String {
    format!(
        r#"    FOR col, delta IN SELECT d.key, d.value FROM jsonb_each(deltas) AS d ORDER BY d.key LOOP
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
      IF kind !~ {kind_pattern} THEN
        RAISE EXCEPTION 'the column % of % is of a type increment does not add to: %', col, model_table, kind
          USING ERRCODE = 'XX000';
      END IF;
      amount := (delta #>> '{{}}')::numeric;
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

"#,
        kind_pattern = quote_literal(&kind_pattern()),
    )
}

/// The lock, the one statement that adds, and what it did.
fn function_write() -> &'static str {
    r#"    -- The row is locked in a statement of its own, so the UPDATE below takes a new snapshot and adds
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

"#
}

/// The masked-column refusal, the answer, and who may call.
fn function_tail() -> String {
    format!(
        r#"    -- The new value of an add is never NULL, so a NULL here is a column masked from this caller.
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

REVOKE ALL ON FUNCTION {rpc}.{function}(text, text, jsonb, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {rpc}.{function}(text, text, jsonb, boolean)
  TO anon, authenticated, service_role;

"#,
        rpc = RPC_SCHEMA,
        function = FUNCTION,
    )
}

/// `items` as the elements of a SQL list: `'a', 'b'`.
fn sql_list(items: &[&str]) -> String {
    items
        .iter()
        .map(|i| quote_literal(i))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The regular expression a registered number type must match: a whole number type, `double
/// precision`, or `numeric` with the precision and scale it may keep.
fn kind_pattern() -> String {
    format!(
        "^({}|numeric(\\(\\d+(,\\d+)?\\))?)$",
        NUMBER_TYPES.join("|")
    )
}
