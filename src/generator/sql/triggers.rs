//! The trigger layer: the `_platform` functions and the triggers on model tables that keep
//! `updated_at`, slugs and rich text documents right, whoever writes the row, and the write rules
//! (`super::write_rules`) that fix, stamp and inherit columns.
//!
//! Rendered per object since Phase 4.2, because each function and trigger is a ledger object the
//! reconcile creates, replaces and drops on its own: [`shared_functions`], [`model_functions`] and
//! [`model_triggers`] are what the desired set builds from. [`generate`] joins the same pieces
//! into the whole layer, for the `triggers` command and the tests that read it as one script.
//!
//! `schema` is the schema Supatype manages. The trigger targets used to be a literal
//! `"public"."{table}"`, so a project pointed at its own schema attached its `updated_at` and slug
//! triggers to whatever sat in `public` under the same name: someone else's table, on a database
//! Supatype did not create.

use super::key_guard::KeyGuard;
use super::studio_guard::{self, StudioGuard};
use crate::desired::identity::{function_key, quote_if_needed};
use crate::function_path::PINNED_PATH;
use crate::managed::ObjectNames;
use crate::parser::accessors::is_localized;
use crate::parser::ast::{FieldAst, ModelAst, SchemaAst};
use crate::parser::normaliser::{caller_owned_fields, CALLER_ID_DEFAULT};
use crate::sql_quote::{dollar_quote, quote_ident, quote_literal, quote_qualified};
use anyhow::Result;

/// The schema the trigger functions live in.
pub const PLATFORM_SCHEMA: &str = "_platform";

/// The schema itself and what every role needs on it: `BEFORE INSERT`/`UPDATE` triggers run their
/// function as the invoking role (`authenticated`, say), which must be able to reach the schema
/// and execute what it finds there. `EXECUTE` is `PUBLIC`'s by default on a new function; the
/// default-privileges line keeps that so on a database whose defaults were changed, and the grant
/// on all functions covers the ones already there.
pub fn platform_schema_sql() -> String {
    format!(
        "CREATE SCHEMA IF NOT EXISTS {PLATFORM_SCHEMA};\n\
         GRANT USAGE ON SCHEMA {PLATFORM_SCHEMA} TO PUBLIC;\n\
         ALTER DEFAULT PRIVILEGES IN SCHEMA {PLATFORM_SCHEMA} GRANT EXECUTE ON FUNCTIONS TO PUBLIC;\n\
         GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA {PLATFORM_SCHEMA} TO PUBLIC;\n"
    )
}

/// One `_platform` function, held as the parts the catalog reports (`DbFunction`) so the desired
/// set predicts a live function's structure exactly, and rendered from them.
#[derive(Debug, Clone)]
pub struct TriggerFunction {
    pub name: String,
    /// The declared argument list, as written in the `CREATE`.
    pub args: &'static str,
    /// The return type as `pg_get_function_result` spells it.
    pub returns: &'static str,
    /// `pg_proc.provolatile`: `i`, `s` or `v`.
    pub volatility: char,
    /// The body between the dollar quotes, verbatim.
    pub body: String,
    /// The path the body runs under, for one that calls an extension's function: resolved when
    /// it runs, so the writer's own path would otherwise decide whether it is found.
    pub search_path: Option<&'static str>,
    /// Runs as its owner, for a body that reads a table the writer may hold nothing on.
    pub security_definer: bool,
}

impl TriggerFunction {
    /// `name(types)`, the ledger's name for a function (`crate::desired::identity`).
    pub fn key_name(&self) -> String {
        function_key(&self.name, self.args)
    }

    /// `_platform.name`, as a trigger's `EXECUTE FUNCTION` names it and the catalog reports it:
    /// quoted only when Postgres would quote it, so a name made from a table holding a quote is
    /// still one identifier.
    pub fn qualified(&self) -> String {
        qualified_function(&self.name)
    }

    pub fn create_sql(&self) -> String {
        let volatility = match self.volatility {
            'i' => " IMMUTABLE",
            's' => " STABLE",
            _ => "",
        };
        let path = self
            .search_path
            .map(|p| format!(" SET search_path = {p}"))
            .unwrap_or_default();
        let definer = if self.security_definer {
            " SECURITY DEFINER"
        } else {
            ""
        };
        format!(
            "CREATE OR REPLACE FUNCTION {}({})\nRETURNS {} AS {} LANGUAGE plpgsql{volatility}{definer}{path};\n",
            self.qualified(),
            self.args,
            self.returns.to_ascii_uppercase(),
            dollar_quote(&self.body, "")
        )
    }
}

/// One `FOR EACH ROW` trigger on a model table, `BEFORE` the write unless [`Self::after`].
#[derive(Debug, Clone, Default)]
pub struct ModelTrigger {
    pub table: String,
    pub name: String,
    /// `INSERT`, `UPDATE`, in the order `pg_trigger` reports them.
    pub events: &'static [&'static str],
    /// The columns of `UPDATE OF`, for a trigger only a change to them enters; empty for any.
    pub columns: Vec<String>,
    /// The function it runs, one of this module's, by bare name.
    pub function: String,
    /// The `WHEN` condition, for a trigger only some writers enter.
    pub when: Option<String>,
    /// Created `ENABLE ALWAYS`, so it fires under `session_replication_role = replica` too.
    pub always: bool,
    /// Fired `AFTER` the write, on the row as stored, rather than `BEFORE` it.
    pub after: bool,
}

impl ModelTrigger {
    /// `BEFORE` or `AFTER`, as `pg_trigger` reports the timing.
    pub fn timing(&self) -> &'static str {
        if self.after {
            "AFTER"
        } else {
            "BEFORE"
        }
    }

    /// `_platform.name`, as the catalog reports the function a trigger runs.
    pub fn qualified_function(&self) -> String {
        qualified_function(&self.function)
    }

    /// The events as written after the timing: `UPDATE OF "a", "b"` when columns are named.
    fn events_sql(&self) -> String {
        if self.columns.is_empty() {
            return self.events.join(" OR ");
        }
        let columns = self
            .columns
            .iter()
            .map(|c| quote_ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        format!("UPDATE OF {columns}")
    }

    pub fn create_sql(&self, schema: &str) -> String {
        let when = self
            .when
            .as_ref()
            .map(|c| format!("\nWHEN ({c})"))
            .unwrap_or_default();
        let always = if self.always {
            format!(
                "ALTER TABLE {} ENABLE ALWAYS TRIGGER {};\n",
                quote_qualified(schema, &self.table),
                quote_ident(&self.name)
            )
        } else {
            String::new()
        };
        format!(
            "CREATE OR REPLACE TRIGGER {}\n{} {} ON {}\nFOR EACH ROW{when} EXECUTE FUNCTION {}();\n{always}",
            quote_ident(&self.name),
            self.timing(),
            self.events_sql(),
            quote_qualified(schema, &self.table),
            self.qualified_function()
        )
    }
}

/// `_platform.<name>` for one of this module's functions, the name spelled as the catalog spells it.
fn qualified_function(name: &str) -> String {
    format!("{PLATFORM_SCHEMA}.{}", quote_if_needed(name))
}

/// The functions every push has, whatever the schema declares: shared by every model's
/// `updated_at` trigger and every slug function.
pub fn shared_functions() -> Vec<TriggerFunction> {
    vec![
        TriggerFunction {
            name: "set_updated_at".into(),
            args: "",
            returns: "trigger",
            volatility: 'v',
            body: "\nBEGIN\n  NEW.updated_at = NOW();\n  RETURN NEW;\nEND;\n".into(),
            search_path: None,
            security_definer: false,
        },
        // Portable: Unicode via unaccent, then the regexps. `unaccent` is found through the
        // function's own path, in `extensions` or where an older engine left it, whatever path the
        // row's writer has.
        TriggerFunction {
            name: "slugify".into(),
            args: "val TEXT",
            returns: "text",
            volatility: 'i',
            body: "\nBEGIN\n  RETURN lower(\n    regexp_replace(\n      regexp_replace(\n        unaccent(trim(val)),\n        '[^a-zA-Z0-9\\s-]', '', 'g'\n      ),\n      '[\\s-]+', '-', 'g'\n    )\n  );\nEND;\n".into(),
            search_path: Some(super::extensions::OBJECT_SEARCH_PATH),
            security_definer: false,
        },
    ]
}

fn needs_updated_at(model: &ModelAst) -> bool {
    model.options.timestamps
        || model.fields.contains_key("updatedAt")
        || model.fields.contains_key("updated_at")
}

/// The body of the function that fills a localized slug from its source, a locale at a time by the
/// same rules a plain slug is filled by. A source in one language is the default locale's.
fn localized_slug_body(slug: &str, source: &str, source_localized: bool, locale: &str) -> String {
    let map = |row: &str| {
        if source_localized {
            format!("{row}.{source}")
        } else {
            format!(
                "jsonb_build_object({}, {row}.{source}::TEXT)",
                quote_literal(locale)
            )
        }
    };
    let (new_source, old_source) = (map("NEW"), map("OLD"));
    format!(
        "\nDECLARE\n  source jsonb := {new_source};\n  was jsonb;\n  slugs jsonb := COALESCE(NEW.{slug}, '{{}}'::jsonb);\n  locale text;\nBEGIN\n  IF jsonb_typeof(source) IS DISTINCT FROM 'object' OR jsonb_typeof(slugs) <> 'object' THEN\n    RETURN NEW;\n  END IF;\n  IF TG_OP = 'UPDATE' THEN\n    was := {old_source};\n  END IF;\n  FOR locale IN SELECT jsonb_object_keys(source) LOOP\n    IF source ->> locale IS NOT NULL AND (\n      COALESCE(BTRIM(slugs ->> locale), '') = ''\n      OR (TG_OP = 'UPDATE'\n          AND source ->> locale IS DISTINCT FROM was ->> locale\n          AND OLD.{slug} ->> locale = {PLATFORM_SCHEMA}.slugify(was ->> locale))\n    ) THEN\n      slugs := slugs || jsonb_build_object(locale, {PLATFORM_SCHEMA}.slugify(source ->> locale));\n    END IF;\n  END LOOP;\n  IF slugs <> '{{}}'::jsonb THEN\n    NEW.{slug} := slugs;\n  END IF;\n  RETURN NEW;\nEND;\n"
    )
}

pub(crate) fn slug_fields(model: &ModelAst) -> impl Iterator<Item = (&String, &str)> {
    model.fields.iter().filter_map(|(name, field)| match field {
        FieldAst::Slug(slug) => Some((name, slug.from.as_str())),
        _ => None,
    })
}

/// The body of the function that fills `slug` from `source`.
fn slug_body(ast: &SchemaAst, model: &ModelAst, slug: &str, source: &str) -> String {
    let localized = |field: &str| model.fields.get(field).is_some_and(is_localized);
    let locale = ast.effective_default_locale();
    let (slug_column, source_column) = (quote_ident(slug), quote_ident(source));
    if localized(slug) {
        return localized_slug_body(&slug_column, &source_column, localized(source), locale);
    }
    // A plain slug of a localized source is made from its text in one language, not from the
    // locale map's JSON.
    let text = |row: &str| {
        let column = format!("{row}.{source_column}");
        if localized(source) {
            super::localized::text_in_one_locale(&column, locale)
        } else {
            format!("{column}::TEXT")
        }
    };
    format!(
        "\nBEGIN\n  IF NEW.{slug} IS NULL OR BTRIM(NEW.{slug}::TEXT) = '' THEN\n    NEW.{slug} = {PLATFORM_SCHEMA}.slugify({new_text});\n  ELSIF TG_OP = 'UPDATE' THEN\n    IF NEW.{source} IS DISTINCT FROM OLD.{source} THEN\n      IF OLD.{slug} IS NOT DISTINCT FROM {PLATFORM_SCHEMA}.slugify({old_text}) THEN\n        NEW.{slug} = {PLATFORM_SCHEMA}.slugify({new_text});\n      END IF;\n    END IF;\n  END IF;\n  RETURN NEW;\nEND;\n",
        slug = slug_column,
        source = source_column,
        new_text = text("NEW"),
        old_text = text("OLD"),
    )
}

/// The rich text columns, with the localized flag: a localized column holds one document per
/// locale, and normalising the map as though it were the document loses every locale.
fn rich_text_fields(model: &ModelAst) -> Vec<(&str, bool)> {
    model
        .fields
        .iter()
        .filter(|(_, field)| matches!(field, FieldAst::RichText(_)))
        .map(|(name, field)| (name.as_str(), super::column_conversion::is_localised(field)))
        .collect()
}

/// The functions a model's own triggers run: one per slug field, one for all its rich text.
///
/// Their names (`set_{table}_{slug}`, `normalise_{table}_rich_text`) are [`ObjectNames`]'s,
/// fitted to 63 bytes and folded to lower case because [`TriggerFunction::create_sql`] writes the
/// name unquoted, so Postgres stores it folded: a `probeSlug` field kept as written was keyed
/// `set_probe_all_probeSlug` against the catalog's `set_probe_all_probeslug`, and the push could
/// not find the function it had just created.
pub fn model_functions(
    ast: &SchemaAst,
    model: &ModelAst,
    names: &ObjectNames,
    schema: &str,
) -> Vec<TriggerFunction> {
    let table = model.table_name();
    // An empty or NULL slug is filled from its source on every write, not only on insert:
    // `publish` moves a version into the live row with an UPDATE, and a version saved with an
    // empty slug was refused by a required column. A slug that is set is never overwritten, except
    // that one still derived from its source follows a renamed source.
    let mut out: Vec<TriggerFunction> = slug_fields(model)
        .map(|(slug_field, source_field)| TriggerFunction {
            name: names.slug_function(table, slug_field),
            args: "",
            returns: "trigger",
            volatility: 'v',
            body: slug_body(ast, model, slug_field, source_field),
            search_path: None,
            security_definer: false,
        })
        .collect();

    // Keep a rich text column holding a Lexical document, whoever writes to it. The column is
    // JSONB with no check, so `'"hello"'::jsonb` is accepted while the generated types say the
    // column is a document; wrapping in the seed executor or the API fixes those writers and not
    // the *read* type, which is the claim. A trigger holds for every writer. The expression is
    // `lexical_normalise_expr`, the one the `text -> richText` migration uses, so there is no
    // second wrapping to drift from the first. One trigger per table, not per column.
    let rich_text = rich_text_fields(model);
    if !rich_text.is_empty() {
        let assignments: String = rich_text
            .iter()
            .map(|(field, localised)| {
                let column = format!("NEW.{}", quote_ident(field));
                format!(
                    "  {column} := {};\n",
                    super::column_conversion::lexical_normalise_expr(&column, *localised)
                )
            })
            .collect();
        out.push(TriggerFunction {
            name: names.rich_text_function(table),
            args: "",
            returns: "trigger",
            volatility: 'v',
            body: format!("\nBEGIN\n{assignments}  RETURN NEW;\nEND;\n"),
            search_path: None,
            security_definer: false,
        });
    }
    // An insert that leaves a caller-owned column empty, with nobody signed in, fails the NOT NULL
    // constraint with a message that says nothing of why. This says why. SQLSTATE 23502 is the
    // constraint's own, so everything that classifies the error by code still does.
    for field in caller_owned_fields(model) {
        let table_literal = quote_literal(table);
        let column_literal = quote_literal(&field);
        let message = quote_literal(&format!(
            "{field} is required when inserting into {table} without a signed-in user"
        ));
        let detail = quote_literal(&format!(
            "the database fills {field} from the signed-in user, and this request has none"
        ));
        let hint = quote_literal(&format!(
            "set {field} to the owning user's id, for example in a server script using the service role key"
        ));
        out.push(TriggerFunction {
            name: names.owner_required_function(table, &field),
            args: "",
            returns: "trigger",
            volatility: 'v',
            body: format!(
                "\nBEGIN\n  IF NEW.{column} IS NULL AND {CALLER_ID_DEFAULT} IS NULL THEN\n    RAISE EXCEPTION USING\n      ERRCODE = '23502',\n      MESSAGE = {message},\n      DETAIL = {detail},\n      HINT = {hint},\n      TABLE = {table_literal},\n      COLUMN = {column_literal};\n  END IF;\n  RETURN NEW;\nEND;\n",
                column = quote_ident(&field),
            ),
            search_path: None,
            security_definer: false,
        });
    }
    out.extend(studio_guard_function(model, names, schema));
    out.extend(key_guard(model, names).map(|(function, _)| function));
    out.extend(super::write_rules::functions(ast, model, names, schema));
    out
}

/// The triggers on a model's table.
pub fn model_triggers(ast: &SchemaAst, model: &ModelAst, names: &ObjectNames) -> Vec<ModelTrigger> {
    let table = model.table_name();
    let mut out = Vec::new();
    if needs_updated_at(model) {
        out.push(ModelTrigger {
            table: table.to_string(),
            name: names.updated_at_trigger(table),
            events: &["UPDATE"],
            function: "set_updated_at".into(),
            ..Default::default()
        });
    }
    for (slug_field, _) in slug_fields(model) {
        out.push(ModelTrigger {
            table: table.to_string(),
            name: names.slug_trigger(table, slug_field),
            events: &["INSERT", "UPDATE"],
            function: names.slug_function(table, slug_field),
            ..Default::default()
        });
    }
    for field in caller_owned_fields(model) {
        out.push(ModelTrigger {
            table: table.to_string(),
            name: names.owner_required_trigger(table, &field),
            events: &["INSERT"],
            function: names.owner_required_function(table, &field),
            ..Default::default()
        });
    }
    if !rich_text_fields(model).is_empty() {
        out.push(ModelTrigger {
            table: table.to_string(),
            name: names.rich_text_trigger(table),
            events: &["INSERT", "UPDATE"],
            function: names.rich_text_function(table),
            ..Default::default()
        });
    }
    out.extend(studio_guard_trigger(model, names));
    out.extend(key_guard(model, names).map(|(_, trigger)| trigger));
    out.extend(super::write_rules::triggers(ast, model, names));
    out
}

/// A model's key guard ([`KeyGuard`]), when its key is one a caller types: the function that
/// refuses, and the trigger running it, `BEFORE UPDATE OF` the key columns for every writer and
/// entered only when one of them differs from the stored row.
///
/// The function is not `SECURITY DEFINER`: it reads nothing, only refuses. The path is pinned all
/// the same, so nothing it runs resolves through the writer's own.
fn key_guard(model: &ModelAst, names: &ObjectNames) -> Option<(TriggerFunction, ModelTrigger)> {
    let table = model.table_name();
    let guard = KeyGuard::of(model)?;
    let function = TriggerFunction {
        name: names.key_guard_function(table),
        args: "",
        returns: "trigger",
        volatility: 'v',
        body: guard.function_body(table),
        search_path: Some(PINNED_PATH),
        security_definer: false,
    };
    let trigger = ModelTrigger {
        table: table.to_string(),
        name: names.key_guard_trigger(table),
        events: &["UPDATE"],
        columns: guard.columns().to_vec(),
        function: names.key_guard_function(table),
        when: Some(guard.trigger_condition()),
        always: false,
        after: false,
    };
    Some((function, trigger))
}

/// The function behind a model's Studio guard ([`StudioGuard`]), when it has columns to protect.
///
/// `SECURITY DEFINER` because telling an upsert meeting a stored record from a create reads the
/// table, and under tier 2 the API roles hold nothing on it. With a pinned path, so a definer
/// resolves nothing a writer could plant: everything it calls is in `pg_catalog` or qualified.
fn studio_guard_function(
    model: &ModelAst,
    names: &ObjectNames,
    schema: &str,
) -> Option<TriggerFunction> {
    let table = model.table_name();
    let guard = StudioGuard::of(model)?;
    Some(TriggerFunction {
        name: names.studio_guard_function(table),
        args: "",
        returns: "trigger",
        volatility: 'v',
        body: guard.function_body(schema, table),
        search_path: Some(PINNED_PATH),
        security_definer: true,
    })
}

/// The trigger running [`studio_guard_function`], entered only by a Studio editor's write.
fn studio_guard_trigger(model: &ModelAst, names: &ObjectNames) -> Option<ModelTrigger> {
    let table = model.table_name();
    StudioGuard::of(model)?;
    Some(ModelTrigger {
        table: table.to_string(),
        name: names.studio_guard_trigger(table),
        events: &["INSERT", "UPDATE"],
        function: names.studio_guard_function(table),
        when: Some(studio_guard::trigger_condition()),
        ..Default::default()
    })
}

/// The whole layer as one script: the schema, every function, then every trigger. What a push
/// applies piece by piece through the reconcile.
pub fn generate(ast: &SchemaAst, schema: &str) -> Result<String> {
    let mut out = platform_schema_sql();
    out.push_str(&format!(
        "\n{}\n{}\n\n",
        super::extensions::schema_sql(),
        super::extensions::create_sql("unaccent")
    ));
    let names = ObjectNames::for_schema(ast);
    let functions = shared_functions().into_iter().chain(
        ast.models
            .iter()
            .flat_map(|m| model_functions(ast, m, &names, schema)),
    );
    for function in functions {
        out.push_str(&function.create_sql());
        out.push('\n');
    }
    for trigger in ast
        .models
        .iter()
        .flat_map(|m| model_triggers(ast, m, &names))
    {
        out.push_str(&trigger.create_sql(schema));
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name a model's function is keyed and called by is the one Postgres stores for the
    /// unquoted `CREATE`, so a camelCase field or table cannot split the two apart.
    #[test]
    fn a_model_function_is_named_as_postgres_folds_it() {
        let names = ObjectNames::default();
        assert_eq!(
            names.slug_function("probe_all", "probeSlug"),
            "set_probe_all_probeslug"
        );
        assert_eq!(
            names.rich_text_function("BlogPosts"),
            "normalise_blogposts_rich_text"
        );
    }
}
