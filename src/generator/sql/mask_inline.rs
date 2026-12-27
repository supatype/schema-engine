//! Tier 1's inline companions: a field's read rule as one expression the masking extension can place
//! in the caller's query.
//!
//! `can_read_<table>__<column>` runs once per row, and Postgres will not inline it: it reads `FROM`
//! a derived table and carries a `SET`. For a rule that reads another table that is a lookup per
//! row, about a second and a half over a hundred thousand rows. So beside each such function goes
//! `_supatype.mask_inline_<hash>`, the same rule with every read of another table asked of a set
//! helper ([`super::field_rules`]), which `supatype_mask` places in the query itself: the helper
//! then runs once per statement and each row is a hash probe. Nothing else calls a companion.
//!
//! **It is an optimisation the extension may decline.** The labels and the `can_*` functions stay
//! what they were, and an extension that finds no companion, or one it does not accept, calls the
//! function. So a rule with any doubt about it gets none ([`has_companion`]): slow and right, never
//! fast and different.
//!
//! **Found by the function's body.** The hash is of the read function's `prosrc`, so a function
//! that changed, by a push or by hand, can never be answered for by the companion of what it was.
//! Two columns asking the same question share one companion.
//!
//! **Read rules only.** A write function calls the volatile `studio_creates` (`rls`), which looks
//! for the stored row in the latest committed state. A volatile call means something else once it
//! is part of the statement around it, which is why Postgres and the extension both refuse to
//! inline one.

use std::collections::BTreeMap;

use crate::generator::sql::field_rules::{
    reads_table, stored_type, FieldRules, RuleSet, RunsAs, RULE_SCHEMA,
};
use crate::generator::sql::grants::declared_columns;
use crate::generator::sql::rls::{
    field_read_source, grants_on, owner_column, owner_join, qualify_bare_columns, read_test,
};
use crate::managed::{hash_start, ObjectNames};
use crate::parser::accessors::{db_table_name, platform_access};
use crate::parser::ast::{AccessRule, MembershipSource, ModelAst, Operand, SchemaAst};
use crate::sql_quote::{do_block, dollar_quote, quote_ident, quote_literal, quote_qualified};

/// The name every companion starts with, which the masking extension looks for.
pub const MASK_INLINE_PREFIX: &str = "mask_inline_";

/// The dollar tag of the block giving each companion its read function's owner. Statement
/// attribution recognises the block by it.
pub const COMPANION_OWNER_TAG: &str = "mask_inline_owner";

/// Every companion of the schema's read functions, after the set helpers they call. Empty for a
/// schema whose field rules read no other table.
pub fn generate(ast: &SchemaAst, schema: &str) -> String {
    let (sets, companions) = collect(ast, schema);
    if companions.is_empty() {
        return String::new();
    }
    let mut out: String = sets.values().map(RuleSet::create_sql).collect();
    for (name, companion) in &companions {
        out.push_str(&companion.create_sql(name, schema));
    }
    out.push_str(&owners_sql(&companions, schema));
    out
}

/// The set helpers and the companions, each by name.
fn collect<'a>(
    ast: &'a SchemaAst,
    schema: &str,
) -> (BTreeMap<String, RuleSet>, BTreeMap<String, Companion<'a>>) {
    let names = ObjectNames::for_schema(ast);
    let mut sets = BTreeMap::new();
    let mut companions = BTreeMap::new();
    for model in &ast.models {
        let mut rules = FieldRules::new(ast, model, schema, RunsAs::Caller);
        for (column, field) in &platform_access(model).fields {
            let Some(rule) = field.read.as_ref().filter(|r| has_companion(ast, model, r)) else {
                continue;
            };
            let table = db_table_name(model);
            let companion = Companion {
                table,
                read_function: names.field_can_function(table, "read", column),
                test: read_test(&qualify_bare_columns(&rules.expr(rule), table)),
            };
            let source = field_read_source(ast, model, rule, schema);
            companions
                .entry(companion_name(&source))
                .or_insert(companion);
        }
        sets.extend(rules.into_sets());
    }
    (sets, companions)
}

/// `mask_inline_<h>`: the first 32 hex digits of the SHA-256 of the read function's `prosrc`.
fn companion_name(source: &str) -> String {
    format!("{MASK_INLINE_PREFIX}{}", hash_start(source, 32))
}

/// One companion, but for its name.
struct Companion<'a> {
    table: &'a str,
    /// A read function it stands in for: the first column's, where several share it.
    read_function: String,
    test: String,
}

impl Companion<'_> {
    /// The function, whose one parameter is named after the table so `"table"."column"` reads the
    /// row, and its grants. `SECURITY INVOKER` with no `SET`, which are the only terms the
    /// extension takes it on.
    fn create_sql(&self, name: &str, schema: &str) -> String {
        let body = dollar_quote(&format!("\n    SELECT {}\n  ", self.test), "mask");
        format!(
            "CREATE OR REPLACE FUNCTION {function}({parameter} {row})\n  \
             RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS {body};\n{grants}\n",
            function = quote_qualified(RULE_SCHEMA, name),
            parameter = quote_ident(self.table),
            row = quote_qualified(schema, self.table),
            grants = grants_on(&self.signature(RULE_SCHEMA, name, schema)),
        )
    }

    /// `"in_schema"."name"("schema"."table")`: a function taking this companion's row.
    fn signature(&self, in_schema: &str, name: &str, schema: &str) -> String {
        format!(
            "{}({})",
            quote_qualified(in_schema, name),
            quote_qualified(schema, self.table)
        )
    }
}

/// Gives each companion the owner of the read function it stands in for, which the extension
/// requires of it. They differ only where another role made the read function first, since `CREATE
/// OR REPLACE` keeps a function's owner. Where the pushing role may not, a notice says so, and the
/// extension calls the read function.
fn owners_sql(companions: &BTreeMap<String, Companion<'_>>, schema: &str) -> String {
    let pairs: Vec<String> = companions
        .iter()
        .map(|(name, c)| {
            format!(
                "({}, {})",
                quote_literal(&c.signature(RULE_SCHEMA, name, schema)),
                quote_literal(&c.signature(schema, &c.read_function, schema))
            )
        })
        .collect();
    let body = format!(
        "\nDECLARE\n  pair record;\nBEGIN\n\
         \x20 FOR pair IN\n\
         \x20   SELECT c.oid::regprocedure AS companion, r.proowner::regrole AS owner\n\
         \x20     FROM (VALUES {}) AS v(companion, reader)\n\
         \x20     JOIN pg_proc c ON c.oid = v.companion::regprocedure\n\
         \x20     JOIN pg_proc r ON r.oid = v.reader::regprocedure\n\
         \x20    WHERE c.proowner <> r.proowner\n\
         \x20 LOOP\n\
         \x20   EXECUTE format('ALTER FUNCTION %s OWNER TO %s', pair.companion, pair.owner);\n\
         \x20 END LOOP;\n\
         EXCEPTION WHEN insufficient_privilege THEN\n\
         \x20 RAISE NOTICE 'masked columns are checked row by row: %', SQLERRM;\nEND\n",
        pairs.join(",\n                  ")
    );
    format!("{}\n\n", do_block(COMPANION_OWNER_TAG, &body))
}

/// Whether `rule`, read by `model`'s rows, is given a companion: it reads another table, and the
/// expression over the set helpers is certain to answer as the read function does.
pub fn has_companion(ast: &SchemaAst, model: &ModelAst, rule: &AccessRule) -> bool {
    reads_table(ast, model, rule) && reads_the_same(ast, model, rule)
}

/// Whether every part of `rule` answers the same as a companion's expression as in the function.
///
/// The one difference is a name both the row and the table a rule reads have. The function tests
/// the two inside one subquery, where such a name is the read table's and never the row's: a table
/// that is its own source, or an owner link named like a column of the related table. The set
/// helper compares the row's value, so the two would disagree. Operands no model rule may hold are
/// refused rather than trusted.
fn reads_the_same(ast: &SchemaAst, model: &ModelAst, rule: &AccessRule) -> bool {
    match rule {
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().all(|r| reads_the_same(ast, model, r))
        }
        AccessRule::Not { rule } => reads_the_same(ast, model, rule),
        AccessRule::In {
            source: source @ MembershipSource::Rows { table, .. },
            ..
        } => table != db_table_name(model) && source_stands_alone(ast, source),
        AccessRule::Exists { source } => source_stands_alone(ast, source),
        AccessRule::Owner { field } => owner_join(ast, model, field)
            .is_none_or(|join| !has_column(ast, &join.table, &owner_column(model, field))),
        AccessRule::Compare { left, right, .. } => {
            is_model_operand(left) && is_model_operand(right)
        }
        AccessRule::NullCheck { operand, .. } => is_model_operand(operand),
        AccessRule::Matches { .. } | AccessRule::Event { .. } | AccessRule::Payload { .. } => false,
        AccessRule::In { .. }
        | AccessRule::MemberOf { .. }
        | AccessRule::Public
        | AccessRule::Private
        | AccessRule::Authenticated
        | AccessRule::Role { .. } => true,
    }
}

/// Whether the model stored as `table` declares `column`, of any type.
fn has_column(ast: &SchemaAst, table: &str, column: &str) -> bool {
    ast.models
        .iter()
        .filter(|m| db_table_name(m) == table)
        .any(|m| declared_columns(m).iter().any(|c| c == column))
}

/// Whether `operand` is one a model's rule may hold: not a channel's or a bucket's, nor a measure
/// only a constraint takes.
fn is_model_operand(operand: &Operand) -> bool {
    !matches!(
        operand,
        Operand::Param { .. }
            | Operand::Folder { .. }
            | Operand::Length { .. }
            | Operand::ItemCount { .. }
    )
}

/// Whether a set can be read by a helper of its own, with no row to refer to.
fn source_stands_alone(ast: &SchemaAst, source: &MembershipSource) -> bool {
    match source {
        MembershipSource::Rows {
            table,
            filter: Some(filter),
            ..
        } => filter_stands_alone(ast, table, filter),
        _ => true,
    }
}

/// Whether `filter` over `table` means in a set helper what it means inside the read function.
///
/// Two things there are not here: the masked row, which a membership in a junction's filter names
/// ([`crate::generator::sql::rls::rows_filter_sql`]), and the caller's `search_path`, through which
/// an extension's type finds its operators. A helper that needed the first could not be created, and
/// one that needed the second could compare another way.
fn filter_stands_alone(ast: &SchemaAst, table: &str, filter: &AccessRule) -> bool {
    let is_model = || ast.models.iter().any(|m| db_table_name(m) == table);
    let built_in = |column: &str| has_built_in_type(ast, table, column);
    match filter {
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().all(|r| filter_stands_alone(ast, table, r))
        }
        AccessRule::Not { rule } => filter_stands_alone(ast, table, rule),
        AccessRule::In { column, source } => {
            let key_built_in = !matches!(source, MembershipSource::Rows { table, column, .. }
                if !has_built_in_type(ast, table, column));
            is_model() && built_in(column) && key_built_in && source_stands_alone(ast, source)
        }
        AccessRule::Exists { source } => source_stands_alone(ast, source),
        AccessRule::MemberOf { column, .. } => is_model() && built_in(column),
        AccessRule::Compare { left, right, .. } => [left, right].into_iter().all(|side| {
            is_model_operand(side) && !matches!(side, Operand::Column { name } if !built_in(name))
        }),
        AccessRule::NullCheck { operand, .. } => is_model_operand(operand),
        AccessRule::Matches { .. } | AccessRule::Event { .. } | AccessRule::Payload { .. } => false,
        AccessRule::Owner { .. }
        | AccessRule::Public
        | AccessRule::Private
        | AccessRule::Authenticated
        | AccessRule::Role { .. } => true,
    }
}

/// Postgres's own types, as [`stored_type`] spells them without a modifier: their operators are in
/// `pg_catalog`, which every `search_path` reaches.
const BUILT_IN_TYPES: &[&str] = &[
    "bigint",
    "boolean",
    "bytea",
    "char",
    "character varying",
    "cidr",
    "date",
    "double precision",
    "inet",
    "integer",
    "interval",
    "jsonb",
    "macaddr",
    "numeric",
    "smallint",
    "text",
    "time",
    "timestamp",
    "timestamptz",
    "uuid",
    "varchar",
];

/// Whether `column` of `table` is declared as one of [`BUILT_IN_TYPES`], or an array of one.
fn has_built_in_type(ast: &SchemaAst, table: &str, column: &str) -> bool {
    stored_type(ast, table, column).is_some_and(|declared| {
        let base = declared.trim_end_matches("[]");
        let base = base.split('(').next().unwrap_or(base).trim();
        BUILT_IN_TYPES.contains(&base)
    })
}
