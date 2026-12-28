//! The SQL that says whether a `Blocks` column, or a rich text column that allows blocks, holds
//! only the blocks its schema declares, at every level of nesting.
//!
//! Each such column gets one function, `_supatype.blocks_<table>_<column>_valid(value jsonb)`, and
//! its column `CHECK` calls it. It is built as `topic_validator` is: a pure `jsonb` expression over
//! `$1`, every name and literal through `quote_literal`, reading only `pg_catalog`, so it runs under
//! the pinned path of [`crate::function_path`]. The function is `IMMUTABLE`, which a `CHECK` needs.
//!
//! **What is checked.** A `Blocks` value is an array whose every element is an object with a string
//! `type` named in that level's union and an object `data`. A rich text value is a Lexical document:
//! every node of type `supatype-block` anywhere under `root` must carry a `block` that is such an
//! entry. Other nodes are left alone. Where a block's `data` holds a nested `Blocks` field or a rich
//! text field with blocks, that value is checked against that field's own union, to the depth the
//! parser allows. A column or nested field that is localized is checked once per locale. A SQL
//! `NULL` or JSON `null` passes, as does an absent or `null` nested field: what a field's value
//! holds, apart from nested blocks, stays unchecked.
//!
//! **Why a recursive CTE for rich text.** The nodes of a document nest through `children`, to any
//! depth, and a block's own `data` can hold another document with another union. `jsonpath`'s
//! `$.**` would visit that inner document as well and judge it by the outer union, and it cannot be
//! told to skip `block`. A recursive CTE that follows `children` only visits exactly the document's
//! own nodes.
//!
//! **Guards are `CASE`, not `AND`.** `jsonb_array_elements` and `jsonb_each` raise on a value of
//! the wrong type, and SQL does not promise to evaluate `AND` left to right.

use crate::function_path::PINNED_PATH;
use crate::generator::sql::constraint_helpers::HELPER_SCHEMA;
use crate::managed::{make_object_name, short_hash};
use crate::parser::accessors::column_names_for;
use crate::parser::ast::{BlockDefinitionAst, FieldAst, ModelAst, ScalarFieldAst, SchemaAst};
use crate::parser::blocks::union_of;
use crate::sql_quote::{dollar_quote, quote_ident, quote_literal, quote_qualified};

/// The node type a block has inside a rich text document.
const BLOCK_NODE_TYPE: &str = "supatype-block";

/// The union a column holds and how it holds it, when the field needs a validator at all.
struct Shape<'a> {
    blocks: &'a [BlockDefinitionAst],
    rich_text: bool,
    localized: bool,
}

fn shape_of(field: &FieldAst) -> Option<Shape<'_>> {
    let blocks = union_of(field).filter(|b| !b.is_empty())?;
    let (rich_text, localized) = match field {
        FieldAst::Blocks(f) => (false, f.localized),
        FieldAst::RichText(f) => (true, f.localized),
        _ => return None,
    };
    Some(Shape {
        blocks,
        rich_text,
        localized,
    })
}

/// Whether `field` is held to a block union by a validator. Builds nothing.
pub fn has_validator(field: &FieldAst) -> bool {
    shape_of(field).is_some()
}

/// A column's validator: the function's name and the boolean expression over `$1` it returns. Built
/// once per column, from one rendering of the expression, because the name carries a hash of it.
struct Validator {
    name: String,
    expr: String,
}

impl Validator {
    /// The name ends in a short hash of the function body, so a changed union is a changed name: the
    /// column's `CHECK` text changes with it, the differ re-adds the constraint, and the rows
    /// already stored are validated again. The function an earlier shape had is no longer desired,
    /// so the same push drops it.
    fn of(table: &str, column: &str, shape: &Shape<'_>) -> Self {
        let expr = validator_expr(shape);
        let name = make_object_name(
            &format!("blocks_{table}"),
            Some(column),
            &format!("valid_{}", short_hash(&expr)),
        );
        Self { name, expr }
    }

    fn qualified_name(&self) -> String {
        quote_qualified(HELPER_SCHEMA, &self.name)
    }
}

/// The call a column's `CHECK` makes, or `None` for a field that declares no blocks.
pub fn check_call(table: &str, column: &str, field: &FieldAst) -> Option<String> {
    Some(call_of(table, column, &shape_of(field)?))
}

/// [`check_call`] for a column def that has the field's scalar (a `Blocks` column is given one that
/// carries its blocks) and not the `FieldAst`.
pub fn scalar_check_call(
    table: &str,
    column: &str,
    f: &ScalarFieldAst,
    rich_text: bool,
) -> Option<String> {
    if f.blocks.is_empty() {
        return None;
    }
    let shape = Shape {
        blocks: &f.blocks,
        rich_text,
        localized: f.localized,
    };
    Some(call_of(table, column, &shape))
}

fn call_of(table: &str, column: &str, shape: &Shape<'_>) -> String {
    format!(
        "{}({})",
        Validator::of(table, column, shape).qualified_name(),
        quote_ident(column)
    )
}

/// `CREATE OR REPLACE` for the validator of every such column of every model, safe to run on each
/// push, and empty when no model has one. Emitted before any table DDL: a `CHECK` that calls a
/// function is validated when the table is created.
pub fn generate(ast: &SchemaAst) -> String {
    let functions: Vec<String> = ast.models.iter().flat_map(model_functions).collect();
    if functions.is_empty() {
        return String::new();
    }
    format!(
        "-- Blocks validators (idempotent)\nCREATE SCHEMA IF NOT EXISTS {HELPER_SCHEMA};\n\n{}\n",
        functions.join("\n\n")
    )
}

fn model_functions(model: &ModelAst) -> Vec<String> {
    let table = model.table_name();
    let mut out = Vec::new();
    for (name, field) in &model.fields {
        let Some(shape) = shape_of(field) else {
            continue;
        };
        for column in column_names_for(name, field) {
            let validator = Validator::of(table, &column, &shape);
            let function = validator.qualified_name();
            let body = format!("\n  SELECT {};\n", validator.expr);
            out.push(format!(
                "CREATE OR REPLACE FUNCTION {function}(value jsonb)\n\
                 RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE SET search_path = {PINNED_PATH} AS {};",
                dollar_quote(&body, "blocks")
            ));
        }
    }
    out
}

/// The boolean expression over `$1` that is true when the column's value is as declared.
fn validator_expr(shape: &Shape<'_>) -> String {
    let mut gen = Gen { next: 0 };
    let inner = gen.value(shape, "$1");
    format!("$1 IS NULL OR jsonb_typeof($1) = 'null' OR COALESCE(({inner}), FALSE)")
}

/// Hands out the aliases of subqueries, so a nested one never shadows the one around it.
struct Gen {
    next: usize,
}

impl Gen {
    fn alias(&mut self, stem: &str) -> String {
        self.next += 1;
        format!("{stem}{}", self.next)
    }

    /// `value` as the shape says: per locale where it is localized, else as one document or array.
    fn value(&mut self, shape: &Shape<'_>, value: &str) -> String {
        if !shape.localized {
            return self.unlocalized(shape, value);
        }
        let (each, locale) = (self.alias("l"), self.alias("v"));
        let ok = self.unlocalized(shape, &format!("{each}.{locale}"));
        format!(
            "CASE WHEN jsonb_typeof({value}) = 'object' THEN NOT EXISTS (SELECT 1 FROM \
             jsonb_each({value}) AS {each}(k, {locale}) WHERE jsonb_typeof({each}.{locale}) <> \
             'null' AND NOT COALESCE(({ok}), FALSE)) ELSE FALSE END"
        )
    }

    fn unlocalized(&mut self, shape: &Shape<'_>, value: &str) -> String {
        if shape.rich_text {
            self.document(shape.blocks, value)
        } else {
            self.array(shape.blocks, value)
        }
    }

    fn array(&mut self, blocks: &[BlockDefinitionAst], value: &str) -> String {
        let element = self.alias("e");
        let entry = self.entry(blocks, &format!("{element}.x"));
        format!(
            "CASE WHEN jsonb_typeof({value}) = 'array' THEN NOT EXISTS (SELECT 1 FROM \
             jsonb_array_elements({value}) AS {element}(x) WHERE NOT COALESCE(({entry}), FALSE)) \
             ELSE FALSE END"
        )
    }

    /// Every `supatype-block` node reached through `children` from `root` holds a valid entry. A
    /// value with no `root` object has no nodes, so nothing in it is a block to refuse.
    fn document(&mut self, blocks: &[BlockDefinitionAst], value: &str) -> String {
        let (nodes, child) = (self.alias("n"), self.alias("c"));
        let entry = self.entry(blocks, &format!("{nodes}.node -> 'block'"));
        let kind = quote_literal(BLOCK_NODE_TYPE);
        format!(
            "CASE WHEN jsonb_typeof({value} -> 'root') = 'object' THEN (WITH RECURSIVE \
             {nodes}(node) AS (SELECT {value} -> 'root' UNION ALL SELECT {child}.c FROM {nodes}, \
             jsonb_array_elements(CASE WHEN jsonb_typeof({nodes}.node -> 'children') = 'array' \
             THEN {nodes}.node -> 'children' ELSE '[]'::jsonb END) AS {child}(c) WHERE \
             jsonb_typeof({child}.c) = 'object') SELECT NOT EXISTS (SELECT 1 FROM {nodes} WHERE \
             {nodes}.node ->> 'type' = {kind} AND NOT COALESCE(({entry}), FALSE))) ELSE TRUE END"
        )
    }

    /// `entry` is an object with a string `type` in the union and an object `data`, and each nested
    /// union in `data` holds what its own declaration allows.
    fn entry(&mut self, blocks: &[BlockDefinitionAst], entry: &str) -> String {
        let names = blocks
            .iter()
            .map(|b| quote_literal(&b.name))
            .collect::<Vec<_>>()
            .join(", ");
        let mut arms = String::new();
        for block in blocks {
            let nested = self.nested_fields(block, &format!("({entry} -> 'data')"));
            if !nested.is_empty() {
                arms.push_str(&format!(
                    " WHEN {} THEN {}",
                    quote_literal(&block.name),
                    nested.join(" AND ")
                ));
            }
        }
        let by_type = if arms.is_empty() {
            "TRUE".to_string()
        } else {
            format!("CASE ({entry} ->> 'type'){arms} ELSE TRUE END")
        };
        format!(
            "jsonb_typeof({entry}) = 'object' AND jsonb_typeof({entry} -> 'type') = 'string' AND \
             jsonb_typeof({entry} -> 'data') = 'object' AND ({entry} ->> 'type') IN ({names}) AND \
             ({by_type})"
        )
    }

    /// One condition per field of `block` that holds blocks: absent or null, or valid.
    fn nested_fields(&mut self, block: &BlockDefinitionAst, data: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (name, field) in &block.fields {
            let Some(shape) = shape_of(field) else {
                continue;
            };
            let member = format!("({data} -> {})", quote_literal(name));
            let ok = self.value(&shape, &member);
            out.push(format!(
                "({member} IS NULL OR jsonb_typeof({member}) = 'null' OR COALESCE(({ok}), FALSE))"
            ));
        }
        out
    }
}
