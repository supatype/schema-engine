//! The TypeScript seed builder, rendered from the language-neutral description.
//!
//! What this file emits is **types plus a manifest**, not an implementation. The runtime
//! that collects operations into an IR is written once, by hand, in `@supatype/cli/seed`;
//! everything generated here is the part that differs per schema. That split is what keeps
//! the six follow-up languages to a renderer each rather than a runtime each, and it is
//! why the generated module is cheap enough to be gitignored and rebuilt on install.
//!
//! **Why the types earn their place.** A seed builder that typed every id as `string` would
//! compile `{ connect: { id: someEvent.id } }` where the column wants an organiser, and the
//! mistake would surface as a foreign-key violation against a fixture. So a reference
//! carries the column it came from in its type, and a `where` accepts only the columns that
//! identify a row. Both are free at runtime: the brand is an optional phantom property, so
//! a literal id still assigns.
//!
//! The one thing this cannot check is itself. The emitted module is asserted here by
//! structure; that it type-checks is proven where it is compiled against the runtime, in
//! the acceptance app.

use super::types::{blocks_ts_type, declarations, BUTTON_TYPES, JSON_TYPE, STORAGE_REFERENCE_TYPE};
use crate::generator::seed_model::{
    describe, RelationKind, ScalarKind, SeedColumn, SeedModel, SeedRelation,
};
use crate::parser::ast::{FieldAst, SchemaAst};
use anyhow::Result;

/// The module every generated builder leans on.
const RUNTIME: &str = "@supatype/cli/seed";

/// Render the builder for `ast`.
pub fn generate(ast: &SchemaAst) -> Result<String> {
    let schema = describe(ast);
    // In the order the schema declares them, the same as every other generated file. The AST
    // keeps what `schema/index.ts` says, so a builder read top to bottom reads like the schema
    // it came from.
    let models = schema.models.clone();

    let mut body = String::new();
    for model in &models {
        body.push_str(&render_model(model, &models));
    }
    body.push_str(&render_conditions(&models));
    let manifest = render_manifest(&models);

    // The registry is not consulted: inside `declare module` a name resolves against the
    // runtime's own exports first, so what it names is never this file's import.
    let mut out = preamble(&schema.fingerprint, &[&body, &manifest]);
    out.push_str(&body);
    out.push_str(&render_registry(&models));
    out.push_str(&manifest);
    Ok(out)
}

// --- The fixed part ---

/// What the generated file may import from the runtime, in the order it lists them.
///
/// `ModelApi` is not among them although the registry writes it: the registry is a module
/// augmentation, where the name resolves to the runtime's own export, so an import of it was
/// never used and failed `noUnusedLocals` (0.9.1 release test, S39).
const IMPORTS: [&str; 5] = [
    "ConditionMatch",
    "DefaultExpr",
    "ModelManifest",
    "Predicate",
    "TimeExpr",
];

/// The helper types the generated file may declare, each with its documentation.
const HELPERS: [(&str, &str); 5] = [
    (
        "Branded",
        "/**
 * A value tagged with the column it came from.
 *
 * The tag is an optional phantom property, so a plain literal still assigns and only
 * another model's reference does not: `{ connect: { id: someEvent.id } }` will not
 * compile where an organiser is wanted.
 */
type Branded<T, M extends string> = T & { readonly __supatype?: M }
",
    ),
    (
        "SeedJson",
        "/** Anything JSON holds, for the columns that hold it. */
type SeedJson =
  | string
  | number
  | boolean
  | null
  | { [key: string]: SeedJson | undefined }
  | SeedJson[]
",
    ),
    (
        "SeedStorage",
        "/** What `storage.upload()` produces, and the bucket it went to. */
type SeedStorage = { bucket: string; path: string }
",
    ),
    (
        "LocalizedValue",
        "/** One value per locale, as a localized column or block field holds it. */
type LocalizedValue<T> = { [locale: string]: T }
",
    ),
    (
        "SeedRichText",
        "/**
 * A Lexical document, the same type the Row types use for a rich text column.
 *
 * A structural stand-in refused both a `SerializedEditorState` and a full literal document. A
 * rich text column also accepts a plain string, which a trigger normalises into one of these on
 * the way in, so prose can be written as prose and a read always returns the document.
 */
type SeedRichText = SerializedEditorState
",
    ),
];

/// The helper types `database.ts` also declares: the same declarations, written here without
/// `export`.
const SHARED_HELPERS: [(&str, &[&str]); 3] = [
    ("Json", JSON_TYPE),
    ("Button", BUTTON_TYPES),
    ("StorageReference", STORAGE_REFERENCE_TYPE),
];

/// Whether `text` names `name` as a whole identifier, not as part of a longer one.
fn mentions(text: &str, name: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(ident) && !after.is_some_and(ident)
    })
}

/// The fixed part, declaring only the imports and helpers the `rest` of the file uses.
///
/// A project whose type check sets `noUnusedLocals` includes this file, and failed on it with
/// TS6196 for every helper its schema had no column for (0.9.1 release test, S39). The rest
/// is scanned part by part rather than joined, which would copy the whole file once more.
fn preamble(fingerprint: &str, rest: &[&str]) -> String {
    let used = |name: &str| rest.iter().any(|part| mentions(part, name));
    let mut out = String::from(PREAMBLE_HEADER);
    let mut imports = IMPORTS.iter().filter(|name| used(name)).peekable();
    if imports.peek().is_some() {
        out.push_str("import type {\n");
        for name in imports {
            out.push_str("  ");
            out.push_str(name);
            out.push_str(",\n");
        }
        out.push_str("} from \"");
        out.push_str(RUNTIME);
        out.push_str("\"\n\n");
    }
    if used("SeedRichText") {
        out.push_str(LEXICAL_IMPORT);
    }
    out.push_str(&fixed_exports(fingerprint));
    for (_, declaration) in HELPERS.iter().filter(|(name, _)| used(name)) {
        out.push_str(declaration);
        out.push('\n');
    }
    for (_, shared) in SHARED_HELPERS.iter().filter(|(name, _)| used(name)) {
        out.push_str(&declarations(shared, ""));
        out.push('\n');
    }
    out
}

/// Where the rich text document type comes from: the package the Row types import it from.
const LEXICAL_IMPORT: &str =
    "import type { SerializedEditorState } from \"@supatype/types/lexical\"\n\n";

const PREAMBLE_HEADER: &str = "// Generated by supatype-engine. Do not edit manually.
//
// Rebuilt by `supatype generate`, which needs no database and no running stack, so this
// file is gitignored and produced on install rather than committed.

";

/// The re-exported predicate helpers and the fingerprint, which every builder has.
fn fixed_exports(fingerprint: &str) -> String {
    format!(
        r#"// Re-exported so a seed imports its predicates from the same place as its models.
export {{
  and,
  eq,
  gt,
  gte,
  isNull,
  like,
  lt,
  lte,
  neq,
  not,
  notNull,
  oneOf,
  or,
}} from "{RUNTIME}"

/**
 * The schema this builder was generated from.
 *
 * Stamped into every IR the runtime emits, so a seed built against an older schema is
 * refused with the remedy named rather than failing on a column that has since moved.
 */
export const schemaFingerprint = "{fingerprint}"

"#
    )
}

// --- Per model ---

fn render_model(model: &SeedModel, all: &[SeedModel]) -> String {
    let name = &model.name;
    let mut out = format!("// --- {name} ---\n\n");

    out.push_str(&render_columns_union(model));
    out.push_str(&render_ref(model));
    out.push_str(&render_where(model));
    out.push_str(&render_create(model, all));
    out
}

/// The columns a predicate may name.
fn render_columns_union(model: &SeedModel) -> String {
    let names: Vec<String> = model.columns.iter().map(|c| json_string(&c.name)).collect();
    let union = if names.is_empty() {
        "never".to_string()
    } else {
        names.join(" | ")
    };
    format!(
        "/** The columns of `{}`, for a condition to name. */\nexport type {}Column = {union}\n\n",
        model.table, model.name
    )
}

/// What an operation hands back, for a later write to point at.
fn render_ref(model: &SeedModel) -> String {
    let mut lines = String::new();
    for column in &model.columns {
        lines.push_str(&format!(
            "  readonly {}: {}\n",
            quote_key(&column.name),
            branded(model, column, &base_type(column, false))
        ));
    }
    format!(
        "/**\n\
         * A row this seed writes, as something a later write can reference.\n\
         *\n\
         * Not a value read from the database: `alex.id` serialises to\n\
         * `{{\"$ref\": \"alex.id\"}}` and is resolved by the engine, which is why the\n\
         * builder can be pure and ship in every language.\n\
         */\nexport type {}Ref = {{\n{lines}}}\n\n",
        model.name
    )
}

/// The ways one row can be named, which is what an upsert may conflict on.
fn render_where(model: &SeedModel) -> String {
    let name = &model.name;
    if model.unique_keys.is_empty() {
        return format!(
            "/**\n \
             * `{}` has no unique column, so no `where` can name one of its rows.\n \
             *\n \
             * `never` rather than a loose object: an upsert on this model cannot compile a\n \
             * correct `ON CONFLICT` target, and failing at the call is better than guessing.\n \
             */\nexport type {name}Where = never\n\n",
            model.table
        );
    }

    let variants: Vec<String> = model
        .unique_keys
        .iter()
        .map(|key| {
            let fields: Vec<String> = key
                .columns
                .iter()
                .map(|column| match model.column(column) {
                    Some(c) => format!(
                        "{}: {}",
                        quote_key(column),
                        branded(model, c, &base_type(c, false))
                    ),
                    None => format!("{}: string", quote_key(column)),
                })
                .collect();
            format!("{{ {} }}", fields.join("; "))
        })
        .collect();

    format!(
        "/** Every way to name one `{}` row: its key columns, and nothing else. */\n\
         export type {name}Where =\n  | {}\n\n",
        model.table,
        variants.join("\n  | ")
    )
}

/// What a create or the data half of an upsert accepts.
fn render_create(model: &SeedModel, all: &[SeedModel]) -> String {
    let name = &model.name;
    let mut lines = String::new();

    for column in &model.columns {
        let covered = covered_by_relation(model, column, all);
        if covered && !column.optional_on_insert {
            lines.push_str("  /** Required: set this, or name the row through its relation. */\n");
        }
        let optional = if column.optional_on_insert || covered {
            "?"
        } else {
            ""
        };
        lines.push_str(&format!(
            "  {}{optional}: {}\n",
            quote_key(&column.name),
            create_type(model, column)
        ));
    }

    for relation in &model.relations {
        if let Some(line) = relation_input(relation, all) {
            lines.push_str(&line);
        }
    }

    format!(
        "/** The values a new `{}` row takes. */\nexport type {name}Create = {{\n{lines}}}\n\n",
        model.table
    )
}

/// Whether a relation on this model can fill this column.
///
/// A required foreign key is still required, but it can be satisfied two ways, and
/// typing it as mandatory would make `{ connect: ... }` on its own impossible to write:
/// the author would have to supply the id they are trying not to hardcode. Marked
/// optional here and enforced by the column's own `NOT NULL`, which the error mapper
/// reports in schema terms rather than as a Postgres code.
fn covered_by_relation(model: &SeedModel, column: &SeedColumn, all: &[SeedModel]) -> bool {
    model.relations.iter().any(|relation| {
        relation.kind == RelationKind::BelongsTo
            && relation.link_columns().contains(&column.name.as_str())
            && seeds(all, &relation.target)
    })
}

/// Whether the builder has a model for this target, and so a `...Where` type to name its rows by.
///
/// Not the case for a system target such as the auth user a profile belongs to, which lives in
/// another schema and is not seeded here. A relation to one is set through its key column.
fn seeds(all: &[SeedModel], target: &str) -> bool {
    all.iter().any(|model| model.name == target)
}

fn quoted_list(names: &[&str]) -> String {
    let quoted: Vec<String> = names.iter().map(|name| format!("`{name}`")).collect();
    quoted.join(", ")
}

/// One relation's line in a create shape, or nothing when it cannot be written that way.
fn relation_input(relation: &SeedRelation, all: &[SeedModel]) -> Option<String> {
    let field = quote_key(&relation.field);
    let target = &relation.target;

    match relation.kind {
        // This side holds the key, so the row is named rather than created.
        RelationKind::BelongsTo if !seeds(all, target) => None,
        RelationKind::BelongsTo if !relation.foreign_keys.is_empty() => Some(format!(
            "  /** Point at an existing `{target}`. The foreign keys {} take its key. */\n  \
             {field}?: {{ connect: {target}Where }}\n",
            quoted_list(&relation.link_columns())
        )),
        RelationKind::BelongsTo => Some(format!(
            "  /** Point at an existing `{target}`. The foreign key `{}` takes its id. */\n  \
             {field}?: {{ connect: {target}Where }}\n",
            relation.single_link_column().unwrap_or_default()
        )),

        // The junction table has no operation in the IR, so offering this would type-check
        // and then be refused by validation, which is worse than not offering it.
        RelationKind::ManyToMany => Some(format!(
            "  // `{}` is many-to-many: its rows live in a junction table, which a nested\n  \
             // write cannot reach. Write those rows as their own operation.\n",
            relation.field
        )),

        RelationKind::HasOne | RelationKind::HasMany => {
            let nested = nested_create_type(relation, all)?;
            if relation.kind == RelationKind::HasOne {
                Some(format!(
                    "  /** Create the `{target}` this row owns. Its foreign key is filled in. */\n  \
                     {field}?: {{ create: {nested} }}\n"
                ))
            } else {
                Some(format!(
                    "  /** Create the `{target}` rows this row owns. Their foreign keys are filled in. */\n  \
                     {field}?: {{ create: {nested}[] }} | {{ createMany: {nested}[] }}\n"
                ))
            }
        }
    }
}

/// The target's create shape, with the link back to this row removed.
///
/// Removed rather than left optional: the parent supplies it, and an author who set it
/// themselves would be pointing the child at a different row than the one they nested it
/// under. `None` when the pairing is ambiguous, which is the case validation refuses.
fn nested_create_type(relation: &SeedRelation, all: &[SeedModel]) -> Option<String> {
    let keys = relation.link_columns();
    if keys.is_empty() {
        return None;
    }
    let back = relation.back_reference.as_ref()?;
    // The target has to exist for its create type to be referable.
    all.iter().find(|m| m.name == relation.target)?;
    let omitted: Vec<String> = std::iter::once(back.as_str())
        .chain(keys)
        .map(json_string)
        .collect();
    Some(format!(
        "Omit<{}Create, {}>",
        relation.target,
        omitted.join(" | ")
    ))
}

// --- Conditions ---

fn render_conditions(models: &[SeedModel]) -> String {
    if models.is_empty() {
        return "/** No models, so no condition can name one. */\nexport type SupatypeSeedCondition = \
                { environment: string }\n\n"
            .to_string();
    }

    let targets: Vec<String> = models
        .iter()
        .map(|m| format!("ConditionOn<{}, {}Column>", json_string(&m.name), m.name))
        .collect();
    let joined = targets.join("\n  | ");

    format!(
        "// --- Conditions ---\n\n\
         /** A model and the rows of it a condition asks about. */\n\
         type ConditionOn<M extends string, C extends string> = {{\n  \
         model: M\n  \
         /**\n   \
          * Omit for \"is this table empty\". A rule from the predicate helpers, or columns and\n   \
          * values, `{{ name: \"x\" }}`, each column equal to its value like an upsert's `where`.\n   \
          */\n  \
         where?: Predicate<C> | ConditionMatch<C>\n\
         }}\n\n\
         type SeedConditionTarget =\n  | {joined}\n\n\
         /**\n \
          * What `db.$if` takes.\n \
          *\n \
          * Evaluated by the engine at the group's position inside the transaction, because\n \
          * the builder never connects. A condition sees everything ordered before it.\n \
          */\n\
         export type SupatypeSeedCondition =\n  \
         | {{ exists: SeedConditionTarget }}\n  \
         | {{ notExists: SeedConditionTarget }}\n  \
         | {{ environment: string }}\n\n"
    )
}

// --- The registry the runtime reads ---

fn render_registry(models: &[SeedModel]) -> String {
    let mut entries = String::new();
    for model in models {
        entries.push_str(&format!(
            "      {}: ModelApi<{n}Create, {n}Where, {n}Ref>\n",
            quote_key(&model.table),
            n = model.name
        ));
    }

    format!(
        "// --- Registry ---\n\n\
         /**\n \
          * Hands the runtime this schema's shapes.\n \
          *\n \
          * Declared as a module augmentation, the same way the generated client augments\n \
          * `@supatype/client`, so a seed's `db` is typed without importing anything from\n \
          * here: the file is part of the project's program and the augmentation applies.\n \
          */\n\
         declare module \"{RUNTIME}\" {{\n  \
         interface SupatypeSeedRegistry {{\n    \
         models: {{\n{entries}    }}\n    \
         condition: SupatypeSeedCondition\n  \
         }}\n\
         }}\n\n"
    )
}

// --- The runtime manifest ---

/// What the collector needs at runtime, which is less than the types say.
///
/// Only the facts it cannot infer from a value: which columns are exact numerics, so a
/// decimal string is encoded as `{"$numeric": ...}` rather than a bare string; which are
/// temporal, so a `Date` is rendered as an instant; and the relations, so a nested write
/// knows whether it carries one row or many.
fn render_manifest(models: &[SeedModel]) -> String {
    let mut entries = String::new();

    for model in models {
        let numeric = string_list(
            model
                .columns
                .iter()
                .filter(|c| c.kind.is_exact_numeric())
                .map(|c| c.name.as_str()),
        );
        let temporal = string_list(
            model
                .columns
                .iter()
                .filter(|c| c.kind.is_temporal())
                .map(|c| c.name.as_str()),
        );
        let relations: Vec<String> = model
            .relations
            .iter()
            .map(|r| {
                format!(
                    "{}: {{ kind: {}, target: {} }}",
                    quote_key(&r.field),
                    json_string(r.kind.as_str()),
                    json_string(&r.target)
                )
            })
            .collect();

        entries.push_str(&format!(
            "  {}: {{\n    model: {},\n    table: {},\n    numeric: {numeric},\n    \
             temporal: {temporal},\n    relations: {{ {} }},\n  }},\n",
            quote_key(&model.table),
            json_string(&model.name),
            json_string(&model.table),
            relations.join(", ")
        ));
    }

    format!(
        "// --- Manifest ---\n\n\
         /** Read by the runtime while it collects operations. */\n\
         export const seedModels: Record<string, ModelManifest> = {{\n{entries}}}\n"
    )
}

// --- Types ---

/// A column's type with nothing added: no null, no expression, no brand.
fn base_type(column: &SeedColumn, prose: bool) -> String {
    let mut base = match column.kind {
        // The exact kinds. A `number` here is the defect `NUMERIC(19,4)` exists to prevent,
        // so neither of these is ever one.
        ScalarKind::Decimal => "string".to_string(),
        ScalarKind::BigInteger => "bigint | string".to_string(),
        ScalarKind::Integer | ScalarKind::Float => "number".to_string(),
        ScalarKind::Boolean => "boolean".to_string(),
        // Accepting a `Date` as well as an ISO string: a seed that writes epoch integers is
        // not typed in any useful sense, and the runtime renders either as an instant.
        ScalarKind::Timestamp | ScalarKind::Date => "string | Date".to_string(),
        ScalarKind::Enum => enum_union(column),
        ScalarKind::Storage => "SeedStorage".to_string(),
        ScalarKind::Json | ScalarKind::Geo => "SeedJson".to_string(),
        // What the column holds. `SeedJson` accepted any JSON at all, so a seed could put a
        // bare number or an arbitrary object in a rich text column while the database types
        // said it held a document. The prose a trigger turns into one is added by
        // `create_type`, on the way in only.
        ScalarKind::RichText => "SeedRichText".to_string(),
        ScalarKind::Vector => "number[]".to_string(),
        // A field that knows its own shape says so. Without this every JSONB column
        // collapses to an opaque object in the builder, and a `Currency` arrives as
        // something with no `amount` on it.
        ScalarKind::Structured => declared_type(column).unwrap_or_else(|| "SeedJson".to_string()),
        ScalarKind::Text | ScalarKind::Uuid | ScalarKind::Interval | ScalarKind::Binary => {
            "string".to_string()
        }
    };

    // Prose, which a trigger normalises into a document on the way in. Applied to the element,
    // before the array and locale wrappers go on: a localized column holds one document per
    // locale and the trigger normalises each of them, so what accepts prose is the locale's
    // value. Widening the wrapper instead would say a bare string is a valid write to the
    // column, and the trigger would store it as a single document where a locale map belongs.
    if prose && column.kind == ScalarKind::RichText {
        base = format!("{base} | string");
    }
    if column.array {
        base = format!("({base})[]");
    }
    if column.localized {
        base = format!("{{ [locale: string]: {base} }}");
    }
    base
}

/// A column's type in a create shape: what it holds, plus the ways it can be left to the
/// database.
fn create_type(model: &SeedModel, column: &SeedColumn) -> String {
    // `prose` only here: a reference resolves from a row that has already been through the
    // trigger, so reading one back is always a document.
    let mut parts = vec![branded(model, column, &base_type(column, true))];
    if column.nullable {
        parts.push("null".to_string());
    }
    // `expr.now()` and its relatives are typed to the columns that can hold a time, so
    // assigning one to a title does not compile.
    if column.kind.is_temporal() {
        parts.push("TimeExpr".to_string());
    }
    // `expr.default()` is typed to the columns that have one, for the same reason.
    if column.has_default {
        parts.push("DefaultExpr".to_string());
    }
    parts.join(" | ")
}

/// Tag a value with the column it identifies, where that is worth knowing.
///
/// A foreign key is tagged with the column it points at, so a reference to the wrong model
/// does not compile. A unique column is tagged with itself, so a slug cannot be passed
/// where an id is wanted. Everything else is untagged: a name is a name.
fn branded(model: &SeedModel, column: &SeedColumn, base: &str) -> String {
    if let Some((target, referenced)) = column.reference() {
        return format!("Branded<{base}, \"{target}.{referenced}\">");
    }
    let unique = model
        .unique_keys
        .iter()
        .any(|key| key.columns.len() == 1 && key.columns[0] == column.name);
    if unique {
        return format!("Branded<{base}, \"{}.{}\">", model.name, column.name);
    }
    base.to_string()
}

fn enum_union(column: &SeedColumn) -> String {
    if column.enum_values.is_empty() {
        return "string".to_string();
    }
    column
        .enum_values
        .iter()
        .map(|value| json_string(value))
        .collect::<Vec<_>>()
        .join(" | ")
}

// --- Emitting ---

fn string_list<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let items: Vec<String> = values.map(json_string).collect();
    format!("[{}]", items.join(", "))
}

/// A TypeScript string literal, escaped as JSON escapes it.
fn json_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""))
}

/// The TypeScript type a field declared for itself, when it declared one.
fn declared_type(column: &SeedColumn) -> Option<String> {
    match column.source.as_ref()? {
        FieldAst::Custom(field) if !field.ts_type.is_empty() => Some(field.ts_type.clone()),
        // The trigger normalises prose in top level rich text columns only, so a document inside
        // a block is a document and never a string.
        FieldAst::Blocks(field) => Some(blocks_ts_type(&field.blocks, Some("SeedRichText"))),
        _ => None,
    }
}

/// An object key, quoted only where it has to be.
///
/// A table named `order-items` is a legal identifier in Postgres and not one in
/// TypeScript, so the generated file would not parse if every key were emitted bare.
fn quote_key(key: &str) -> String {
    let valid = !key.is_empty()
        && key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$');
    if valid {
        key.to_string()
    } else {
        json_string(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEMA: &str = r#"{
        "astVersion": 2,
        "models": [
            {
                "name": "Organiser",
                "fields": {
                    "id": {"kind": "uuid", "required": true, "primaryKey": true},
                    "slug": {"kind": "text", "required": true, "annotations": {"db": {"unique": true}}},
                    "name": {"kind": "text", "required": true},
                    "tier": {"kind": "enum", "required": true, "values": ["free", "pro"], "default": "free"},
                    "commission": {"kind": "money", "required": false},
                    "bio": {"kind": "richText", "required": false},
                    "events": {"kind": "relation", "cardinality": "hasMany", "target": "Event"},
                    "tags": {"kind": "relation", "cardinality": "manyToMany", "target": "Tag"}
                },
                "options": {"timestamps": true},
                "annotations": {"db": {"tableName": "organiser"}}
            },
            {
                "name": "Event",
                "fields": {
                    "id": {"kind": "uuid", "required": true, "primaryKey": true},
                    "title": {"kind": "text", "required": true},
                    "starts_at": {"kind": "datetime", "required": true},
                    "organiser": {
                        "kind": "relation", "cardinality": "belongsTo", "target": "Organiser",
                        "required": true, "annotations": {"db": {"foreignKey": "organiser_id"}}
                    }
                },
                "annotations": {"db": {"tableName": "event"}}
            },
            {
                "name": "Tag",
                "fields": {"label": {"kind": "text", "required": true}},
                "annotations": {"db": {"tableName": "tag"}}
            }
        ]
    }"#;

    fn rendered() -> String {
        let ast: SchemaAst = serde_json::from_str(SCHEMA).expect("the fixture parses");
        generate(&ast).expect("the builder renders")
    }

    fn assert_contains(haystack: &str, needle: &str) {
        assert!(
            haystack.contains(needle),
            "expected the builder to contain:\n  {needle}\ngot:\n{haystack}"
        );
    }

    /// Every IR carries the fingerprint of the schema its builder came from, which is what
    /// lets a stale seed be refused with the remedy named.
    #[test]
    fn it_stamps_the_schema_fingerprint() {
        assert_contains(&rendered(), "export const schemaFingerprint = \"sha256:");
    }

    /// The defect this whole shape exists to prevent: a reference to the wrong model must
    /// not compile where a foreign key is wanted.
    #[test]
    fn a_foreign_key_is_tagged_with_what_it_points_at() {
        assert_contains(
            &rendered(),
            "organiser_id: Branded<string, \"Organiser.id\">",
        );
    }

    /// And a slug is not an id, even on the right model.
    #[test]
    fn a_unique_column_is_tagged_with_itself() {
        assert_contains(&rendered(), "slug: Branded<string, \"Organiser.slug\">");
    }

    /// A name is a name: tagging every column would make the types noise.
    #[test]
    fn an_ordinary_column_is_not_tagged() {
        assert_contains(&rendered(), "  name: string\n");
    }

    /// A column the database fills is optional, and can be reset to its default explicitly.
    #[test]
    fn a_defaulted_column_is_optional_and_accepts_a_default_token() {
        let out = rendered();
        assert_contains(&out, "tier?: \"free\" | \"pro\" | DefaultExpr");
        assert_contains(&out, "created_at?: string | Date | TimeExpr | DefaultExpr");
    }

    /// A required column with no default has to be supplied, or the insert fails at the
    /// database rather than at the call.
    #[test]
    fn a_required_column_without_a_default_is_not_optional() {
        assert_contains(&rendered(), "  name: string\n");
        assert!(
            !rendered().contains("  name?: string\n"),
            "a required column must not be optional"
        );
    }

    /// `expr.now()` is typed to the columns that hold a time, so assigning one to a title
    /// does not compile.
    #[test]
    fn only_a_temporal_column_accepts_a_time_token() {
        let out = rendered();
        assert_contains(&out, "starts_at: string | Date | TimeExpr");
        assert!(
            !out.contains("title: string | TimeExpr"),
            "a text column does not take a time"
        );
    }

    /// Money is `NUMERIC(19,4)`. A `number` here is the rounding error the column exists to
    /// prevent, in the one place it is least acceptable.
    #[test]
    fn money_is_a_string_and_never_a_number() {
        let out = rendered();
        assert_contains(&out, "commission?: string | null");
        assert!(
            !out.contains("commission?: number"),
            "a currency amount must not be a float"
        );
    }

    /// Restricting `where` to unique keys is what lets an upsert compile a correct
    /// `ON CONFLICT` target instead of guessing one.
    #[test]
    fn a_where_is_the_union_of_the_unique_keys() {
        let out = rendered();
        assert_contains(&out, "export type OrganiserWhere =");
        assert_contains(&out, "{ id: Branded<string, \"Organiser.id\"> }");
        assert_contains(&out, "{ slug: Branded<string, \"Organiser.slug\"> }");
        assert!(
            !out.contains("{ name: string }"),
            "a non-unique column cannot name a row"
        );
    }

    /// A model with no unique column cannot be upserted at all, and saying so in the type
    /// is better than a runtime refusal.
    #[test]
    fn a_model_with_no_unique_key_has_no_where() {
        assert_contains(&rendered(), "export type TagWhere = never");
    }

    /// The side holding the key names an existing row; the inverse side creates rows.
    #[test]
    fn a_belongs_to_offers_connect_and_the_inverse_offers_create() {
        let out = rendered();
        assert_contains(&out, "organiser?: { connect: OrganiserWhere }");
        assert_contains(
            &out,
            "events?: { create: Omit<EventCreate, \"organiser\" | \"organiser_id\">[] } \
             | { createMany: Omit<EventCreate, \"organiser\" | \"organiser_id\">[] }",
        );
    }

    /// The parent supplies the link, so the child's shape must not demand it. Leaving it
    /// in would make every nested row ask for the id of a row that does not exist yet.
    #[test]
    fn a_nested_create_omits_the_link_back_to_its_parent() {
        assert_contains(
            &rendered(),
            "Omit<EventCreate, \"organiser\" | \"organiser_id\">",
        );
    }

    /// A many-to-many has no foreign key to fill, so offering a nested write would
    /// type-check and then be refused by validation.
    #[test]
    fn a_many_to_many_offers_no_nested_write() {
        let out = rendered();
        assert!(
            !out.contains("tags?: {"),
            "a many-to-many must not look writable: {out}"
        );
        assert_contains(&out, "// `tags` is many-to-many");
    }

    /// A condition names a model and the columns of that model, so a predicate on a column
    /// another model has does not compile.
    #[test]
    fn a_condition_is_scoped_to_one_models_columns() {
        let out = rendered();
        assert_contains(&out, "ConditionOn<\"Organiser\", OrganiserColumn>");
        assert_contains(&out, "{ notExists: SeedConditionTarget }");
        assert_contains(&out, "export type OrganiserColumn = \"id\" | \"slug\"");
    }

    /// The runtime is generic, so the manifest is how it learns which columns need the
    /// decimal encoding and which need an instant.
    #[test]
    fn the_manifest_names_the_columns_the_runtime_must_treat_specially() {
        let out = rendered();
        assert_contains(&out, "numeric: [\"commission\"]");
        assert_contains(&out, "temporal: [\"created_at\", \"updated_at\"]");
        assert_contains(&out, "events: { kind: \"hasMany\", target: \"Event\" }");
    }

    /// The models are exposed under their table names, the same names the rest of the
    /// product uses.
    #[test]
    fn the_registry_exposes_each_model_under_its_table() {
        assert_contains(
            &rendered(),
            "organiser: ModelApi<OrganiserCreate, OrganiserWhere, OrganiserRef>",
        );
    }

    /// A table name Postgres accepts is not always a TypeScript identifier, and an
    /// unquoted one would not parse.
    #[test]
    fn a_table_name_that_is_not_an_identifier_is_quoted() {
        let awkward = SCHEMA.replace(r#""tableName": "tag""#, r#""tableName": "order-items""#);
        let ast: SchemaAst = serde_json::from_str(&awkward).expect("parses");
        let out = generate(&ast).expect("renders");
        assert_contains(&out, "\"order-items\": ModelApi<");
    }

    /// The builder reads in the order the schema was written, because that is the order its
    /// author reads their own schema in.
    #[test]
    fn the_output_follows_the_order_the_schema_declares() {
        let ast: SchemaAst = serde_json::from_str(SCHEMA).expect("parses");
        let out = generate(&ast).expect("renders");
        assert!(
            out.find("// --- Organiser ---") < out.find("// --- Event ---"),
            "Organiser is declared first: {out}"
        );

        let mut reversed = ast.clone();
        reversed.models.reverse();
        let flipped = generate(&reversed).expect("renders");
        assert!(
            flipped.find("// --- Event ---") < flipped.find("// --- Organiser ---"),
            "and reversing the schema reverses the file: {flipped}"
        );
    }

    /// A rich text column holds a document and accepts prose, and the two directions are not
    /// the same type. `SeedJson` let a seed write a bare number into one while the database
    /// types said it held a document; widening the read side would claim a reference could
    /// resolve to a string, which after the normalising trigger it cannot.
    #[test]
    fn rich_text_is_a_document_to_read_and_prose_to_write() {
        let out = rendered();
        assert_contains(&out, "bio?: SeedRichText | string | null");
        assert_contains(
            &out,
            "readonly bio: SeedRichText
",
        );
        assert!(
            !out.contains("bio?: SeedJson"),
            "any JSON at all is not what the column holds: {out}"
        );
    }

    /// `any` is not a type, and a generated file is the easiest place for one to hide.
    #[test]
    fn it_emits_no_any_and_nothing_outside_ascii() {
        let out = rendered();
        assert!(!out.contains(": any"), "the builder must not emit `any`");
        assert!(!out.contains("<any>"), "the builder must not emit `any`");
        assert!(out.is_ascii(), "the builder must be plain ASCII");
    }

    /// Inside `declare module "X" { ... }` an unqualified name resolves against X's own
    /// exports before the containing file's. The runtime exports a `SeedCondition` of its
    /// own, the shape the IR carries, so a generated `condition: SeedCondition` bound to
    /// that instead of to the surface union declared here, and every `$if` call failed to
    /// compile with "notExists does not exist in type SeedCondition". Caught by compiling
    /// the generated file; held here so it cannot come back.
    #[test]
    fn the_registry_names_types_the_runtime_cannot_shadow() {
        let out = rendered();
        let registry = out
            .split("declare module")
            .nth(1)
            .expect("the augmentation block");
        assert!(
            registry.contains("condition: SupatypeSeedCondition"),
            "the condition type must be namespaced: {registry}"
        );
        assert!(
            !registry.contains("condition: SeedCondition"),
            "a bare `SeedCondition` resolves to the runtime's, not this file's: {registry}"
        );
    }

    /// A schema with no models still has to produce a module that parses, because that is
    /// the state a project is in before it declares anything.
    #[test]
    fn an_empty_schema_still_produces_a_module() {
        let ast: SchemaAst =
            serde_json::from_str(r#"{"astVersion": 2, "models": []}"#).expect("parses");
        let out = generate(&ast).expect("renders");
        assert_contains(&out, "export const schemaFingerprint");
        assert_contains(
            &out,
            "export type SupatypeSeedCondition = { environment: string }",
        );
    }

    /// A required foreign key can be satisfied by `connect`, so demanding it as well makes
    /// `{ connect: ... }` on its own impossible to write. It was demanded.
    #[test]
    fn a_foreign_key_a_relation_can_fill_is_optional() {
        let out = rendered();
        assert_contains(&out, "organiser_id?: Branded<string, \"Organiser.id\">");
        assert!(
            !out.contains(
                "
  organiser_id: Branded"
            ),
            "demanding it makes `connect` unusable on its own:\n{out}"
        );
        assert_contains(
            &out,
            "/** Required: set this, or name the row through its relation. */",
        );
    }

    /// And a column no relation covers keeps its requirement, or the check above is just
    /// making everything optional.
    #[test]
    fn a_column_no_relation_covers_keeps_its_requirement() {
        assert_contains(&rendered(), "  title: string\n");
    }

    /// `///` is Rust. In TypeScript it is an ordinary line comment that no tooling reads as
    /// documentation, so an editor shows nothing on hover.
    #[test]
    fn it_documents_itself_the_way_typescript_does() {
        let out = rendered();
        assert!(
            !out.contains("\n/// "),
            "a generated TypeScript file documents itself with `/** */`:\n{out}"
        );
        assert_contains(&out, "/**\n * The schema this builder was generated from.");
    }

    /// A relation to something the builder has no model for, such as the auth user a profile
    /// belongs to, cannot be written as `{ connect }`: there is no `...Where` type to name it by.
    /// It emitted `{ connect: supatype:userWhere }`, which is not TypeScript, and every app that
    /// imported the builder failed to type-check. The key column is set directly instead.
    #[test]
    fn a_relation_to_a_model_it_does_not_seed_is_set_by_its_key() {
        let ast: SchemaAst = serde_json::from_str(
            r#"{
            "astVersion": 2,
            "models": [{
                "name": "Profile",
                "fields": {
                    "id": {"kind": "uuid", "required": true, "primaryKey": true},
                    "authUser": {
                        "kind": "relation", "cardinality": "belongsTo", "target": "supatype:user",
                        "required": true, "annotations": {"db": {"foreignKey": "auth_user_id"}}
                    }
                },
                "annotations": {"db": {"tableName": "profile"}}
            }]
        }"#,
        )
        .expect("the fixture parses");
        let out = generate(&ast).expect("the builder renders");
        assert!(!out.contains("supatype:userWhere"), "got:\n{out}");
        assert!(!out.contains("authUser?:"), "got:\n{out}");
        assert_contains(&out, "  auth_user_id: ");
    }

    /// The names the fixed part declares that nothing after it uses.
    ///
    /// The registry is left out of "after it": inside `declare module` a name resolves against
    /// the runtime's own exports first, so `ModelApi` written there is the runtime's, not the
    /// import's.
    fn unused_names(out: &str) -> Vec<&'static str> {
        let end = out
            .find("// --- ")
            .into_iter()
            .chain(out.find("/** No models"))
            .min()
            .expect("the builder has a body");
        let (head, body) = out.split_at(end);
        let registry_start = body.find("declare module").unwrap_or(body.len());
        let registry_end = body.find("// --- Manifest ---").unwrap_or(body.len());
        let outside = [&body[..registry_start], &body[registry_end..]];
        // `ModelApi` is in neither list because the preamble must never import it; checking it
        // here is what catches an import of it coming back.
        IMPORTS
            .into_iter()
            .chain(HELPERS.map(|(name, _)| name))
            .chain(SHARED_HELPERS.map(|(name, _)| name))
            .chain(["ModelApi"])
            .filter(|name| mentions(head, name) && !outside.iter().any(|part| mentions(part, name)))
            .collect()
    }

    /// 0.9.1 release test, S39: a project whose type check sets `noUnusedLocals` failed on the
    /// generated builder with TS6196 for `ModelApi`, `SeedStorage` and `SeedRichText`. The fixed
    /// part now declares only what the rest of the file uses, whatever the schema holds.
    #[test]
    fn it_declares_only_the_names_it_uses() {
        let plain: SchemaAst = serde_json::from_str(
            r#"{"astVersion": 2, "models": [{"name": "Tag",
                "fields": {"label": {"kind": "text", "required": true}},
                "annotations": {"db": {"tableName": "tag"}}}]}"#,
        )
        .expect("parses");
        let empty: SchemaAst =
            serde_json::from_str(r#"{"astVersion": 2, "models": []}"#).expect("parses");
        for out in [
            rendered(),
            generate(&plain).expect("renders"),
            generate(&empty).expect("renders"),
        ] {
            assert_eq!(unused_names(&out), Vec::<&str>::new(), "in:\n{out}");
        }
        // And what it does use is still declared.
        assert_contains(&rendered(), "type SeedRichText =");
        // Not declared at all when the schema has no rich text, or the import would be unused.
        assert!(!generate(&plain)
            .expect("renders")
            .contains("SerializedEditorState"));
        assert_contains(&rendered(), "  DefaultExpr,\n");
    }

    /// 0.9.1 release test, FF6 and #303: the docs say a condition takes a `where`, and the
    /// natural one to write is the object an upsert's `where` already is. The runtime turns it
    /// into the rule tree the IR carries; the type has to let it through.
    #[test]
    fn a_condition_where_takes_a_predicate_or_column_values() {
        assert_contains(&rendered(), "where?: Predicate<C> | ConditionMatch<C>\n");
    }

    /// A blocks column was typed `SeedJson`, so a seed could not pass a typed rich text value
    /// inside a block (`SerializedEditorState` has no index signature) and nothing in a block was
    /// checked at all. The database types name each block; the builder must name them too. The
    /// normalising trigger covers only top level rich text columns, so inside a block the leaf is
    /// a document and not prose.
    #[test]
    fn a_blocks_column_is_typed_as_its_block_union() {
        let ast: SchemaAst = serde_json::from_str(
            r#"{"astVersion": 2, "models": [{"name": "Cv",
                "fields": {
                    "id": {"kind": "uuid", "required": true, "primaryKey": true},
                    "experience": {"kind": "blocks", "required": false, "blocks": [
                        {"name": "experience", "fields": {
                            "company": {"kind": "text", "pgType": "TEXT", "required": true, "unique": false},
                            "end": {"kind": "text", "pgType": "TEXT", "required": false, "unique": false},
                            "body": {"kind": "richText", "pgType": "JSONB", "required": true, "unique": false}
                        }},
                        {"name": "education", "fields": {"school": {"kind": "text", "pgType": "TEXT", "required": true, "unique": false}}}
                    ]}
                },
                "annotations": {"db": {"tableName": "cv"}}}]}"#,
        )
        .expect("parses");
        let out = generate(&ast).expect("renders");
        assert_contains(
            &out,
            "experience?: ({ type: \"experience\"; data: { company: string; end?: string; body: SeedRichText } } | { type: \"education\"; data: { school: string } })[] | null",
        );
        assert!(
            !out.contains("experience?: SeedJson"),
            "a blocks column is not any JSON: {out}"
        );
    }

    /// A hand-written structural type refused both a `SerializedEditorState` (its `children` is
    /// optional on the node base) and a full literal document (excess `type`). The builder
    /// uses the type the Row types use, so what a read returns can be written back.
    #[test]
    fn rich_text_is_the_lexical_type_the_row_types_use() {
        let out = rendered();
        assert_contains(
            &out,
            "import type { SerializedEditorState } from \"@supatype/types/lexical\"\n",
        );
        assert_contains(&out, "type SeedRichText = SerializedEditorState\n");
        assert!(
            !out.contains("children: unknown[]"),
            "the structural stand-in is too narrow: {out}"
        );
    }
}
