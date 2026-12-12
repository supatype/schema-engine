use super::annotations::{AuthUserOnDelete, FieldAnnotations};
use super::ast::{
    AccessAst, FieldAst, IndexAst, IndexMethod, JunctionTableAst, ModelAst, RelationCardinality,
    RelationFieldAst, SchemaAst, VersionsAst,
};
use super::resolver::to_snake_case;

pub fn db_table_name(model: &ModelAst) -> &str {
    &model.annotations.db.table_name
}

pub fn db_table_name_mut(model: &mut ModelAst) -> &mut String {
    &mut model.annotations.db.table_name
}

pub fn platform_access(model: &ModelAst) -> &AccessAst {
    &model.annotations.platform.access
}

pub fn platform_access_mut(model: &mut ModelAst) -> &mut AccessAst {
    &mut model.annotations.platform.access
}

pub fn db_indexes(model: &ModelAst) -> &[super::ast::IndexAst] {
    &model.annotations.db.indexes
}

pub fn field_annotations(field: &FieldAst) -> &FieldAnnotations {
    match field {
        FieldAst::Text(s)
        | FieldAst::RichText(s)
        | FieldAst::Integer(s)
        | FieldAst::Float(s)
        | FieldAst::Boolean(s)
        | FieldAst::Datetime(s)
        | FieldAst::Uuid(s)
        | FieldAst::Email(s)
        | FieldAst::BigInt(s)
        | FieldAst::Bytes(s)
        | FieldAst::SmallInt(s)
        | FieldAst::Date(s)
        | FieldAst::Timestamp(s)
        | FieldAst::Serial(s)
        | FieldAst::BigSerial(s)
        | FieldAst::Money(s)
        | FieldAst::Url(s)
        | FieldAst::Ip(s)
        | FieldAst::Cidr(s)
        | FieldAst::Macaddr(s)
        | FieldAst::Interval(s)
        | FieldAst::TsQuery(s)
        | FieldAst::TsVector(s)
        | FieldAst::Xml(s)
        | FieldAst::Color(s) => &s.annotations,
        FieldAst::Slug(s) => &s.annotations,
        FieldAst::Enum(s) => &s.annotations,
        FieldAst::Json(s) => &s.annotations,
        FieldAst::Button(s) => &s.annotations,
        FieldAst::Decimal(s) => &s.annotations,
        FieldAst::Array(s) => &s.annotations,
        FieldAst::Image(s) | FieldAst::File(s) => &s.annotations,
        FieldAst::Geo(s) => &s.annotations,
        FieldAst::Vector(s) => &s.annotations,
        FieldAst::Blocks(s) => &s.annotations,
        FieldAst::Custom(s) => &s.annotations,
        FieldAst::Relation(s) => &s.annotations,
        FieldAst::Timestamps | FieldAst::Publishable | FieldAst::SoftDelete => {
            static EMPTY: std::sync::LazyLock<FieldAnnotations> =
                std::sync::LazyLock::new(FieldAnnotations::default);
            &EMPTY
        }
    }
}

pub fn db_pg_type(field: &FieldAst) -> &str {
    let ann = field_annotations(field);
    if !ann.db.pg_type.is_empty() {
        return &ann.db.pg_type;
    }
    match field {
        FieldAst::Array(a) if !a.element_type.is_empty() => "ARRAY",
        FieldAst::Relation(_) => "",
        _ => "",
    }
}

pub fn db_foreign_key(field: &FieldAst, field_name: &str) -> Option<String> {
    let ann = field_annotations(field);
    if let Some(fk) = &ann.db.foreign_key {
        if !fk.is_empty() {
            return Some(fk.clone());
        }
    }
    if matches!(field, FieldAst::Relation(_)) {
        return Some(default_foreign_key_column(field_name));
    }
    None
}

/// Whether a scalar field is annotated as naming a row of another table. Not a relation's link
/// columns: those come from [`relation_columns`].
pub fn scalar_marked_foreign_key(field: &FieldAst) -> bool {
    crate::parser::ast::scalar_of(field).is_some_and(|f| f.annotations.db.foreign_key.is_some())
}

pub fn db_read_only(field: &FieldAst) -> bool {
    field_annotations(field).platform.read_only
}

pub fn db_unique(field: &FieldAst) -> bool {
    match field {
        FieldAst::Text(s)
        | FieldAst::RichText(s)
        | FieldAst::Integer(s)
        | FieldAst::Float(s)
        | FieldAst::Boolean(s)
        | FieldAst::Datetime(s)
        | FieldAst::Uuid(s)
        | FieldAst::Email(s)
        | FieldAst::BigInt(s)
        | FieldAst::Bytes(s)
        | FieldAst::SmallInt(s)
        | FieldAst::Date(s)
        | FieldAst::Timestamp(s)
        | FieldAst::Serial(s)
        | FieldAst::BigSerial(s)
        | FieldAst::Money(s)
        | FieldAst::Url(s)
        | FieldAst::Ip(s)
        | FieldAst::Cidr(s)
        | FieldAst::Macaddr(s)
        | FieldAst::Interval(s)
        | FieldAst::TsQuery(s)
        | FieldAst::TsVector(s)
        | FieldAst::Xml(s)
        // A primary-key column is implicitly unique via its `<table>_pkey`
        // constraint and never gets a separate `<table>_<col>_key` UNIQUE
        // constraint emitted (see column definition in the SQL generator).
        // Reporting it as a standalone unique here makes the constraint differ,
        // doctor, and managed-comment stamping reference a constraint that was
        // never created (e.g. `COMMENT ON CONSTRAINT "profile_id_key"`).
        | FieldAst::Color(s) => s.unique && !s.primary_key,
        FieldAst::Slug(s) => s.unique,
        FieldAst::Enum(s) => s.unique,
        FieldAst::Array(s) => s.unique,
        FieldAst::Custom(s) => s.unique,
        _ => field_annotations(field).db.unique,
    }
}

pub fn db_index(field: &FieldAst) -> bool {
    match field {
        FieldAst::Text(s)
        | FieldAst::RichText(s)
        | FieldAst::Integer(s)
        | FieldAst::Float(s)
        | FieldAst::Boolean(s)
        | FieldAst::Datetime(s)
        | FieldAst::Uuid(s)
        | FieldAst::Email(s)
        | FieldAst::BigInt(s)
        | FieldAst::Bytes(s)
        | FieldAst::SmallInt(s)
        | FieldAst::Date(s)
        | FieldAst::Timestamp(s)
        | FieldAst::Serial(s)
        | FieldAst::BigSerial(s)
        | FieldAst::Money(s)
        | FieldAst::Url(s)
        | FieldAst::Ip(s)
        | FieldAst::Cidr(s)
        | FieldAst::Macaddr(s)
        | FieldAst::Interval(s)
        | FieldAst::TsQuery(s)
        | FieldAst::TsVector(s)
        | FieldAst::Xml(s)
        | FieldAst::Color(s) => s.index,
        FieldAst::Blocks(b) => b.index,
        FieldAst::Custom(s) => s.index,
        _ => field_annotations(field).db.index,
    }
}

/// Resolve a kernel field name from platform access rules to the SQL column used in RLS.
pub fn resolve_owner_column(model: &ModelAst, kernel_field: &str) -> String {
    if kernel_field == "id" {
        return "id".to_string();
    }
    if let Some((field_name, field @ FieldAst::Relation(rel))) =
        model.fields.get_key_value(kernel_field)
    {
        if rel.is_owning() {
            return db_foreign_key(field, field_name)
                .unwrap_or_else(|| default_foreign_key_column(field_name));
        }
    }
    to_snake_case(kernel_field)
}

/// Whether `model` is a user's own: keyed by an `id` the CLI marked as an `auth.users` id
/// (`SupatypeAuthUserId`). An owner relation to it compares the caller's id with the key directly.
///
/// The marker is the only evidence. A UUID key the database does not generate was once taken for
/// one, but nothing in a schema said so, and the CLI generates every UUID key anyway (O1).
pub fn is_user_identity_model(model: &ModelAst) -> bool {
    matches!(
        model.fields.get("id"),
        Some(field @ FieldAst::Uuid(_)) if field_annotations(field).db.auth_user_id
    )
}

/// What deleting the user does to a row, when `field` is a `SupatypeAuthUserId` linked to
/// `auth.users` (`SupatypeAuthUserId<{ onDelete }>`). `None` for every other field, an auth user id
/// without the option included: it has no foreign key.
pub fn auth_user_link(field: &FieldAst) -> Option<AuthUserOnDelete> {
    let db = &field_annotations(field).db;
    match field {
        FieldAst::Uuid(_) if db.auth_user_id => db.auth_user_on_delete,
        _ => None,
    }
}

/// The field a model is owned through: the first `Owner` among its read, update, delete and create
/// rules, looking inside `any` and `all`. A rule that names no owner (`Public`, a role) is passed
/// over rather than ending the search, so `read: Public` beside `update: Owner<"user_id">` is owned
/// through `user_id` (O3).
pub fn owner_field_on_model(model: &ModelAst) -> Option<&str> {
    let access = platform_access(model);
    [&access.read, &access.update, &access.delete, &access.create]
        .into_iter()
        .flatten()
        .find_map(owner_in_rule)
}

fn owner_in_rule(rule: &super::ast::AccessRule) -> Option<&str> {
    use super::ast::AccessRule;
    match rule {
        AccessRule::Owner { field } => Some(field.as_str()),
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().find_map(owner_in_rule)
        }
        _ => None,
    }
}

pub fn default_foreign_key_column(field_name: &str) -> String {
    let snake = field_name
        .replace(' ', "_")
        .chars()
        .fold(String::new(), |mut acc, c| {
            if c.is_uppercase() {
                if !acc.is_empty() {
                    acc.push('_');
                }
                acc.push(c.to_ascii_lowercase());
            } else {
                acc.push(c);
            }
            acc
        });
    let base = snake.trim_end_matches("_id");
    format!("{base}_id")
}

// ─── Schema facts the generators need without a database ──────────────────────
//
// These read the AST and nothing else. They live here rather than beside the SQL generator and the
// differ that also use them because the TypeScript admin generator needs them too, and that
// generator is compiled to WASM, where `generator::sql` and `differ` are both gated out for pulling
// in sqlx and tokio. A WASM-visible module reaching into a gated one builds fine on the host and
// fails only on the wasm32 target, which is not a build anybody runs by hand.

/// Suffix on a versioned model's snapshot table.
pub const VERSIONS_SUFFIX: &str = "_versions";

/// The snapshot table for a model's table: `{table}_versions`, fitted to the identifier limit as
/// Postgres fits the names it chooses ([`crate::managed::make_object_name`]), so a long table's
/// snapshot table is created under the name everything else looks for.
pub fn versions_table_name(table: &str) -> String {
    crate::managed::make_object_name(table, None, &VERSIONS_SUFFIX[1..])
}

/// A model's `versions` declaration, when it has one.
pub fn versions_of(model: &ModelAst) -> Option<&VersionsAst> {
    model.options.versions.as_ref()
}

/// True when this schema needs the versions layer at all.
pub fn has_versions(ast: &SchemaAst) -> bool {
    ast.models.iter().any(|m| versions_of(m).is_some())
}

/// True when this field holds one value per locale rather than one value.
///
/// A localized field is stored as JSONB keyed by locale whatever its declared type, so this decides
/// the column type, what the draft views reconstruct, and what the admin config tells Studio to
/// render as a per-locale input.
pub(crate) fn is_localized(field: &FieldAst) -> bool {
    match field {
        FieldAst::Text(f)
        | FieldAst::RichText(f)
        | FieldAst::Email(f)
        | FieldAst::Url(f)
        | FieldAst::Xml(f)
        | FieldAst::Bytes(f)
        | FieldAst::Integer(f)
        | FieldAst::Float(f)
        | FieldAst::BigInt(f)
        | FieldAst::SmallInt(f)
        | FieldAst::Boolean(f)
        | FieldAst::Datetime(f)
        | FieldAst::Date(f)
        | FieldAst::Timestamp(f)
        | FieldAst::Uuid(f)
        | FieldAst::Color(f) => f.localized,
        FieldAst::Slug(f) => f.localized,
        FieldAst::Enum(f) => f.localized,
        FieldAst::Json(f) => f.localized,
        FieldAst::Button(f) => f.localized,
        FieldAst::Decimal(f) => f.localized,
        FieldAst::Money(f) => f.localized,
        FieldAst::Image(f) | FieldAst::File(f) => f.localized,
        FieldAst::Blocks(f) => f.localized,
        _ => false,
    }
}

/// The database columns one declared field occupies.
///
/// Most fields are one column of the same name, but a `belongs_to` relation is its foreign key,
/// `timestamps` and `publishable` expand to several, and a relation with no local column has none.
pub fn column_names_for(field_name: &str, field: &FieldAst) -> Vec<String> {
    match field {
        FieldAst::Relation(rel) => match rel.cardinality {
            RelationCardinality::BelongsTo if rel.is_composite() => owned_link_columns(rel),
            RelationCardinality::BelongsTo => {
                vec![rel
                    .foreign_key
                    .clone()
                    .unwrap_or_else(|| format!("{field_name}_id"))]
            }
            _ => vec![],
        },
        FieldAst::Timestamps => vec!["created_at".into(), "updated_at".into()],
        FieldAst::Publishable => vec![
            "status".into(),
            "published_at".into(),
            "scheduled_at".into(),
        ],
        FieldAst::SoftDelete => vec!["deleted_at".into()],
        _ => vec![field_name.to_string()],
    }
}

/// The link columns a composite relation owns: all of them but those another field of the model
/// declares.
pub fn owned_link_columns(rel: &RelationFieldAst) -> Vec<String> {
    rel.foreign_keys
        .iter()
        .filter(|column| !rel.shared_columns.contains(column))
        .cloned()
        .collect()
}

/// The column of the related table a hasMany or hasOne names as its link, when it names one. The
/// column lives on the other side, so it has no default here: the caller finds the other side's
/// belongsTo when this is `None`.
pub fn named_inverse_column(rel: &RelationFieldAst) -> Option<&str> {
    match rel.cardinality {
        RelationCardinality::HasMany | RelationCardinality::HasOne => rel.foreign_key.as_deref(),
        _ => None,
    }
}

/// The link columns of a relation, each with the column of the target it holds, in key order.
///
/// A relation to a model with a composite key lists every key pair. Any other relation is one pair:
/// its foreign key column (the default when none is named) and the target column it references
/// (`id` when none is named). Every reader of "which columns link this relation" goes through here.
pub fn relation_columns(field_name: &str, rel: &RelationFieldAst) -> Vec<(String, String)> {
    if rel.is_composite() {
        return rel
            .foreign_keys
            .iter()
            .cloned()
            .zip(rel.referenced_columns.iter().cloned())
            .collect();
    }
    let column = rel
        .foreign_key
        .clone()
        .or_else(|| {
            rel.annotations
                .db
                .foreign_key
                .clone()
                .filter(|key| !key.is_empty())
        })
        .unwrap_or_else(|| default_foreign_key_column(field_name));
    let referenced = rel.references.clone().unwrap_or_else(|| "id".to_string());
    vec![(column, referenced)]
}

/// One end of a junction table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JunctionSide {
    A,
    B,
}

/// The junction columns that hold one side's key, in that model's key order: the side's composite
/// key columns, or its one `fk_*` column.
pub fn junction_side_columns(junction: &JunctionTableAst, side: JunctionSide) -> Vec<String> {
    let (keys, single) = match side {
        JunctionSide::A => (&junction.keys_a, &junction.fk_a),
        JunctionSide::B => (&junction.keys_b, &junction.fk_b),
    };
    if keys.is_empty() {
        vec![single.clone()]
    } else {
        keys.clone()
    }
}

/// The fields that make up a model's primary key, in declared order, each with its column.
pub fn primary_key_fields(model: &ModelAst) -> Vec<(String, &FieldAst)> {
    model
        .fields
        .iter()
        .filter(|(_, field)| is_primary_key(field))
        .flat_map(|(name, field)| {
            column_names_for(name, field)
                .into_iter()
                .map(move |column| (column, field))
        })
        .collect()
}

/// The key field a link column to the model named `target` holds, which types that column: the
/// target's first key field, the one the DDL types the column from. `None` when the target is not
/// in the schema or declares no key.
pub fn link_target_key_field<'a>(ast: &'a SchemaAst, target: &str) -> Option<&'a FieldAst> {
    let model = ast.models.iter().find(|m| m.name == target)?;
    primary_key_fields(model)
        .into_iter()
        .next()
        .map(|(_, field)| field)
}

/// The columns of a model's key with their Postgres types, in key order.
pub fn key_columns_with_types(model: &ModelAst) -> Vec<(String, String)> {
    primary_key_fields(model)
        .into_iter()
        .map(|(column, field)| (column, field_pg_type(field)))
        .collect()
}

/// Whether the column a field holds is NOT NULL.
pub fn is_required(field: &FieldAst) -> bool {
    match field {
        FieldAst::Relation(f) => f.required,
        FieldAst::Slug(f) => f.required,
        FieldAst::Enum(f) => f.required,
        FieldAst::Json(f) | FieldAst::Button(f) => f.required,
        FieldAst::Decimal(f) => f.required,
        FieldAst::Image(f) | FieldAst::File(f) => f.required,
        FieldAst::Geo(f) => f.required,
        FieldAst::Vector(f) => f.required,
        FieldAst::Blocks(f) => f.required,
        FieldAst::Array(f) => f.required,
        FieldAst::Custom(f) => f.required,
        other => super::ast::scalar_of(other).is_some_and(|f| f.required),
    }
}

/// Returns Some(true) if the field has an `index: true` flag, None otherwise.
/// The indexes a model gets without declaring any.
///
/// Three rules, all of which emit a managed comment: a btree for a field marked `index`, a btree
/// on `deleted_at` for a soft-deleting model, and a GIN for an indexed `Blocks` column.
///
/// Public to the crate because the differ needs the identical list. It previously expected only
/// the indexes a schema *declares*, so each of these read as a managed index nothing accounted
/// for, and the differ proposed dropping it. The push dropped it, recreated it from the rules
/// above, and the next diff proposed dropping it again: `supatype push` was never idempotent for
/// any model with an indexed Blocks column. One definition, read by both, is the only version of
/// this that stays true.
pub fn implicit_model_indexes(model: &ModelAst) -> Vec<IndexAst> {
    let table = model.table_name();
    let mut indexes = Vec::new();

    for (field_name, field) in &model.fields {
        if let Some(true) = field_index_flag(field) {
            indexes.push(IndexAst {
                name: None,
                fields: vec![field_name.clone()],
                unique: false,
                using: IndexMethod::Btree,
                distance: None,
            });
        }
    }

    // Either spelling asks for the same index, and only one is emitted. The guard reads as a
    // plain `or` now that both branches live here; it was two blocks, and the second excluded the
    // first to avoid adding the index twice.
    if model.fields.contains_key("softDelete") || model.options.soft_delete {
        indexes.push(IndexAst {
            name: None,
            fields: vec!["deleted_at".into()],
            unique: false,
            using: IndexMethod::Btree,
            distance: None,
        });
    }

    for (field_name, field) in &model.fields {
        if let FieldAst::Blocks(b) = field {
            if b.index {
                indexes.push(IndexAst {
                    name: Some(crate::managed::make_object_name(
                        table,
                        Some(field_name),
                        "gin_idx",
                    )),
                    fields: vec![field_name.clone()],
                    unique: false,
                    using: IndexMethod::Gin,
                    distance: None,
                });
            }
        }
    }

    indexes
}

pub fn field_index_flag(field: &FieldAst) -> Option<bool> {
    match field {
        FieldAst::Text(f)
        | FieldAst::Email(f)
        | FieldAst::Uuid(f)
        | FieldAst::Integer(f)
        | FieldAst::Float(f)
        | FieldAst::Boolean(f)
        | FieldAst::Datetime(f)
        | FieldAst::BigInt(f)
        | FieldAst::Bytes(f)
        | FieldAst::SmallInt(f)
        | FieldAst::Date(f)
        | FieldAst::Timestamp(f)
        | FieldAst::Serial(f)
        | FieldAst::BigSerial(f)
        | FieldAst::Money(f)
        | FieldAst::Url(f)
        | FieldAst::Ip(f)
        | FieldAst::Cidr(f)
        | FieldAst::Macaddr(f)
        | FieldAst::Interval(f)
        | FieldAst::TsQuery(f)
        | FieldAst::TsVector(f)
        | FieldAst::Xml(f)
        | FieldAst::RichText(f)
        | FieldAst::Color(f) => {
            if f.index {
                Some(true)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Whether the column owns a sequence its database made for it: a `SERIAL` / `BIGSERIAL`, or an
/// identity column, whose sequence Postgres names the same way (`{table}_{column}_seq`).
pub fn owns_sequence(field: &FieldAst) -> bool {
    matches!(field, FieldAst::Serial(_) | FieldAst::BigSerial(_))
        || super::ast::scalar_of(field).is_some_and(|f| f.identity.is_some())
}

/// Whether the database fills the column itself, so an insert may leave it out: a serial, an
/// identity column, or a generated one.
pub fn database_fills(field: &FieldAst) -> bool {
    owns_sequence(field) || super::ast::scalar_of(field).is_some_and(|f| f.generated.is_some())
}

/// Whether the field declares a default: a [`DefaultValueAst`](super::ast::declared_default), or an
/// enum's, which is the bare name of one of its values.
pub fn declares_default(field: &FieldAst) -> bool {
    match field {
        FieldAst::Enum(f) => f.default.is_some(),
        other => super::ast::declared_default(other).is_some(),
    }
}

/// Whether no caller writes the column: a generated one, which Postgres refuses to write, or a
/// `GENERATED ALWAYS` identity, which it refuses short of `OVERRIDING SYSTEM VALUE`.
pub fn never_written(field: &FieldAst) -> bool {
    super::ast::scalar_of(field).is_some_and(|f| {
        f.generated.is_some() || f.identity == Some(super::ast::IdentityGeneration::Always)
    })
}

/// Whether a field declares itself the primary key.
pub(crate) fn is_primary_key(field: &FieldAst) -> bool {
    match field {
        FieldAst::Text(s)
        | FieldAst::RichText(s)
        | FieldAst::Integer(s)
        | FieldAst::Float(s)
        | FieldAst::Boolean(s)
        | FieldAst::Datetime(s)
        | FieldAst::Uuid(s)
        | FieldAst::Email(s)
        | FieldAst::BigInt(s)
        | FieldAst::Bytes(s)
        | FieldAst::SmallInt(s)
        | FieldAst::Date(s)
        | FieldAst::Timestamp(s)
        | FieldAst::Serial(s)
        | FieldAst::BigSerial(s)
        | FieldAst::Money(s)
        | FieldAst::Url(s)
        | FieldAst::Ip(s)
        | FieldAst::Cidr(s)
        | FieldAst::Macaddr(s)
        | FieldAst::Interval(s)
        | FieldAst::TsQuery(s)
        | FieldAst::TsVector(s)
        | FieldAst::Xml(s)
        | FieldAst::Color(s) => s.primary_key,
        FieldAst::Relation(r) => r.is_key(),
        _ => false,
    }
}

/// Whether a field is a belongsTo whose link column is also the model's primary key
/// (`PrimaryKey<RelatedTo<T>>`).
pub fn is_relation_key(field: &FieldAst) -> bool {
    matches!(field, FieldAst::Relation(r) if r.is_key())
}

/// Whether a field is a primary key the schema marks as never changing (`NaturalKey<>`).
pub fn is_natural_key(field: &FieldAst) -> bool {
    is_primary_key(field) && super::ast::scalar_of(field).is_some_and(|f| f.natural_key)
}

/// Whether a field is a primary key the database does not fill: no sequence, no identity, no
/// generation expression and no declared default, so whoever writes the record types its key.
pub fn is_typed_key(field: &FieldAst) -> bool {
    is_primary_key(field) && !database_fills(field) && !declares_default(field)
}

/// The columns of a model's typed primary key, in declared order (see [`is_typed_key`]).
pub fn typed_key_columns(model: &ModelAst) -> Vec<String> {
    key_columns_where(model, is_typed_key)
}

/// The typed key columns a new table may not have: those not marked `NaturalKey<>`.
pub fn unmarked_typed_key_columns(model: &ModelAst) -> Vec<String> {
    // A key that is also a relation names its parent, so it is fixed by design: a detail row
    // belongs to the record whose key it shares.
    key_columns_where(model, |field| {
        is_typed_key(field) && !is_natural_key(field) && !is_relation_key(field)
    })
}

/// The columns of a model's primary key, in the order the schema declares them.
///
/// One list for every consumer: the DDL that creates the key and the admin config that tells Studio
/// which columns make a row unique. Empty when no field claims the role; the normaliser gives a
/// model with no key and no `id` field an `id` key, so that takes a model with an unkeyed `id`.
pub fn primary_key_columns(model: &ModelAst) -> Vec<String> {
    key_columns_where(model, is_primary_key)
}

/// The columns, in declared order, of the fields of `model` that satisfy `keep`.
fn key_columns_where(model: &ModelAst, keep: impl Fn(&FieldAst) -> bool) -> Vec<String> {
    model
        .fields
        .iter()
        .filter(|(_, field)| keep(field))
        .flat_map(|(name, field)| column_names_for(name, field))
        .collect()
}

/// Postgres type used for columns / FK references (SERIAL → INTEGER, etc.).
pub fn field_pg_type(field: &FieldAst) -> String {
    if is_localized(field) {
        return "JSONB".into();
    }
    match field {
        // A key that is also a relation is typed like its target's key, which the parser wrote
        // here once the target was known (`relation_columns::type_relation_keys`).
        FieldAst::Relation(r) if r.is_key() && !r.annotations.db.pg_type.is_empty() => {
            r.annotations.db.pg_type.to_uppercase()
        }
        FieldAst::Text(f) if !f.pg_type.is_empty() => f.pg_type.to_uppercase(),
        FieldAst::Text(_)
        | FieldAst::Color(_)
        | FieldAst::Email(_)
        | FieldAst::Url(_)
        | FieldAst::Slug(_)
        | FieldAst::Enum(_) => "TEXT".into(),
        // Matches `migration.rs`, which renders this column as XML. See `expected_udt` above.
        FieldAst::Xml(_) => "XML".into(),
        // A button is stored as `json` is (`migration.rs` renders both as JSONB). It was missing
        // here and fell to TEXT, which a seed cast its value to once it took column types from
        // this function.
        FieldAst::RichText(_)
        | FieldAst::Json(_)
        | FieldAst::Button(_)
        | FieldAst::Image(_)
        | FieldAst::File(_)
        | FieldAst::Blocks(_) => "JSONB".into(),
        FieldAst::Bytes(_) => "BYTEA".into(),
        FieldAst::Integer(_) | FieldAst::Serial(_) => "INTEGER".into(),
        FieldAst::SmallInt(_) => "SMALLINT".into(),
        FieldAst::BigInt(_) | FieldAst::BigSerial(_) => "BIGINT".into(),
        FieldAst::Float(_) => "DOUBLE PRECISION".into(),
        FieldAst::Boolean(_) => "BOOLEAN".into(),
        FieldAst::Uuid(_) => "UUID".into(),
        FieldAst::Datetime(_) => "TIMESTAMPTZ".into(),
        FieldAst::Date(_) => "DATE".into(),
        FieldAst::Timestamp(_) => "TIMESTAMP".into(),
        FieldAst::Ip(_) => "INET".into(),
        FieldAst::Cidr(_) => "CIDR".into(),
        FieldAst::Macaddr(_) => "MACADDR".into(),
        FieldAst::Interval(_) => "INTERVAL".into(),
        FieldAst::TsQuery(_) => "TSQUERY".into(),
        FieldAst::TsVector(_) => "TSVECTOR".into(),
        FieldAst::Decimal(d) => match (d.precision, d.scale) {
            (Some(p), Some(s)) => format!("NUMERIC({p}, {s})"),
            (Some(p), None) => format!("NUMERIC({p})"),
            _ => "NUMERIC".into(),
        },
        FieldAst::Money(_) => "NUMERIC(19,4)".into(),
        FieldAst::Array(a) => format!("{}[]", a.element_type.to_uppercase()),
        FieldAst::Geo(g) => {
            let srid = g.srid.unwrap_or(4326);
            format!("GEOGRAPHY({}, {})", g.geo_type.to_uppercase(), srid)
        }
        FieldAst::Vector(v) => format!("vector({})", v.dimensions),
        FieldAst::Custom(c) => c.pg_type.to_uppercase(),
        _ => "TEXT".into(),
    }
}
