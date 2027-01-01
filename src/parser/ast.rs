use super::annotations::{FieldAnnotations, ModelAnnotations};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

/// Top-level schema AST as produced by @supatype/cli and consumed by the engine.
#[derive(Debug, Clone)]
pub struct SchemaAst {
    pub ast_version: u32,
    pub models: Vec<ModelAst>,
    /// Junction tables inferred by the resolver (not present in user input).
    pub junction_tables: Vec<JunctionTableAst>,
    /// Storage buckets inferred from image/file fields.
    pub storage_buckets: Vec<StorageBucketAst>,
    /// Active locales for localized fields, e.g. ["en", "fr", "de"].
    pub locales: Vec<String>,
    /// The default/fallback locale. Defaults to "en" when locales is non-empty.
    pub default_locale: Option<String>,
    /// Plugins registered for this schema (field type, composite, provider, widget).
    pub plugins: Vec<PluginRegistrationAst>,
    /// SSO / OIDC provider configuration.
    pub sso: Option<SsoConfigAst>,
    /// Draft visibility and preview-link bounds, from the project config.
    ///
    /// `None` when the project sent none, which is correct for a schema with no versioned model and
    /// an error for one that has: see [`PublishingAst`].
    pub publishing: Option<PublishingAst>,
    /// Realtime channels the schema declares, compiled to `_supatype.realtime_channel_access`.
    /// Empty when the project declares none, which still emits the functions (returning no rows).
    pub channels: Vec<ChannelAst>,
    /// Topics the schema declares, compiled to `pg_topics` queue tables and `topics.*` functions.
    /// Empty when the project declares none, which emits nothing.
    pub topics: Vec<TopicAst>,
    /// Queues the schema declares, compiled to `pg_topics` share groups and `queues.*` functions.
    pub queues: Vec<QueueAst>,
    /// The names of the emails the schema declares. Any at all makes the `email` schema
    /// (`generator::sql::emails`); the names themselves reach no SQL. Empty emits nothing.
    pub emails: Vec<String>,
    /// The project's realtime settings. `None` means `open`.
    pub realtime: Option<RealtimeAst>,
    /// SQL tools (`McpTool` with `sql`): each becomes a function Supatype owns in `supatype_mcp`.
    /// Empty when the project declares none.
    pub mcp_tools: Vec<McpToolAst>,
    /// Warnings from parse/validation.
    pub warnings: Vec<String>,
    /// The project's rename journal (`supatype/renames.json`): each entry a declared rename, read
    /// beside every `renamedFrom`, and recorded with who declared it when a push applies it.
    pub rename_journal: Vec<super::annotations::DeclaredRename>,
    /// The names the target database's ledger already records for this schema's keys, checks and
    /// indexes, which keep them (F2d). Filled by a push from the database, never parsed or
    /// serialized; empty everywhere else, where names are chosen from the schema alone.
    pub recorded_names: crate::managed::RecordedNames,
    /// Studio settings from the project config that the schema cannot express: which roles may
    /// open Studio, where each model renders, and the like. The CLI sends them beside the schema
    /// so a push records them in the stored admin config, which is the copy the API server serves
    /// to Studio. Read on the way in and never serialized, so they stay out of the stored schema
    /// snapshot. Empty when the project sent none.
    pub studio: serde_json::Map<String, serde_json::Value>,
}

impl SchemaAst {
    /// Returns the effective default locale (first of `locales`, or "en").
    pub fn effective_default_locale(&self) -> &str {
        self.default_locale
            .as_deref()
            .or_else(|| self.locales.first().map(|s| s.as_str()))
            .unwrap_or("en")
    }
}

impl serde::Serialize for SchemaAst {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        super::v2::serialize_schema(self).serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for SchemaAst {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        super::v2::deserialize_schema(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelAst {
    pub name: String,
    /// Fields keyed by field name.
    pub fields: IndexMap<String, FieldAst>,
    #[serde(default)]
    pub options: ModelOptions,
    #[serde(default)]
    pub annotations: ModelAnnotations,
}

impl ModelAst {
    pub fn table_name(&self) -> &str {
        &self.annotations.db.table_name
    }

    pub fn table_name_mut(&mut self) -> &mut String {
        &mut self.annotations.db.table_name
    }

    pub fn access(&self) -> &AccessAst {
        &self.annotations.platform.access
    }

    pub fn access_mut(&mut self) -> &mut AccessAst {
        &mut self.annotations.platform.access
    }

    pub fn indexes(&self) -> &[IndexAst] {
        &self.annotations.db.indexes
    }

    pub fn indexes_mut(&mut self) -> &mut Vec<IndexAst> {
        &mut self.annotations.db.indexes
    }
}

/// Every column a constraint reads, so a single-column constraint can be attributed to its field.
pub fn columns_in(rule: &AccessRule, out: &mut Vec<String>) {
    let mut note = |name: &String| {
        if !out.contains(name) {
            out.push(name.clone());
        }
    };
    let mut note_operand = |operand: &Operand| match operand {
        Operand::Column { name }
        | Operand::Length { column: name, .. }
        | Operand::ItemCount { column: name, .. } => note(name),
        _ => {}
    };
    match rule {
        AccessRule::Compare { left, right, .. } => {
            note_operand(left);
            note_operand(right);
        }
        AccessRule::NullCheck { operand, .. } => note_operand(operand),
        AccessRule::Matches { column, .. } => note(column),
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            for inner in rules {
                columns_in(inner, out);
            }
        }
        AccessRule::Not { rule } => columns_in(rule, out),
        _ => {}
    }
}

/// The `ScalarFieldAst` behind a field, for the twenty-five variants that wrap one.
///
/// Lives here because three modules had each grown their own copy with slightly different variant
/// lists, which is how a field kind comes to be handled in one place and forgotten in another.
pub fn scalar_of(field: &FieldAst) -> Option<&ScalarFieldAst> {
    match field {
        FieldAst::Text(f)
        | FieldAst::RichText(f)
        | FieldAst::Integer(f)
        | FieldAst::Float(f)
        | FieldAst::Boolean(f)
        | FieldAst::Datetime(f)
        | FieldAst::Date(f)
        | FieldAst::Timestamp(f)
        | FieldAst::Uuid(f)
        | FieldAst::Email(f)
        | FieldAst::BigInt(f)
        | FieldAst::Bytes(f)
        | FieldAst::SmallInt(f)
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
        | FieldAst::Color(f) => Some(f),
        _ => None,
    }
}

/// [`scalar_of`], for changing the field: the same variants, in the same order.
pub fn scalar_of_mut(field: &mut FieldAst) -> Option<&mut ScalarFieldAst> {
    match field {
        FieldAst::Text(f)
        | FieldAst::RichText(f)
        | FieldAst::Integer(f)
        | FieldAst::Float(f)
        | FieldAst::Boolean(f)
        | FieldAst::Datetime(f)
        | FieldAst::Date(f)
        | FieldAst::Timestamp(f)
        | FieldAst::Uuid(f)
        | FieldAst::Email(f)
        | FieldAst::BigInt(f)
        | FieldAst::Bytes(f)
        | FieldAst::SmallInt(f)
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
        | FieldAst::Color(f) => Some(f),
        _ => None,
    }
}

/// The DEFAULT a field declares, for every kind that holds one as a [`DefaultValueAst`]: all but an
/// enum, whose default is the bare name of one of its values, and the kinds the parser refuses a
/// default on.
///
/// One list, for the same reason as [`scalar_of`]: a kind that renders its default in one place and
/// is forgotten in the generated types or the differ is a column that disagrees with its schema.
pub fn declared_default(field: &FieldAst) -> Option<&DefaultValueAst> {
    match field {
        FieldAst::Json(f) | FieldAst::Button(f) => f.default.as_ref(),
        FieldAst::Decimal(f) => f.default.as_ref(),
        FieldAst::Array(f) => f.default.as_ref(),
        FieldAst::Geo(f) => f.default.as_ref(),
        FieldAst::Vector(f) => f.default.as_ref(),
        FieldAst::Custom(f) => f.default.as_ref(),
        other => scalar_of(other).and_then(|f| f.default.as_ref()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum FieldAst {
    // Scalar fields
    Text(ScalarFieldAst),
    RichText(ScalarFieldAst),
    Integer(ScalarFieldAst),
    Float(ScalarFieldAst),
    Boolean(ScalarFieldAst),
    Datetime(ScalarFieldAst),
    Uuid(ScalarFieldAst),
    Email(ScalarFieldAst),
    Slug(SlugFieldAst),
    Enum(EnumFieldAst),
    Json(JsonFieldAst),
    Button(JsonFieldAst),
    Decimal(DecimalFieldAst),
    BigInt(ScalarFieldAst),
    Bytes(ScalarFieldAst),
    // Extended numeric / date types
    SmallInt(ScalarFieldAst),
    Date(ScalarFieldAst),
    Timestamp(ScalarFieldAst), // TIMESTAMP (without time zone)
    Serial(ScalarFieldAst),
    BigSerial(ScalarFieldAst),
    Money(ScalarFieldAst),
    // Network / system types
    Url(ScalarFieldAst),
    Ip(ScalarFieldAst),
    Cidr(ScalarFieldAst),
    Macaddr(ScalarFieldAst),
    // Text-search / interval / xml
    Interval(ScalarFieldAst),
    TsQuery(ScalarFieldAst),
    TsVector(ScalarFieldAst),
    Xml(ScalarFieldAst),
    // Color (stored as TEXT hex string)
    Color(ScalarFieldAst),
    // Array
    Array(ArrayFieldAst),
    // Storage fields
    Image(StorageFieldAst),
    File(StorageFieldAst),
    // Geo / vector
    Geo(GeoFieldAst),
    Vector(VectorFieldAst),
    // Repeatable blocks, stored as a JSONB array with a type discriminator.
    Blocks(BlocksFieldAst),
    // Plugin-defined custom field type
    Custom(CustomFieldAst),
    // Relations
    Relation(RelationFieldAst),
    // Composite fields (expanded by resolver into real columns)
    Timestamps,
    Publishable,
    SoftDelete,
}

/// Constraint bounds in structured form, carried beside the SQL `check` compiled from the same
/// `MaxLength` / `MinLength` / `Between` modifiers.
///
/// Postgres enforces the check; these numbers are what Studio needs to enforce the same rule in the
/// form, before the round trip. Re-deriving them by parsing `char_length("x") <= 120` back out would
/// be a second, lossier implementation of a fact the CLI already knows.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ValidationAst {
    /// Characters, or octets for a binary column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_length: Option<u32>,
    /// Elements of an array, a JSON array or a blocks field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_items: Option<u32>,
    /// Inclusive range. A number for a numeric column, an ISO-8601 string for a temporal one, which
    /// is why this is a `Value` and not an `f64`: narrowing it would drop every date bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<serde_json::Value>,
}

impl ValidationAst {
    pub fn is_empty(&self) -> bool {
        self.max_length.is_none()
            && self.min_length.is_none()
            && self.max_items.is_none()
            && self.min_items.is_none()
            && self.min.is_none()
            && self.max.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ScalarFieldAst {
    pub pg_type: String,
    pub required: bool,
    pub unique: bool,
    #[serde(default)]
    pub primary_key: bool,
    /// `NaturalKey<>`: a primary key whose value the schema promises never changes (an ISO code),
    /// so a model may be keyed on a value people type. Only with `primary_key`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub natural_key: bool,
    #[serde(default)]
    pub index: bool,
    pub default: Option<DefaultValueAst>,
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationAst>,
    /// When true the field is stored as JSONB with locale keys, e.g. {"en": "Hello", "fr": "Bonjour"}.
    #[serde(default)]
    pub localized: bool,
    #[serde(default)]
    pub read_only: bool,
    /// When non-empty (`ComputedFrom` in `@supatype/types`), Studio derives a TEXT preview from these fields until the author edits (create UX).
    #[serde(default)]
    pub sources: Vec<String>,
    /// Optional `ComputedFrom` template: `{field}` and `{truncate(field, max)}` (see `@supatype/types` JSDoc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    /// `GENERATED {ALWAYS | BY DEFAULT} AS IDENTITY`: an integer column the database numbers
    /// (`Identity<>` / `Int<{ identity }>` in `@supatype/types`). Integer kinds only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityGeneration>,
    /// `AutoIncrement<>` (identity-contract): an identity `BY DEFAULT` column, which a live
    /// `SERIAL` column (numbered by the default `nextval` of the sequence it owns) also satisfies,
    /// so a column made before `AutoIncrement` meant identity is left exactly as it is. Only with
    /// `identity: byDefault`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_increment: bool,
    /// `GENERATED ALWAYS AS (expression) STORED`: a column the database computes from the row
    /// (`Generated<>` / `{ generated }`). Never written by a caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated: Option<GeneratedColumnAst>,
    /// The blocks a rich text field allows inside its document, the same definitions a `Blocks` field
    /// carries. Empty for every other kind and for a rich text field that allows none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<BlockDefinitionAst>,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

/// How an identity column takes values: `always` refuses an explicit one (short of
/// `OVERRIDING SYSTEM VALUE`), `byDefault` accepts one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IdentityGeneration {
    Always,
    ByDefault,
}

impl IdentityGeneration {
    /// The keywords after `GENERATED` in the column definition.
    pub fn as_sql(self) -> &'static str {
        match self {
            IdentityGeneration::Always => "ALWAYS",
            IdentityGeneration::ByDefault => "BY DEFAULT",
        }
    }

    /// `information_schema.columns.identity_generation` as Postgres spells it.
    pub fn from_catalog(text: &str) -> Option<Self> {
        match text {
            "ALWAYS" => Some(IdentityGeneration::Always),
            "BY DEFAULT" => Some(IdentityGeneration::ByDefault),
            _ => None,
        }
    }
}

/// A stored generated column's expression, verbatim SQL over the row's columns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedColumnAst {
    pub expression: String,
    /// Only `STORED` exists before Postgres 18, and only that is supported: `false` is refused.
    #[serde(default = "stored_by_default")]
    pub stored: bool,
}

fn stored_by_default() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlugFieldAst {
    pub pg_type: String,
    pub required: bool,
    pub unique: bool,
    /// Source field name for slug generation trigger.
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationAst>,
    #[serde(default)]
    pub localized: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnumFieldAst {
    pub pg_type: String,
    pub values: Vec<String>,
    pub required: bool,
    pub unique: bool,
    pub default: Option<String>,
    #[serde(default)]
    pub localized: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JsonFieldAst {
    pub pg_type: String,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationAst>,
    #[serde(default)]
    pub localized: bool,
    #[serde(default)]
    pub read_only: bool,
    /// The column's DEFAULT: JSON text, checked to parse when the schema is read, or an
    /// expression. Rendered as a `jsonb` literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultValueAst>,
    /// The TypeScript the column holds, when the schema said: `JSON<T>`'s `T` written out, or
    /// the shape of a kind stored as JSON (`Duration`, `Code`, `Currency`). Read only by the
    /// TypeScript generators; the column is JSONB either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts_type: Option<String>,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecimalFieldAst {
    pub pg_type: String,
    pub required: bool,
    pub precision: Option<u32>,
    pub scale: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationAst>,
    #[serde(default)]
    pub localized: bool,
    #[serde(default)]
    pub read_only: bool,
    /// The column's DEFAULT, rendered as the scalar kinds render theirs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultValueAst>,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum StorageAccessMode {
    Public,
    Private,
    Custom,
}

impl StorageAccessMode {
    /// The mode as `storage.buckets.access_mode` holds it.
    pub fn as_str(self) -> &'static str {
        match self {
            StorageAccessMode::Public => "public",
            StorageAccessMode::Private => "private",
            StorageAccessMode::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageFieldAst {
    pub pg_type: String, // JSONB holding the storage reference
    pub required: bool,
    pub bucket: String,
    #[serde(default)]
    pub access_mode: Option<StorageAccessMode>,
    #[serde(default)]
    pub read_only: bool,
    /// When true, column stores locale-keyed storage refs, e.g. `{"en":"path/a.jpg","de":"path/b.jpg"}`.
    #[serde(default)]
    pub localized: bool,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoFieldAst {
    pub pg_type: String, // GEOGRAPHY(...)
    pub required: bool,
    pub geo_type: String, // point | polygon | linestring
    pub srid: Option<u32>,
    #[serde(default)]
    pub read_only: bool,
    /// The column's DEFAULT, rendered as the scalar kinds render theirs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultValueAst>,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VectorFieldAst {
    pub pg_type: String, // VECTOR(n)
    pub required: bool,
    pub dimensions: u32,
    #[serde(default)]
    pub read_only: bool,
    /// The column's DEFAULT, rendered as the scalar kinds render theirs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<DefaultValueAst>,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

/// A repeatable-blocks field, stored as a JSONB array where each entry has a
/// `"type"` discriminator key and a `"data"` object with the block's fields.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BlocksFieldAst {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationAst>,
    pub required: bool,
    /// Block type definitions. Each defines a named block with its own fields.
    pub blocks: Vec<BlockDefinitionAst>,
    /// When true a GIN index is automatically created (recommended for querying).
    #[serde(default = "default_true")]
    pub index: bool,
    #[serde(default)]
    pub read_only: bool,
    /// When true, the whole blocks array is stored per locale: `{"en":[...],"de":[...]}`.
    #[serde(default)]
    pub localized: bool,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

fn default_true() -> bool {
    true
}

/// Defines one block type within a `blocks` field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockDefinitionAst {
    /// Machine-readable block type name, e.g. "hero".
    pub name: String,
    /// Human-readable label shown in the admin block picker.
    pub label: Option<String>,
    /// Icon identifier for the admin block picker, e.g. "image".
    pub icon: Option<String>,
    /// Fields within this block, keyed by field name.
    #[serde(default)]
    pub fields: IndexMap<String, FieldAst>,
    /// Which of this block's fields Studio shows on the block's collapsed card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<BlockPreviewAst>,
}

/// The fields a block's card shows in Studio. Each names a field of the same block.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BlockPreviewAst {
    /// Text-like field shown as the card's heading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Text-like field shown under the heading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    /// Image field shown as the card's thumbnail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelationFieldAst {
    pub cardinality: RelationCardinality,
    pub target: String,
    /// The one link column of a relation to a one-field key, as the schema or the CLI named it.
    /// Not the answer for a relation to a composite key, which links through `foreign_keys`;
    /// read the columns through `accessors::relation_columns`, which answers for both.
    pub foreign_key: Option<String>,
    /// The referenced column of a relation to a one-field key, default "id". Read through
    /// `accessors::relation_columns`, as for `foreign_key`.
    pub references: Option<String>,
    pub through: Option<String>, // junction table for manyToMany
    pub on_delete: Option<String>,
    pub on_update: Option<String>,
    /// True when the corresponding hasOne on the other side requires the FK to be UNIQUE.
    #[serde(default)]
    pub unique_fk: bool,
    /// When true, belongsTo FK columns are NOT NULL.
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub annotations: FieldAnnotations,
    /// Every link column, in the target's key order. Filled by the parser, and only when the
    /// target's primary key has more than one field; empty otherwise (see `foreign_key`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub foreign_keys: Vec<String>,
    /// The target's key columns the link columns hold, same order as `foreign_keys`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_columns: Vec<String>,
    /// The members of `foreign_keys` another field of this model declares, which this relation
    /// reuses rather than creates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_columns: Vec<String>,
    /// `PrimaryKey<RelatedTo<T>>`: the link column is also this model's key, so a detail row
    /// shares its parent's key. Only on a belongsTo to a one-field key.
    #[serde(default)]
    pub primary_key: bool,
}

impl RelationFieldAst {
    /// True for a belongsTo whose link column is also the model's primary key.
    pub fn is_key(&self) -> bool {
        self.primary_key && matches!(self.cardinality, RelationCardinality::BelongsTo)
    }

    /// True when the target has a composite key, so the link is `foreign_keys` and not
    /// `foreign_key`.
    pub fn is_composite(&self) -> bool {
        !self.foreign_keys.is_empty()
    }

    /// True when this side holds the key: `belongsTo` keeps the foreign key on this model and
    /// `manyToMany` owns the junction. `hasMany` and `hasOne` keep it on the other model.
    pub fn is_owning(&self) -> bool {
        matches!(
            self.cardinality,
            RelationCardinality::BelongsTo | RelationCardinality::ManyToMany
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ArrayFieldAst {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationAst>,
    /// The Postgres element type, e.g. "TEXT", "INTEGER", "UUID".
    pub element_type: String,
    pub required: bool,
    #[serde(default)]
    pub unique: bool,
    pub default: Option<DefaultValueAst>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RelationCardinality {
    BelongsTo,
    HasMany,
    HasOne,
    ManyToMany,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum DefaultValueAst {
    Value { value: serde_json::Value },
    Expression { expr: String },
    Now,
    GenRandomUuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AccessAst {
    pub read: Option<AccessRule>,
    pub create: Option<AccessRule>,
    /// The `USING` clause of the update policy: which existing rows the caller
    /// may modify.
    pub update: Option<AccessRule>,
    /// The `WITH CHECK` clause, when it differs from `update`.
    ///
    /// An update policy has both: `USING` picks the rows that may be changed and
    /// `WITH CHECK` constrains what they may be changed *into*. With one rule for
    /// both, "you may edit your own posts" also silently means "you may reassign
    /// one to somebody else" is refused. That is usually right, but it makes rules like
    /// "an editor may move a post between their own sites" inexpressible. When
    /// absent, `update` is used for both, which is the safe default and what every
    /// existing schema means.
    #[serde(default)]
    pub update_check: Option<AccessRule>,
    pub delete: Option<AccessRule>,
    /// Per-column rules, keyed by column name.
    ///
    /// Enforced by a query rewrite in the `supatype_mask` extension, not by column
    /// privileges: privileges belong to a database role and every signed-in caller
    /// connects as the same `authenticated`, so an application role like
    /// `Role<"admin">` cannot be expressed as one. A column `REVOKE` also makes
    /// `GET /table` with no `select` return 403 for the whole table, which is a
    /// break, not a restriction.
    ///
    /// So the full rule language is available here. The engine compiles each rule to
    /// a `can_read_<table>__<column>` / `can_write_<table>__<column>` predicate and a
    /// `SECURITY LABEL` pointing the extension at it.
    #[serde(default)]
    pub fields: IndexMap<String, FieldAccessAst>,
}

/// `read` / `write` rules for one column.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FieldAccessAst {
    pub read: Option<AccessRule>,
    /// Covers `INSERT` and `UPDATE` together: a column a caller may not set is one
    /// they may not set on either path, and splitting them would let a row be
    /// created with a value its author could never have edited in.
    pub write: Option<AccessRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum AccessRule {
    /// The column matches a regular expression.
    ///
    /// Carries a **pattern**, never a predicate: it is rendered as the right-hand side of `~`, so
    /// there is nothing for an author to escape out of and Studio can run the same string through
    /// its own regex engine. A predicate here would be raw SQL under another name.
    Matches {
        column: String,
        pattern: String,
    },
    Public,
    Private,
    Authenticated,
    Owner {
        field: String,
    },
    Role {
        roles: Vec<String>,
    },
    /// OR-join of multiple rules: any one matching grants access.
    Any {
        rules: Vec<AccessRule>,
    },
    /// AND-join: every rule must match.
    All {
        rules: Vec<AccessRule>,
    },
    /// Negation of a rule.
    Not {
        rule: Box<AccessRule>,
    },
    /// A binary comparison between two operands.
    Compare {
        left: Operand,
        op: CompareOp,
        right: Operand,
    },
    /// Membership: the column's value appears in a set.
    ///
    /// This is what makes "the sites this user belongs to" expressible. Compiles
    /// to a semi-join (`EXISTS`), not `IN (SELECT ...)`, so the planner can stop
    /// at the first match per row instead of materialising the whole set.
    In {
        column: String,
        source: MembershipSource,
    },
    /// The caller belongs to the group this row's column names, through the membership its
    /// members model declares (`ModelOptions::membership`).
    ///
    /// Its own node rather than an `In` over `Rows`: the lookup runs as a `SECURITY DEFINER`
    /// function, so the members table's own read policy is not applied inside it, which is what
    /// lets a members table be guarded by this same rule without Postgres refusing the query as a
    /// policy loop. Studio also reads the node as "members of this group", not as a subquery.
    MemberOf {
        /// The column on this model holding the group (its `org_id`).
        column: String,
        /// The lowest role that passes, when the membership ranks roles. Absent means any
        /// membership. Renamed explicitly, as `NullCheck::is_null` is: `rename_all` on an enum
        /// renames its variants, not their fields.
        #[serde(default, rename = "minRole", skip_serializing_if = "Option::is_none")]
        min_role: Option<String>,
        /// The members model's table. Optional while exactly one model declares membership.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        table: Option<String>,
    },
    /// The source set is non-empty, independent of any column.
    ///
    /// `In<>` can only ask "is this row's value in the set", which is not the same
    /// question. Payload's site-access rule guards on `user.sites?.length > 0`
    /// before granting either branch; without that guard an editor with no sites
    /// still matches a sibling `IsNull<field>` branch and sees unassigned rows.
    Exists {
        source: MembershipSource,
    },
    /// The name of a broadcast event. Valid only in a channel's `send` rule, where the realtime
    /// server evaluates it per message; rendered as `TRUE` in SQL (the engine extracts it first,
    /// see `generator::sql::realtime`), so no database round trip sits on the hot path.
    Event {
        name: String,
    },
    /// A check on one field of a broadcast payload. Same rules as [`AccessRule::Event`].
    Payload {
        field: String,
        check: PayloadCheck,
    },
    /// `IS NULL` / `IS NOT NULL` on an operand.
    ///
    /// Its own variant rather than a `CompareOp`, because SQL null comparison is
    /// not an equality: `col = NULL` is null, never true, so rendering it through
    /// the comparison path would produce a policy that silently denies everything.
    NullCheck {
        operand: Operand,
        /// true for `IS NULL`, false for `IS NOT NULL`.
        ///
        /// Renamed explicitly: `rename_all` on an enum renames its *variants*, not
        /// the fields inside them, and the AST JSON the CLI emits is camelCase
        /// throughout.
        #[serde(rename = "isNull")]
        is_null: bool,
    },
}

/// Where the set on the right of an `In` comes from.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MembershipSource {
    /// A JWT claim holding an array, e.g. `app_metadata.sites`.
    Claim { path: String },
    /// Rows of another table, typically a join table. `where` narrows which rows count: often
    /// to the caller's own (`Eq<"user_id", AuthUid>`), but it may test anything about the row,
    /// such as `NotNull<"published_at">`, which asks nothing of the caller.
    Rows {
        table: String,
        column: String,
        #[serde(default, rename = "where")]
        filter: Option<Box<AccessRule>>,
    },
    /// A fixed list written in the schema.
    Literal { values: Vec<LiteralValue> },
}

/// One side of a comparison.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Operand {
    /// A column on the model the policy is attached to.
    Column { name: String },
    /// A parameter of the channel the rule is on (`{id}` in `lot:{id}`). Valid only in a channel
    /// rule, where it renders as the derived column the channel function builds from the topic.
    Param { name: String },
    /// The caller's user id (`_supatype.jwt_uid()`, which `auth.uid()` aliases), wrapped so the
    /// planner evaluates it once per query.
    AuthUid,
    /// The caller's application role (`_supatype.jwt_role()`, which `auth.role()` aliases),
    /// wrapped for the same reason.
    AuthRole,
    /// A nested JWT claim by dotted path, e.g. `app_metadata.tier`.
    Claim { path: String },
    /// The `index`th folder of an object's path, counting from 1 as Postgres arrays do:
    /// `storage.foldername(name)[index]`, NULL when the path is not that deep.
    ///
    /// Bucket rules only. It names a column of `storage.objects`, so a model's rule using it is
    /// refused at validation. It reads as text, so `AuthUid` compared with it is cast to match.
    Folder { index: u32 },
    /// A constant supplied in the schema.
    Literal { value: LiteralValue },

    /// `now()`, the transaction start time.
    ///
    /// Deliberately not `clock_timestamp()`: that is VOLATILE, which would make the
    /// generated `can_*` functions' `STABLE` declaration a lie and defeat the
    /// scalar-subquery wrapping that has the planner evaluate this once per query.
    /// A closed operand set is what prevents anyone reaching for the volatile one.
    Now,

    /// `date_trunc(unit, now())`, the start of the current day, week, month or year.
    StartOf { unit: TruncUnit },

    /// `now() - INTERVAL 'n unit'`.
    Ago { amount: u32, unit: TimeUnit },

    /// `now() + INTERVAL 'n unit'`.
    FromNow { amount: u32, unit: TimeUnit },

    /// `base + INTERVAL '...'`, where `base` is [`Operand::Now`] or [`Operand::StartOf`].
    ///
    /// `Ago` and `FromNow` carry a single amount and unit, so "thirty days from now at
    /// 09:00" cannot be said: it needs `date_trunc('day', now()) + INTERVAL '30 days 9
    /// hours'`. These two compose a truncation base with a multi-unit duration, which a
    /// fixture calendar wants constantly and an access rule guarding on "since the start
    /// of this week plus two days" wants as well.
    ///
    /// Direction is in the name rather than the sign of the interval, which is the rule
    /// `Ago`/`FromNow` already follow and the CLI already enforces: a negative amount is
    /// refused with a message naming the opposite operand, because relying on a double
    /// negative reads wrongly. A signed duration here would quietly undo that.
    After {
        base: Box<Operand>,
        interval: IntervalSpec,
    },

    /// `base - INTERVAL '...'`. See [`Operand::After`].
    Before {
        base: Box<Operand>,
        interval: IntervalSpec,
    },

    /// How much of a column there is, for a model constraint.
    ///
    /// `form` is resolved by the CLI, which is the only layer holding both the field's kind and the
    /// table that says what a measure means for it. The engine sees `JSONB` and cannot tell an array
    /// from an object; re-deriving that here would be a second copy of the CLI's kind table, and the
    /// first copy of it is what shipped `char_length(text[])`.
    Length { column: String, form: MeasureForm },

    /// How many elements a column holds. Same reasoning as {@link Operand::Length}.
    ItemCount { column: String, form: MeasureForm },
}

/// How a column is measured, decided by the CLI from the field's kind.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MeasureForm {
    /// `char_length(col)`
    Chars,
    /// `octet_length(col)`
    Octets,
    /// `char_length(_supatype.richtext_text(col))`
    RichText,
    /// `cardinality(col)`
    Array,
    /// `jsonb_array_length(col)`, guarded by `jsonb_typeof`
    JsonbArray,
}

/// Granularity for [`Operand::StartOf`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TruncUnit {
    Day,
    Week,
    Month,
    Year,
}

impl TruncUnit {
    pub fn sql(self) -> &'static str {
        match self {
            TruncUnit::Day => "day",
            TruncUnit::Week => "week",
            TruncUnit::Month => "month",
            TruncUnit::Year => "year",
        }
    }
}

/// A multi-unit duration for [`Operand::After`] and [`Operand::Before`].
///
/// Named `IntervalSpec` rather than `Interval` because [`FieldAst::Interval`] in this
/// same module is a *column type*. One name for a duration and for a column kind would
/// read as one concept in a file where they are two.
///
/// Every component is non-negative: direction belongs to the operand name, not to the
/// sign of the duration. Omitted components are zero, so `{ "days": 30 }` is a valid
/// spec and the other six are absent rather than required.
///
/// `deny_unknown_fields` is deliberately **not** set, matching every other type in this
/// module: the AST is deserialised forward-compatibly so an older engine can read a
/// newer document. A misspelled unit therefore deserialises to all zeroes rather than
/// failing here, which is exactly what [`IntervalSpec::is_zero`] exists to catch at
/// validation, where the error can name the operand and the model.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct IntervalSpec {
    #[serde(skip_serializing_if = "is_zero_unit")]
    pub years: u32,
    #[serde(skip_serializing_if = "is_zero_unit")]
    pub months: u32,
    #[serde(skip_serializing_if = "is_zero_unit")]
    pub weeks: u32,
    #[serde(skip_serializing_if = "is_zero_unit")]
    pub days: u32,
    #[serde(skip_serializing_if = "is_zero_unit")]
    pub hours: u32,
    #[serde(skip_serializing_if = "is_zero_unit")]
    pub minutes: u32,
    #[serde(skip_serializing_if = "is_zero_unit")]
    pub seconds: u32,
}

/// Absent units are zero, so writing the zeroes back adds seven keys to every interval
/// and makes the compact form an SDK emits differ from the form the engine writes.
fn is_zero_unit(amount: &u32) -> bool {
    *amount == 0
}

impl IntervalSpec {
    /// True when no component was given.
    ///
    /// An all-zero duration is never what an author meant. It arrives one of two ways:
    /// an empty object, or a misspelled unit that deserialised to nothing. Both are
    /// mistakes, and rendering `now() + INTERVAL ''` for either would hide them behind a
    /// policy that silently means `now()`.
    pub fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    /// The components that were given, largest unit first, as `(amount, unit)` pairs.
    ///
    /// Ordered so the rendered literal reads the way Postgres prints one, and so two
    /// specs with the same components always produce the same text.
    pub fn components(&self) -> Vec<(u32, TimeUnit)> {
        [
            (self.years, TimeUnit::Years),
            (self.months, TimeUnit::Months),
            (self.weeks, TimeUnit::Weeks),
            (self.days, TimeUnit::Days),
            (self.hours, TimeUnit::Hours),
            (self.minutes, TimeUnit::Minutes),
            (self.seconds, TimeUnit::Seconds),
        ]
        .into_iter()
        .filter(|(amount, _)| *amount > 0)
        .collect()
    }
}

/// Interval unit for [`Operand::Ago`] / [`Operand::FromNow`].
///
/// A closed set, so the rendered interval is assembled from a parsed integer and a
/// keyword chosen here, so the author's text never reaches Postgres.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum TimeUnit {
    Seconds,
    Minutes,
    Hours,
    Days,
    Weeks,
    Months,
    Years,
}

impl TimeUnit {
    pub fn sql(self) -> &'static str {
        match self {
            TimeUnit::Seconds => "seconds",
            TimeUnit::Minutes => "minutes",
            TimeUnit::Hours => "hours",
            TimeUnit::Days => "days",
            TimeUnit::Weeks => "weeks",
            TimeUnit::Months => "months",
            TimeUnit::Years => "years",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum LiteralValue {
    Bool(bool),
    Number(f64),
    Text(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CompareOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Like,
}

impl CompareOp {
    pub fn sql(self) -> &'static str {
        match self {
            CompareOp::Eq => "=",
            CompareOp::Neq => "<>",
            CompareOp::Gt => ">",
            CompareOp::Gte => ">=",
            CompareOp::Lt => "<",
            CompareOp::Lte => "<=",
            CompareOp::Like => "LIKE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ModelOptions {
    #[serde(default)]
    pub timestamps: bool,
    #[serde(default)]
    pub soft_delete: bool,
    /// When true the model is a singleton (global config), with exactly one row enforced.
    #[serde(default)]
    pub singleton: bool,
    /// Drafts and version history, when the model declares `versions`.
    ///
    /// Absent for every model that does not, which is the common case: versioning doubles writes and
    /// adds a table per model, so it is opt-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub versions: Option<VersionsAst>,
    /// What Studio calls one record, when the project overrides the name derived from the type.
    ///
    /// Presentation only: carried into `admin-config.json` and nowhere else, so changing it never
    /// produces a migration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// What Studio calls many records, when the project overrides it. Studio inflects
    /// [`ModelOptions::label`] when this is absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label_plural: Option<String>,
    /// Which columns of this model say who belongs to which group, when it is a members table.
    /// `MemberOf` rules on any model read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<MembershipAst>,
    /// Each row belongs to one tenant, named by a claim in the caller's token, and no caller sees
    /// or writes another tenant's rows. The CLI normalises `tenanted: true` into this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenanted: Option<TenancyAst>,
}

/// What a tenanted model declares: the column holding each row's tenant, and the token claim
/// naming the caller's.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TenancyAst {
    /// The field, and column, holding the row's tenant. Added as `text` when the model does not
    /// declare it; a declared one keeps its own type.
    #[serde(default = "TenancyAst::default_column")]
    pub column: String,
    /// The dotted path of the claim naming the caller's tenant. Shopify sign-in sets
    /// `app_metadata.tenant` to the shop's domain, and only the auth server can write it.
    #[serde(default = "TenancyAst::default_claim")]
    pub claim: String,
}

impl TenancyAst {
    fn default_column() -> String {
        "tenant".to_string()
    }

    fn default_claim() -> String {
        "app_metadata.tenant".to_string()
    }
}

impl Default for TenancyAst {
    fn default() -> Self {
        Self {
            column: Self::default_column(),
            claim: Self::default_claim(),
        }
    }
}

/// What a members model declares: who belongs to what, and optionally in which role.
///
/// `role` and `roles` come together. Both are optional here because a membership with no roles is
/// just "has a row", but the validator refuses one without the other.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MembershipAst {
    /// The column holding the member's user id (a uuid).
    pub user: String,
    /// The column holding the group the user belongs to.
    pub group: String,
    /// The column holding the member's role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// The roles, lowest rank first. A check for one role passes for it and every role after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
}

/// What a model's `versions` declaration asked for.
///
/// The CLI normalises `versions: true` into this before it reaches the engine, so there is one shape
/// here rather than a bool-or-object union to match on.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionsAst {
    /// Editing writes a draft version rather than the live row.
    ///
    /// `false` keeps the history and writes straight through: the audit-trail case, where every
    /// change is recorded and nothing is withheld from readers. No draft view is generated then,
    /// because there is never a pending version to read.
    pub drafts: bool,
    /// Versions kept per record, oldest pruned beyond it.
    pub keep: u32,
    /// The hasMany and hasOne relations whose rows are part of each version, by field name. A
    /// model that lists any takes one version per transaction, at commit, holding its row and
    /// those rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    /// How each version is named beside its integer: `semver` gives it `major.minor.patch`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<VersionLabels>,
}

impl VersionsAst {
    /// Whether versions are taken at commit, once per record per transaction, rather than on
    /// each row's write: the model includes child rows or labels its versions.
    pub fn is_aggregate(&self) -> bool {
        !self.include.is_empty() || self.labels.is_some()
    }
}

/// The second name a version carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VersionLabels {
    /// `major.minor.patch`, the first version `1.0.0`.
    Semver,
}

/// Who may see a draft, and how long a preview link lives.
///
/// Project-wide rather than per model, and **required whenever a versioned model's DDL is
/// rendered**: the alternative is a default applied silently, and the default here is a security
/// boundary. A CLI path that forgets to send it gets an error naming the omission rather than a
/// narrower policy than the project asked for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishingAst {
    /// Studio roles that see every draft, beyond each record's own creator.
    ///
    /// The creator is not listed and cannot be removed: they wrote the draft. An empty list is
    /// meaningful and means creators only, so emptiness is not a fallback.
    #[serde(default)]
    pub draft_visibility: Vec<String>,
    /// Default lifetime of a minted preview link, in seconds.
    pub preview_default_ttl: u32,
    /// Ceiling for a link covering one record, in seconds.
    pub preview_max_record_ttl: u32,
    /// Ceiling for a link covering every draft in the project, in seconds.
    pub preview_max_project_ttl: u32,
    /// Whether project-scoped links may be minted at all.
    pub preview_allow_project_scope: bool,
}

/// One declared realtime channel: a topic pattern and who may join, send and track on it.
///
/// Compiled to `_supatype.realtime_channel_access` (see `generator::sql::realtime`), which the
/// realtime server asks as the caller. The AST is the CLI's; the engine validates it again
/// (`parser::channels`) because a pattern or a rule that slips through becomes SQL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ChannelAst {
    /// The declaration's name, as the author wrote the exported type (`LotChannel`). Names the
    /// channel in every message and in the functions' output.
    pub name: String,
    /// `:`-separated segments: a literal, `{name}` for a parameter, or a final `*` that matches
    /// one or more remaining segments.
    pub pattern: String,
    #[serde(default)]
    pub params: Vec<ChannelParamAst>,
    pub access: ChannelAccessAst,
}

/// One declared topic: a durable, ordered event log with its own access rules and consumer groups.
///
/// Compiled to a `pg_topics` queue table and the `topics.*` functions that guard it (see
/// `generator::sql::topics`). The AST is the CLI's; the engine validates it again
/// (`parser::topics`) because a name, a literal or a rule that slips through becomes SQL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TopicAst {
    /// The name as declared (`order-events`). Its snake case form (`order_events`) names the
    /// queue table and is the name callers pass to every `topics.*` function.
    pub name: String,
    /// The event's top-level fields, in declaration order.
    pub event: Vec<TopicFieldAst>,
    /// A top-level string or UUID field whose value picks the band, so events with one key stay in
    /// order. Without it events are spread round robin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Partitions of the log, 1 to 1024. Fixed at creation.
    #[serde(default = "default_topic_bands")]
    pub bands: u32,
    /// How long events are kept: a count and a unit (`7 days`).
    #[serde(default = "default_topic_retention")]
    pub retention: String,
    #[serde(default)]
    pub durability: TopicDurability,
    #[serde(default)]
    pub access: TopicAccessAst,
    /// The consumer groups the API may use, each with the rule that admits a caller to it.
    #[serde(default)]
    pub groups: IndexMap<String, AccessRule>,
}

fn default_topic_bands() -> u32 {
    4
}

fn default_topic_retention() -> String {
    "7 days".to_string()
}

/// How hard `pg_topics` works to keep an acknowledged event: `relaxed` may lose the last moments
/// on a crash, `durable` flushes before it answers, `replicated` also waits for a standby.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum TopicDurability {
    Relaxed,
    #[default]
    Durable,
    Replicated,
}

impl TopicDurability {
    pub fn as_str(self) -> &'static str {
        match self {
            TopicDurability::Relaxed => "relaxed",
            TopicDurability::Durable => "durable",
            TopicDurability::Replicated => "replicated",
        }
    }
}

/// One field of an event, or of an object inside it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TopicFieldAst {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: TopicEventType,
    #[serde(default)]
    pub optional: bool,
}

/// The types an event field takes in slice 1: scalars, string unions, objects and arrays.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum TopicEventType {
    String,
    Number,
    Boolean,
    Uuid,
    Timestamp,
    /// A union of string literals (`"placed" | "paid"`).
    Literals {
        values: Vec<String>,
    },
    Object {
        fields: Vec<TopicFieldAst>,
    },
    Array {
        items: Box<TopicEventType>,
    },
}

/// Who may publish to and read from a topic. A `None` is denied to every caller but the service
/// role, as an operation a model or a channel leaves out is.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TopicAccessAst {
    #[serde(default)]
    pub publish: Option<AccessRule>,
    #[serde(default)]
    pub subscribe: Option<AccessRule>,
}

/// One declared queue: messages that are each worked once, by whoever is free.
///
/// Compiled to a `pg_topics` topic read by one share group, and the `queues.*` functions that
/// guard it (see `generator::sql::queues`). Its message has the shape vocabulary of a topic's
/// event, and its rules are a topic's. The engine validates it again (`parser::queues`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QueueAst {
    /// The name as declared (`send-welcome`). Its snake case form (`send_welcome`) is the name
    /// callers pass to every `queues.*` function.
    pub name: String,
    /// The message's top-level fields, in declaration order.
    pub message: Vec<TopicFieldAst>,
    /// How long a received message is hidden from other consumers.
    #[serde(default = "default_queue_visibility")]
    pub visibility: String,
    /// Deliveries after which a message is dead-lettered.
    #[serde(default = "default_queue_attempts")]
    pub attempts: u32,
    /// The wait before a failed message returns, doubled for each attempt.
    #[serde(default = "default_queue_backoff")]
    pub backoff: String,
    /// The log's retention, the longest an unfinished message is held, and how long a dead letter
    /// is kept.
    #[serde(default = "default_topic_retention")]
    pub retention: String,
    /// 1 to 1024. Fixed while the queue holds a message.
    #[serde(default = "default_topic_bands")]
    pub partitions: u32,
    #[serde(default)]
    pub access: QueueAccessAst,
    /// The declared consumer, which the server's dispatcher runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<QueueHandlerAst>,
}

fn default_queue_visibility() -> String {
    "30 seconds".to_string()
}

fn default_queue_attempts() -> u32 {
    5
}

fn default_queue_backoff() -> String {
    "10 seconds".to_string()
}

/// Who may send to and receive from a queue. A `None` is denied to every caller but the service
/// role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct QueueAccessAst {
    #[serde(default)]
    pub send: Option<AccessRule>,
    #[serde(default)]
    pub receive: Option<AccessRule>,
}

/// The edge function that works a queue, with its defaults filled in as it is stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QueueHandlerAst {
    pub function: String,
    #[serde(default = "default_handler_batch")]
    pub batch: u32,
    /// Milliseconds per batch.
    #[serde(default = "default_handler_timeout")]
    pub timeout: u32,
}

fn default_handler_batch() -> u32 {
    10
}

fn default_handler_timeout() -> u32 {
    30_000
}

/// A SQL tool the app MCP serves, as the CLI sends it in `mcp_tools`: a name, typed arguments and
/// one `SELECT`. The engine turns it into `supatype_mcp.<name>(<args>)` (`generator::sql::mcp_tools`)
/// and validates it again (`parser::mcp_tools`), because the body becomes SQL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpToolAst {
    pub name: String,
    #[serde(default)]
    pub args: Vec<McpToolArgAst>,
    pub sql: String,
}

/// One argument of a SQL tool, with the Postgres type it takes (`text`, `uuid`, `integer`,
/// `bigint`, `numeric`, `boolean`, `date`, `timestamptz` or `jsonb`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpToolArgAst {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
}

/// A `{name}` in a channel pattern, with the type its segment must fit before it is cast.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ChannelParamAst {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ChannelParamType,
}

/// The closed set of parameter types. A segment is checked against the type's shape before any
/// cast, so a topic that does not fit is "does not fit" and never a Postgres error.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ChannelParamType {
    Uuid,
    String,
    Integer,
}

/// What each operation on a channel requires. A `None` is denied to every caller but the
/// service role, as an operation a model leaves out is.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ChannelAccessAst {
    /// Subscribe, and receive broadcasts and presence.
    #[serde(default)]
    pub join: Option<AccessRule>,
    /// Broadcast. May carry `Event` and `Payload` nodes, which the realtime server evaluates.
    #[serde(default)]
    pub send: Option<AccessRule>,
    /// Appear in presence.
    #[serde(default)]
    pub track: Option<AccessRule>,
}

/// The realtime settings the project config carries into the database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RealtimeAst {
    /// `open` leaves an undeclared channel as it is today; `declared` refuses broadcast and
    /// presence on one.
    pub channels: ChannelMode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ChannelMode {
    Open,
    Declared,
}

impl ChannelMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ChannelMode::Open => "open",
            ChannelMode::Declared => "declared",
        }
    }
}

/// A check on one field of a broadcast payload, evaluated by the realtime server (and by
/// `realtime_send` for a send made from SQL). **Fails closed**: a field that is absent, or of
/// another type, fails every kind but `required`'s own test, so an author who wants an optional
/// field says so with `Any`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PayloadCheck {
    /// A string, at most `max_length` characters.
    String {
        #[serde(default, rename = "maxLength", skip_serializing_if = "Option::is_none")]
        max_length: Option<u32>,
    },
    /// A number within `min` and `max`, both inclusive.
    Number {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max: Option<f64>,
    },
    Boolean,
    /// Present and not null, of any type.
    Required,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexAst {
    pub name: Option<String>,
    pub fields: Vec<String>,
    pub unique: bool,
    pub using: IndexMethod,
    /// For an `hnsw` index on a vector: the distance its searches order by. `None` is cosine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance: Option<VectorDistance>,
}

impl IndexAst {
    /// The operator class each key is indexed with, when the method needs one named: pgvector has
    /// no default class for `hnsw`, so its index names the class of the distance it serves.
    pub fn operator_class(&self) -> Option<&'static str> {
        match self.using {
            IndexMethod::Hnsw => Some(self.distance.unwrap_or_default().operator_class()),
            _ => None,
        }
    }
}

/// How a vector index measures how near two vectors are: pgvector's three operator classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum VectorDistance {
    /// `<=>`, the usual choice for text embeddings.
    #[default]
    Cosine,
    /// `<->`, Euclidean distance.
    L2,
    /// `<#>`, negative inner product, for vectors normalised to length one.
    InnerProduct,
}

impl VectorDistance {
    pub fn operator_class(self) -> &'static str {
        match self {
            VectorDistance::Cosine => "vector_cosine_ops",
            VectorDistance::L2 => "vector_l2_ops",
            VectorDistance::InnerProduct => "vector_ip_ops",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum IndexMethod {
    #[default]
    Btree,
    Gin,
    Gist,
    Hnsw,
    Brin,
}

impl IndexMethod {
    /// The access-method name Postgres uses, and reports back from `pg_am`.
    ///
    /// One mapping, used by the generator to build `USING <method>` and by the differ to compare a
    /// declared index against the one the database holds. Two copies would let those two disagree
    /// about what a method is called, and the differ would then rebuild an index on every push.
    pub fn as_sql(&self) -> &'static str {
        match self {
            IndexMethod::Btree => "btree",
            IndexMethod::Gin => "gin",
            IndexMethod::Gist => "gist",
            IndexMethod::Hnsw => "hnsw",
            IndexMethod::Brin => "brin",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JunctionTableAst {
    pub name: String,
    pub model_a: String,
    pub model_b: String,
    pub fk_a: String,
    pub fk_b: String,
    /// The junction columns that hold model A's key, in its key order. Filled only when model A
    /// has a composite key; empty means the one column `fk_a`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys_a: Vec<String>,
    /// As `keys_a`, for model B.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys_b: Vec<String>,
    /// The models whose own `ManyToMany` field names this junction, in schema order. One entry
    /// means that model owns the link (only its update right writes it); both means either end's
    /// update right does. Empty, as in an AST built without the resolver, is treated as both.
    #[serde(default)]
    pub declared_by: Vec<String>,
}

/// A declared bucket. Serialized with its effective `public` flag and `accessMode` filled in,
/// because the CLI provisions buckets from what `parse` returns; the struct itself keeps what the
/// schema names, so a bucket built or deserialized without the parser behaves the same.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageBucketAst {
    pub id: String,
    /// `None` when the schema names no flag. Read through `is_public`, which falls back to
    /// `access_mode`; with neither named, the bucket is private.
    #[serde(default)]
    pub public: Option<bool>,
    /// `None` when the schema names none, which leaves a live bucket's own list as it is.
    pub allowed_mime_types: Option<Vec<String>>,
    /// `None` when the schema names none, which leaves a live bucket's own limit as it is.
    pub file_size_limit: Option<u64>,
    /// Correlates with `storage.buckets.access_mode` and S3 provisioning (`public` | `private` | `custom`).
    /// `None` when the schema names none. Read through `effective_access_mode`.
    #[serde(default)]
    pub access_mode: Option<StorageAccessMode>,
    /// Bucket-scoped RLS on `storage.objects`; when set, overrides model-derived policies for this bucket id.
    #[serde(default)]
    pub access: Option<AccessAst>,
    /// Raw S3 bucket policy JSON; overrides default public-read policy when supplied.
    #[serde(default)]
    pub s3_bucket_policy: Option<String>,
}

impl StorageBucketAst {
    /// The bucket's access mode: the one it names, or else the one its `public` flag implies, as
    /// the storage service reads a row with no mode.
    pub fn effective_access_mode(&self) -> StorageAccessMode {
        self.access_mode.unwrap_or(if self.public == Some(true) {
            StorageAccessMode::Public
        } else {
            StorageAccessMode::Private
        })
    }

    /// Whether anyone reads the bucket's files through its public URL: exactly when its
    /// effective mode is `public`, so a custom bucket is never public whatever its flag says.
    pub fn is_public(&self) -> bool {
        self.effective_access_mode() == StorageAccessMode::Public
    }

    /// Whether the schema names this bucket's visibility, by a mode or a `public` flag. A push
    /// reasserts the visibility of a bucket that names it, and otherwise leaves a live bucket's
    /// as it is, so a change made at runtime survives.
    pub fn names_visibility(&self) -> bool {
        self.access_mode.is_some() || self.public.is_some()
    }
}

/// `StorageBucketAst` as it goes out, with its visibility resolved.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResolvedBucket<'a> {
    id: &'a str,
    public: bool,
    allowed_mime_types: &'a Option<Vec<String>>,
    file_size_limit: Option<u64>,
    access_mode: StorageAccessMode,
    access: &'a Option<AccessAst>,
    s3_bucket_policy: &'a Option<String>,
}

impl Serialize for StorageBucketAst {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ResolvedBucket {
            id: &self.id,
            public: self.is_public(),
            allowed_mime_types: &self.allowed_mime_types,
            file_size_limit: self.file_size_limit,
            access_mode: self.effective_access_mode(),
            access: &self.access,
            s3_bucket_policy: &self.s3_bucket_policy,
        }
        .serialize(serializer)
    }
}

/// A plugin-defined custom field type. The Postgres column uses `pg_type`;
/// the TypeScript client uses `ts_type`. The engine treats it like a scalar
/// for all diff, migration, and type-generation purposes.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldAst {
    /// npm package name of the plugin, e.g. "@supatype/plugin-phone-field".
    pub plugin: String,
    /// The custom field type name declared by the plugin, e.g. "phone".
    pub field_type: String,
    /// Postgres column type to use, e.g. "TEXT".
    pub pg_type: String,
    /// TypeScript type for the generated client, e.g. "string".
    pub ts_type: String,
    pub required: bool,
    pub unique: bool,
    #[serde(default)]
    pub index: bool,
    pub default: Option<DefaultValueAst>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub annotations: FieldAnnotations,
}

/// A plugin registered for this schema via supatype.config.ts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginRegistrationAst {
    /// npm package name, e.g. "@supatype/plugin-phone-field".
    pub name: String,
    /// Installed semver version, e.g. "1.0.3".
    pub version: String,
    /// Plugin API version declared by the plugin. Engine supports API version 1.
    pub plugin_api: u32,
    /// Plugin type: "fieldType" | "composite" | "provider" | "widget".
    pub plugin_type: String,
}

/// SSO / OIDC provider configuration (Phase 11).
/// When `enabled` is true the engine creates the `_sso` schema and all
/// `oauth_*` tables on the next `push`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SsoConfigAst {
    pub enabled: bool,
    /// Lifetime of access tokens in seconds (default 3600 = 1 hour).
    #[serde(default = "SsoConfigAst::default_access_token_expiry_secs")]
    pub access_token_expiry_secs: u32,
    /// Lifetime of refresh tokens in days (default 30).
    #[serde(default = "SsoConfigAst::default_refresh_token_expiry_days")]
    pub refresh_token_expiry_days: u32,
    /// RSA signing key rotation interval in days (default 90).
    #[serde(default = "SsoConfigAst::default_key_rotation_days")]
    pub key_rotation_days: u32,
}

impl SsoConfigAst {
    fn default_access_token_expiry_secs() -> u32 {
        3600
    }
    fn default_refresh_token_expiry_days() -> u32 {
        30
    }
    fn default_key_rotation_days() -> u32 {
        90
    }
}
