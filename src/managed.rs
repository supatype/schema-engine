//! Naming conventions for the objects Supatype creates, and the one thing left of its comment stamps:
//! recognising and removing an older engine's `supatype:managed` stamp (plan section 7). Since Phase
//! 6 nothing writes one; ownership is the ledger's.

use std::collections::{HashMap, HashSet};

use crate::parser::accessors::{junction_side_columns, JunctionSide};
use crate::parser::ast::{AccessRule, FieldAst, IndexAst, JunctionTableAst, ModelAst, SchemaAst};
use crate::rule_names::{rule_constraint_name, rule_descriptor};
use crate::sql_quote::{quote_ident, quote_literal, quote_qualified};

pub const MANAGED_PREFIX: &str = "supatype:managed";

/// Returns true when a Postgres object comment marks it as Supatype-managed.
pub fn is_managed_comment(comment: Option<&str>) -> bool {
    comment
        .map(|c| c.starts_with(MANAGED_PREFIX))
        .unwrap_or(false)
}

/// `comment` with the stamp line taken out: `None` when the comment was only the stamp, the
/// remaining lines otherwise. Once an object is in the ledger its comment is the user's (plan
/// section 6), so whatever they wrote beside the stamp stays.
pub fn comment_without_stamp(comment: Option<&str>) -> Option<String> {
    let rest: Vec<&str> = comment?
        .lines()
        .filter(|line| !line.starts_with(MANAGED_PREFIX))
        .collect();
    let rest = rest.join("\n");
    (!rest.trim().is_empty()).then_some(rest)
}

/// Postgres's identifier limit: `NAMEDATALEN - 1` bytes.
pub const MAX_IDENTIFIER_BYTES: usize = 63;

/// Postgres's `NAMEDATALEN`.
const NAMEDATALEN: usize = MAX_IDENTIFIER_BYTES + 1;

/// The longest prefix of `s` that fits in `limit` bytes without splitting a character: Postgres's
/// `pg_mbcliplen` for UTF-8.
fn clip(s: &str, limit: usize) -> &str {
    if s.len() <= limit {
        return s;
    }
    let mut cut = limit;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

/// A name as Postgres stores it: anything past 63 bytes is cut off, on a character boundary
/// (`truncate_identifier` in Postgres's `scansup.c`). For a name the schema states outright, such
/// as a declared index's.
pub fn clip_identifier(name: &str) -> String {
    clip(name, MAX_IDENTIFIER_BYTES).to_string()
}

/// Names claimed in one namespace, by the name Postgres keeps of each: the columns of one table,
/// or the tables of one schema. Two different names Postgres would keep as one are one object to
/// it, so the second to claim it is told which name holds it already.
#[derive(Debug, Default)]
pub struct KeptNames {
    kept: HashMap<String, String>,
}

impl KeptNames {
    /// Claims `name`. `Some` is a different name that Postgres keeps the same way, which holds it.
    pub fn claim(&mut self, name: &str) -> Option<String> {
        let kept = clip_identifier(name);
        match self.kept.get(&kept) {
            Some(other) if other != name => Some(other.clone()),
            Some(_) => None,
            None => {
                self.kept.insert(kept, name.to_string());
                None
            }
        }
    }
}

/// The write rules' names, in the order their triggers must fire: what each does, and the
/// [`ObjectNames`] kinds of its function and its trigger.
const WRITE_RULE_NAMES: [(&str, &str, &str); 3] = [
    ("stamp", "stamp_function", "stamp_trigger"),
    ("inherit", "inherit_function", "inherit_trigger"),
    ("immutable", "immutable_function", "immutable_trigger"),
];

/// `write_{n}_{kind}`: a write rule trigger's label. The number is what orders them, since
/// Postgres fires a table's triggers of one timing by name.
fn write_rule_trigger_label(kind: &str) -> String {
    let n = WRITE_RULE_NAMES
        .iter()
        .position(|(k, _, _)| *k == kind)
        .map_or(0, |i| i + 1);
    format!("write_{n}_{kind}")
}

/// The first 8 hex characters of the SHA-256 of `text`: what a generated name carries so that two
/// that would otherwise match still differ, and the same text always gets the same one.
pub fn short_hash(text: &str) -> String {
    hash_start(text, 8)
}

/// The first `digits` hex characters of the SHA-256 of `text`.
pub fn hash_start(text: &str, digits: usize) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = hex::encode(Sha256::digest(text.as_bytes()));
    hash.truncate(digits);
    hash
}

/// Postgres's `makeObjectName`: `name1_name2_label`, fitted to the identifier limit the way
/// Postgres fits the names it chooses itself.
///
/// The label is always kept whole. When the rest does not fit, the longer of `name1` and `name2`
/// gives up a byte at a time (`name2` on a tie) until both fit, and each is then cut back to a
/// character boundary. So `organization_membership_invitations` with
/// `notification_preference_email` keeps the whole column and loses the end of the table, and
/// the same table's `notification_preference_phone` stays a different name. Matching Postgres
/// byte for byte is the point: a name built any other way is one nothing that knows Postgres can
/// predict.
pub fn make_object_name(name1: &str, name2: Option<&str>, label: &str) -> String {
    let mut overhead = 0;
    if name2.is_some() {
        overhead += 1; // the underscore between the names
    }
    if !label.is_empty() {
        overhead += label.len() + 1;
    }
    let available = MAX_IDENTIFIER_BYTES.saturating_sub(overhead);
    let mut name1_bytes = name1.len();
    let mut name2_bytes = name2.map_or(0, str::len);
    while name1_bytes + name2_bytes > available {
        if name1_bytes > name2_bytes {
            name1_bytes -= 1;
        } else {
            name2_bytes -= 1;
        }
    }
    let mut out = clip(name1, name1_bytes).to_string();
    if let Some(name2) = name2 {
        out.push('_');
        out.push_str(clip(name2, name2_bytes));
    }
    if !label.is_empty() {
        out.push('_');
        out.push_str(label);
    }
    out
}

/// Postgres's `ChooseIndexNameAddition` (and `ChooseForeignKeyConstraintNameAddition`): the
/// column names joined with underscores, stopping once the result reaches `NAMEDATALEN` bytes.
pub fn name_addition<S: AsRef<str>>(columns: &[S]) -> String {
    let mut out = String::new();
    for column in columns {
        if !out.is_empty() {
            out.push('_');
        }
        out.push_str(clip(column.as_ref(), MAX_IDENTIFIER_BYTES));
        if out.len() >= NAMEDATALEN {
            break;
        }
    }
    out
}

/// The names already taken in one namespace, and Postgres's way of choosing a free one.
#[derive(Debug, Default, Clone)]
pub struct NameChooser {
    taken: HashSet<String>,
}

impl NameChooser {
    /// Marks `name` taken as it stands: a table's name, or one the schema states outright.
    pub fn claim(&mut self, name: &str) {
        self.taken.insert(name.to_string());
    }

    /// Postgres's `ChooseRelationName` / `ChooseConstraintName`: [`make_object_name`] as it
    /// stands when that name is free, and otherwise with a number appended to the label (`key1`,
    /// `key2`, ...), the name fitted again each time, until one is. The chosen name is then taken.
    pub fn choose(&mut self, name1: &str, name2: Option<&str>, label: &str) -> String {
        choose_free(&mut [self], name1, name2, label)
    }
}

/// [`NameChooser::choose`] for a name that must be free in every one of `namespaces`, and is then
/// taken in all of them: a primary key's or a unique constraint's, which is an index (a relation)
/// and a constraint at once, as `ChooseRelationName` with `isconstraint` checks both.
fn choose_free(
    namespaces: &mut [&mut NameChooser],
    name1: &str,
    name2: Option<&str>,
    label: &str,
) -> String {
    let mut pass = 0usize;
    loop {
        let label = if pass == 0 {
            label.to_string()
        } else {
            format!("{label}{pass}")
        };
        let name = make_object_name(name1, name2, &label);
        if namespaces.iter().all(|n| !n.taken.contains(&name)) {
            for namespace in namespaces.iter_mut() {
                namespace.taken.insert(name.clone());
            }
            return name;
        }
        pass += 1;
    }
}

/// Whether `name` is one [`choose_free`] can give for `name1`, `name2` and `label`: the plain name,
/// or the name with some pass's number appended to the label.
fn in_sequence(name: &str, name1: &str, name2: Option<&str>, label: &str) -> bool {
    if make_object_name(name1, name2, label) == name {
        return true;
    }
    let digits = name.len() - name.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    // The label may end in a digit of its own (`check_1`), so every split of the trailing digits
    // into label and pass is tried.
    (1..=digits).any(|count| {
        let pass = &name[name.len() - count..];
        !pass.starts_with('0') && make_object_name(name1, name2, &format!("{label}{pass}")) == name
    })
}

/// One name the ledger records on a table, with the columns its object covers where the catalog
/// says.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedName {
    name: String,
    columns: Option<String>,
}

/// The names the ledger records for the keys, checks and indexes on the schema's tables (F2d). A
/// name already recorded is kept: [`ObjectNames::for_schema`] gives an object the recorded name
/// its own name sequence holds before choosing, and chooses a digit only for an object with none.
/// So adding a model whose names clash with an existing one's leaves the existing names alone and
/// gives the new object the digit, where choosing from the schema alone moved the old one's.
///
/// Filled by a push from the ledger of the database it pushes to, never parsed or serialized.
/// Grouped by table and by the kind of name: `pkey`, `key`, `fkey`, `check` (a type check, bounds
/// or model rule) and `index`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecordedNames {
    names: HashMap<(String, &'static str), Vec<RecordedName>>,
}

impl RecordedNames {
    /// Records `name` for an object of `group` on `table`, covering `columns` when known.
    pub fn record(&mut self, table: &str, group: &'static str, name: &str, columns: Option<&str>) {
        self.names
            .entry((table.to_string(), group))
            .or_default()
            .push(RecordedName {
                name: name.to_string(),
                columns: columns.map(str::to_string),
            });
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Takes the recorded name on `table` in `group` that the sequence of `name1`, `name2` and
    /// `label` holds, for an object covering `columns` where both sides know them. Each recorded
    /// name is taken once.
    fn take(
        &mut self,
        table: &str,
        group: &'static str,
        columns: Option<&str>,
        name: Seq<'_>,
    ) -> Option<String> {
        self.take_where(table, group, |r| {
            let same_columns = match (columns, r.columns.as_deref()) {
                (Some(want), Some(have)) => want == have,
                _ => true,
            };
            same_columns && in_sequence(&r.name, name.name1, name.name2, name.label)
        })
    }

    /// Takes the first recorded name on `table` in `group` that `wanted` accepts.
    fn take_where(
        &mut self,
        table: &str,
        group: &'static str,
        wanted: impl Fn(&RecordedName) -> bool,
    ) -> Option<String> {
        let recorded = self.names.get_mut(&(table.to_string(), group))?;
        let at = recorded.iter().position(wanted)?;
        Some(recorded.remove(at).name)
    }

    /// How many names are recorded on `table` in `group`.
    fn count(&self, table: &str, group: &'static str) -> usize {
        self.names
            .get(&(table.to_string(), group))
            .map_or(0, Vec::len)
    }
}

/// The parts [`make_object_name`] builds a name from.
#[derive(Clone, Copy)]
struct Seq<'a> {
    name1: &'a str,
    name2: Option<&'a str>,
    label: &'a str,
}

/// The two namespaces names are chosen in, with the names the ledger records, which are claimed
/// first and given back to the objects they belong to.
struct Choosers {
    relations: NameChooser,
    constraints: NameChooser,
    recorded: RecordedNames,
}

impl Choosers {
    fn new(recorded: &RecordedNames, tables: &HashSet<&str>) -> Choosers {
        let mut choosers = Choosers {
            relations: NameChooser::default(),
            constraints: NameChooser::default(),
            recorded: RecordedNames::default(),
        };
        for ((table, group), names) in &recorded.names {
            if !tables.contains(table.as_str()) {
                continue;
            }
            for r in names {
                if matches!(*group, "pkey" | "key" | "index") {
                    choosers.relations.claim(&r.name);
                }
                if *group != "index" {
                    choosers.constraints.claim(&r.name);
                }
                choosers
                    .recorded
                    .record(table, group, &r.name, r.columns.as_deref());
            }
        }
        choosers
    }

    /// A primary key's or unique constraint's name: an index and a constraint at once.
    fn key(
        &mut self,
        table: &str,
        group: &'static str,
        column: Option<&str>,
        label: &str,
    ) -> String {
        self.key_covering(table, group, column, column, label)
    }

    /// A unique constraint over `columns`, named from them joined as Postgres joins them.
    fn unique(&mut self, table: &str, columns: &[String]) -> String {
        let addition = name_addition(columns);
        let covered = columns.join(",");
        self.key_covering(table, "key", Some(&addition), Some(&covered), "key")
    }

    /// [`Choosers::key`] where the name is built from `name2` and the ledger's record is matched on
    /// `columns`, which differ when the key covers more than one column.
    fn key_covering(
        &mut self,
        table: &str,
        group: &'static str,
        name2: Option<&str>,
        columns: Option<&str>,
        label: &str,
    ) -> String {
        let seq = Seq {
            name1: table,
            name2,
            label,
        };
        self.recorded
            .take(table, group, columns, seq)
            .unwrap_or_else(|| {
                choose_free(
                    &mut [&mut self.relations, &mut self.constraints],
                    table,
                    name2,
                    label,
                )
            })
    }

    /// A foreign key over `columns`, named from them joined as Postgres joins them
    /// (`ChooseForeignKeyConstraintNameAddition`), and matched to the ledger's record by them.
    fn foreign_key(&mut self, table: &str, columns: &[String]) -> String {
        let addition = name_addition(columns);
        let seq = Seq {
            name1: table,
            name2: Some(&addition),
            label: "fkey",
        };
        let covered = columns.join(",");
        self.recorded
            .take(table, "fkey", Some(&covered), seq)
            .unwrap_or_else(|| self.constraints.choose(table, Some(&addition), "fkey"))
    }

    /// An index's name.
    fn relation(&mut self, table: &str, name2: Option<&str>, label: &str) -> String {
        let seq = Seq {
            name1: table,
            name2,
            label,
        };
        self.recorded
            .take(table, "index", None, seq)
            .unwrap_or_else(|| self.relations.choose(table, name2, label))
    }

    /// A foreign key's or check's name, covering `column` where it has one.
    fn constraint(
        &mut self,
        table: &str,
        group: &'static str,
        column: Option<&str>,
        label: &str,
    ) -> String {
        let seq = Seq {
            name1: table,
            name2: column,
            label,
        };
        let columns = (group == "fkey").then_some(column).flatten();
        self.recorded
            .take(table, group, columns, seq)
            .unwrap_or_else(|| self.constraints.choose(table, column, label))
    }

    /// The first free name in a model rule's sequence ([`rule_constraint_name`]), then taken.
    fn rule(&mut self, table: &str, descriptor: &str) -> String {
        let mut pass = 0;
        loop {
            let name = rule_constraint_name(table, descriptor, pass);
            if !self.constraints.taken.contains(&name) {
                self.constraints.claim(&name);
                return name;
            }
            pass += 1;
        }
    }
}

/// One model rule as [`ObjectNames::model_rules`] names it: its place in the declared list, what it
/// checks, the rule itself for ordering, and the `CHECK` expression it renders to, where known.
struct RuleToName {
    index: usize,
    descriptor: String,
    order: String,
    expression: Option<String>,
}

/// Postgres's own default name for a table's primary key, before any collision is resolved.
/// [`ObjectNames::primary_key`] is the one a push uses.
pub fn primary_key_name(table: &str) -> String {
    make_object_name(table, None, "pkey")
}

/// Postgres's own default name for a single-column foreign key, before any collision is resolved.
pub fn foreign_key_name(table: &str, column: &str) -> String {
    make_object_name(table, Some(column), "fkey")
}

/// Postgres's own default name for a foreign key over `columns` (`ChooseForeignKeyConstraintNameAddition`):
/// the columns joined with underscores. One column is [`foreign_key_name`].
pub fn foreign_key_name_over<S: AsRef<str>>(table: &str, columns: &[S]) -> String {
    match columns {
        [only] => foreign_key_name(table, only.as_ref()),
        _ => make_object_name(table, Some(&name_addition(columns)), "fkey"),
    }
}

/// `columns` as a ledger record and a desired structure spell them: joined by `,`, in key order.
pub fn join_columns<S: AsRef<str>>(columns: &[S]) -> String {
    columns
        .iter()
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(",")
}

/// What a foreign key that sets only some of its columns to NULL on delete is said to do, in the
/// desired set and in what the catalog read reports (`confdelsetcols`): `SET NULL (a, b)`.
pub fn set_null_columns_spelling(columns: &[String]) -> String {
    format!("SET NULL ({})", columns.join(", "))
}

/// Postgres's own default name for a unique constraint over `columns`. One column is
/// [`expected_unique_constraint_name`].
pub fn unique_name_over<S: AsRef<str>>(table: &str, columns: &[S]) -> String {
    match columns {
        [only] => expected_unique_constraint_name(table, only.as_ref()),
        _ => make_object_name(table, Some(&name_addition(columns)), "key"),
    }
}

/// Postgres's own default name for the check a field type carries (an `Email` regex, a `URL`
/// prefix, a TEXT enum's `IN` list, a `Publishable` status), as distinct from a declared bound.
pub fn type_check_name(table: &str, column: &str) -> String {
    make_object_name(table, Some(column), "check")
}

/// Name for the constraint holding a column's declared bounds.
///
/// Deliberately not Postgres's own `{table}_{column}_check`: an inline `CHECK` written by anything
/// else already claims that name, and a bound Supatype manages has to be distinguishable from one it
/// merely found, or `doctor` and `adopt` cannot tell them apart. Fitted to the limit as Postgres
/// fits its own, with `bounds` for the label.
pub fn expected_check_constraint_name(table: &str, column: &str) -> String {
    make_object_name(table, Some(column), "bounds")
}

/// Name for a model-level constraint, read off what it checks ([`crate::rule_names`]), before any
/// collision is resolved: `chat_message_body_min_length` for `Gte<Length<"body">, Literal<2>>`.
/// [`ObjectNames::model_constraint`] is the one a push uses.
pub fn expected_model_constraint_name(table: &str, rule: &AccessRule) -> String {
    rule_constraint_name(table, &rule_descriptor(rule), 0)
}

/// Postgres default name for a single-column UNIQUE constraint, before any collision is resolved.
pub fn expected_unique_constraint_name(table: &str, column: &str) -> String {
    make_object_name(table, Some(column), "key")
}

/// Default name for a model-level index (`indexes` in schema meta), before any collision is
/// resolved: Postgres's own for an unnamed `CREATE INDEX`.
pub fn expected_model_index_name(table: &str, fields: &[String]) -> String {
    make_object_name(table, Some(&name_addition(fields)), "idx")
}

/// Name of the index an access rule's join columns get (`idx_{table}_{columns}_rls`), fitted to the
/// limit as Postgres fits its own. One column for a `Rows` source, the user, group and role for a
/// members table's lookups.
pub fn membership_index_name(table: &str, columns: &[String]) -> String {
    make_object_name(&format!("idx_{table}"), Some(&columns.join("_")), "rls")
}

/// Name of the index that makes "the newest version of this record" a lookup rather than a scan.
///
/// Every read of a draft goes through it, so it is not optional decoration: the draft view's lateral
/// join orders by `version DESC` and takes one row.
pub fn versions_record_index_name(versions_table: &str) -> String {
    make_object_name(versions_table, None, "record_idx")
}

/// Name of the unique constraint on `(record_id, version)`: Postgres's own for it.
pub fn versions_record_key_name(versions_table: &str) -> String {
    make_object_name(versions_table, Some("record_id_version"), "key")
}

/// The columns of a snapshot table that hold a record's key: `record_id` for a one-field key,
/// `record_<column>` for each column of a composite one, in key order.
pub fn versions_record_columns<S: AsRef<str>>(key_columns: &[S]) -> Vec<String> {
    match key_columns {
        [] | [_] => vec!["record_id".to_string()],
        _ => key_columns
            .iter()
            .map(|c| record_column_name(c.as_ref()))
            .collect(),
    }
}

/// The prefix of the snapshot column that holds one key column of a composite key's record.
pub const RECORD_PREFIX: &str = "record_";

/// `record_<column>`: the snapshot column that holds one key column, unquoted.
pub fn record_column_name(column: &str) -> String {
    format!("{RECORD_PREFIX}{column}")
}

/// The key column a snapshot's `record_<column>` holds: [`record_column_name`] undone.
pub fn key_column_name(record_column: &str) -> String {
    record_column
        .strip_prefix(RECORD_PREFIX)
        .unwrap_or(record_column)
        .to_string()
}

/// Name of a policy on `table` (`{table}_{suffix}`), fitted to the limit as Postgres fits its own.
/// Policy names are per table, and the suffixes a table's own policies take are distinct, so these
/// need no collision resolution.
pub fn policy_name(table: &str, suffix: &str) -> String {
    make_object_name(table, None, suffix)
}

/// The few answers about a model that live in modules the WASM build leaves out (`differ` and
/// `generator::sql`, which pull in sqlx). The WASM build names only indexes and model rules (the
/// admin metadata), and a generated name can collide only with one ending in the same label, so
/// what these decide (primary keys, bounds, trigger functions) never changes those.
#[cfg(not(target_arch = "wasm32"))]
mod engine {
    use crate::parser::ast::{FieldAst, ModelAst};

    pub(super) use crate::differ::column_diff::field_is_primary_key;

    pub(super) fn has_bounds(field: &FieldAst) -> bool {
        crate::generator::sql::migration::field_has_check(field)
    }

    /// The `CHECK` expression a model rule renders to, which a ledger row's statement records.
    pub(super) fn rule_expression(rule: &crate::parser::ast::AccessRule) -> Option<String> {
        crate::generator::sql::constraints::constraint_to_expr(rule).ok()
    }

    pub(super) fn shared_function_names() -> Vec<String> {
        crate::generator::sql::triggers::shared_functions()
            .into_iter()
            .map(|f| f.name)
            .collect()
    }

    pub(super) fn slug_fields(model: &ModelAst) -> Vec<&str> {
        crate::generator::sql::triggers::slug_fields(model)
            .map(|(name, _)| name.as_str())
            .collect()
    }
}

#[cfg(target_arch = "wasm32")]
mod engine {
    use crate::parser::ast::{FieldAst, ModelAst};

    pub(super) fn field_is_primary_key(_: &FieldAst) -> bool {
        false
    }

    pub(super) fn has_bounds(_: &FieldAst) -> bool {
        false
    }

    pub(super) fn rule_expression(_: &crate::parser::ast::AccessRule) -> Option<String> {
        None
    }

    pub(super) fn shared_function_names() -> Vec<String> {
        Vec::new()
    }

    pub(super) fn slug_fields(_: &ModelAst) -> Vec<&str> {
        Vec::new()
    }
}

/// What one generated name belongs to: the table, the kind of object, and what on the table it
/// covers.
type NameOwner = (String, &'static str, String);

/// Every name a push gives the objects it creates on the schema's model tables, chosen once for the
/// whole schema the way Postgres would choose them had they been left unnamed.
///
/// Postgres keeps index names (a primary key's and a unique constraint's included), sequence names
/// and table names in one namespace per schema, and a clash there is `42P07` on the second
/// `CREATE`. So `order.item_code` and `order_item.code` cannot both have `order_item_code_key`:
/// the first in order of table name keeps it and the second gets `order_item_code_key1`, as
/// Postgres itself would have given it had it created them in that order. Constraint names are chosen as Postgres chooses them too: free of
/// every constraint name in the schema, not only those on the same table, and a primary key or
/// unique constraint, being both an index and a constraint, free in both. Tables, the names the
/// schema states outright and the versions tables' fixed names are claimed first, then the
/// sequences (Postgres names a serial's sequence when it creates the table, before anything else
/// on it), then each model's keys and indexes, then the checks and foreign keys. Never in
/// declaration order: tables go in order of their names, and a table's columns and indexes in
/// order of theirs, so reordering models or fields in the schema renames nothing. Adding a model
/// whose names clash with an existing one's can still move a digit, as it would in Postgres. The functions and triggers a push generates are fitted the same way, with a digit where
/// two would otherwise share a name: trigger names per table, function names per schema (a
/// function taking its table's row type is told apart by that argument and needs none). The
/// desired set and the generator both read their names from here, so what a push creates is what
/// the ledger looks for.
#[derive(Debug, Default, Clone)]
pub struct ObjectNames {
    chosen: HashMap<NameOwner, String>,
    /// The schema's default locale, the one thing besides names that a column's definition takes
    /// from outside its field: a localized column's default is this locale's value.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub(crate) default_locale: String,
}

/// The schema's models in order of their tables' names; models on one table keep their declared
/// order among themselves.
fn sorted_models(ast: &SchemaAst) -> Vec<&ModelAst> {
    let mut models: Vec<&ModelAst> = ast.models.iter().collect();
    models.sort_by(|a, b| a.table_name().cmp(b.table_name()));
    models
}

/// A model's fields in order of their names.
fn sorted_fields(model: &ModelAst) -> Vec<(&String, &FieldAst)> {
    let mut fields: Vec<_> = model.fields.iter().collect();
    fields.sort_by(|a, b| a.0.cmp(b.0));
    fields
}

/// Indexes in order of what they cover.
fn sorted_indexes<'a>(indexes: impl Iterator<Item = &'a IndexAst>) -> Vec<&'a IndexAst> {
    let mut indexes: Vec<&IndexAst> = indexes.collect();
    indexes.sort_by_cached_key(|index| index_owner(index));
    indexes
}

fn index_owner(index: &IndexAst) -> String {
    format!(
        "{:?}|{}|{}|{}",
        index.name,
        index.fields.join(","),
        index.using.as_sql(),
        index.unique
    )
}

/// The names claimed before any is chosen: the tables, the names the schema states outright and
/// the versions tables' fixed names.
fn claim_stated_names(models: &[&ModelAst], junctions: &[&JunctionTableAst], ch: &mut Choosers) {
    use crate::parser::accessors::{versions_of, versions_table_name};
    for model in models {
        ch.relations.claim(model.table_name());
        if versions_of(model).is_some() {
            let vt = versions_table_name(model.table_name());
            ch.relations.claim(&vt);
            // A composite key is named by every record column, as Postgres names a constraint over
            // several; a one-field key keeps the names it always had.
            let key = crate::parser::accessors::primary_key_columns(model);
            let record = versions_record_columns(&key);
            let (key_name, fkey_name) = if record.len() > 1 {
                let mut over: Vec<&str> = record.iter().map(String::as_str).collect();
                over.push("version");
                (
                    unique_name_over(&vt, &over),
                    foreign_key_name_over(&vt, &record),
                )
            } else {
                (
                    versions_record_key_name(&vt),
                    foreign_key_name(&vt, "record_id"),
                )
            };
            for name in [primary_key_name(&vt), key_name] {
                ch.relations.claim(&name);
                ch.constraints.claim(&name);
            }
            ch.relations.claim(&versions_record_index_name(&vt));
            ch.constraints.claim(&fkey_name);
            ch.constraints.claim(&type_check_name(&vt, "status"));
        }
        for index in model.indexes() {
            if let Some(name) = &index.name {
                ch.relations.claim(&clip_identifier(name));
            }
        }
    }
    for junction in junctions {
        ch.relations.claim(&junction.name);
    }
}

/// The columns each of a model's unique constraints covers, in order of their fields' names: one
/// column for a unique field, and every link column of a one-to-one relation (several when its
/// target is keyed by several fields).
pub(crate) fn unique_column_sets(model: &ModelAst) -> Vec<Vec<String>> {
    use crate::parser::accessors::{column_names_for, db_unique, relation_columns};
    use crate::parser::ast::RelationCardinality;
    let mut out = Vec::new();
    for (field_name, field) in sorted_fields(model) {
        match field {
            FieldAst::Relation(rel)
                if matches!(rel.cardinality, RelationCardinality::BelongsTo) && rel.unique_fk =>
            {
                let link = relation_columns(field_name, rel);
                out.push(link.into_iter().map(|(column, _)| column).collect());
            }
            FieldAst::Relation(_) => {}
            _ if db_unique(field) => {
                out.extend(
                    column_names_for(field_name, field)
                        .into_iter()
                        .filter(|column| !column.is_empty())
                        .map(|column| vec![column]),
                );
            }
            _ => {}
        }
    }
    out
}

/// The columns of the unique constraints that cover one column each, in the order
/// [`unique_column_sets`] gives them.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn unique_columns(model: &ModelAst) -> Vec<String> {
    unique_column_sets(model)
        .into_iter()
        .filter_map(|set| match set.as_slice() {
            [only] => Some(only.clone()),
            _ => None,
        })
        .collect()
}

impl ObjectNames {
    pub fn for_schema(ast: &SchemaAst) -> Self {
        let mut names = ObjectNames {
            default_locale: ast.effective_default_locale().to_string(),
            ..Default::default()
        };
        // Declaration order decides nothing: the tables are named in order of their names, and
        // each table's columns and indexes in order of theirs, so reordering models or fields
        // renames nothing. A model added with a clashing name moves no name the ledger records
        // (F2d): the new object takes the digit.
        let models = sorted_models(ast);
        let mut junctions: Vec<_> = ast.junction_tables.iter().collect();
        junctions.sort_by(|a, b| a.name.cmp(&b.name));
        let tables: HashSet<&str> = models
            .iter()
            .map(|m| m.table_name())
            .chain(junctions.iter().map(|j| j.name.as_str()))
            .collect();
        let mut ch = Choosers::new(&ast.recorded_names, &tables);
        claim_stated_names(&models, &junctions, &mut ch);
        for model in &models {
            names.sequences(model, &mut ch);
        }
        for model in &models {
            names.keys_and_indexes(model, &mut ch);
        }
        for junction in &junctions {
            names.pick(&junction.name, "pkey", "", || {
                ch.key(&junction.name, "pkey", None, "pkey")
            });
        }
        // Foreign keys, the checks a field type carries, declared bounds and model rules, each free
        // of every constraint name in the schema.
        for model in &models {
            names.model_constraints(model, &mut ch);
        }
        for junction in &junctions {
            for side in [JunctionSide::A, JunctionSide::B] {
                let columns = junction_side_columns(junction, side);
                names.pick(&junction.name, "fkey", &columns.join(","), || {
                    ch.foreign_key(&junction.name, &columns)
                });
            }
        }
        names.functions_and_triggers(ast);
        names
    }

    /// The sequences a model's serial columns own: Postgres names each when it creates the table,
    /// before anything else on it.
    fn sequences(&mut self, model: &ModelAst, ch: &mut Choosers) {
        use crate::parser::accessors::{column_names_for, owns_sequence};
        let table = model.table_name();
        for (field_name, field) in sorted_fields(model) {
            if !owns_sequence(field) {
                continue;
            }
            for column in column_names_for(field_name, field) {
                self.pick(table, "seq", &column, || {
                    ch.relations.choose(table, Some(&column), "seq")
                });
            }
        }
    }

    /// A model's primary key, unique constraints and indexes, declared and implicit.
    fn keys_and_indexes(&mut self, model: &ModelAst, ch: &mut Choosers) {
        use crate::parser::accessors::implicit_model_indexes;
        let table = model.table_name();
        if model.fields.values().any(engine::field_is_primary_key) {
            self.pick(table, "pkey", "", || ch.key(table, "pkey", None, "pkey"));
        }
        for columns in unique_column_sets(model) {
            self.pick(table, "key", &columns.join(","), || {
                ch.unique(table, &columns)
            });
        }
        for index in sorted_indexes(model.indexes().iter()) {
            if index.name.is_none() {
                self.pick(table, "index", &index_owner(index), || {
                    ch.relation(table, Some(&name_addition(&index.fields)), "idx")
                });
            }
        }
        // The indexes nobody declares: a named one is a Blocks GIN, the rest Postgres's own.
        let implicit = implicit_model_indexes(model);
        for index in sorted_indexes(implicit.iter()) {
            let label = if index.name.is_some() {
                "gin_idx"
            } else {
                "idx"
            };
            self.pick(table, "index", &index_owner(index), || {
                ch.relation(table, Some(&name_addition(&index.fields)), label)
            });
        }
        if model.options.singleton {
            self.pick(table, "singleton", "", || {
                ch.relation(table, None, "singleton_idx")
            });
        }
    }

    /// A model's foreign keys, type checks, declared bounds and model rules.
    fn model_constraints(&mut self, model: &ModelAst, ch: &mut Choosers) {
        use crate::parser::accessors::{auth_user_link, column_names_for, relation_columns};
        use crate::parser::ast::RelationCardinality;
        let table = model.table_name();
        for (field_name, field) in sorted_fields(model) {
            let columns: Vec<String> = match field {
                FieldAst::Relation(rel)
                    if matches!(rel.cardinality, RelationCardinality::BelongsTo) =>
                {
                    let link = relation_columns(field_name, rel);
                    link.into_iter().map(|(column, _)| column).collect()
                }
                // A `SupatypeAuthUserId` linked to `auth.users`, named as a relation's key is.
                _ if auth_user_link(field).is_some() => vec![field_name.to_string()],
                _ => continue,
            };
            self.pick(table, "fkey", &columns.join(","), || {
                ch.foreign_key(table, &columns)
            });
        }
        for (field_name, field) in sorted_fields(model) {
            let type_check = matches!(
                field,
                FieldAst::Email(_) | FieldAst::Url(_) | FieldAst::Enum(_) | FieldAst::Publishable
            );
            let columns = match field {
                FieldAst::Publishable => vec!["status".to_string()],
                _ => column_names_for(field_name, field),
            };
            for column in columns.into_iter().filter(|c| !c.is_empty()) {
                if type_check {
                    self.pick(table, "check", &column, || {
                        ch.constraint(table, "check", Some(&column), "check")
                    });
                }
                if engine::has_bounds(field) {
                    self.pick(table, "bounds", &column, || {
                        ch.constraint(table, "check", Some(&column), "bounds")
                    });
                }
            }
        }
        self.model_rules(model, ch);
    }

    /// A model's rules, named for what they check (CK1). In order of what they check and then of
    /// the rule itself, never of declaration, so reordering renames nothing. A rule keeps a name
    /// the ledger records in its sequence: first one recorded for exactly its expression, then any
    /// (a tightened bound keeps its name); otherwise it takes the first free name in the sequence.
    fn model_rules(&mut self, model: &ModelAst, ch: &mut Choosers) {
        let table = model.table_name();
        let mut rules: Vec<RuleToName> = model
            .annotations
            .db
            .constraints
            .iter()
            .enumerate()
            .map(|(index, rule)| RuleToName {
                index,
                descriptor: rule_descriptor(rule),
                order: serde_json::to_string(rule).unwrap_or_default(),
                expression: engine::rule_expression(rule),
            })
            .collect();
        rules.sort_by(|a, b| (&a.descriptor, &a.order).cmp(&(&b.descriptor, &b.order)));
        for exact in [true, false] {
            self.keep_recorded_rule_names(table, &rules, exact, ch);
        }
        for rule in &rules {
            self.pick(table, "rule", &rule.index.to_string(), || {
                ch.rule(table, &rule.descriptor)
            });
        }
    }

    /// Gives each rule still unnamed a name the ledger records in its sequence: with `exact`, only
    /// one recorded for exactly the rule's expression.
    fn keep_recorded_rule_names(
        &mut self,
        table: &str,
        rules: &[RuleToName],
        exact: bool,
        ch: &mut Choosers,
    ) {
        let passes = rules.len() + ch.recorded.count(table, "check");
        for rule in rules {
            let detail = rule.index.to_string();
            if self.get(table, "rule", &detail).is_some() || (exact && rule.expression.is_none()) {
                continue;
            }
            let recorded = ch.recorded.take_where(table, "check", |r| {
                (!exact || r.columns == rule.expression)
                    && (0..=passes)
                        .any(|pass| rule_constraint_name(table, &rule.descriptor, pass) == r.name)
            });
            if let Some(name) = recorded {
                self.set(table, "rule", &detail, name);
            }
        }
    }

    /// The generated functions and triggers. A trigger is named on its table, and a function in its
    /// schema; the affordance functions (`can_<op>_<table>`) take their table's row type, which
    /// keeps two of them apart whatever their names, so only their per-column forms, which share
    /// one table's type, take digits.
    fn functions_and_triggers(&mut self, ast: &SchemaAst) {
        let mut platform = NameChooser::default();
        for name in engine::shared_function_names() {
            platform.claim(&name);
        }
        let mut helper = NameChooser::default();
        let mut api = NameChooser::default();
        for model in sorted_models(ast) {
            let table = model.table_name();
            let mut triggers = NameChooser::default();
            self.model_trigger_names(model, &mut platform, &mut triggers);
            self.versions_names(model, &mut helper, &mut triggers);
            self.pick(table, "write_function", "", || {
                api.choose(table, None, "_write")
            });
            self.field_rule_names(model);
        }
    }

    /// The `_platform` functions of one model's own triggers, and the triggers.
    fn model_trigger_names(
        &mut self,
        model: &ModelAst,
        platform: &mut NameChooser,
        triggers: &mut NameChooser,
    ) {
        let table = model.table_name();
        let lower = table.to_ascii_lowercase();
        self.pick(table, "updated_at_trigger", "", || {
            triggers.choose(table, None, "updated_at_trigger")
        });
        for slug in engine::slug_fields(model) {
            self.pick(table, "slug_function", slug, || {
                platform.choose(
                    &format!("set_{lower}"),
                    Some(&slug.to_ascii_lowercase()),
                    "",
                )
            });
            self.pick(table, "slug_trigger", slug, || {
                triggers.choose(table, Some(slug), "trigger")
            });
        }
        for owner in crate::parser::normaliser::caller_owned_fields(model) {
            self.pick(table, "owner_required_function", &owner, || {
                platform.choose(
                    &format!("require_{lower}"),
                    Some(&owner.to_ascii_lowercase()),
                    "",
                )
            });
            self.pick(table, "owner_required_trigger", &owner, || {
                triggers.choose(table, Some(&owner), "required_trigger")
            });
        }
        // (function kind, trigger kind, function name prefix, function label)
        for (function, trigger, prefix, label) in [
            (
                "rich_text_function",
                "rich_text_trigger",
                "normalise",
                "rich_text",
            ),
            (
                "studio_guard_function",
                "studio_guard_trigger",
                "studio_guard",
                "",
            ),
            ("key_guard_function", "key_guard_trigger", "key_guard", ""),
        ] {
            self.pick(table, function, "", || {
                platform.choose(&format!("{prefix}_{lower}"), None, label)
            });
            self.pick(table, trigger, "", || triggers.choose(table, None, trigger));
        }
        self.write_rule_names(table, platform, triggers);
    }

    /// The write rules' functions and triggers (`write_rules`), numbered so the `BEFORE` ones fire
    /// in this order.
    fn write_rule_names(
        &mut self,
        table: &str,
        platform: &mut NameChooser,
        triggers: &mut NameChooser,
    ) {
        let lower = table.to_ascii_lowercase();
        for (kind, function, trigger) in WRITE_RULE_NAMES {
            self.pick(table, function, "", || {
                platform.choose(&format!("{kind}_{lower}"), None, "")
            });
            self.pick(table, trigger, "", || {
                triggers.choose(table, None, &write_rule_trigger_label(kind))
            });
        }
    }

    /// The helper functions and triggers of a versioned model.
    fn versions_names(
        &mut self,
        model: &ModelAst,
        helper: &mut NameChooser,
        triggers: &mut NameChooser,
    ) {
        use crate::parser::accessors::{versions_of, versions_table_name};
        if versions_of(model).is_none() {
            return;
        }
        let table = model.table_name();
        let vt = versions_table_name(table);
        for kind in ["can_edit", "sees_draft"] {
            self.pick(table, kind, "", || helper.choose(kind, Some(table), ""));
        }
        self.pick(table, "versions_guard", "", || {
            helper.choose(&vt, None, "guard")
        });
        // The audit trigger sits on the model's table and shares its function's name.
        self.pick(table, "versions_audit", "", || {
            choose_free(&mut [&mut *helper, &mut *triggers], &vt, None, "audit")
        });
        // A drafts model's table notes each row it gains, for the inserting transaction, and
        // refuses a direct edit by the API roles.
        for kind in ["created_note", "drafts_only"] {
            self.pick(table, kind, "", || triggers.choose(table, None, kind));
        }
        // A drafts model's table gives each row inserted outside `create_record` its version 1;
        // the trigger shares its function's name, as the audit one does.
        self.pick(table, "versions_baseline", "", || {
            choose_free(&mut [&mut *helper, &mut *triggers], &vt, None, "baseline")
        });
    }

    /// The predicates of one model's per-column rules.
    fn field_rule_names(&mut self, model: &ModelAst) {
        let table = model.table_name();
        let mut fields = NameChooser::default();
        let mut columns: Vec<&String> = model.access().fields.keys().collect();
        columns.sort();
        for op in ["read", "write"] {
            for column in columns.iter().copied() {
                self.pick(table, "field_can", &format!("{op}.{column}"), || {
                    fields.choose(&format!("can_{op}_{table}_"), Some(column), "")
                });
            }
        }
    }

    fn named(
        &self,
        table: &str,
        kind: &'static str,
        detail: &str,
        fallback: impl FnOnce() -> String,
    ) -> String {
        self.get(table, kind, detail).unwrap_or_else(fallback)
    }

    /// `{table}_updated_at_trigger`.
    pub fn updated_at_trigger(&self, table: &str) -> String {
        self.named(table, "updated_at_trigger", "", || {
            make_object_name(table, None, "updated_at_trigger")
        })
    }

    /// `_platform.set_{table}_{slug}`, folded to lower case as Postgres folds the unquoted name.
    pub fn slug_function(&self, table: &str, slug: &str) -> String {
        self.named(table, "slug_function", slug, || {
            make_object_name(
                &format!("set_{}", table.to_ascii_lowercase()),
                Some(&slug.to_ascii_lowercase()),
                "",
            )
        })
    }

    /// `{table}_{slug}_trigger`.
    pub fn slug_trigger(&self, table: &str, slug: &str) -> String {
        self.named(table, "slug_trigger", slug, || {
            make_object_name(table, Some(slug), "trigger")
        })
    }

    /// `_platform.require_{table}_{column}`, folded to lower case as Postgres folds the unquoted name.
    pub fn owner_required_function(&self, table: &str, column: &str) -> String {
        self.named(table, "owner_required_function", column, || {
            make_object_name(
                &format!("require_{}", table.to_ascii_lowercase()),
                Some(&column.to_ascii_lowercase()),
                "",
            )
        })
    }

    /// `{table}_{column}_required_trigger`.
    pub fn owner_required_trigger(&self, table: &str, column: &str) -> String {
        self.named(table, "owner_required_trigger", column, || {
            make_object_name(table, Some(column), "required_trigger")
        })
    }

    /// `_platform.normalise_{table}_rich_text`, folded to lower case.
    pub fn rich_text_function(&self, table: &str) -> String {
        self.named(table, "rich_text_function", "", || {
            make_object_name(
                &format!("normalise_{}", table.to_ascii_lowercase()),
                None,
                "rich_text",
            )
        })
    }

    /// `{table}_rich_text_trigger`.
    pub fn rich_text_trigger(&self, table: &str) -> String {
        self.named(table, "rich_text_trigger", "", || {
            make_object_name(table, None, "rich_text_trigger")
        })
    }

    /// `_platform.studio_guard_{table}`, folded to lower case as Postgres folds the unquoted name.
    pub fn studio_guard_function(&self, table: &str) -> String {
        self.named(table, "studio_guard_function", "", || {
            make_object_name(
                &format!("studio_guard_{}", table.to_ascii_lowercase()),
                None,
                "",
            )
        })
    }

    /// `{table}_studio_guard_trigger`.
    pub fn studio_guard_trigger(&self, table: &str) -> String {
        self.named(table, "studio_guard_trigger", "", || {
            make_object_name(table, None, "studio_guard_trigger")
        })
    }

    /// `_platform.key_guard_{table}`, folded to lower case as Postgres folds the unquoted name.
    pub fn key_guard_function(&self, table: &str) -> String {
        self.named(table, "key_guard_function", "", || {
            make_object_name(
                &format!("key_guard_{}", table.to_ascii_lowercase()),
                None,
                "",
            )
        })
    }

    /// `{table}_key_guard_trigger`.
    pub fn key_guard_trigger(&self, table: &str) -> String {
        self.named(table, "key_guard_trigger", "", || {
            make_object_name(table, None, "key_guard_trigger")
        })
    }

    /// A write rule's `_platform.{kind}_{table}` function, folded to lower case.
    fn write_rule_function(&self, table: &str, index: usize) -> String {
        let (kind, function, _) = WRITE_RULE_NAMES[index];
        self.named(table, function, "", || {
            make_object_name(&format!("{kind}_{}", table.to_ascii_lowercase()), None, "")
        })
    }

    /// A write rule's `{table}_write_{n}_{kind}` trigger.
    fn write_rule_trigger(&self, table: &str, index: usize) -> String {
        let (kind, _, trigger) = WRITE_RULE_NAMES[index];
        self.named(table, trigger, "", || {
            make_object_name(table, None, &write_rule_trigger_label(kind))
        })
    }

    /// `_platform.stamp_{table}`, which writes `CreatedBy` and `UpdatedBy`.
    pub fn stamp_function(&self, table: &str) -> String {
        self.write_rule_function(table, 0)
    }

    /// `{table}_write_1_stamp`.
    pub fn stamp_trigger(&self, table: &str) -> String {
        self.write_rule_trigger(table, 0)
    }

    /// `_platform.inherit_{table}`, which copies `inheritFrom` links from the parent.
    pub fn inherit_function(&self, table: &str) -> String {
        self.write_rule_function(table, 1)
    }

    /// `{table}_write_2_inherit`.
    pub fn inherit_trigger(&self, table: &str) -> String {
        self.write_rule_trigger(table, 1)
    }

    /// `_platform.immutable_{table}`, which refuses a change to a column fixed after create.
    pub fn immutable_function(&self, table: &str) -> String {
        self.write_rule_function(table, 2)
    }

    /// `{table}_write_3_immutable`.
    pub fn immutable_trigger(&self, table: &str) -> String {
        self.write_rule_trigger(table, 2)
    }

    /// `can_{op}_{table}`, the affordance function taking the table's row type.
    pub fn can_function(&self, table: &str, op: &str) -> String {
        make_object_name(&format!("can_{op}"), Some(table), "")
    }

    /// `can_{op}_{table}__{column}`, a field's affordance function.
    pub fn field_can_function(&self, table: &str, op: &str, column: &str) -> String {
        self.named(table, "field_can", &format!("{op}.{column}"), || {
            make_object_name(&format!("can_{op}_{table}_"), Some(column), "")
        })
    }

    /// The versions layer's `can_edit_{table}`.
    pub fn can_edit_function(&self, table: &str) -> String {
        self.named(table, "can_edit", "", || {
            make_object_name("can_edit", Some(table), "")
        })
    }

    /// The versions layer's `sees_draft_{table}`.
    pub fn sees_draft_function(&self, table: &str) -> String {
        self.named(table, "sees_draft", "", || {
            make_object_name("sees_draft", Some(table), "")
        })
    }

    /// `{versions_table}_guard`, the function and the trigger on the versions table, for `table`.
    pub fn versions_guard(&self, table: &str, versions_table: &str) -> String {
        self.named(table, "versions_guard", "", || {
            make_object_name(versions_table, None, "guard")
        })
    }

    /// `{table}_created_note`, the trigger on a drafts model's table that notes each new row.
    pub fn created_note_trigger(&self, table: &str) -> String {
        self.named(table, "created_note", "", || {
            make_object_name(table, None, "created_note")
        })
    }

    /// `{table}_drafts_only`, the trigger on a drafts model's table that refuses a direct edit.
    pub fn drafts_only_trigger(&self, table: &str) -> String {
        self.named(table, "drafts_only", "", || {
            make_object_name(table, None, "drafts_only")
        })
    }

    /// `{versions_table}_baseline`, the function and the trigger on a drafts model's table that
    /// write version 1 of a row inserted outside `create_record`.
    pub fn versions_baseline(&self, table: &str, versions_table: &str) -> String {
        self.named(table, "versions_baseline", "", || {
            make_object_name(versions_table, None, "baseline")
        })
    }

    /// `{versions_table}_audit`, the function and the trigger on the model's table, for `table`.
    pub fn versions_audit(&self, table: &str, versions_table: &str) -> String {
        self.named(table, "versions_audit", "", || {
            make_object_name(versions_table, None, "audit")
        })
    }

    /// `api.{table}__write`, the function behind a masked view's write trigger.
    pub fn write_function(&self, table: &str) -> String {
        self.named(table, "write_function", "", || {
            make_object_name(table, None, "_write")
        })
    }

    /// `{table}_write`, the write trigger on a masked view, which is the view's only trigger.
    pub fn write_trigger(&self, table: &str) -> String {
        make_object_name(table, None, "write")
    }

    /// Records the name `choose` picks for this object, unless it has one already: two models
    /// on one table ask for that table's primary key twice, and it is one key.
    fn pick(
        &mut self,
        table: &str,
        kind: &'static str,
        detail: &str,
        choose: impl FnOnce() -> String,
    ) {
        if self.get(table, kind, detail).is_none() {
            let name = choose();
            self.set(table, kind, detail, name);
        }
    }

    fn set(&mut self, table: &str, kind: &'static str, detail: &str, name: String) {
        self.chosen
            .insert((table.to_string(), kind, detail.to_string()), name);
    }

    fn get(&self, table: &str, kind: &'static str, detail: &str) -> Option<String> {
        self.chosen
            .get(&(table.to_string(), kind, detail.to_string()))
            .cloned()
    }

    /// The table's primary key.
    pub fn primary_key(&self, table: &str) -> String {
        self.get(table, "pkey", "")
            .unwrap_or_else(|| primary_key_name(table))
    }

    /// A single-column unique constraint.
    pub fn unique(&self, table: &str, column: &str) -> String {
        self.unique_over(table, &[column])
    }

    /// The unique constraint over `columns`.
    pub fn unique_over<S: AsRef<str>>(&self, table: &str, columns: &[S]) -> String {
        let covered = join_columns(columns);
        self.get(table, "key", &covered)
            .unwrap_or_else(|| unique_name_over(table, columns))
    }

    /// A model index, declared or implicit: its stated name as Postgres stores it, or the chosen one.
    pub fn index(&self, table: &str, index: &IndexAst) -> String {
        if let Some(name) = self.get(table, "index", &index_owner(index)) {
            return name;
        }
        match &index.name {
            Some(name) => clip_identifier(name),
            None => expected_model_index_name(table, &index.fields),
        }
    }

    /// A singleton model's one-row index.
    pub fn singleton_index(&self, table: &str) -> String {
        self.get(table, "singleton", "")
            .unwrap_or_else(|| make_object_name(table, None, "singleton_idx"))
    }

    /// The sequence a serial column owns.
    pub fn sequence(&self, table: &str, column: &str) -> String {
        self.get(table, "seq", column)
            .unwrap_or_else(|| make_object_name(table, Some(column), "seq"))
    }

    /// A single-column foreign key.
    pub fn foreign_key(&self, table: &str, column: &str) -> String {
        self.foreign_key_over(table, &[column])
    }

    /// The foreign key over `columns`, in the order the key lists them.
    pub fn foreign_key_over<S: AsRef<str>>(&self, table: &str, columns: &[S]) -> String {
        let covered = join_columns(columns);
        self.get(table, "fkey", &covered)
            .unwrap_or_else(|| foreign_key_name_over(table, columns))
    }

    /// The check a field type carries.
    pub fn type_check(&self, table: &str, column: &str) -> String {
        self.get(table, "check", column)
            .unwrap_or_else(|| type_check_name(table, column))
    }

    /// A column's declared bounds.
    pub fn bounds(&self, table: &str, column: &str) -> String {
        self.get(table, "bounds", column)
            .unwrap_or_else(|| expected_check_constraint_name(table, column))
    }

    /// The model-level constraint `rule`, the `index`-th the model declares.
    pub fn model_constraint(&self, table: &str, index: usize, rule: &AccessRule) -> String {
        self.get(table, "rule", &index.to_string())
            .unwrap_or_else(|| expected_model_constraint_name(table, rule))
    }
}

/// The value side of a `COMMENT ON ... IS`: a quoted literal, or `NULL` to clear it, for the ledger
/// putting back what a user wrote beside a stamp it removes.
pub fn comment_value(text: Option<&str>) -> String {
    text.map_or_else(|| "NULL".to_string(), quote_literal)
}

/// `COMMENT ON CONSTRAINT`, with `None` clearing the comment.
pub fn comment_on_constraint(
    schema: &str,
    table: &str,
    constraint: &str,
    text: Option<&str>,
) -> String {
    format!(
        "COMMENT ON CONSTRAINT {} ON {} IS {};",
        quote_ident(constraint),
        quote_qualified(schema, table),
        comment_value(text)
    )
}

/// `COMMENT ON TABLE`, with `None` clearing the comment.
pub fn comment_on_table(schema: &str, table: &str, text: Option<&str>) -> String {
    format!(
        "COMMENT ON TABLE {} IS {};",
        quote_qualified(schema, table),
        comment_value(text)
    )
}

/// `COMMENT ON INDEX`, with `None` clearing the comment.
pub fn comment_on_index(schema: &str, index: &str, text: Option<&str>) -> String {
    format!(
        "COMMENT ON INDEX {} IS {};",
        quote_qualified(schema, index),
        comment_value(text)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn two_tables(first: &str, second: &str) -> SchemaAst {
        let model = |name: &str, table: &str| {
            format!(
                r#"{{"name":"{name}","fields":{{"id":{{"kind":"uuid","primaryKey":true,"required":true,"annotations":{{"db":{{"pgType":"UUID"}}}}}}}},"options":{{}},"annotations":{{"db":{{"tableName":"{table}"}}}}}}"#
            )
        };
        let doc = format!(
            r#"{{"astVersion":2,"models":[{},{}]}}"#,
            model("A", first),
            model("B", second)
        );
        crate::parser::parse(&doc).expect("parses")
    }

    #[test]
    fn a_name_in_a_sequence_is_recognised_with_or_without_its_digit() {
        assert!(in_sequence("t_pkey", "t", None, "pkey"));
        assert!(in_sequence("t_pkey12", "t", None, "pkey"));
        assert!(in_sequence("t_check_11", "t", None, "check_1"));
        assert!(!in_sequence("t_pkey01", "t", None, "pkey"));
        assert!(!in_sequence("u_pkey", "t", None, "pkey"));
    }

    /// F2(d): two tables whose names agree for 58 bytes want the same primary key name. From the
    /// schema alone the one that sorts first takes it; with the other's name recorded, the
    /// recorded one keeps it and the first takes the digit.
    #[test]
    fn a_recorded_name_is_kept_and_the_new_object_takes_the_digit() {
        let base = "o".repeat(58);
        let (first, second) = (format!("{base}aa"), format!("{base}bb"));
        let mut ast = two_tables(&first, &second);
        let plain = ObjectNames::for_schema(&ast);
        assert_eq!(plain.primary_key(&first), format!("{base}_pkey"));
        assert_eq!(plain.primary_key(&second), format!("{}_pkey1", &base[..57]));

        ast.recorded_names
            .record(&second, "pkey", &format!("{base}_pkey"), Some("id"));
        let kept = ObjectNames::for_schema(&ast);
        assert_eq!(kept.primary_key(&second), format!("{base}_pkey"));
        assert_eq!(kept.primary_key(&first), format!("{}_pkey1", &base[..57]));
    }
}
