//! Field rules evaluated inline, as fast as a rule on roles, claims or the row's own columns always
//! was, with every read of another table moved into a set helper. Tier 2's views and write triggers
//! are written this way, and so are the companions tier 1's extension places in a query
//! ([`super::mask_inline`]).
//!
//! A rule that reads another table (`In<col, Rows<...>>`, `Exists<Rows<...>>`, or `Owner` through a
//! relation) must be answered by the app's rules: a Studio user reads every row of every table,
//! and an inline `EXISTS` would make every team theirs. So that read runs in a helper with
//! [`IN_RULE_SETTING`] on, which the Studio policies stand aside for. The helper answers for the
//! caller, not the row: the keys of the source rows they may read, or whether there are any. The
//! view calls it as an uncorrelated subquery, which Postgres evaluates once per statement, and each
//! row is tested against the answer, so a membership costs a hash probe per row rather than a
//! function call and an index lookup.
//!
//! Under tier 2 a helper is `SECURITY DEFINER` as the view owner, because the source table is one the
//! API roles hold nothing on, exactly as the owner-rights view read it inline; row-level security
//! still applies to the owner and reads the caller's claims. Under tier 1 the API roles hold the
//! table, so a helper runs as its caller ([`RunsAs`]). `search_path` is pinned
//! ([`crate::function_path`]), and everything a helper names is qualified. Callable by the API roles
//! only, and it tells a caller nothing they could not read: the keys of rows the app's rules show them.

use crate::function_path::PINNED_PATH;
use std::collections::BTreeMap;

use crate::generator::sql::membership::{groups_call, in_groups};
use crate::generator::sql::migration::{junction_ref_for_model, option_columns};
use crate::generator::sql::rls::{
    access_rule_to_expr, grants_on, owner_column, owner_join, rows_filter_sql, AUTH_UID,
    IN_RULE_SETTING,
};
use crate::managed::hash_start;
use crate::parser::accessors::{
    db_table_name, field_pg_type, junction_side_columns, key_columns_with_types, JunctionSide,
};
use crate::parser::ast::{
    AccessRule, FieldAst, JunctionTableAst, MembershipSource, ModelAst, SchemaAst,
};
use crate::parser::membership::{column_type, field_for_column, referenced_column, resolve};
use crate::sql_quote::{dollar_quote, quote_ident, quote_qualified};

/// Where the set helpers live: the helper schema, which the API never serves, so no helper is
/// ever an RPC.
pub const RULE_SCHEMA: &str = crate::generator::sql::versions::HELPER_SCHEMA;

/// The name every set helper starts with.
pub const RULE_SET_PREFIX: &str = "rule_set_";

/// Whose rights a set helper reads its table with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunsAs {
    /// Tier 2: this role, the owner of the `api` views, which alone holds the base tables.
    ViewOwner(String),
    /// Tier 1: the role asking, which holds the tables the rules let it read, so row-level security
    /// judges the caller itself, as it does inside the `can_read_*` functions.
    Caller,
}

/// One set helper: `rule_set_<hash>()`, named by what it returns and reads, so two rules asking the
/// same question share it and a changed question is a new helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    pub name: String,
    returns: String,
    body: String,
    runs_as: RunsAs,
}

impl RuleSet {
    /// `key_type` is the type of the key a set of keys returns, part of the name because Postgres
    /// refuses to replace a function by one returning another type: a key that changes type gets a
    /// new helper, and the old one is dropped. A uuid key leaves it out, so the helpers made before
    /// it was part of the name keep theirs. A tier 1 helper is named apart from tier 2's, so a
    /// database that changes tier drops the one and makes the other, owner and rights included.
    fn new(runs_as: RunsAs, returns: String, key_type: Option<String>, body: String) -> Self {
        let mut asked = format!("{returns}\n{body}");
        if let Some(key_type) = key_type.filter(|t| t != "uuid") {
            asked.push_str(&format!("\n{key_type}"));
        }
        if runs_as == RunsAs::Caller {
            asked.push_str("\nas caller");
        }
        RuleSet {
            name: format!("{RULE_SET_PREFIX}{}", hash_start(&asked, 12)),
            returns,
            body,
            runs_as,
        }
    }

    /// The call, qualified.
    pub fn call(&self) -> String {
        format!("{}()", quote_qualified(RULE_SCHEMA, &self.name))
    }

    /// The helper, with execute for the API roles only.
    pub fn create_sql(&self) -> String {
        let signature = self.call();
        let (security, owned) = match &self.runs_as {
            RunsAs::ViewOwner(owner) => (
                "SECURITY DEFINER",
                format!(
                    "ALTER FUNCTION {signature} OWNER TO {};\n",
                    quote_ident(owner)
                ),
            ),
            RunsAs::Caller => ("SECURITY INVOKER", String::new()),
        };
        let body = dollar_quote(&format!("\n    {};\n  ", self.body), "rule");
        format!(
            "CREATE OR REPLACE FUNCTION {signature} RETURNS {returns}\n\
             \x20 LANGUAGE sql STABLE {security}\n\
             \x20 SET search_path = {PINNED_PATH} SET {IN_RULE_SETTING} = 'on' AS {body};\n\
             {owned}{grants}\n",
            returns = self.returns,
            grants = grants_on(&signature),
        )
    }
}

/// Renders one model's field rules inline, collecting the set helpers they call.
pub struct FieldRules<'a> {
    ast: &'a SchemaAst,
    model: &'a ModelAst,
    schema: &'a str,
    runs_as: RunsAs,
    sets: BTreeMap<String, RuleSet>,
}

impl<'a> FieldRules<'a> {
    /// `runs_as` is whose rights the helpers read with.
    pub fn new(ast: &'a SchemaAst, model: &'a ModelAst, schema: &'a str, runs_as: RunsAs) -> Self {
        FieldRules {
            ast,
            model,
            schema,
            runs_as,
            sets: BTreeMap::new(),
        }
    }

    /// The helpers the rules rendered so far call, by name.
    pub fn into_sets(self) -> BTreeMap<String, RuleSet> {
        self.sets
    }

    /// `rule` as SQL over the model's row, every read of another table a set helper's.
    pub fn expr(&mut self, rule: &AccessRule) -> String {
        match rule {
            AccessRule::Any { rules } => self.join(rules, "OR"),
            AccessRule::All { rules } => self.join(rules, "AND"),
            AccessRule::Not { rule } => format!("NOT ({})", self.expr(rule)),
            AccessRule::In {
                column,
                source:
                    MembershipSource::Rows {
                        table,
                        column: key,
                        filter,
                    },
            } => self.member(column, table, key, filter.as_deref()),
            AccessRule::Exists {
                source: MembershipSource::Rows { table, filter, .. },
            } => self.exists(table, filter.as_deref()),
            AccessRule::Owner { field } if owner_join(self.ast, self.model, field).is_some() => {
                self.owned_through(field)
            }
            AccessRule::MemberOf {
                column,
                min_role,
                table,
            } => self.in_groups(column, min_role.as_deref(), table.as_deref()),
            _ => access_rule_to_expr(self.ast, self.model, rule, self.schema),
        }
    }

    /// Each rule parenthesised, so precedence is never left to chance.
    fn join(&mut self, rules: &[AccessRule], joiner: &str) -> String {
        let parts: Vec<String> = rules
            .iter()
            .map(|r| format!("({})", self.expr(r)))
            .collect();
        parts.join(&format!("\n    {joiner}\n    "))
    }

    /// `column` is one of the keys of `table`'s rows the caller may read. `COALESCE` keeps the
    /// answer for a NULL column false, as the `EXISTS` it replaces answered, so a `Not` around it
    /// means what it did.
    fn member(
        &mut self,
        column: &str,
        table: &str,
        key: &str,
        filter: Option<&AccessRule>,
    ) -> String {
        let filter =
            filter.map(|rule| rows_filter_sql(self.ast, self.model, table, rule, self.schema));
        let set = self.keys(table, key, filter.as_deref());
        let own = format!(
            "{}.{}",
            quote_ident(db_table_name(self.model)),
            quote_ident(column)
        );
        format!("COALESCE({own} IN (SELECT {set}), false)")
    }

    /// The caller may read at least one row of `table` that passes `filter`.
    fn exists(&mut self, table: &str, filter: Option<&AccessRule>) -> String {
        let source = quote_qualified(self.schema, table);
        let mut body = format!("SELECT EXISTS (SELECT 1 FROM {source}");
        if let Some(rule) = filter {
            let filter = rows_filter_sql(self.ast, self.model, table, rule, self.schema);
            body.push_str(&format!(" WHERE ({filter})"));
        }
        body.push(')');
        let set = self.register("boolean".to_string(), None, body);
        format!("(SELECT {set})")
    }

    /// `Owner` through a relation: the related row is one the caller owns.
    fn owned_through(&mut self, field: &str) -> String {
        let join = owner_join(self.ast, self.model, field).expect("checked by the caller");
        let table = quote_ident(&join.table);
        let mine = format!("{AUTH_UID} = {table}.{}", quote_ident(&join.owner_column));
        let set = self.keys(&join.table, "id", Some(&mine));
        let own = format!(
            "{}.{}",
            quote_ident(db_table_name(self.model)),
            quote_ident(&owner_column(self.model, field))
        );
        format!("COALESCE({own} IN (SELECT {set}), false)")
    }

    /// The caller belongs to the row's group. The lookup reads the members table as its own owner and
    /// without [`IN_RULE_SETTING`], so where policies apply to that owner the Studio policies would
    /// answer for the app's. The helper sets it around the call. It runs as the caller under either
    /// tier: the lookup is one the API roles may call, and the view owner may not.
    fn in_groups(&mut self, column: &str, min_role: Option<&str>, table: Option<&str>) -> String {
        let Ok(members) = resolve(self.ast, table) else {
            return "FALSE".to_string();
        };
        let Some(key) = members.group_type(self.ast) else {
            return "FALSE".to_string();
        };
        let set = self.record(RuleSet::new(
            RunsAs::Caller,
            format!("SETOF {}", key.sql()),
            None,
            format!("SELECT {}", groups_call(&members, min_role)),
        ));
        in_groups(db_table_name(self.model), column, &set)
    }

    /// The helper returning `table.key` of every row of `table` the caller may read that passes
    /// `filter`, typed as the key column is.
    fn keys(&mut self, table: &str, key: &str, filter: Option<&str>) -> String {
        let source = quote_qualified(self.schema, table);
        let column = format!("{}.{}", quote_ident(table), quote_ident(key));
        let mut body = format!("SELECT {column} FROM {source}");
        if let Some(filter) = filter {
            body.push_str(&format!(" WHERE ({filter})"));
        }
        let returns = format!("SETOF {source}.{}%TYPE", quote_ident(key));
        let key_type = stored_type(self.ast, table, key);
        self.register(returns, key_type, body)
    }

    /// Records the helper returning `returns` from `body`, and returns its call.
    fn register(&mut self, returns: String, key_type: Option<String>, body: String) -> String {
        self.record(RuleSet::new(self.runs_as.clone(), returns, key_type, body))
    }

    fn record(&mut self, set: RuleSet) -> String {
        let call = set.call();
        self.sets.entry(set.name.clone()).or_insert(set);
        call
    }
}

/// The type `column` of `table` is stored as, lower case, as the schema declares it: a model's
/// column, or a junction's link to one of its two models. `None` for a column the schema does not
/// declare. A link has the type of the key it holds.
pub(crate) fn stored_type(ast: &SchemaAst, table: &str, column: &str) -> Option<String> {
    let Some(model) = ast.models.iter().find(|m| db_table_name(m) == table) else {
        let junction = ast.junction_tables.iter().find(|j| j.name == table)?;
        return junction_link_type(ast, junction, column);
    };
    if let Some((name, field)) = field_for_column(model, column) {
        return match field {
            FieldAst::Relation(link) => match ast.models.iter().find(|m| m.name == link.target) {
                Some(target) => key_type(ast, target, &referenced_column(name, link, column)),
                None => column_type(ast, model, column).map(|t| t.sql().to_string()),
            },
            FieldAst::Timestamps | FieldAst::SoftDelete => Some("timestamptz".to_string()),
            _ => Some(field_pg_type(field).to_lowercase()),
        };
    }
    let added = option_columns(model)
        .iter()
        .any(|(name, _)| *name == column);
    added.then(|| "timestamptz".to_string())
}

/// The type of `target`'s key column `key`, or of its first where it has none of that name: a link
/// that names no column is taken to hold `id`, which a key need not be called.
fn key_type(ast: &SchemaAst, target: &ModelAst, key: &str) -> Option<String> {
    stored_type(ast, db_table_name(target), key).or_else(|| {
        let (_, first) = key_columns_with_types(target).into_iter().next()?;
        Some(first.to_lowercase())
    })
}

/// The type of a junction's link column: that of the key column it holds.
fn junction_link_type(
    ast: &SchemaAst,
    junction: &JunctionTableAst,
    column: &str,
) -> Option<String> {
    [
        (JunctionSide::A, &junction.model_a),
        (JunctionSide::B, &junction.model_b),
    ]
    .into_iter()
    .find_map(|(side, name)| {
        let at = junction_side_columns(junction, side)
            .iter()
            .position(|link| link == column)?;
        let links = junction_side_columns(junction, side).len();
        let key = junction_ref_for_model(ast, name, links)
            .types
            .get(at)?
            .to_lowercase();
        Some(key)
    })
}

/// Whether `rule` reads a table other than the row's: only such a rule can be widened by the
/// Studio policies, so only it needs [`IN_RULE_SETTING`] around it.
pub fn reads_table(ast: &SchemaAst, model: &ModelAst, rule: &AccessRule) -> bool {
    match rule {
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().any(|r| reads_table(ast, model, r))
        }
        AccessRule::Not { rule } => reads_table(ast, model, rule),
        AccessRule::In { source, .. } | AccessRule::Exists { source } => {
            matches!(source, MembershipSource::Rows { .. })
        }
        AccessRule::Owner { field } => owner_join(ast, model, field).is_some(),
        // The lookup reads the members table as its owner, which no policy applies to, but a
        // rule that reads one is asked under the setting all the same: it costs nothing, and a
        // Studio policy must never widen who counts as a member.
        AccessRule::MemberOf { .. } => true,
        _ => false,
    }
}
