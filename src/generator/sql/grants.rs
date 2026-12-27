//! Table privileges derived from the declared access rules.
//!
//! Provisioning grants `SELECT ON ALL TABLES` to `anon` and full CRUD to
//! `authenticated`, with matching default privileges so every future table inherits
//! them. RLS is then the only thing standing between an unauthenticated caller and
//! every row of every table -- a single layer, where a policy that fails to apply
//! (an unmarked table, a mistaken drop, a bug in this engine) has nothing behind it.
//!
//! The access rules already say which operations are reachable, so the privileges
//! can say the same thing. A model with no `read` rule denies every select, so
//! `anon` and `authenticated` do not need `SELECT` on it at all.
//!
//! **Conservative in one direction only.** A privilege is revoked only when the
//! rules prove it can never be used. Anything this analysis cannot decide keeps its
//! grant, because a wrong revoke breaks a working application while a missed one
//! merely leaves today's behaviour in place. `service_role` is never touched: it is
//! the escape hatch that has to keep working when everything else is locked down.

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::generator::sql::junction_access::{junction_access, reads_table, JunctionAccess};
use crate::parser::accessors::{column_names_for, db_table_name, platform_access};
use crate::parser::ast::{
    AccessAst, AccessRule, JunctionTableAst, MembershipSource, ModelAst, Operand, SchemaAst,
};
use crate::sql_quote::{do_block, quote_ident, quote_literal, quote_qualified};

/// The dollar tag of every block that grants or revokes privileges on a table.
pub const GRANTS_TAG: &str = "grants";

/// Whether an unauthenticated caller could ever satisfy a rule.
///
/// Only a proof of *unreachability* is acted on, so every uncertain case answers
/// true and the grant survives. `ast` is where a `Rows` source's own read rule is
/// looked up.
fn reachable_by_anon(ast: &SchemaAst, rule: &AccessRule) -> bool {
    anon_reaches(ast, rule, &[])
}

/// [`reachable_by_anon`], with `reading` the source tables whose read rules are already being
/// asked about further up, so rules that read each other's rows cannot recurse forever.
fn anon_reaches(ast: &SchemaAst, rule: &AccessRule, reading: &[&str]) -> bool {
    let reaches = |inner: &AccessRule| anon_reaches(ast, inner, reading);
    match rule {
        // Constraint-only. `Matches` is refused inside an `access` rule by the CLI, so this arm is
        // reached only if an AST is hand-written; treating it as caller-independent is the safe
        // reading, since the pattern says nothing about who is asking.
        AccessRule::Matches { .. } => true,
        // Channel-only nodes, refused in a model rule by `parser::channels`: as caller-independent
        // as `Matches`.
        AccessRule::Event { .. } | AccessRule::Payload { .. } => true,
        AccessRule::Public => true,
        AccessRule::Private => false,

        // `auth.uid()` is null for an unauthenticated caller.
        AccessRule::Authenticated => false,

        // Ownership compares against `auth.uid()`, which no anonymous caller has.
        AccessRule::Owner { .. } => false,

        // App roles come from the token's claims. Without one the caller's role is
        // `anon`, so only a rule naming it is reachable.
        AccessRule::Role { roles } => roles.iter().any(|r| r == "anon"),

        AccessRule::Any { rules } => rules.iter().any(reaches),
        AccessRule::All { rules } => rules.iter().all(reaches),

        // Negation of an unreachable rule is reachable, but proving that needs the
        // rule to be total; not worth the risk of a wrong revoke.
        AccessRule::Not { .. } => true,

        AccessRule::Compare { left, right, .. } => {
            operand_reachable_by_anon(left) && operand_reachable_by_anon(right)
        }
        AccessRule::NullCheck { operand, .. } => operand_reachable_by_anon(operand),

        AccessRule::In { source, .. } | AccessRule::Exists { source } => {
            source_reachable_by_anon(ast, source, reading)
        }

        // The lookup matches the caller's own user id against the members table, and an anonymous
        // caller has none: the same reasoning as a `Rows` filtered on `AuthUid`, so this alone
        // never keeps a privilege for anon.
        AccessRule::MemberOf { .. } => false,
    }
}

/// Whether an anonymous caller could find a member in `source`.
///
/// A fixed list is the same for everyone. A claim is absent without a token. A `Rows` source is
/// read by a subquery inside the policy, which runs as the caller, so it finds a row only when its
/// filter admits anon (a filter such as `Eq<"user_id", AuthUid>` never does) and the source
/// table's own read rule lets anon see that row at all.
fn source_reachable_by_anon(ast: &SchemaAst, source: &MembershipSource, reading: &[&str]) -> bool {
    match source {
        MembershipSource::Literal { .. } => true,
        MembershipSource::Claim { .. } => false,
        MembershipSource::Rows { table, filter, .. } => {
            let filtered = filter
                .as_deref()
                .is_none_or(|rule| anon_reaches(ast, rule, reading));
            filtered && source_table_readable_by_anon(ast, table, reading)
        }
    }
}

/// Whether anon may read rows of `table`, the source of a `Rows` membership.
///
/// A table that is no model (a junction) has no read rule to consult, and a table already being
/// asked about further up is a cycle that proves nothing either way: both are undecided, so both
/// answer true and the grant survives.
fn source_table_readable_by_anon(ast: &SchemaAst, table: &str, reading: &[&str]) -> bool {
    if reading.contains(&table) {
        return true;
    }
    let Some(model) = ast.models.iter().find(|m| db_table_name(m) == table) else {
        return true;
    };
    let Some(read) = platform_access(model).read.as_ref() else {
        return false;
    };
    let mut deeper = reading.to_vec();
    deeper.push(table);
    anon_reaches(ast, read, &deeper)
}

fn operand_reachable_by_anon(operand: &Operand) -> bool {
    match operand {
        // Both are absent for an anonymous caller, so any comparison against them
        // is null and therefore false.
        Operand::AuthUid | Operand::Claim { .. } => false,
        // `auth.role()` falls back to 'anon', so a comparison can still match.
        Operand::AuthRole => true,
        _ => true,
    }
}

/// The roles whose privileges on a model table the engine decides. `service_role` is never
/// touched: it is the escape hatch that has to keep working when everything else is locked down.
pub const GRANTED_ROLES: [&str; 2] = ["anon", "authenticated"];

/// The table privileges the access rules govern, in the order Postgres sorts their names, which
/// is how the catalog reports a privilege set.
pub const RULED: [&str; 4] = ["DELETE", "INSERT", "SELECT", "UPDATE"];

/// Everything one API role may do on one model table: the ledger object (Phase 4.7c, D7).
///
/// One object for the table's privileges and its column privileges together, because Postgres
/// does not keep them apart: revoking a table privilege revokes it on every column too, so a
/// table grant replaced on its own would silently take its column grants with it.
///
/// **The exact set.** Applied as `REVOKE ALL` and then the grants, so nothing else survives: the
/// image's default privileges had left `anon` and `authenticated` holding `TRUNCATE` (which
/// row-level security does not govern), `REFERENCES`, `TRIGGER` and `MAINTAIN` on every model
/// table. Grants to any other role are not this object's and are never touched.
///
/// **Conservative in one direction only.** A privilege is revoked only when the rules prove it can
/// never be used, as the module documentation says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableGrant {
    pub table: String,
    pub role: Cow<'static, str>,
    /// Table-level privileges, sorted as the catalog sorts them.
    pub privileges: Vec<&'static str>,
    /// Write privileges narrowed to columns: the operation, and the columns it may not touch. The
    /// operation is then not in `privileges`.
    pub narrowed: Vec<(&'static str, Vec<String>)>,
    /// The columns the model declares, its options' included, in declaration order: what a
    /// narrowed privilege is granted on, less the columns it may not touch. Part of the `CREATE`,
    /// so a column added to or dropped from the schema changes what the push intends and the
    /// grant is applied again, rather than leaving a new column unwritable for the role (or a
    /// dropped one reading as privileges changed outside Supatype).
    pub columns: Vec<String>,
}

impl TableGrant {
    /// The privilege set as the catalog's fingerprint labels it.
    pub fn privilege_set(&self) -> String {
        self.privileges.join(",")
    }

    /// Revoke everything, then grant exactly this set, applied only if the role exists: a
    /// self-hosted database may not have the API roles at all, and a `GRANT` to a role that does
    /// not exist would abort the whole migration. One block per role and table, so the ledger
    /// attributes it to one object (`crate::desired::statements`). `PUBLIC` always exists and is
    /// never granted anything, so its object is the one statement that takes everything away.
    pub fn create_sql(&self, schema: &str) -> String {
        let target = quote_qualified(schema, &self.table);
        let role = &*self.role;
        if role == PUBLIC {
            return format!("REVOKE ALL PRIVILEGES ON {target} FROM PUBLIC;");
        }
        let mut body = execute(&format!("REVOKE ALL PRIVILEGES ON {target} FROM {role}"));
        if !self.privileges.is_empty() {
            let grant = format!("GRANT {} ON {target} TO {role}", self.privileges.join(", "));
            body.push_str(&execute(&grant));
        }
        for (op, excluded) in &self.narrowed {
            body.push_str(&column_grant(
                schema,
                &self.table,
                op,
                role,
                &self.writable(excluded),
            ));
        }
        let declare = if self.narrowed.is_empty() {
            ""
        } else {
            "DECLARE\n  granted text;\n"
        };
        let block = format!(
            "\n{declare}BEGIN\n  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {}) THEN\n{body}  END IF;\nEND\n",
            quote_literal(role)
        );
        do_block(GRANTS_TAG, &block)
    }

    /// The declared columns a narrowed privilege is granted on: every one but `excluded`.
    fn writable(&self, excluded: &[String]) -> Vec<&str> {
        self.columns
            .iter()
            .filter(|c| !excluded.contains(c))
            .map(String::as_str)
            .collect()
    }

    /// The privileges this grant leaves the role holding, as the catalog reports them: those on
    /// the table, and those on each column a narrowed privilege is granted on, each list sorted.
    pub fn held(&self) -> (Vec<String>, BTreeMap<String, Vec<String>>) {
        let table = self.privileges.iter().map(|p| p.to_string()).collect();
        let mut columns: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (op, excluded) in &self.narrowed {
            for column in self.writable(excluded) {
                columns
                    .entry(column.to_string())
                    .or_default()
                    .push(op.to_string());
            }
        }
        for privileges in columns.values_mut() {
            privileges.sort();
        }
        (table, columns)
    }

    /// A grant of nothing: what `role` holds on `table` where nothing is granted at all.
    fn nothing(table: &str, role: impl Into<Cow<'static, str>>) -> TableGrant {
        TableGrant {
            table: table.to_string(),
            role: role.into(),
            privileges: Vec::new(),
            narrowed: Vec::new(),
            columns: Vec::new(),
        }
    }
}

/// The statement that takes every privilege `role` holds on a table away, guarded on the role and
/// the table existing: the drop of a [`TableGrant`].
///
/// The role comes from the ledger row, so it is quoted like any other name read back. `PUBLIC` is
/// a keyword rather than a role, so it is written bare and needs no guard of its own.
pub fn revoke_all_sql(schema: &str, table: &str, role: &str) -> String {
    let target = quote_qualified(schema, table);
    let (guard, grantee) = if role == PUBLIC {
        (String::new(), PUBLIC.to_string())
    } else {
        (
            format!(
                "EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {})\n     AND ",
                quote_literal(role)
            ),
            quote_ident(role),
        )
    };
    let body = format!(
        "\nBEGIN\n  IF {guard}to_regclass({}) IS NOT NULL THEN\n{}  END IF;\nEND\n",
        quote_literal(&target),
        execute(&format!("REVOKE ALL PRIVILEGES ON {target} FROM {grantee}"))
    );
    do_block(GRANTS_TAG, &body)
}

/// One `EXECUTE` line of a `DO` block: `sql` as a literal.
fn execute(sql: &str) -> String {
    format!("    EXECUTE {};\n", quote_literal(sql))
}

/// The grantee every role is a member of. A table gives it nothing unless someone grants it, and
/// a grant to it is a grant to `anon` as much as to anyone (E25), so each model and junction table
/// records that it holds nothing, and a grant to it is drift on access like any other.
pub const PUBLIC: &str = "PUBLIC";

/// Every model and junction table's [`TableGrant`] for each API role, and for `PUBLIC`.
///
/// `views` is tier 2 of field masking: the API reads the `api` views, so the privileges follow
/// them and the base table holds nothing for the API roles, or `Accept-Profile` walks straight
/// round the mask. Schema exposure is PostgREST configuration, not a boundary. The views' own
/// privileges are re-asserted with them ([`view_grants`]).
///
/// `service_role` keeps its base-table access: tier 1 masks a `service_role` caller like any other
/// (the read predicate simply fails for it), while under tier 2 that caller reads the table
/// directly and sees everything. Deliberate, and recorded rather than quietly true.
/// What `role` may do with `sequence`, the sequence a serial column of `model` owns: `USAGE`, which
/// `nextval` needs, where the model's create rule admits the role, and nothing otherwise. Not
/// `SELECT` or `UPDATE`: an insert only draws the next value. The same in both tiers: under tier 2
/// a view with no write trigger inserts through the table's own default, which draws the value as
/// the caller. An identity column needs none of this, since Postgres draws its value without
/// checking the caller's privileges on its sequence. A many-to-many junction has no serial key.
pub fn sequence_grant(
    ast: &SchemaAst,
    model: &ModelAst,
    sequence: &str,
    role: &'static str,
) -> TableGrant {
    let create = platform_access(model).create.as_ref();
    TableGrant {
        privileges: if allowed(ast, role, create) {
            vec!["USAGE"]
        } else {
            Vec::new()
        },
        ..TableGrant::nothing(sequence, role)
    }
}

pub fn table_grants(ast: &SchemaAst, views: bool) -> Vec<TableGrant> {
    let mut out = Vec::new();
    for model in &ast.models {
        let table = db_table_name(model);
        for role in GRANTED_ROLES {
            out.push(if views {
                TableGrant::nothing(table, role)
            } else {
                model_grant(ast, model, role)
            });
        }
        out.push(TableGrant::nothing(table, PUBLIC));
    }
    for junction in &ast.junction_tables {
        out.extend(junction_grants(ast, junction));
        out.push(TableGrant::nothing(&junction.name, PUBLIC));
    }
    out
}

/// What each API role may do on a many-to-many junction table (E27): what its policies can admit
/// the role to (`junction_access`), which no default privilege widens. Without these the table kept
/// whatever the database's default privileges gave, `TRUNCATE` included. A junction has no fields of
/// its own, so nothing is narrowed to columns. Under tier 2 its `api` view passes both key columns
/// through and carries these same privileges ([`junction_view_grants`]).
///
/// `SELECT` stays wherever another rule reads the junction as a membership source (`Rows`), since
/// a policy's subquery reads it as the caller and would fail rather than find no row; its own
/// read policy still decides which rows that subquery sees.
fn junction_grants(ast: &SchemaAst, junction: &JunctionTableAst) -> Vec<TableGrant> {
    let access = junction_access(ast, junction);
    let read_by_a_rule = read_as_membership(ast, &junction.name);
    GRANTED_ROLES
        .iter()
        .map(|&role| {
            let privileges = RULED
                .into_iter()
                .filter(|&privilege| {
                    junction_allows(ast, &access, role, privilege)
                        || (privilege == "SELECT" && read_by_a_rule)
                })
                .collect();
            TableGrant {
                privileges,
                ..TableGrant::nothing(&junction.name, role)
            }
        })
        .collect()
}

/// Whether a junction's policies can admit `role` to `privilege`: for a linked junction, reading
/// both ends and, for a write, updating an end that owns the link.
fn junction_allows(
    ast: &SchemaAst,
    access: &JunctionAccess<'_>,
    role: &str,
    privilege: &str,
) -> bool {
    match access {
        JunctionAccess::Intersected(derived) => allowed(ast, role, rule_for(derived, privilege)),
        JunctionAccess::Linked(ends) => {
            let reads = ends
                .iter()
                .all(|end| allowed(ast, role, platform_access(end.model).read.as_ref()));
            let updates = ends.iter().any(|end| {
                end.owns && allowed(ast, role, platform_access(end.model).update.as_ref())
            });
            reads && (privilege == "SELECT" || updates)
        }
    }
}

/// Whether any model's rule, a field rule included, reads `table` as a membership source.
fn read_as_membership(ast: &SchemaAst, table: &str) -> bool {
    ast.models.iter().any(|model| {
        let access = platform_access(model);
        let fields = access
            .fields
            .values()
            .flat_map(|f| [f.read.as_ref(), f.write.as_ref()]);
        [
            access.read.as_ref(),
            access.create.as_ref(),
            access.update.as_ref(),
            access.update_check.as_ref(),
            access.delete.as_ref(),
        ]
        .into_iter()
        .chain(fields)
        .flatten()
        // `In` and `Exists` alike: both read the source as the caller.
        .any(|rule| reads_table(rule, table))
    })
}

/// The rule that governs `privilege` under `access`.
fn rule_for<'a>(access: &'a AccessAst, privilege: &str) -> Option<&'a AccessRule> {
    match privilege {
        "SELECT" => access.read.as_ref(),
        "INSERT" => access.create.as_ref(),
        "UPDATE" => access.update.as_ref(),
        _ => access.delete.as_ref(),
    }
}

/// Whether `role` keeps the privilege a `rule` governs: `authenticated` whenever the operation is
/// declared, `anon` only where the rule can reach it.
fn allowed(ast: &SchemaAst, role: &str, rule: Option<&AccessRule>) -> bool {
    match (role, rule) {
        (_, None) => false,
        ("anon", Some(rule)) => reachable_by_anon(ast, rule),
        (_, Some(_)) => true,
    }
}

/// What `role` may do on `model`'s table under its rules. `authenticated` keeps a privilege
/// whenever the operation is declared at all: which *rows* it may touch is the policy's business,
/// and revoking here would stop the policy ever being consulted. `anon` holds it only where the
/// rule can reach it.
fn model_grant(ast: &SchemaAst, model: &ModelAst, role: &'static str) -> TableGrant {
    let access = platform_access(model);
    let mut privileges = Vec::new();
    let mut narrowed = Vec::new();
    for privilege in RULED {
        if !allowed(ast, role, rule_for(access, privilege)) {
            continue;
        }
        let mut excluded = unwritable_columns(ast, model, privilege, role);
        if excluded.is_empty() {
            privileges.push(privilege);
        } else {
            // Narrowed to columns anyway: none on a column Postgres refuses to write (a generated
            // one, a `GENERATED ALWAYS` identity), which a table-level privilege leaves to it.
            for (name, field) in &model.fields {
                if crate::parser::accessors::never_written(field) {
                    for column in column_names_for(name, field) {
                        if !excluded.contains(&column) {
                            excluded.push(column);
                        }
                    }
                }
            }
            narrowed.push((privilege, excluded));
        }
    }
    TableGrant {
        table: db_table_name(model).to_string(),
        role: role.into(),
        privileges,
        narrowed,
        columns: declared_columns(model),
    }
}

/// Every column `model` declares, by a field or an option, once each, in declaration order.
pub(crate) fn declared_columns(model: &ModelAst) -> Vec<String> {
    let mut columns: Vec<String> = Vec::new();
    let fields = model
        .fields
        .iter()
        .flat_map(|(name, field)| column_names_for(name, field));
    let options = crate::generator::sql::migration::option_columns(model)
        .into_iter()
        .map(|(column, _)| column.to_string());
    for column in fields.chain(options) {
        if !column.is_empty() && !columns.contains(&column) {
            columns.push(column);
        }
    }
    columns
}

// ─── Column privileges for field write rules (defence in depth) ──────────────

/// The columns `role` provably can never write on `op` (`fields.write`), which its write
/// privilege is narrowed to exclude: a second layer under the masking extension.
///
/// **Writes only.** A column `REVOKE` for reads makes `GET /table` with no `select` return
/// 403 for the whole table, which is the break the field-access design exists to avoid.
/// Writes have no such problem: `PATCH`/`POST` naming a column the role may not write is
/// *supposed* to fail.
///
/// This is a second layer, not the mechanism. Enforcement is the query rewrite, which can
/// express `Role<"admin">`; a column privilege cannot, because an application role is a JWT
/// claim and an admin still connects as `authenticated`. So only what a *database role*
/// provably can never write is excluded here.
pub fn unwritable_columns(ast: &SchemaAst, model: &ModelAst, op: &str, role: &str) -> Vec<String> {
    if !matches!(op, "INSERT" | "UPDATE") {
        return Vec::new();
    }
    platform_access(model)
        .fields
        .iter()
        .filter(|(_, rules)| {
            rules
                .write
                .as_ref()
                .is_some_and(|write| !write_satisfiable(ast, role, write))
        })
        .map(|(column, _)| column.clone())
        .collect()
}

/// Tier 2's privileges on one model's `api` view: for each API role what the rules allow, and for
/// `service_role` every row verb, as on a model table. Made with the view, which a push makes again
/// every time, and recorded on the ledger with it (F14). The base tables hold nothing for these
/// roles then ([`table_grants`]).
pub fn view_grants(ast: &SchemaAst, model: &ModelAst, view_schema: &str) -> String {
    grants_on_view(view_schema, db_table_name(model), |role| {
        api_privileges(ast, model, role)
    })
}

/// The row verbs `role` may use on `model` through the API, in [`RULED`] order: those granted on
/// the whole table and those narrowed to some of its columns. The same in both tiers, since tier
/// 2's view is granted exactly these.
pub fn api_privileges(ast: &SchemaAst, model: &ModelAst, role: &'static str) -> Vec<&'static str> {
    let grant = model_grant(ast, model, role);
    RULED
        .into_iter()
        .filter(|privilege| {
            grant.privileges.contains(privilege)
                || grant.narrowed.iter().any(|(op, _)| op == privilege)
        })
        .collect()
}

/// Tier 2's privileges on a many-to-many junction's `api` view: for each API role what it holds on
/// the junction under tier 1 (`junction_grants`), and for `service_role` every row verb.
pub fn junction_view_grants(
    ast: &SchemaAst,
    junction: &JunctionTableAst,
    view_schema: &str,
) -> String {
    let grants = junction_grants(ast, junction);
    grants_on_view(view_schema, &junction.name, |role| {
        grants
            .iter()
            .find(|g| g.role == role)
            .map(|g| g.privileges.clone())
            .unwrap_or_default()
    })
}

/// The row verbs `role` holds on a many-to-many junction, in [`RULED`] order: the same in both
/// tiers, since tier 2's view is granted exactly these ([`junction_view_grants`]).
pub fn junction_privileges(
    ast: &SchemaAst,
    junction: &JunctionTableAst,
    role: &str,
) -> Vec<&'static str> {
    junction_grants(ast, junction)
        .into_iter()
        .find(|g| g.role == role)
        .map(|g| g.privileges)
        .unwrap_or_default()
}

/// Each API role granted exactly what `held` says it holds on a view and refused the rest of the
/// row verbs, and `service_role` granted all of them.
fn grants_on_view(
    view_schema: &str,
    view: &str,
    held: impl Fn(&'static str) -> Vec<&'static str>,
) -> String {
    let target = quote_qualified(view_schema, view);
    let mut blocks = Vec::new();
    for role in GRANTED_ROLES {
        let granted = held(role);
        let statements: Vec<String> = RULED
            .iter()
            .map(|privilege| {
                if granted.contains(privilege) {
                    format!("GRANT {privilege} ON {target} TO {role}")
                } else {
                    format!("REVOKE {privilege} ON {target} FROM {role}")
                }
            })
            .collect();
        blocks.push(guarded_block(role, &statements));
    }
    blocks.push(guarded_block(
        SERVICE_ROLE,
        &[format!(
            "GRANT {} ON {target} TO {SERVICE_ROLE}",
            RULED.join(", ")
        )],
    ));
    blocks.join("\n")
}

/// The role whose access the rules never narrow: the escape hatch.
const SERVICE_ROLE: &str = "service_role";

/// What the owner of tier 2's views holds on the table behind one, a model's or a junction's: every
/// row verb. Nobody connects as it, and row-level security applies to it with the caller's JWT, so
/// each caller still reaches only the rows their rules allow. A junction's view needs it as a
/// model's does, and a view whose rule reads a junction as a membership source reads it with the
/// owner's rights, as an API role does under tier 1.
pub fn api_owner_grant(table: &str, owner: &str) -> TableGrant {
    TableGrant {
        privileges: RULED.to_vec(),
        ..TableGrant::nothing(table, owner.to_string())
    }
}

/// The privileges for one role, applied only if the role exists.
fn guarded_block(role: &str, statements: &[String]) -> String {
    let body = statements.iter().map(|s| execute(s)).collect::<String>();
    let block = format!(
        "
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {}) THEN
{body}  END IF;
END
",
        quote_literal(role)
    );
    format!("{}\n", do_block(GRANTS_TAG, &block))
}

/// Whether any caller connecting as `role` could ever satisfy this write rule, on INSERT or
/// UPDATE alike: on INSERT the rule judges the row being inserted (MASK-N1), so a rule that
/// reads the row is satisfiable there too, by a caller creating their own row.
///
/// Conservative in one direction only, like the table grants: a wrong revoke breaks a working
/// app, a missed one just leaves today's behaviour. So this answers true unless the rule
/// *proves* otherwise.
fn write_satisfiable(ast: &SchemaAst, role: &str, write: &AccessRule) -> bool {
    if role == "anon" {
        return reachable_by_anon(ast, write);
    }

    // `authenticated` is every signed-in caller, so an application-role or ownership rule is
    // satisfiable by *some* of them and the column privilege must stay.
    !matches!(write, AccessRule::Private)
}

/// Grant `op` on `columns`, inside a block already guarded on the role: the declared columns the
/// role may write.
///
/// The list is the schema's, so it is part of what the push intends and a declared column added
/// later is granted when it is added. A column someone added outside the schema is not Supatype's
/// (D4) and gets no privilege from it. Each name is checked against `information_schema.columns`
/// at apply time, so a declared column that is not there yet never aborts the migration.
fn column_grant(schema: &str, table: &str, op: &str, role: &str, columns: &[&str]) -> String {
    if columns.is_empty() {
        return String::new();
    }
    let column_list = columns
        .iter()
        .map(|column| quote_literal(column))
        .collect::<Vec<_>>()
        .join(", ");
    // `format`'s pattern is a literal of its own, holding the target's quoted name.
    let grant = quote_literal(&format!(
        "GRANT {op} (%s) ON {} TO {role}",
        quote_qualified(schema, table)
    ));
    format!(
        "    SELECT string_agg(quote_ident(column_name), ', ' ORDER BY ordinal_position)
      INTO granted
      FROM information_schema.columns
     WHERE table_schema = {schema_literal}
       AND table_name = {table_literal}
       AND column_name IN ({column_list});
    IF granted IS NOT NULL THEN
      EXECUTE format({grant}, granted);
    END IF;
",
        schema_literal = quote_literal(schema),
        table_literal = quote_literal(table),
    )
}
