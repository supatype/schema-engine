use crate::function_path::PINNED_PATH;
use crate::generator::sql::auth_functions::{API_ROLES, AUTH_SCHEMA, CLAIMS_SCHEMA};
use crate::generator::sql::field_rules::reads_table;
use crate::generator::sql::grants::declared_columns;
use crate::generator::sql::versions::HELPER_SCHEMA;
use crate::parser::accessors::{
    db_table_name, is_user_identity_model, owner_field_on_model, platform_access,
    resolve_owner_column,
};
use crate::parser::ast::{
    AccessRule, FieldAccessAst, FieldAst, IntervalSpec, LiteralValue, MembershipSource, ModelAst,
    Operand, SchemaAst,
};
use crate::sql_quote::{
    comment_text, do_block, dollar_quote, quote_ident, quote_literal, quote_qualified,
};
use anyhow::Result;

/// Generates RLS policy SQL for all models that have access rules.
/// Policy naming convention: `{table}_select`, `{table}_insert`, `{table}_update`, `{table}_delete`.
/// `schema` is the schema Supatype manages (`schema.pg_schema`). It used to be a literal `"public"`
/// here and in five other generators, which meant a project pointed at its own schema created its
/// tables in the right place and then attached its policies, grants, labels and membership
/// subqueries to `public`: either erroring, or silently reading a same-named table belonging to
/// whoever else is in that schema. The second case is the one this parameter exists for.
pub fn generate(ast: &SchemaAst, schema: &str) -> Result<String> {
    let mut out = String::new();

    for model in &ast.models {
        let access = platform_access(model);
        let has_rules = access.read.is_some()
            || access.create.is_some()
            || access.update.is_some()
            || access.delete.is_some();

        if !has_rules {
            continue;
        }

        let table = db_table_name(model);
        let target = quote_qualified(schema, table);

        out.push_str(&format!(
            "-- RLS Policies for: {}\n-- Generated from schema access rules\n\n",
            comment_text(&model.name)
        ));

        out.push_str(&format!(
            "ALTER TABLE {target} ENABLE ROW LEVEL SECURITY;\n"
        ));
        out.push_str(&format!(
            "ALTER TABLE {target} FORCE ROW LEVEL SECURITY;\n\n"
        ));

        // A script of its own, so each policy is dropped before it is made and the script can run
        // twice. A push does not use it: there the reconcile drops and creates.
        let drop = |suffix: &str| {
            format!(
                "DROP POLICY IF EXISTS {} ON {target};\n",
                quote_ident(&format!("{table}_{suffix}"))
            )
        };
        if let Some(rule) = &access.read {
            out.push_str(&drop("select"));
            out.push_str(&render_select_policy_sql(schema, table, ast, model, rule));
        }
        if let Some(rule) = &access.create {
            out.push_str(&drop("insert"));
            out.push_str(&render_insert_policy_sql(schema, table, ast, model, rule));
        }
        if let Some(rule) = &access.update {
            out.push_str(&drop("update"));
            out.push_str(&render_update_policy_sql(
                schema,
                table,
                ast,
                model,
                rule,
                access.update_check.as_ref(),
            ));
        }
        if let Some(rule) = &access.delete {
            out.push_str(&drop("delete"));
            out.push_str(&render_delete_policy_sql(schema, table, ast, model, rule));
        }
    }
    out.push_str(&crate::generator::sql::tenancy::generate(ast, schema));

    Ok(out)
}

/// SQL DDL for the claim readers a policy calls, and the `auth.*` aliases of them.
///
/// Delegates to `auth_functions` rather than keeping a second copy. There were
/// two definitions of `auth.uid()` and `auth.role()`: this one, installed by a
/// migration, and the canonical one reinstalled by `reapply_auth_helpers` at
/// bootstrap. They had already diverged: this copy read only the top-level `role`
/// claim, so a fresh push installed a version that ignored `app_metadata.role`
/// until something else happened to overwrite it. Any helper added on one side
/// (`auth.claim`, say) was simply missing on the other.
///
/// Safe to run repeatedly, since every function is `CREATE OR REPLACE`.
pub fn generate_auth_helpers() -> String {
    let config = crate::generator::sql::auth_functions::AuthFunctionConfig {
        project_ref: String::new(),
        auth_schema: AUTH_SCHEMA.to_string(),
    };
    let mut sql = crate::generator::sql::auth_functions::generate_auth_functions(&config);

    // `auth.roles()` has no reader of its own and is referenced by hand-written policies, so it
    // stays here rather than disappearing. It reads the claims through the guarded reader: its own
    // cast raised `22P02` on an empty claims setting instead of answering an empty array.
    let roles = format!(
        r#"CREATE OR REPLACE FUNCTION auth.roles() RETURNS text[]
  LANGUAGE sql STABLE AS $$
    SELECT ARRAY(
      SELECT jsonb_array_elements_text(
        COALESCE({CLAIMS_SCHEMA}.jwt_claims() -> 'roles', '[]'::jsonb)
      )
    );
  $$;"#
    );
    sql.push_str("\n\n-- auth.roles(): the `roles` claim as a text array.\n");
    sql.push_str(&crate::generator::sql::auth_functions::when_role_may_write(
        AUTH_SCHEMA,
        "roles",
        "",
        &roles,
    ));
    sql.push_str("\n\n");
    sql
}

pub fn render_policy_migration_sql(
    schema: &str,
    table: &str,
    suffix: &str,
    ast: &SchemaAst,
    model: &ModelAst,
    rule: &AccessRule,
) -> String {
    // The update policy's WITH CHECK comes from the model rather than the caller:
    // the differ works one policy at a time and has only the USING rule to hand,
    // so reading the pair here keeps the two halves from drifting apart.
    let update_check = platform_access(model).update_check.clone();

    let sql = match suffix {
        "select" => render_select_policy_sql(schema, table, ast, model, rule),
        "insert" => render_insert_policy_sql(schema, table, ast, model, rule),
        "update" => {
            render_update_policy_sql(schema, table, ast, model, rule, update_check.as_ref())
        }
        "delete" => render_delete_policy_sql(schema, table, ast, model, rule),
        other => return format!("-- unknown RLS policy suffix: {}\n", comment_text(other)),
    };

    // The `CREATE POLICY` alone. Which policies are ours is the ledger's record (Phase 4.7b), not
    // a comment, and the reconcile drops a policy before making it again. The membership indexes
    // a rule's join columns need are the reconcile's too (Phase 4.3).
    sql.trim_end().to_string()
}

/// `CREATE POLICY "<table>_<suffix>" ON "<schema>"."<table>"`, the head every model policy shares.
fn policy_head(schema: &str, table: &str, suffix: &str) -> String {
    format!(
        "CREATE POLICY {} ON {}",
        quote_ident(&crate::managed::policy_name(table, suffix)),
        quote_qualified(schema, table)
    )
}

/// The `CREATE POLICY` for `table`'s `suffix` policy whose every clause is `expr`: `USING` for a
/// select or delete, `WITH CHECK` for an insert, both for an update.
pub(crate) fn render_policy_with_expr(
    schema: &str,
    table: &str,
    suffix: &str,
    expr: &str,
) -> String {
    let head = policy_head(schema, table, suffix);
    let clauses = match suffix {
        "select" => format!("FOR SELECT USING (\n    {expr}\n  )"),
        "insert" => format!("FOR INSERT WITH CHECK (\n    {expr}\n  )"),
        "update" => format!("FOR UPDATE USING (\n    {expr}\n  ) WITH CHECK (\n    {expr}\n  )"),
        _ => format!("FOR DELETE USING (\n    {expr}\n  )"),
    };
    format!("{head}\n{clauses};")
}

pub(crate) fn render_select_policy_sql(
    schema: &str,
    table: &str,
    ast: &SchemaAst,
    model: &ModelAst,
    rule: &AccessRule,
) -> String {
    let expr = access_rule_to_expr(ast, model, rule, schema);
    let head = policy_head(schema, table, "select");
    format!("{head}\nFOR SELECT USING (\n    {expr}\n  );\n\n")
}

pub(crate) fn render_insert_policy_sql(
    schema: &str,
    table: &str,
    ast: &SchemaAst,
    model: &ModelAst,
    rule: &AccessRule,
) -> String {
    let expr = access_rule_to_expr(ast, model, rule, schema);
    let head = policy_head(schema, table, "insert");
    format!("{head}\nFOR INSERT WITH CHECK (\n    {expr}\n  );\n\n")
}

/// `check` splits the result constraint from the row selection. `None` uses the
/// same rule for both, which is what a schema written as a single rule means.
pub(crate) fn render_update_policy_sql(
    schema: &str,
    table: &str,
    ast: &SchemaAst,
    model: &ModelAst,
    rule: &AccessRule,
    check: Option<&AccessRule>,
) -> String {
    let using_expr = access_rule_to_expr(ast, model, rule, schema);
    let check_expr = match check {
        Some(c) => access_rule_to_expr(ast, model, c, schema),
        None => using_expr.clone(),
    };
    let head = policy_head(schema, table, "update");
    format!(
        "{head}\nFOR UPDATE USING (\n    {using_expr}\n  ) WITH CHECK (\n    {check_expr}\n  );\n\n"
    )
}

pub(crate) fn render_delete_policy_sql(
    schema: &str,
    table: &str,
    ast: &SchemaAst,
    model: &ModelAst,
    rule: &AccessRule,
) -> String {
    let expr = access_rule_to_expr(ast, model, rule, schema);
    let head = policy_head(schema, table, "delete");
    format!("{head}\nFOR DELETE USING (\n    {expr}\n  );\n\n")
}

/// The suffix of the policy admitting `service_role` to a tier 2 table.
pub const SERVICE_ROLE_POLICY: &str = "service_role";

/// Under tier 2, the permissive policy that lets `service_role` reach every row through the `api`
/// views (F13). The views run as their owner, which does not bypass row-level security, so
/// `service_role` would otherwise see only the rows its rules happen to allow it, where tier 1 and
/// every other channel give it all of them. Reachable only through the views: the API roles hold
/// nothing on the base table.
pub fn service_role_policy_sql(schema: &str, table: &str) -> String {
    let admitted = format!("{AUTH_ROLE} = 'service_role'");
    format!(
        "{}\nAS PERMISSIVE FOR ALL USING (\n    {admitted}\n  ) WITH CHECK (\n    {admitted}\n  );",
        policy_head(schema, table, SERVICE_ROLE_POLICY)
    )
}

/// The claim Studio's gateway sets on the token it forwards for a Studio editor or viewer: `read`
/// or `write`. Only the gateway signs it, from the caller's own verified token, so it names a real
/// user whose own claims still decide every field rule.
pub const STUDIO_CLAIM: &str = "supatype_studio";

/// The suffix of the policy admitting a Studio reader to every row.
pub const STUDIO_READ_POLICY: &str = "studio_read";

/// The suffix of the policy admitting a Studio editor to every row, to read and to change.
pub const STUDIO_WRITE_POLICY: &str = "studio_write";

/// The setting a field rule's predicate turns on for as long as it runs, with a function-level
/// `SET`, which Postgres restores when the function returns, nested calls included. The Studio
/// policies admit nothing while it is on, so a rule answers by the app's rules alone.
pub const IN_RULE_SETTING: &str = "supatype.in_rule";

/// The Studio policies every managed table carries: `(suffix, polcmd)`.
pub const STUDIO_POLICIES: [(&str, &str); 2] =
    [(STUDIO_READ_POLICY, "r"), (STUDIO_WRITE_POLICY, "*")];

/// The `CREATE POLICY` for one of [`STUDIO_POLICIES`] on `table`.
///
/// Studio's roles, not the app's rules, decide what a Studio user may do with rows, so the
/// gateway marks their request with [`STUDIO_CLAIM`] and these permissive policies admit it.
/// They stand aside while a field rule is evaluated ([`IN_RULE_SETTING`]): a rule asking which
/// rows of another table the caller may read (`Rows<teams, id>`) must be answered by the app's
/// rules, or a Studio user would be a member of every team and read every masked value. Tier 1
/// turns it on in the field rule functions below, tier 2 in its rule helpers (`field_views`).
/// Unlike the service role they keep the caller's own identity: the request still runs as
/// `authenticated` with the caller's `sub` and app role, which `supatype_mask` does not exempt and
/// the tier 2 views do not exempt, so every field rule applies to a Studio user as it applies to
/// them in the app. Read admits `read` and `write`; write admits only `write`, and is `FOR ALL`
/// so a delete, which has no `WITH CHECK`, is admitted by it and never by the read policy.
pub fn studio_policy_sql(schema: &str, table: &str, suffix: &str) -> String {
    let outside_rule = outside_rule_sql();
    let head = policy_head(schema, table, suffix);
    if suffix == STUDIO_READ_POLICY {
        return format!(
            "{head}\nAS PERMISSIVE FOR SELECT USING (\n    {}\n    AND {outside_rule}\n  );",
            studio_reader_sql()
        );
    }
    let admitted = format!("{}\n    AND {outside_rule}", studio_writer_sql());
    format!(
        "{head}\nAS PERMISSIVE FOR ALL USING (\n    {admitted}\n  ) WITH CHECK (\n    {admitted}\n  );"
    )
}

/// No field rule is being evaluated ([`IN_RULE_SETTING`] is not on), so a Studio request may be
/// admitted as Studio rather than judged by the app's rules.
pub(crate) fn outside_rule_sql() -> String {
    format!(
        "current_setting({}, true) IS DISTINCT FROM 'on'",
        quote_literal(IN_RULE_SETTING)
    )
}

/// The caller's [`STUDIO_CLAIM`], read once per statement.
fn studio_claim_sql() -> String {
    format!(
        "(SELECT {CLAIMS_SCHEMA}.jwt_claim_text({}))",
        quote_literal(STUDIO_CLAIM)
    )
}

/// The request comes through Studio: its [`STUDIO_CLAIM`] is `read` or `write`. NULL, not false,
/// for a request without the claim, so a caller outside a policy tests it with `IS TRUE`.
pub fn studio_reader_sql() -> String {
    format!("{} IN ('read', 'write')", studio_claim_sql())
}

/// The request is a Studio editor's: its [`STUDIO_CLAIM`] is `write`.
pub fn studio_writer_sql() -> String {
    format!("{} = 'write'", studio_claim_sql())
}

/// The helper a field's write predicate asks whether a Studio editor is creating the row it is
/// given: `_supatype.studio_creates(<row>)`, one overload per table, so no name is chosen per table.
pub const STUDIO_CREATES_FUNCTION: &str = "studio_creates";

/// The call a field's write predicate makes to [`studio_creates_sql`]'s helper, the claim tested
/// first so an app caller never pays for the lookup.
fn studio_creates_call() -> String {
    format!(
        "({} AND {}($1))",
        studio_writer_sql(),
        quote_qualified(HELPER_SCHEMA, STUDIO_CREATES_FUNCTION)
    )
}

/// `_supatype.studio_creates(row)`: the caller is a Studio editor and no stored record has `row`'s
/// key, so the write being judged makes a new record. `None` for a model with no primary key, whose
/// field rules then judge a Studio editor's create as they judge anyone's.
///
/// A Studio editor creating a record may give the fields masked from them: on a new record they see
/// only what they typed, so nothing leaks. On a stored record the field rules decide as before. The
/// masking extension judges an INSERT's values before the row is stored and an UPDATE against the
/// stored row, so asking whether the key is stored tells the two apart without the extension
/// knowing about Studio, and an upsert meeting a stored record is judged as an update.
///
/// `VOLATILE`, so the lookup reads the latest committed state, not the statement's snapshot: an
/// UPDATE that waits on a concurrent change of the key re-judges the row as it now is, and must
/// still find it stored. `SECURITY DEFINER` because under tier 2 the API roles hold nothing on the
/// base table, and with [`IN_RULE_SETTING`] off so the Studio policies show the lookup every row even
/// when it runs inside a field rule that turned it on.
pub fn studio_creates_sql(schema: &str, model: &ModelAst) -> Option<String> {
    let key = crate::parser::accessors::primary_key_columns(model);
    if key.is_empty() {
        return None;
    }
    let row = quote_qualified(schema, db_table_name(model));
    let function = quote_qualified(HELPER_SCHEMA, STUDIO_CREATES_FUNCTION);
    let stored = key
        .iter()
        .map(|c| format!("stored.{q} = (candidate).{q}", q = quote_ident(c)))
        .collect::<Vec<_>>()
        .join(" AND ");
    let body = dollar_quote(
        &format!(
            "\nBEGIN\n  IF {} IS NOT TRUE THEN\n    RETURN false;\n  END IF;\n  \
             RETURN NOT EXISTS (SELECT 1 FROM {row} AS stored WHERE {stored});\nEND\n",
            studio_writer_sql()
        ),
        "creates",
    );
    Some(format!(
        "CREATE OR REPLACE FUNCTION {function}(candidate {row})\n  \
         RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER\n  \
         SET search_path = {PINNED_PATH} SET {IN_RULE_SETTING} = 'off' AS {body};\n{}\n",
        grants_on(&format!("{function}({row})"))
    ))
}

/// The caller's user id, wrapped so Postgres evaluates it once per query, not once per row.
///
/// A bare function call in a policy is re-evaluated for every row the planner
/// tests, because the function reference sits inside a per-row filter. Wrapping it
/// in a scalar subquery makes the planner treat it as an InitPlan: computed once,
/// then compared as a constant. On a table of any size this is the difference
/// between a policy that scales and one that does not, and it costs nothing.
///
/// The engine's own reader, never `auth.uid()`: the auth server's migrations replace that one
/// (see `auth_functions`), and a generated rule must not change meaning when they do.
pub const AUTH_UID: &str = "(SELECT _supatype.jwt_uid())";

/// Default schema for policies, affordance functions and grants.
///
/// A fallback, not the answer: the generators here take the managed schema as a parameter. This
/// covers callers with genuinely nothing to pass, an introspected `DatabaseState` whose `schema` is
/// empty, for instance.
pub const DEFAULT_POLICY_SCHEMA: &str = "public";

/// The caller's application role, wrapped and read through the engine's own reader for the same
/// reasons as [`AUTH_UID`].
pub const AUTH_ROLE: &str = "(SELECT _supatype.jwt_role())";

/// A nested claim as `jsonb`, through the engine's own reader.
fn claim_json(path: &str) -> String {
    format!("{CLAIMS_SCHEMA}.jwt_claim({})", quote_literal(path))
}

/// `subject` equals one of `roles`: the check a `Role<...>` rule compiles to, for a model's policies
/// and a bucket's alike.
///
/// Each role is a literal. A role is a name the schema declares, and one holding a quote must
/// still compare as that name rather than end the string and add terms to the policy.
pub(crate) fn role_matches(subject: &str, roles: &[String]) -> String {
    match roles {
        [role] => format!("{subject} = {}", quote_literal(role)),
        _ => {
            let arr = roles
                .iter()
                .map(|r| quote_literal(r))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{subject} = ANY(ARRAY[{arr}])")
        }
    }
}

/// Converts an AccessRule to a Postgres expression string for use in a USING / WITH CHECK clause.
pub fn access_rule_to_expr(
    ast: &SchemaAst,
    model: &ModelAst,
    rule: &AccessRule,
    schema: &str,
) -> String {
    rule_expr(&RuleRow::of(ast, model, schema), rule)
}

/// The row a rule is asked about, and what the SQL around the rule calls it.
#[derive(Clone, Copy)]
struct RuleRow<'a> {
    ast: &'a SchemaAst,
    model: &'a ModelAst,
    schema: &'a str,
    /// Whether `model` is the table the rule's bare columns belong to. A claim is read as a
    /// column's type only when it is: against a model that merely stands in for a table with none,
    /// a column of the same name may have another type.
    owns_columns: bool,
    /// What `model`'s row is called: its table, or one of [`SOURCE_ALIASES`] in the filter of a
    /// subquery that had to call its table that.
    name: &'a str,
    /// What the table the bare columns belong to is called. `name`, but in the filter of a source
    /// that is no model, where the columns are the source's and a membership still names `model`.
    columns: &'a str,
}

impl<'a> RuleRow<'a> {
    /// A row of `model`'s own table, under its own name.
    fn of(ast: &'a SchemaAst, model: &'a ModelAst, schema: &'a str) -> Self {
        let name = db_table_name(model);
        RuleRow {
            ast,
            model,
            schema,
            owns_columns: true,
            name,
            columns: name,
        }
    }

    /// `table` as a subquery comparing it with a column of `outer` reads it: the `FROM` item, and
    /// the name its columns are qualified with. That is the table's own name, as it always was,
    /// unless `outer` is that name too: the outer column would then resolve to the subquery's
    /// table, and the test compare a row of it with itself.
    fn source<'t>(&self, table: &'t str, outer: &str) -> (String, &'t str) {
        let from = quote_qualified(self.schema, table);
        if table != outer {
            return (from, table);
        }
        let alias = SOURCE_ALIASES[usize::from(outer == SOURCE_ALIASES[0])];
        (format!("{from} AS {}", quote_ident(alias)), alias)
    }
}

/// What a subquery calls its table when the row it is asked about goes by the table's own name. The
/// second is for a table that is itself called the first.
const SOURCE_ALIASES: [&str; 2] = ["rule_source", "rule_source_2"];

/// [`access_rule_to_expr`] about `row`, whatever the SQL around it calls that row.
fn rule_expr(row: &RuleRow, rule: &AccessRule) -> String {
    let RuleRow { ast, model, .. } = *row;
    let side = |operand: &Operand, other: &Operand| match row.owns_columns {
        true => compared_in_model(ast, model, operand, other),
        false => compared_operand_expr(operand, other),
    };
    match rule {
        // Constraint-only nodes. The CLI refuses them inside `access`, so reaching here means a
        // hand-written AST; rendering FALSE denies rather than silently granting.
        AccessRule::Matches { .. } => "FALSE".to_string(),
        // Channel-only nodes. `parser::channels` refuses them in a model rule, and a channel's
        // `send` rule has them taken out before it is rendered (`generator::sql::realtime`), so
        // an AST that reaches here is hand-written: denied, as `Matches` is.
        AccessRule::Event { .. } | AccessRule::Payload { .. } => "FALSE".to_string(),
        AccessRule::Public => "TRUE".to_string(),
        AccessRule::Private => "FALSE".to_string(),
        AccessRule::Authenticated => format!("{AUTH_UID} IS NOT NULL"),
        AccessRule::Owner { field } => owner_access_expr(row, field),
        AccessRule::Role { roles } => role_matches(AUTH_ROLE, roles),
        AccessRule::Any { rules } => join_rules(row, rules, "OR"),
        AccessRule::All { rules } => join_rules(row, rules, "AND"),
        AccessRule::Not { rule } => {
            format!("NOT ({})", rule_expr(row, rule))
        }
        AccessRule::Compare { left, op, right } => {
            format!("{} {} {}", side(left, right), op.sql(), side(right, left))
        }
        AccessRule::NullCheck { operand, is_null } => {
            let test = if *is_null { "IS NULL" } else { "IS NOT NULL" };
            format!("{} {test}", operand_to_expr(operand))
        }
        AccessRule::In { column, source } => membership_to_expr(row, column, source),
        AccessRule::Exists { source } => set_exists_expr(row, source),
        AccessRule::MemberOf {
            column,
            min_role,
            table,
        } => super::membership::policy_expr(
            ast,
            row.name,
            column,
            min_role.as_deref(),
            table.as_deref(),
        ),
    }
}

/// "The source set is non-empty", with no column involved.
fn set_exists_expr(row: &RuleRow, source: &MembershipSource) -> String {
    match source {
        MembershipSource::Claim { path } => format!(
            "EXISTS (SELECT 1 FROM jsonb_array_elements_text(\
             COALESCE({}, '[]'::jsonb)))",
            claim_json(path)
        ),

        // A fixed set's emptiness is known at generation time, so it folds to a
        // constant rather than asking the database a question with one answer.
        MembershipSource::Literal { values } => {
            if values.is_empty() { "FALSE" } else { "TRUE" }.to_string()
        }

        MembershipSource::Rows { table, filter, .. } => {
            // Nothing in it names the row, so the table keeps its name even when it is the row's.
            let mut sql = format!(
                "EXISTS (SELECT 1 FROM {}",
                quote_qualified(row.schema, table)
            );
            if let Some(rule) = filter {
                let filter = source_filter_expr(row, table, table, rule);
                sql.push_str(&format!(" WHERE ({filter})"));
            }
            sql.push(')');
            sql
        }
    }
}

/// Compiles a membership test.
///
/// Every form is a semi-join or an array test rather than `IN (SELECT …)`: the
/// planner can stop at the first match per row instead of materialising the whole
/// set, which is the difference between a policy that works on a large join table
/// and one that does not.
fn membership_to_expr(row: &RuleRow, column: &str, source: &MembershipSource) -> String {
    // Qualified so the correlated reference is unambiguous: the subquery's own
    // table may well have a column of the same name, and an unqualified reference
    // would silently bind to the *inner* one, making the test always true.
    let own_col = format!("{}.{}", quote_ident(row.name), quote_ident(column));

    match source {
        MembershipSource::Claim { path } => format!(
            "EXISTS (SELECT 1 FROM jsonb_array_elements_text(\
             COALESCE({}, '[]'::jsonb)) AS claim_value \
             WHERE claim_value = {own_col}::text)",
            claim_json(path)
        ),

        MembershipSource::Literal { values } => {
            if values.is_empty() {
                // An empty set matches nothing. Emitted as FALSE rather than
                // `= ANY(ARRAY[])`, which Postgres cannot type.
                return "FALSE".to_string();
            }
            let items = values
                .iter()
                .map(literal_to_sql)
                .collect::<Vec<_>>()
                .join(", ");
            // String literals make a `text[]`, and Postgres has no `uuid = text`.
            let uuid = row.owns_columns
                && column_reading(row.ast, row.model, column) == Some(ColumnReading::Uuid);
            let array_type = if uuid { "::uuid[]" } else { "" };
            format!("{own_col} = ANY(ARRAY[{items}]{array_type})")
        }

        MembershipSource::Rows {
            table,
            column: source_column,
            filter,
        } => {
            // Schema-qualified so the source is unambiguously the real table.
            // Inside a `can_*` function the row is a derived table aliased with the
            // model's own name, and a self-referential membership
            // (`In<"parent_id", Rows<"posts", "id", …>>`) would otherwise resolve
            // `FROM "posts"` to that single row instead of the table, quietly
            // answering about one row when it should have searched all of them. It is also given
            // another name there (`RuleRow::source`), or `own_col` would be a column of it.
            let (from, name) = row.source(table, row.name);
            let mut sql = format!(
                "EXISTS (SELECT 1 FROM {from} WHERE {}.{} = {own_col}",
                quote_ident(name),
                quote_ident(source_column)
            );
            if let Some(rule) = filter {
                let filter = source_filter_expr(row, table, name, rule);
                sql.push_str(&format!(" AND ({filter})"));
            }
            sql.push(')');
            sql
        }
    }
}

/// A `Rows` source's filter as SQL over the source `table`, its columns qualified with it.
///
/// The filter is evaluated against the *source* table, so its columns resolve there rather than
/// against the model the rule is attached to; a source that is no model (a junction) resolves
/// against `model`, as it always has.
pub(crate) fn rows_filter_sql(
    ast: &SchemaAst,
    model: &ModelAst,
    table: &str,
    rule: &AccessRule,
    schema: &str,
) -> String {
    source_filter_expr(&RuleRow::of(ast, model, schema), table, table, rule)
}

/// [`rows_filter_sql`] inside a rule about `row`, for a source `table` the subquery calls `name`.
fn source_filter_expr(row: &RuleRow, table: &str, name: &str, rule: &AccessRule) -> String {
    let source = match row.ast.models.iter().find(|m| db_table_name(m) == table) {
        Some(model) => RuleRow {
            model,
            owns_columns: true,
            name,
            columns: name,
            ..*row
        },
        None => RuleRow {
            owns_columns: false,
            columns: name,
            ..*row
        },
    };
    qualify_bare_columns(&rule_expr(&source, rule), name)
}

/// Qualifies unqualified quoted columns in a subquery predicate with its table.
///
/// A filter like `Eq<"user_id", AuthUid>` renders as `"user_id" = …`, which inside
/// the subquery would resolve against whichever table happens to have that column
/// and if both do, silently against the wrong one. Only already-unqualified
/// references are touched, so an explicit `"other"."col"` is left alone.
pub(crate) fn qualify_bare_columns(expr: &str, table: &str) -> String {
    let qualifier = quote_ident(table);
    let mut out = String::with_capacity(expr.len());
    let mut rest = expr;

    while let Some(start) = rest.find(['"', '\'']) {
        out.push_str(&rest[..start]);
        let (token, tail) = split_quoted(&rest[start..]);
        rest = tail;

        // A string literal is a value, never a column, whatever it contains, and an unterminated
        // token is left exactly as it was written.
        let is_identifier = token.starts_with('"') && token.len() > 1 && token.ends_with('"');
        // Already qualified (`"t"."c"`) if a dot follows, or if a dot preceded.
        let qualified = out.ends_with('.') || tail.starts_with('.');
        // A quoted identifier straight after FROM or JOIN is a *table*, and one after AS a
        // name being given, not a column. Qualifying one produced `"categories"."posts"`,
        // which Postgres read as a schema-qualified relation that does not exist, so every
        // membership rule broke the moment its expression was reused here.
        let in_table_position = matches!(
            last_word(&out).to_ascii_uppercase().as_str(),
            "FROM" | "JOIN" | "INTO" | "UPDATE" | "AS"
        );

        if is_identifier && !qualified && !in_table_position {
            out.push_str(&qualifier);
            out.push('.');
        }
        out.push_str(token);
    }
    out.push_str(rest);
    out
}

/// Splits the quoted token at the front of `s` (an identifier in `"`, a literal in `'`) from what
/// follows it. A doubled quote character is part of the token, as Postgres reads it: `"a""b"` is one
/// identifier and `'it''s'` one literal. An unterminated token runs to the end of `s`.
fn split_quoted(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    let quote = bytes[0];
    let mut i = 1;
    while i < bytes.len() {
        if bytes[i] == quote {
            if bytes.get(i + 1) == Some(&quote) {
                i += 2;
                continue;
            }
            return s.split_at(i + 1);
        }
        i += 1;
    }
    (s, "")
}

/// The last whitespace-delimited word emitted so far, for deciding whether the
/// identifier about to be written sits in table position.
fn last_word(out: &str) -> &str {
    let trimmed = out.trim_end();
    match trimmed.rfind(|c: char| c.is_whitespace() || c == '(') {
        Some(i) => &trimmed[i + 1..],
        None => trimmed,
    }
}

fn literal_to_sql(value: &LiteralValue) -> String {
    match value {
        LiteralValue::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        LiteralValue::Number(n) => format!("{n:?}").trim_end_matches(".0").to_string(),
        LiteralValue::Text(t) => quote_literal(t),
    }
}

/// Columns a `Rows<>` source joins on, as `(table, column)` pairs.
///
/// The DSL names the join columns, so the classic RLS performance footgun (a
/// membership subquery scanning an unindexed join table for every row tested)
/// becomes generated infrastructure instead of something the developer has to
/// know about.
pub fn membership_index_targets(rule: &AccessRule) -> Vec<(String, String)> {
    let mut out = Vec::new();
    collect_membership_targets(rule, &mut out);
    out
}

fn collect_membership_targets(rule: &AccessRule, out: &mut Vec<(String, String)>) {
    match rule {
        AccessRule::In {
            source:
                MembershipSource::Rows {
                    table,
                    column,
                    filter,
                },
            ..
        } => {
            let pair = (table.clone(), column.clone());
            if !out.contains(&pair) {
                out.push(pair);
            }
            if let Some(inner) = filter {
                collect_membership_targets(inner, out);
            }
        }
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            for r in rules {
                collect_membership_targets(r, out);
            }
        }
        AccessRule::Not { rule } => collect_membership_targets(rule, out),
        _ => {}
    }
}

/// `CREATE INDEX IF NOT EXISTS` for each join column a rule reads.
pub fn membership_index_sql(schema: &str, rule: &AccessRule) -> String {
    let mut sql = String::new();
    for (table, column) in membership_index_targets(rule) {
        sql.push_str(&membership_index_create_sql(schema, &table, &[column]));
        sql.push('\n');
    }
    sql
}

/// The `CREATE INDEX IF NOT EXISTS` for the join columns of `table`, under the name the ledger
/// records it by.
pub fn membership_index_create_sql(schema: &str, table: &str, columns: &[String]) -> String {
    let keys: Vec<String> = columns.iter().map(|c| quote_ident(c)).collect();
    format!(
        "CREATE INDEX IF NOT EXISTS {} ON {} ({});",
        quote_ident(&crate::managed::membership_index_name(table, columns)),
        quote_qualified(schema, table),
        keys.join(", ")
    )
}

/// Joins composed rules, parenthesising any child that is itself a composition.
///
/// Without the parentheses `Any<[a, All<[b, c]>]>` would render as `a OR b AND c`,
/// which Postgres reads as `a OR (b AND c)`: correct by luck here, and wrong the
/// moment the nesting is the other way round. Precedence is never left to chance.
fn join_rules(row: &RuleRow, rules: &[AccessRule], joiner: &str) -> String {
    let parts: Vec<String> = rules
        .iter()
        .map(|r| {
            let expr = rule_expr(row, r);
            if matches!(r, AccessRule::Any { .. } | AccessRule::All { .. }) {
                format!("({expr})")
            } else {
                expr
            }
        })
        .collect();
    parts.join(&format!("\n    {joiner}\n    "))
}

/// The bare SQL for a time base, without the scalar-subquery wrapper.
///
/// `After`/`Before` wrap the whole expression once rather than nesting a subquery inside
/// another: `(SELECT (SELECT now()) + INTERVAL '...')` is valid but gives the differ a
/// second shape to normalise for no gain.
///
/// Returns `None` for anything that is not a time base. Validation refuses those before
/// a policy is built, so the fallback in the caller is a backstop for an AST that did not
/// come through it, not a supported shape.
fn time_base_expr(operand: &Operand) -> Option<String> {
    match operand {
        Operand::Now => Some("now()".to_string()),
        Operand::StartOf { unit } => {
            Some(format!("date_trunc({}, now())", quote_literal(unit.sql())))
        }
        _ => None,
    }
}

/// The text inside `INTERVAL '...'`, built from the spec's integers.
///
/// No author-supplied text reaches Postgres: every amount is a parsed integer and every
/// unit a keyword from the closed set, which is what keeps this from being a small
/// escape hatch. Components are emitted largest unit first so one spec always produces
/// one string.
///
/// An empty spec renders `0 seconds` rather than an empty literal. `INTERVAL ''` is a
/// syntax error, and emitting nothing at all would silently turn the operand into a bare
/// `now()`. Validation refuses an all-zero spec so the author hears about it; this keeps
/// the generated SQL honest and valid if one ever reaches here.
fn interval_literal(spec: &IntervalSpec) -> String {
    let components = spec.components();
    if components.is_empty() {
        return "0 seconds".to_string();
    }
    components
        .into_iter()
        .map(|(amount, unit)| format!("{amount} {}", unit.sql()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Renders `operand` as one side of a comparison whose other side is `other`.
///
/// A claim reads as text, which compares with a column or a string literal but not with a boolean
/// or a number: `jwt_claim_text('is_anonymous') = FALSE` is `text = boolean`, which Postgres
/// refuses, so a schema writing `Eq<Claim<"is_anonymous">, Literal<false>>` failed to push. Against
/// such a literal the claim is read as that JSON type instead ([`typed_claim_expr`]).
pub(crate) fn compared_operand_expr(operand: &Operand, other: &Operand) -> String {
    match (operand, other) {
        // A folder is text and a user id a uuid, which Postgres will not compare: cast the id.
        (Operand::AuthUid, Operand::Folder { .. }) => format!("{AUTH_UID}::text"),
        (Operand::Claim { path }, Operand::Literal { value }) => match value {
            LiteralValue::Bool(_) => typed_claim_expr(path, "boolean", "boolean"),
            LiteralValue::Number(_) => typed_claim_expr(path, "number", "numeric"),
            LiteralValue::Text(_) => operand_to_expr(operand),
        },
        _ => operand_to_expr(operand),
    }
}

/// How a claim is read to compare with a column of a given type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnReading {
    /// smallint, integer or bigint.
    WholeNumber,
    /// numeric. Not a float: a numeric claim cast to double precision raises on an out of range
    /// value such as 1e400, so a float column keeps the text reading and the push is refused.
    Number,
    Boolean,
    /// uuid: a string holding one, any case.
    Uuid,
}

/// [`compared_operand_expr`] for a comparison inside `model`'s rules, where a column operand has
/// a type to read the claim as.
///
/// A claim reads as text, and `bigint = text`, `numeric = text` and `boolean = text` do not exist
/// in Postgres, so a rule comparing a claim with such a column failed the push. The claim is read
/// as the column's type instead. The column itself is left uncast, so an index on it stays usable.
/// Every comparison this changes was refused before, so no schema that pushed gets different SQL.
fn compared_in_model(
    ast: &SchemaAst,
    model: &ModelAst,
    operand: &Operand,
    other: &Operand,
) -> String {
    let reading = match (operand, other) {
        (Operand::Claim { .. }, Operand::Column { name }) => column_reading(ast, model, name),
        _ => None,
    };
    match (operand, reading) {
        (Operand::Claim { path }, Some(ColumnReading::WholeNumber)) => {
            whole_number_claim_expr(path)
        }
        (Operand::Claim { path }, Some(ColumnReading::Number)) => {
            typed_claim_expr(path, "number", "numeric")
        }
        (Operand::Claim { path }, Some(ColumnReading::Boolean)) => {
            typed_claim_expr(path, "boolean", "boolean")
        }
        (Operand::Claim { path }, Some(ColumnReading::Uuid)) => uuid_claim_expr(path),
        _ => compared_operand_expr(operand, other),
    }
}

/// How a claim is read against `column` of `model`, or `None` where it stays text: a text column,
/// and one the model does not have.
fn column_reading(ast: &SchemaAst, model: &ModelAst, column: &str) -> Option<ColumnReading> {
    use crate::parser::membership::{column_type, KeyType};
    if let Some(key) = column_type(ast, model, column) {
        return match key {
            KeyType::SmallInt | KeyType::Integer | KeyType::BigInt => {
                Some(ColumnReading::WholeNumber)
            }
            KeyType::Uuid => Some(ColumnReading::Uuid),
            KeyType::Text => None,
        };
    }
    let (_, field) = model.fields.iter().find(|(name, field)| {
        crate::parser::accessors::column_names_for(name, field)
            .iter()
            .any(|declared| declared == column)
    })?;
    match field {
        FieldAst::Boolean(_) => Some(ColumnReading::Boolean),
        FieldAst::Decimal(_) => Some(ColumnReading::Number),
        _ => None,
    }
}

/// The claim at `path` as a bigint, or NULL unless it is a JSON number or a string holding a whole
/// number of up to 18 digits.
///
/// Strings are accepted because an id past 2^53 does not survive as a JSON number in most token
/// libraries, so it is put in the token as a string. Eighteen digits always fit a bigint, so the
/// cast cannot fail the query. It reads as bigint for a smallint or integer column too: Postgres
/// compares the two widths directly, where a cast to the narrower type could overflow. A word, a
/// decimal and a boolean read as NULL, so the rule denies.
fn whole_number_claim_expr(path: &str) -> String {
    format!(
        "(SELECT CASE WHEN jsonb_typeof(c) IN ('number', 'string') \
         AND (c #>> '{{}}') ~ '^-?[0-9]{{1,18}}$' THEN (c #>> '{{}}')::bigint END \
         FROM {CLAIMS_SCHEMA}.jwt_claim({}) AS c)",
        quote_literal(path)
    )
}

/// The claim at `path` as a uuid, or NULL unless it is a string holding one, so a token carrying
/// anything else sees no row rather than failing the query on the cast.
fn uuid_claim_expr(path: &str) -> String {
    format!(
        "(SELECT CASE WHEN jsonb_typeof(c) = 'string' \
         AND (c #>> '{{}}') ~* '^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$' \
         THEN (c #>> '{{}}')::uuid END FROM {CLAIMS_SCHEMA}.jwt_claim({}) AS c)",
        quote_literal(path)
    )
}

/// The claim at `path` as `sql_type`, or NULL unless the token holds a JSON `json_type` there.
///
/// NULL for a claim of another type, as for a missing one, so the comparison denies rather than
/// failing the query on a cast: a token carrying `"is_anonymous": "no"` is not a registered user,
/// and it must not break the request either. One scalar subquery, so the planner reads the claim
/// once per query, as it does the caller's user id.
fn typed_claim_expr(path: &str, json_type: &str, sql_type: &str) -> String {
    format!(
        "(SELECT CASE WHEN jsonb_typeof(c) = {} THEN c::{sql_type} END \
         FROM {CLAIMS_SCHEMA}.jwt_claim({}) AS c)",
        quote_literal(json_type),
        quote_literal(path)
    )
}

/// Renders one side of a comparison.
/// Also used by the seed executor, so a seed and a policy cannot disagree about what an
/// operand means: `fromNow` renders once, here.
pub(crate) fn operand_to_expr(operand: &Operand) -> String {
    match operand {
        // Constraint-only operands, refused inside `access` by the CLI. Rendered so the match stays
        // exhaustive; a policy that reached one would be comparing against a measure, not a caller.
        Operand::Length { column, form } | Operand::ItemCount { column, form } => {
            crate::generator::sql::constraints::measure_expr(column, *form)
        }
        Operand::Column { name } => quote_ident(name),
        // The derived column a channel function builds from the topic, under the one alias the
        // channel renderer gives it (`generator::sql::realtime::PARAM_ALIAS`). Qualified here so it
        // stays unambiguous inside a `Rows` filter, where a bare column belongs to the source table.
        // `parser::channels` refuses `Param` outside a channel rule, so no model policy renders it.
        Operand::Param { name } => format!(
            "{}.{}",
            quote_ident(crate::generator::sql::realtime::PARAM_ALIAS),
            quote_ident(name)
        ),
        Operand::AuthUid => AUTH_UID.to_string(),
        Operand::AuthRole => AUTH_ROLE.to_string(),
        // Text, so it compares against a column or a string literal. A claim used
        // as a *set* goes through the membership path instead, which needs the
        // jsonb form.
        Operand::Claim { path } => {
            format!("{CLAIMS_SCHEMA}.jwt_claim_text({})", quote_literal(path))
        }
        // `name` is the object name on `storage.objects`; validation refuses it anywhere else.
        Operand::Folder { index } => format!("(storage.foldername(name))[{index}]"),
        Operand::Literal { value } => literal_to_sql(value),

        // Each temporal operand is one scalar subquery, so the planner evaluates it
        // once per query as an InitPlan rather than per row, the same reason
        // the caller's user id is wrapped.
        Operand::Now => "(SELECT now())".to_string(),
        Operand::StartOf { unit } => {
            format!("(SELECT date_trunc({}, now()))", quote_literal(unit.sql()))
        }
        // The interval is assembled from a parsed integer and a keyword from the
        // closed unit set. No author-supplied text reaches Postgres here, which is
        // what keeps this from being a small escape hatch.
        Operand::Ago { amount, unit } => {
            format!(
                "(SELECT now() - {})",
                interval(&format!("{amount} {}", unit.sql()))
            )
        }
        Operand::FromNow { amount, unit } => {
            format!(
                "(SELECT now() + {})",
                interval(&format!("{amount} {}", unit.sql()))
            )
        }
        // The base is rendered unwrapped and the whole expression wrapped once. The
        // fallback covers a base validation should already have refused.
        Operand::After {
            base,
            interval: spec,
        } => {
            let rendered = time_base_expr(base).unwrap_or_else(|| operand_to_expr(base));
            format!(
                "(SELECT {rendered} + {})",
                interval(&interval_literal(spec))
            )
        }
        Operand::Before {
            base,
            interval: spec,
        } => {
            let rendered = time_base_expr(base).unwrap_or_else(|| operand_to_expr(base));
            format!(
                "(SELECT {rendered} - {})",
                interval(&interval_literal(spec))
            )
        }
    }
}

/// `INTERVAL '<text>'`.
fn interval(text: &str) -> String {
    format!("INTERVAL {}", quote_literal(text))
}

/// `Owner<"f">`: compare the caller's user id ([`AUTH_UID`]) with a column of the row, or look
/// ownership up through a related model.
///
/// `id` and a UUID field are compared directly, as is a relation's key when the related model is a
/// user's own (keyed by a `SupatypeAuthUserId`) or is owned through its own `id`: the key is then
/// the owner's id, and a subquery would say the same thing at more cost and with a policy rewrite
/// on every change of wording. A related model owned through another column is joined, and that
/// column compared. The validator (`parser::owner_rules`) has already refused every other kind of
/// field, a relation to a model that is neither, and a chain of more than one relation (O1, O4).
///
/// Columns are always quoted, which is also what lets `qualify_bare_columns` find these references
/// when the same expression is reused inside a `can_*` function, where a bare column has no `FROM`
/// clause to resolve against. Quoting changes no meaning and the differ's normaliser strips quotes,
/// so no policy is recreated for it. The related table is schema-qualified, as a `Rows` source is:
/// a tier 2 set helper reads it under a pinned `search_path`, and a caller's path could otherwise
/// resolve the name to another schema's table.
///
/// The row's key is qualified where the related table has a column of its name, the same table
/// always included: bare, it would be that table's column and the row would not be asked about at
/// all. Anywhere else it stays bare, so no other project's policies change their text.
fn owner_access_expr(row: &RuleRow, kernel_field: &str) -> String {
    let column = resolve_owner_column(row.model, kernel_field);
    match owner_join(row.ast, row.model, kernel_field) {
        Some(join) => {
            let (from, name) = row.source(&join.table, row.columns);
            let table = quote_ident(name);
            let mut fk = quote_ident(&column);
            if table_declares(row.ast, &join.table, &column) {
                fk = format!("{}.{fk}", quote_ident(row.columns));
            }
            format!(
                "EXISTS (SELECT 1 FROM {from} WHERE {table}.\"id\" = {fk} AND {AUTH_UID} = {table}.{owner_q})",
                owner_q = quote_ident(&join.owner_column)
            )
        }
        None => format!("{AUTH_UID} = {}", quote_ident(&column)),
    }
}

/// Whether the model stored as `table` declares `column`.
fn table_declares(ast: &SchemaAst, table: &str, column: &str) -> bool {
    ast.models
        .iter()
        .filter(|m| db_table_name(m) == table)
        .any(|m| declared_columns(m).iter().any(|c| c == column))
}

/// The related model an `Owner` rule on a relation field is owned through: its table and the
/// column on it naming the owner. `None` where the field is owned directly, which reads no table.
pub(crate) struct OwnerJoin {
    pub table: String,
    pub owner_column: String,
}

/// [`OwnerJoin`] for `Owner<kernel_field>` on `model`, if it joins.
pub(crate) fn owner_join(
    ast: &SchemaAst,
    model: &ModelAst,
    kernel_field: &str,
) -> Option<OwnerJoin> {
    let Some(FieldAst::Relation(rel)) = model.fields.get(kernel_field) else {
        return None;
    };
    ast.models
        .iter()
        .find(|m| m.name == rel.target)
        .filter(|target| !is_user_identity_model(target))
        .and_then(|target| Some((target, owner_column_on_model(target)?)))
        .filter(|(_, owner_col)| owner_col != "id")
        .map(|(target, owner_column)| OwnerJoin {
            table: db_table_name(target).to_string(),
            owner_column,
        })
}

/// The column holding the owner on `model` for `Owner<kernel_field>`.
pub(crate) fn owner_column(model: &ModelAst, kernel_field: &str) -> String {
    resolve_owner_column(model, kernel_field)
}

/// The column a related model is owned through, from the first `Owner` among its rules (O3).
fn owner_column_on_model(model: &ModelAst) -> Option<String> {
    owner_field_on_model(model).map(|field| resolve_owner_column(model, field))
}

// ─── Row-level affordances ───────────────────────────────────────────────────

/// `can_<op>_<table>(row) RETURNS boolean` for every operation a model declares.
///
/// Studio needs to know, per row, whether the delete button should be enabled.
/// The alternatives are all worse: a client-side SQL interpreter is a second
/// implementation of the rules that drifts from the enforced one; a round trip per
/// row does not scale; and an "unknown" state pushes the problem into the UI.
///
/// These functions are the answer, generated from the same AST as the policies, so
/// there is exactly one definition of what access means. PostgREST exposes them as
/// computed columns (`?select=*,can_delete_posts`) so Studio gets the affordance
/// from the query it was already running, with no extra request and no per-row call
/// from the client. They are also what `explain` and hand-written queries use.
///
/// The parameter is named after the table so the policy expression can be reused
/// verbatim: inside the body `posts.author_id` resolves against the composite
/// argument. Bare column references are qualified for the same reason: a function
/// body has no `FROM` clause for them to resolve against.
pub fn generate_can_functions(ast: &SchemaAst, schema: &str) -> String {
    let mut out = String::new();
    let names = crate::managed::ObjectNames::for_schema(ast);

    for model in &ast.models {
        let access = platform_access(model);
        let table = db_table_name(model);

        for (op, rule) in [
            ("read", access.read.as_ref()),
            ("create", access.create.as_ref()),
            ("update", access.update.as_ref()),
            ("delete", access.delete.as_ref()),
        ] {
            let Some(rule) = rule else {
                // An operation with no rule is denied, and a function that always
                // returns false is more useful to a UI than a missing one it has to
                // special-case.
                out.push_str(&render_can_function(
                    schema,
                    table,
                    &names.can_function(table, op),
                    "FALSE",
                ));
                continue;
            };

            // The expression is used exactly as the policy uses it. The function
            // body supplies a scope its column references resolve against, so
            // nothing has to be rewritten, which is what lets a `Custom` rule's
            // raw SQL answer definitively rather than "unknown".
            let expr = access_rule_to_expr(ast, model, rule, schema);
            // A tenanted model's restrictive tenant policies narrow every read, so
            // `can_read_<table>` must answer the same question as the read path.
            // `COALESCE(..., false)` gives the policy's truth table: only TRUE is
            // admitted, where NULL is a denied comparison on a missing claim.
            let expr = if op == "read" {
                match crate::generator::sql::tenancy::admission_sql(ast, model, schema, "r") {
                    Some(admits) => format!("COALESCE(({expr}) AND ({admits}), false)"),
                    None => expr,
                }
            } else {
                expr
            };
            out.push_str(&render_can_function(
                schema,
                table,
                &names.can_function(table, op),
                &expr,
            ));
        }

        out.push_str(&render_field_can_functions(
            ast, model, schema, table, &names,
        ));
    }

    out
}

/// Per-column affordance functions, one pair per field rule, after the model's
/// [`studio_creates_sql`] helper the write functions call.
///
/// These are the functions the masking rewrite calls: `can_read_posts__salary(posts)`
/// decides whether a caller sees the column at all, `can_write_posts__salary(posts)`
/// whether they may change it. Studio calls the same functions to decide whether to
/// render a value, a lock, or a disabled input, so what the UI shows and what the
/// database enforces are one expression rather than two that drift.
///
/// **On a stored row, write implies read, by construction.** The write body is conjoined
/// with the read rule rather than checked against it: "does this write rule imply this
/// read rule" is an implication between two arbitrary predicates and is not decidable in
/// general. Conjoining makes write-without-read unrepresentable, which in turn removes the
/// hazard that a caller who owns a row can hold write permission on a column they cannot
/// see -- round-tripping a value they were never shown and destroying it. The one
/// exception is a Studio editor creating a record ([`studio_creates_sql`]), who sees only
/// what they typed.
///
/// A column with only a read rule gets a write function too, the read rule and that
/// exception, so the masking extension judges a create by it rather than by the read rule.
/// The read function answers false, never NULL, so the extension's "cannot read it, keep
/// the stored value" branch is taken for a rule answering NULL, as it was before the column
/// had a write function.
fn render_field_can_functions(
    ast: &SchemaAst,
    model: &ModelAst,
    schema: &str,
    table: &str,
    names: &crate::managed::ObjectNames,
) -> String {
    let fields = &platform_access(model).fields;
    if fields.is_empty() {
        return String::new();
    }
    let creates = studio_creates_sql(schema, model);
    let mut out = creates.clone().unwrap_or_default();
    let field = FieldCans {
        ast,
        model,
        schema,
        table,
        names,
        creates: creates.map(|_| studio_creates_call()),
    };
    for (column, rules) in fields {
        out.push_str(&field.render(column, rules));
    }
    out
}

/// What one model's field affordance functions are rendered from.
struct FieldCans<'a> {
    ast: &'a SchemaAst,
    model: &'a ModelAst,
    schema: &'a str,
    table: &'a str,
    names: &'a crate::managed::ObjectNames,
    /// The [`studio_creates_call`], when the model has the helper.
    creates: Option<String>,
}

impl FieldCans<'_> {
    /// `column`'s read function and, when it has a rule of either kind, its write function.
    fn render(&self, column: &str, rules: &FieldAccessAst) -> String {
        let expr = |rule: &AccessRule| access_rule_to_expr(self.ast, self.model, rule, self.schema);
        let read_expr = rules.read.as_ref().map(expr);
        let reads =
            |rule: Option<&AccessRule>| rule.is_some_and(|r| reads_table(self.ast, self.model, r));
        let read_reads = reads(rules.read.as_ref());
        // No `read` rule means the column is as readable as the table, so the
        // affordance is unconditionally true rather than absent -- a UI should never
        // have to distinguish "allowed" from "no function".
        let read_test = read_expr.as_deref().map_or("TRUE".to_string(), read_test);
        let read_source = field_can_source(&quote_ident(self.table), &read_test);
        let mut out =
            render_field_can_function(&self.can("read", column, read_reads), &read_source);
        let write_expr = rules.write.as_ref().map(expr);
        if let Some(test) = stored_write_test(write_expr, read_expr.as_deref()) {
            let body = match &self.creates {
                Some(creates) => format!("{creates}\n                 OR ({test})"),
                None => test,
            };
            let in_rule = read_reads || reads(rules.write.as_ref());
            out.push_str(&render_field_can_function(
                &self.can("write", column, in_rule),
                &field_can_source(&quote_ident(self.table), &body),
            ));
        }
        out
    }

    fn can<'n>(&'n self, op: &str, column: &str, in_rule: bool) -> FieldCan<'n> {
        FieldCan {
            schema: self.schema,
            table: self.table,
            name: self.names.field_can_function(self.table, op, column),
            in_rule,
        }
    }
}

/// What a field's read function tests: its read rule, answering false where the rule is NULL.
pub(crate) fn read_test(read: &str) -> String {
    format!("COALESCE(({read}), false)")
}

/// The body of the read function of a column of `model` ruled by `rule`, byte for byte as the
/// catalog holds it (`prosrc`), which is what its companion is named by ([`super::mask_inline`]).
pub(crate) fn field_read_source(
    ast: &SchemaAst,
    model: &ModelAst,
    rule: &AccessRule,
    schema: &str,
) -> String {
    let test = read_test(&access_rule_to_expr(ast, model, rule, schema));
    field_can_source(&quote_ident(db_table_name(model)), &test)
}

/// The text between the dollar quotes of a field's `can_*` function: `expr` over the row, read
/// under `alias`.
fn field_can_source(alias: &str, expr: &str) -> String {
    format!(
        "
             SELECT {expr}
               FROM (SELECT ($1).*) AS {alias};
           "
    )
}

/// What a field's write function tests on a stored row: its write rule conjoined with its read
/// rule, or whichever of the two it has.
fn stored_write_test(write: Option<String>, read: Option<&str>) -> Option<String> {
    match (write, read) {
        (Some(write), Some(read)) => Some(format!("({write}) AND ({read})")),
        (Some(write), None) => Some(write),
        (None, Some(read)) => Some(read.to_string()),
        (None, None) => None,
    }
}

/// `can_<op>_<table>__<column>`, named by [`crate::managed::ObjectNames::field_can_function`].
///
/// Double underscore between table and column so a table named `posts_salary`
/// cannot collide with column `salary` of table `posts`.
///
/// `SET` [`IN_RULE_SETTING`] keeps the Studio policies out of a rule that reads another table
/// (`field_rules::reads_table`), the only kind they could widen; a rule on roles, claims or the
/// row's own columns goes without it. It costs no inlining: the body reads `FROM` a derived table,
/// which Postgres never inlines, so a call runs once per row either way. For a read rule on another
/// table the extension places the function's companion in the query instead
/// ([`super::mask_inline`]).
fn render_field_can_function(can: &FieldCan<'_>, source: &str) -> String {
    let (function, row, alias) = can_function_names(can.schema, can.table, &can.name);
    let set = if can.in_rule {
        format!(" SET {IN_RULE_SETTING} = 'on'")
    } else {
        String::new()
    };
    let body = dollar_quote(source, "can");
    format!(
        "CREATE OR REPLACE FUNCTION {function}({alias} {row})
           RETURNS boolean LANGUAGE sql STABLE{set} AS {body};
{}
",
        can_function_grants(can.schema, can.table, &can.name)
    )
}

/// What names one `can_<op>_<table>__<column>`, and whether its rule reads another table.
struct FieldCan<'a> {
    schema: &'a str,
    table: &'a str,
    name: String,
    in_rule: bool,
}

// ─── Field-level enforcement: security labels ────────────────────────────────

/// The extension that enforces field rules, and the label provider it registers.
pub const MASK_EXTENSION: &str = "supatype_mask";
pub const MASK_PROVIDER: &str = "supatype";

/// A qualified reference to a generated per-column predicate.
///
/// The schema is written bare, as every label already in a database holds it: the label is
/// compared as text, so quoting it would relabel every masked column on the next push.
fn field_predicate_ref(
    names: &crate::managed::ObjectNames,
    schema: &str,
    op: &str,
    table: &str,
    column: &str,
) -> String {
    format!(
        "{schema}.{}",
        quote_ident(&names.field_can_function(table, op, column))
    )
}

/// One column's `SECURITY LABEL FOR supatype`, the object the ledger records under
/// (`schema`, `table.column`, provider).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldLabel {
    pub table: String,
    pub column: String,
    /// The label text, `MASK READ ... WRITE ...`, as `pg_seclabel` will hold it.
    pub label: String,
}

impl FieldLabel {
    /// The statement that sets the label.
    pub fn create_sql(&self, schema: &str) -> String {
        format!(
            "SECURITY LABEL FOR {MASK_PROVIDER} ON COLUMN {} IS {};",
            label_target(schema, &self.table, &self.column),
            quote_literal(&self.label)
        )
    }
}

/// `"schema"."table"."column"`, quoted as a `SECURITY LABEL` names its column.
fn label_target(schema: &str, table: &str, column: &str) -> String {
    format!("{}.{}", quote_qualified(schema, table), quote_ident(column))
}

/// The statement that takes a column's label off.
pub fn drop_field_label_sql(schema: &str, table: &str, column: &str) -> String {
    let target = quote_qualified(schema, table);
    guarded_label_drop(
        &format!(
            "SECURITY LABEL FOR {MASK_PROVIDER} ON COLUMN {} IS NULL",
            label_target(schema, table, column)
        ),
        &format!(
            "(SELECT attnum FROM pg_catalog.pg_attribute WHERE attrelid = {}::regclass AND attname = {})",
            quote_literal(&target),
            quote_literal(column)
        ),
        &target,
    )
}

/// [`drop_field_label_sql`] for a label on the table itself. The engine writes none, but one found
/// under its provider is its by location, so the reconcile drops it and needs the statement.
pub fn drop_table_label_sql(schema: &str, table: &str) -> String {
    let target = quote_qualified(schema, table);
    guarded_label_drop(
        &format!("SECURITY LABEL FOR {MASK_PROVIDER} ON TABLE {target} IS NULL"),
        "0",
        &target,
    )
}

/// Takes a label off whether or not the masking extension is installed (F17, A3-N6).
///
/// The provider is registered by the preloaded library, not the extension: `supatype/postgres` with
/// `supatype_mask` dropped still has it, and still acts on every label left behind, so every UPDATE
/// of a labelled column fails (T2-N7). A guard on `pg_extension` skipped the drop on exactly that
/// database while the plan said the label was dropped. So the statement is simply run. Where no
/// provider is loaded at all (`22023`, a database moved off the image) the label does nothing, a
/// `SECURITY LABEL` cannot name it, and a superuser removes the catalog row instead; anyone else
/// leaves it, inert.
fn guarded_label_drop(statement: &str, subid: &str, target: &str) -> String {
    let body = format!(
        "\nBEGIN\n  EXECUTE {};\n\
         EXCEPTION WHEN invalid_parameter_value THEN\n\
         \x20 BEGIN\n\
         \x20   DELETE FROM pg_catalog.pg_seclabel\n\
         \x20    WHERE provider = {} AND classoid = 'pg_catalog.pg_class'::regclass\n\
         \x20      AND objoid = {}::regclass AND objsubid = {subid};\n\
         \x20 EXCEPTION WHEN insufficient_privilege THEN NULL;\n\
         \x20 END;\nEND\n",
        quote_literal(statement),
        quote_literal(MASK_PROVIDER),
        quote_literal(target),
    );
    do_block("mask_label", &body)
}

/// `SECURITY LABEL FOR supatype` per field rule: what makes a `fields` rule actually
/// enforced rather than merely described.
///
/// The label points the extension at the predicates [`generate_can_functions`] already
/// emits, so the rule language stays here in Rust and the extension stays a rewrite.
/// `pg_dump` carries security labels, so a masked column stays masked across a
/// dump/restore without a push.
///
/// **A read rule is named only when one exists.** A `write`-only rule leaves reads
/// unrestricted, and labelling it with a trivially-true `READ` predicate would cost a
/// function call per row per read to answer a question nobody asked. The `can_read_*`
/// function is still generated (Studio wants a uniform affordance surface); it just
/// does not appear in the label. A write predicate is named for every rule, a read-only
/// one included, because the extension judges a create by it (`render_field_can_functions`).
///
/// Each label is a ledger object (plan section 5): the reconcile sets it, and takes it off when
/// the rule goes, which the stale-label sweep used to do.
pub fn field_labels(ast: &SchemaAst, schema: &str) -> Vec<FieldLabel> {
    field_predicates(ast, schema)
        .into_iter()
        .map(|p| {
            let parts: Vec<String> = [("READ", &p.read), ("WRITE", &p.write)]
                .into_iter()
                .filter_map(|(word, predicate)| predicate.as_ref().map(|f| format!("{word} {f}")))
                .collect();
            FieldLabel {
                label: format!("MASK {}", parts.join(" ")),
                table: p.table,
                column: p.column,
            }
        })
        .collect()
}

/// Which `can_*` predicate decides each masked column, read and write, named as a label names it
/// (`schema."can_read_<t>__<col>"`). One entry per column with a field rule.
///
/// The names are chosen once for the whole schema, so one cut to the identifier limit, or given a
/// digit against another, is what the database holds: a reader rebuilding them from the naming rule
/// alone gets those wrong. Tier 1 carries this in the labels; under tier 2 there are none, so the
/// push records it beside the tier (`_supatype.schema_state.capabilities.fieldMasking.columns`).
pub fn field_predicates(ast: &SchemaAst, schema: &str) -> Vec<FieldPredicates> {
    let names = crate::managed::ObjectNames::for_schema(ast);
    let mut out = Vec::new();
    for model in &ast.models {
        let table = db_table_name(model);
        for (column, rules) in &platform_access(model).fields {
            let predicate = |op: &str, present: bool| {
                present.then(|| field_predicate_ref(&names, schema, op, table, column))
            };
            let read = predicate("read", rules.read.is_some());
            let write = predicate("write", rules.write.is_some() || rules.read.is_some());
            if read.is_none() && write.is_none() {
                continue;
            }
            out.push(FieldPredicates {
                schema: schema.to_string(),
                table: table.to_string(),
                column: column.clone(),
                read,
                write,
            });
        }
    }
    out
}

/// One masked column's predicates: see [`field_predicates`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldPredicates {
    /// The schema the column's table is in, so a reader (realtime) never infers it from the
    /// predicate's qualifier. Added beside the other fields, which keep their meaning.
    pub schema: String,
    pub table: String,
    pub column: String,
    /// The read predicate, absent when only writes are ruled.
    pub read: Option<String>,
    /// The write predicate. Present for every column with a rule: a column with only a read rule
    /// has one too, which judges a Studio editor's create (`render_field_can_functions`).
    pub write: Option<String>,
}

/// The checks a push of field rules runs before any label is set: that the masking extension is
/// there, and that the predicates the labels name can be evaluated. Empty for a schema with no
/// field rules, which must not start requiring either.
///
/// Refusing the push is the third tier in the field-access plan, and the only honest answer: a
/// schema that declares a column masked, applied to a database that cannot mask it, is a database
/// whose security posture silently differs from its source. Never silently unmask.
pub fn generate_mask_probes(ast: &SchemaAst, schema: &str) -> String {
    let n = field_labels(ast, schema).len();
    if n == 0 {
        return String::new();
    }
    // Proof that the privilege those predicates need actually landed. The grant itself is in the
    // preamble, emitted on every push, so this does not re-issue it: a grant can be a silent no-op
    // (see `render_claims_usage_probe`), and checking is the half worth doing twice.
    format!(
        "DO $mask_probe$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = '{MASK_EXTENSION}') THEN
    RAISE EXCEPTION 'field-level access requires the {MASK_EXTENSION} extension'
      USING ERRCODE = 'feature_not_supported',
            DETAIL  = '{n} column rule(s) in this schema would not be enforced.',
            HINT    = 'Use the supatype/postgres image, or: add {MASK_EXTENSION} to shared_preload_libraries, restart, then CREATE EXTENSION {MASK_EXTENSION};';
  END IF;
END
$mask_probe$;

{}",
        render_claims_usage_probe(n)
    )
}

/// The probes, then every label: what a schema's field rules apply as one script.
pub fn generate_security_labels(ast: &SchemaAst, schema: &str) -> String {
    let mut out = generate_mask_probes(ast, schema);
    for label in field_labels(ast, schema) {
        out.push_str(&label.create_sql(schema));
        out.push_str("\n\n");
    }
    out
}

/// Proof that the masking predicates can actually run, rather than a hope that they can.
///
/// The predicates call the claim readers in [`CLAIMS_SCHEMA`] as the caller, and the grant that
/// lets them may have been a no-op: a role that does not own the schema cannot grant on it, and
/// Postgres reports that as `WARNING: no privileges were granted`, not an error. So the grant alone
/// proves nothing. Without this check such a push reports success, and then every authenticated
/// read of a masked column fails with `42501 permission denied for schema`, the same class of fault
/// as a privilege that is generated and never applied.
///
/// Only the claims schema: no generated predicate calls into `auth` any more, so a database whose
/// `auth` schema belongs to another role masks correctly and is not refused for it.
///
/// Refuses rather than degrades, matching the extension probe: a schema that declares a masked
/// column, applied where the mask cannot be evaluated, is a database whose security posture
/// silently differs from its source.
fn render_claims_usage_probe(rule_count: usize) -> String {
    let roles = API_ROLES.join(", ");
    format!(
        r#"DO $claims_usage_probe$
DECLARE
  owner text;
BEGIN
  SELECT pg_get_userbyid(nspowner) INTO owner
    FROM pg_namespace WHERE nspname = '{CLAIMS_SCHEMA}';

  -- No claims schema: the field predicates could not have been created either, and the extension
  -- probe has already had its say about capability.
  IF owner IS NULL THEN
    RETURN;
  END IF;

  -- has_schema_privilege raises on an unknown role, so ask whether the role exists first. A
  -- database with no `authenticated` role has no authenticated caller to break.
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
    RETURN;
  END IF;

  IF NOT has_schema_privilege('authenticated', '{CLAIMS_SCHEMA}', 'USAGE') THEN
    RAISE EXCEPTION 'field-level access requires USAGE on schema {CLAIMS_SCHEMA}'
      USING ERRCODE = 'feature_not_supported',
            DETAIL  = format('%s column rule(s) would raise 42501 for every authenticated caller.',
                             {rule_count}),
            HINT    = format('Schema {CLAIMS_SCHEMA} is owned by %s, so this push could not grant on it. As that role: GRANT USAGE ON SCHEMA {CLAIMS_SCHEMA} TO {roles};',
                             owner);
  END IF;
END
$claims_usage_probe$;

"#
    )
}

/// The row is expanded into a one-row derived table aliased with the table's own
/// name, so the policy expression works unchanged inside the function body.
///
/// This is why no rewriting of the expression is needed. Every reference resolves
/// the way it does in the policy: a bare `title` against the derived table, a
/// qualified `"posts"."site_id"` against the same alias. That includes the raw SQL
/// of a `Custom` rule, whose identifiers cannot be rewritten because there is no
/// way to know which of them are columns; the earlier approach rewrote the
/// expression instead and so had to answer "unknown" for those, which is precisely
/// the state these functions exist to eliminate.
fn render_can_function(schema: &str, table: &str, name: &str, expr: &str) -> String {
    let (function, row, alias) = can_function_names(schema, table, name);
    let body = dollar_quote(
        &format!("\n    SELECT {expr}\n      FROM (SELECT ($1).*) AS {alias};\n  "),
        "can",
    );
    format!(
        "CREATE OR REPLACE FUNCTION {function}({alias} {row}, {OUT_OF_GRAPHQL} boolean DEFAULT NULL)\n  \
         RETURNS boolean LANGUAGE sql STABLE AS {body};\n{}\n",
        grants_on(&format!("{function}({row}, boolean)"))
    )
}

/// The second parameter of a model's `can_<op>_<table>`, which keeps it out of GraphQL (CT3).
///
/// pg_graphql reflects a function taking a table's row as a computed field of that table's type, so
/// every model listed its four affordance functions as fields, and pg_graphql 1.5.9 has no directive
/// that leaves one out (its function directives are `name` and `description`). It reflects only a
/// function that takes the row alone; PostgREST also calls one whose other parameters have
/// defaults as a computed column, which is how Studio reads them (`select=*,can_update_posts`).
/// Never read: the answer is the row's alone.
const OUT_OF_GRAPHQL: &str = "\"not_in_graphql\"";

/// Who may call a `can_*` predicate: the API roles, which is everyone that legitimately does.
/// Policies, the `supatype_mask` rewrite, the tier 2 views and realtime all call them as the
/// querying role, and Studio reads them as computed columns through PostgREST.
///
/// They are `SECURITY INVOKER`, so `EXECUTE` decides nothing about rows; this only stops every
/// other role in the cluster calling them, which `PUBLIC`'s default `EXECUTE` allowed. Written as
/// `REVOKE ALL ... FROM PUBLIC` and `GRANT EXECUTE`, the two forms the statement attribution files
/// under the function, so they are part of what the ledger records for it, and the first push
/// after an engine that did not write them re-applies the function with them.
fn can_function_grants(schema: &str, table: &str, name: &str) -> String {
    grants_on(&format!(
        "{}({})",
        quote_qualified(schema, name),
        quote_qualified(schema, table)
    ))
}

/// [`can_function_grants`] for the function `signature` names.
pub(crate) fn grants_on(signature: &str) -> String {
    format!(
        "REVOKE ALL ON FUNCTION {signature} FROM PUBLIC;\n\
         GRANT EXECUTE ON FUNCTION {signature} TO {};\n",
        API_ROLES.join(", ")
    )
}

/// The quoted names a `can_*` function is written with: the function, its row type, and the alias
/// the row is read under, which is also its argument's name.
fn can_function_names(schema: &str, table: &str, name: &str) -> (String, String, String) {
    (
        quote_qualified(schema, name),
        quote_qualified(schema, table),
        quote_ident(table),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::ast::TruncUnit;

    #[test]
    fn qualifying_columns_leaves_literals_and_doubled_quotes_whole() {
        // A role holding a double quote is a literal, not a column, and an identifier holding a
        // doubled quote is one identifier.
        let expr = r#"(SELECT _supatype.jwt_role()) = 'o"brien' AND "a""b" = 1 AND "t"."c" = 2"#;
        assert_eq!(
            qualify_bare_columns(expr, "my\"t"),
            r#"(SELECT _supatype.jwt_role()) = 'o"brien' AND "my""t"."a""b" = 1 AND "t"."c" = 2"#
        );
    }

    #[test]
    fn a_role_rule_writes_each_role_as_a_literal() {
        let roles = vec!["o'brien".to_string(), "x' OR true OR 'a'='a".to_string()];
        assert_eq!(
            role_matches(AUTH_ROLE, &roles[..1]),
            "(SELECT _supatype.jwt_role()) = 'o''brien'"
        );
        assert_eq!(
            role_matches(AUTH_ROLE, &roles),
            "(SELECT _supatype.jwt_role()) = ANY(ARRAY['o''brien', 'x'' OR true OR ''a''=''a'])"
        );
    }

    #[test]
    fn after_now_renders_a_wrapped_addition() {
        let operand = Operand::After {
            base: Box::new(Operand::Now),
            interval: IntervalSpec {
                days: 30,
                ..IntervalSpec::default()
            },
        };
        assert_eq!(
            operand_to_expr(&operand),
            "(SELECT now() + INTERVAL '30 days')"
        );
    }

    #[test]
    fn before_now_renders_a_wrapped_subtraction() {
        let operand = Operand::Before {
            base: Box::new(Operand::Now),
            interval: IntervalSpec {
                days: 30,
                ..IntervalSpec::default()
            },
        };
        assert_eq!(
            operand_to_expr(&operand),
            "(SELECT now() - INTERVAL '30 days')"
        );
    }

    fn claim(path: &str) -> Operand {
        Operand::Claim {
            path: path.to_string(),
        }
    }

    fn literal(value: LiteralValue) -> Operand {
        Operand::Literal { value }
    }

    // A string literal compares with the claim as text, as it always has.
    #[test]
    fn a_claim_against_a_string_literal_reads_as_text() {
        let right = literal(LiteralValue::Text("false".to_string()));
        assert_eq!(
            compared_operand_expr(&claim("is_anonymous"), &right),
            "_supatype.jwt_claim_text('is_anonymous')"
        );
        assert_eq!(
            compared_operand_expr(&right, &claim("is_anonymous")),
            "'false'"
        );
    }

    // `text = boolean` does not exist in Postgres, so the claim is read as a boolean instead.
    #[test]
    fn a_claim_against_a_boolean_literal_reads_as_a_boolean() {
        let left = claim("is_anonymous");
        let right = literal(LiteralValue::Bool(false));
        assert_eq!(
            compared_operand_expr(&left, &right),
            "(SELECT CASE WHEN jsonb_typeof(c) = 'boolean' THEN c::boolean END \
             FROM _supatype.jwt_claim('is_anonymous') AS c)"
        );
        assert_eq!(compared_operand_expr(&right, &left), "FALSE");
    }

    // `text >= integer` does not exist either, so a numeric claim is read as a number.
    #[test]
    fn a_claim_against_a_number_literal_reads_as_a_number() {
        let level = claim("app_metadata.level");
        let three = literal(LiteralValue::Number(3.0));
        let typed = "(SELECT CASE WHEN jsonb_typeof(c) = 'number' THEN c::numeric END \
                     FROM _supatype.jwt_claim('app_metadata.level') AS c)";
        assert_eq!(compared_operand_expr(&level, &three), typed);
        assert_eq!(compared_operand_expr(&three, &level), "3");
    }

    // The composition the single-unit operands could not express.
    #[test]
    fn after_a_truncation_base_composes_date_trunc_with_a_multi_unit_interval() {
        let operand = Operand::After {
            base: Box::new(Operand::StartOf {
                unit: TruncUnit::Day,
            }),
            interval: IntervalSpec {
                days: 30,
                hours: 9,
                ..IntervalSpec::default()
            },
        };
        assert_eq!(
            operand_to_expr(&operand),
            "(SELECT date_trunc('day', now()) + INTERVAL '30 days 9 hours')"
        );
    }

    // One subquery, not two. Nesting is valid SQL but hands the differ a second shape
    // to normalise for nothing.
    #[test]
    fn after_does_not_nest_a_subquery_inside_another() {
        let operand = Operand::After {
            base: Box::new(Operand::Now),
            interval: IntervalSpec {
                hours: 1,
                ..IntervalSpec::default()
            },
        };
        let rendered = operand_to_expr(&operand);
        assert_eq!(
            rendered.matches("SELECT").count(),
            1,
            "expected exactly one subquery, got: {rendered}"
        );
    }

    // Largest unit first, and always the same text for the same spec, so a policy does
    // not change shape because a field order did.
    #[test]
    fn interval_components_render_largest_unit_first() {
        let spec = IntervalSpec {
            seconds: 7,
            years: 1,
            days: 3,
            ..IntervalSpec::default()
        };
        assert_eq!(interval_literal(&spec), "1 years 3 days 7 seconds");
    }

    // An empty spec must not render `INTERVAL ''`, which is a syntax error, nor vanish
    // into a bare `now()`, which would silently mean something else. Validation refuses
    // it upstream; this keeps the generated SQL valid and honest if one reaches here.
    #[test]
    fn an_empty_interval_renders_zero_rather_than_nothing() {
        assert_eq!(interval_literal(&IntervalSpec::default()), "0 seconds");
    }

    #[test]
    fn an_empty_interval_spec_is_zero() {
        assert!(IntervalSpec::default().is_zero());
        assert!(!IntervalSpec {
            seconds: 1,
            ..IntervalSpec::default()
        }
        .is_zero());
    }

    // The clock stays STABLE. `clock_timestamp()` is VOLATILE and would make the
    // generated `can_*` functions' STABLE declaration a lie.
    #[test]
    fn after_never_reaches_for_a_volatile_clock() {
        let operand = Operand::After {
            base: Box::new(Operand::StartOf {
                unit: TruncUnit::Week,
            }),
            interval: IntervalSpec {
                days: 2,
                ..IntervalSpec::default()
            },
        };
        assert!(!operand_to_expr(&operand).contains("clock_timestamp"));
    }
}
