//! The warnings about access the schema does not describe: deny-all tables, hand-written policies
//! on managed tables, junction operations no rule can grant, and tables the engine does not own.
//!
//! Policies are ledger objects since Phase 4.7b and row-level security since 4.8 (D9): the
//! desired set holds them and the reconcile makes them, so this module emits no operation.

use std::collections::{HashMap, HashSet};

use crate::generator::sql::junction_access::{junction_access, JunctionAccess};
use crate::introspector::rls::DbRlsPolicy;
use crate::parser::ast::{AccessAst, AccessRule, MembershipSource, ModelAst, SchemaAst};
use crate::state::database_state::DatabaseState;
use anyhow::Result;

/// Policy naming convention; must match generator/sql/rls.rs.
/// `polcmd` column from pg_policy: r=SELECT, a=INSERT, w=UPDATE, d=DELETE, *=ALL.
pub(crate) fn expected_policies(access: &AccessAst) -> Vec<(String, Option<&AccessRule>)> {
    vec![
        ("select".to_string(), access.read.as_ref()),
        ("insert".to_string(), access.create.as_ref()),
        ("update".to_string(), access.update.as_ref()),
        ("delete".to_string(), access.delete.as_ref()),
    ]
    .into_iter()
    .filter_map(|(suffix, rule)| rule.map(|r| (suffix, Some(r))))
    .collect()
}

/// The policies a model's table carries that the engine makes: one per declared operation, the
/// versions layer's draft select when the model drafts, the two admitting a Studio user's request,
/// and under tier 2 masking the one admitting `service_role` through the `api` views.
fn engine_policy_names(model: &crate::parser::ast::ModelAst) -> HashSet<String> {
    use crate::generator::sql::rls::{SERVICE_ROLE_POLICY, STUDIO_POLICIES};
    use crate::generator::sql::tenancy::TENANT_POLICIES;
    let table = model.table_name();
    let mut names: HashSet<String> = expected_policies(model.access())
        .into_iter()
        .map(|(suffix, _)| crate::managed::policy_name(table, &suffix))
        .collect();
    let engine_suffixes = STUDIO_POLICIES
        .iter()
        .map(|(suffix, _)| *suffix)
        .chain([SERVICE_ROLE_POLICY]);
    names.extend(engine_suffixes.map(|suffix| crate::managed::policy_name(table, suffix)));
    if model.options.tenanted.is_some() {
        names.extend(
            TENANT_POLICIES
                .iter()
                .map(|(suffix, _)| crate::managed::policy_name(table, suffix)),
        );
    }
    if crate::parser::accessors::versions_of(model).is_some_and(|v| v.drafts) {
        names.insert(crate::managed::policy_name(table, "draft_select"));
    }
    names
}

pub fn diff(ast: &SchemaAst, db: &DatabaseState, warnings: &mut Vec<String>) -> Result<()> {
    let mut db_policies_by_table: HashMap<&str, Vec<&DbRlsPolicy>> = HashMap::new();
    for policy in &db.rls_policies {
        db_policies_by_table
            .entry(policy.table.as_str())
            .or_default()
            .push(policy);
    }

    // Models with no access rules at all, collected so the deny-all is visible.
    let mut unrestricted: Vec<String> = Vec::new();

    // Hand-written policies found on managed tables. Left in place, but reported: Postgres ORs
    // permissive policies, so an unmanaged one widens access beyond what the schema declares.
    let mut unmanaged: Vec<String> = Vec::new();

    for model in &ast.models {
        let table = model.table_name();

        // A table the schema declares but Supatype did not create is left entirely alone.
        //
        // `ENABLE ROW LEVEL SECURITY` on someone else's table changes what every role except its
        // owner can read: an existing application can stop seeing its own rows. Skipping is also
        // fail-closed for Supatype's API: without the grants (skipped for the same reason) the API
        // has no privileges on the table, so nothing is exposed under rules that are not enforced.
        if let Some(db_table) = db.tables.iter().find(|t| t.name == table) {
            if !db.owns_table(db_table) {
                warnings.push(format!(
                    "Table \"{table}\" already exists and is not managed by Supatype, so its \
                     access rules cannot be applied: a push may not attach row level security, \
                     policies, privileges or field labels to a table it did not create. `supatype \
                     push` refuses until you run `supatype adopt` to take ownership of it, or point \
                     the model at another table with `tableName`."
                ));
                continue;
            }
        }

        // RLS is on whether or not the model declares rules (the reconcile's, D9): with no
        // policies it denies anon and authenticated outright, while service_role is BYPASSRLS, so
        // server-side code and seeds are unaffected.
        let has_access_rules = !expected_policies(model.access()).is_empty();
        if !has_access_rules {
            unrestricted.push(table.to_string());
        }

        warnings.extend(uncorrelated_exists_warnings(model));

        let ours = engine_policy_names(model);
        for db_pol in db_policies_by_table.get(table).into_iter().flatten() {
            if !db.owns_policy(db_pol) && !ours.contains(&db_pol.name) {
                unmanaged.push(format!("{table}.{}", db_pol.name));
            }
        }
    }

    if !unrestricted.is_empty() {
        warnings.push(format!(
            "{} model(s) declare no access rules: RLS is enabled with no policies, so all \
             anon/authenticated access is denied (service_role is unaffected): {}. \
             Declare `access` on these models to grant access.",
            unrestricted.len(),
            unrestricted.join(", "),
        ));
    }

    if !unmanaged.is_empty() {
        warnings.push(format!(
            "{} hand-written policy/policies on managed tables were left untouched: {}. Postgres combines permissive policies with OR, so these may grant access the schema does not declare.",
            unmanaged.len(),
            unmanaged.join(", "),
        ));
    }

    junction_diff(ast, warnings);
    Ok(())
}

// ─── Uncorrelated Exists on a write rule ─────────────────────────────────────

/// Whether a rule contains an `Exists` over another table's rows, looking through `Any`, `All` and
/// `Not`.
///
/// `Exists<Rows<...>>` asks "does the source have any row", and the `where` inside it is evaluated
/// against the source's rows, so nothing in it can name the row being written. It reads the same
/// for every row, which is rarely what a write rule means.
fn has_uncorrelated_exists(rule: &AccessRule) -> bool {
    match rule {
        AccessRule::Exists {
            source: MembershipSource::Rows { .. },
        } => true,
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().any(has_uncorrelated_exists)
        }
        AccessRule::Not { rule } => has_uncorrelated_exists(rule),
        _ => false,
    }
}

/// A warning for each write rule on `model` that holds an `Exists<Rows<...>>`.
fn uncorrelated_exists_warnings(model: &ModelAst) -> Vec<String> {
    let access = model.access();
    [
        ("create", access.create.as_ref()),
        ("update", access.update.as_ref()),
        ("update check", access.update_check.as_ref()),
        ("delete", access.delete.as_ref()),
    ]
    .into_iter()
    .filter_map(|(op, rule)| rule.filter(|r| has_uncorrelated_exists(r)).map(|_| op))
    .map(|op| {
        format!(
            "Model \"{}\": the {op} rule contains `Exists<Rows<...>>`, which cannot refer to the \
             row being written, so it gives the same answer for every row. To tie the rule to the \
             row, use `In<\"column\", Rows<...>>` instead.",
            model.name,
        )
    })
    .collect()
}

// ─── Junction tables ─────────────────────────────────────────────────────────

/// Many-to-many junction tables are generated by the engine, not declared, so the author has no
/// place to put an `access` block for them. Their policies follow from their ends
/// (`generator::sql::junction_access`): a link is readable when both ends are, and writable by a
/// caller who may also update either end. A junction that an end's read rule reads as a membership
/// source cannot read that end back without the two policies recursing, so it keeps the
/// intersection of its ends' rules, which denies what a row-dependent rule decides: that is what
/// this warns about. The policies and RLS itself are the desired set's.
fn junction_diff(ast: &SchemaAst, warnings: &mut Vec<String>) {
    for junction in &ast.junction_tables {
        let table = junction.name.as_str();
        let derived = match junction_access(ast, junction) {
            JunctionAccess::Linked(_) => continue,
            JunctionAccess::Intersected(derived) => derived,
        };
        let resolved = [&junction.model_a, &junction.model_b]
            .into_iter()
            .all(|name| ast.models.iter().any(|m| &m.name == name));
        if !resolved {
            warnings.push(format!(
                "Junction table '{table}': could not resolve parent models \
                 '{}' / '{}'. RLS is enabled with no policies (all access denied).",
                junction.model_a, junction.model_b,
            ));
            continue;
        }
        let undecidable: Vec<&str> = [
            ("select", derived.read.is_none()),
            ("insert", derived.create.is_none()),
            ("update", derived.update.is_none()),
            ("delete", derived.delete.is_none()),
        ]
        .into_iter()
        .filter_map(|(suffix, missing)| missing.then_some(suffix))
        .collect();

        if !undecidable.is_empty() {
            warnings.push(format!(
                "Junction table '{table}' ({} ↔ {}): could not derive {} policy/policies from the \
                 parent models: a parent's read rule reads this junction as a membership source, \
                 so the links cannot be checked against the parents' rows, and a parent rule \
                 depends on row data. Those operations are denied for anon/authenticated.",
                junction.model_a,
                junction.model_b,
                undecidable.join("/"),
            ));
        }
    }
}

/// Intersect two parents' rules. `None` for an operation means "cannot express
/// safely, deny". Only rules that do not reference row data can be intersected,
/// because the junction table has none of the parents' columns.
pub(crate) fn intersect_access(a: &AccessAst, b: &AccessAst) -> AccessAst {
    AccessAst {
        read: intersect_rule(a.read.as_ref(), b.read.as_ref()),
        create: intersect_rule(a.create.as_ref(), b.create.as_ref()),
        update: intersect_rule(a.update.as_ref(), b.update.as_ref()),
        // A junction row has no columns of its own to constrain, so splitting the
        // result constraint from the row selection has nothing to say here. The
        // intersected `update` governs both halves.
        update_check: None,
        delete: intersect_rule(a.delete.as_ref(), b.delete.as_ref()),
        // A junction row carries no columns of its own, so there is nothing for a
        // field rule to narrow. Neither parent's field rules can apply here.
        fields: Default::default(),
    }
}

pub(crate) fn intersect_rule(a: Option<&AccessRule>, b: Option<&AccessRule>) -> Option<AccessRule> {
    // An operation neither parent allows stays denied.
    let (a, b) = (a?, b?);
    match (a, b) {
        // Row-dependent rules cannot be evaluated against junction columns: a
        // junction table has none of the parents' columns, so anything naming one
        // is meaningless there. Every composed and comparison rule is treated as
        // row-dependent; some (`Eq<AuthRole, "admin">`) are not, but deciding
        // that needs a full analysis of the tree, and guessing wrong here would
        // silently widen access on a table nobody inspects. The caller turns
        // `None` into a deny plus a warning.
        (
            AccessRule::Owner { .. }
            | AccessRule::Any { .. }
            | AccessRule::All { .. }
            | AccessRule::Not { .. }
            | AccessRule::Compare { .. }
            | AccessRule::NullCheck { .. }
            | AccessRule::Matches { .. }
            | AccessRule::In { .. }
            | AccessRule::Exists { .. }
            | AccessRule::MemberOf { .. }
            | AccessRule::Event { .. }
            | AccessRule::Payload { .. },
            _,
        )
        | (
            _,
            AccessRule::Owner { .. }
            | AccessRule::Any { .. }
            | AccessRule::All { .. }
            | AccessRule::Not { .. }
            | AccessRule::Compare { .. }
            | AccessRule::NullCheck { .. }
            | AccessRule::Matches { .. }
            | AccessRule::In { .. }
            | AccessRule::Exists { .. }
            | AccessRule::MemberOf { .. }
            | AccessRule::Event { .. }
            | AccessRule::Payload { .. },
        ) => None,

        (AccessRule::Private, _) | (_, AccessRule::Private) => Some(AccessRule::Private),

        (AccessRule::Public, other) | (other, AccessRule::Public) => Some(other.clone()),

        (AccessRule::Authenticated, other) | (other, AccessRule::Authenticated) => {
            Some(other.clone())
        }

        (AccessRule::Role { roles: ra }, AccessRule::Role { roles: rb }) => {
            let shared: Vec<String> = ra.iter().filter(|r| rb.contains(r)).cloned().collect();
            if shared.is_empty() {
                // No role satisfies both parents.
                Some(AccessRule::Private)
            } else {
                Some(AccessRule::Role { roles: shared })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::intersect_rule;
    use crate::parser::ast::AccessRule;

    // Junction semantics: a link is only as accessible as its least-accessible
    // endpoint, and a rule that depends on row data cannot be applied to a
    // junction table (it has none of the parents' columns) so it must deny.
    #[test]
    fn intersect_takes_the_stricter_of_two_rules() {
        let public = AccessRule::Public;
        let admin = AccessRule::Role {
            roles: vec!["admin".into()],
        };
        let authed = AccessRule::Authenticated;

        assert!(matches!(
            intersect_rule(Some(&public), Some(&admin)),
            Some(AccessRule::Role { ref roles }) if roles == &vec!["admin".to_string()]
        ));
        assert!(matches!(
            intersect_rule(Some(&public), Some(&authed)),
            Some(AccessRule::Authenticated)
        ));
        assert!(matches!(
            intersect_rule(Some(&public), Some(&public)),
            Some(AccessRule::Public)
        ));
        assert!(matches!(
            intersect_rule(Some(&AccessRule::Private), Some(&public)),
            Some(AccessRule::Private)
        ));
    }

    #[test]
    fn intersect_denies_when_no_role_satisfies_both_parents() {
        let editor = AccessRule::Role {
            roles: vec!["editor".into()],
        };
        let admin = AccessRule::Role {
            roles: vec!["admin".into()],
        };
        assert!(matches!(
            intersect_rule(Some(&editor), Some(&admin)),
            Some(AccessRule::Private)
        ));
        // Overlapping role sets keep only the shared roles.
        let a = AccessRule::Role {
            roles: vec!["admin".into(), "editor".into()],
        };
        assert!(matches!(
            intersect_rule(Some(&a), Some(&admin)),
            Some(AccessRule::Role { ref roles }) if roles == &vec!["admin".to_string()]
        ));
    }

    #[test]
    fn intersect_yields_none_for_row_dependent_rules() {
        let owner = AccessRule::Owner {
            field: "user_id".into(),
        };
        assert!(intersect_rule(Some(&owner), Some(&AccessRule::Public)).is_none());
        assert!(intersect_rule(
            Some(&AccessRule::Owner {
                field: "user_id".into()
            }),
            Some(&AccessRule::Public)
        )
        .is_none());
    }

    #[test]
    fn intersect_denies_when_either_parent_omits_the_operation() {
        assert!(intersect_rule(None, Some(&AccessRule::Public)).is_none());
        assert!(intersect_rule(Some(&AccessRule::Public), None).is_none());
    }
}

#[cfg(test)]
mod uncorrelated_exists_tests {
    use super::uncorrelated_exists_warnings;
    use crate::parser::ast::ModelAst;

    fn model(access: &str) -> ModelAst {
        serde_json::from_str(&format!(
            r#"{{"name":"Bid","fields":{{}},
                "annotations":{{"platform":{{"access":{access}}}}}}}"#
        ))
        .expect("the model fixture parses")
    }

    const EXISTS: &str =
        r#"{"type":"exists","source":{"kind":"rows","table":"member","column":"user_id"}}"#;

    #[test]
    fn exists_over_rows_in_a_write_rule_warns_and_suggests_in() {
        let m = model(&format!(
            r#"{{"create":{{"type":"any","rules":[{EXISTS}]}},"delete":{EXISTS}}}"#
        ));
        let warnings = uncorrelated_exists_warnings(&m);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].contains("create rule"), "{warnings:?}");
        assert!(warnings[1].contains("delete rule"), "{warnings:?}");
        assert!(
            warnings[0].contains("In<\"column\", Rows<...>>"),
            "{warnings:?}"
        );
    }

    #[test]
    fn exists_in_a_read_rule_or_a_claim_exists_does_not_warn() {
        let m = model(&format!(
            r#"{{"read":{EXISTS},"create":{{"type":"exists","source":{{"kind":"claim","path":"sites"}}}}}}"#
        ));
        assert!(uncorrelated_exists_warnings(&m).is_empty());
    }
}
