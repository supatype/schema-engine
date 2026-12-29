//! What a push changes about who may do what on the tables that exist already.
//!
//! The reconcile replaces a policy like any other object it owns, so a rule turned from `Owner`
//! into `Public` used to apply without a word. Here the rules of the last push are compared with
//! this one's, per role and verb: what widens needs consent, under
//! `widen_access:<table>.<role>.<verb>` (`widen_access:<table>.<column>.<role>.<verb>` for a
//! field's rule); a rule replaced by one that cannot be ordered against it is said to have changed,
//! with no claim about which way.
//!
//! A table the push makes, or a column it adds, holds nothing yet and is left to the access summary
//! ([`crate::access_summary`]) to print.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::access_summary::{RoleAccess, ALL_ROWS};
use crate::differ::{DiffOutput, Operation};
use crate::generator::sql::grants::PUBLIC;
use crate::ledger::unrecorded::Previous;
use crate::parser::accessors::{db_table_name, platform_access};
use crate::parser::ast::{AccessAst, AccessRule, ModelAst, SchemaAst};
use crate::parser::tenancy::{self, same_tenant_rule};
use crate::push::State;

/// One role's access to one table or column that this push moves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessChange {
    pub table: String,
    /// The column whose rule moved. Absent for the table's own rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    pub role: String,
    pub verb: String,
    /// Whether the role may do more. False when the rules cannot be ordered.
    pub widened: bool,
    /// The change in a sentence.
    pub message: String,
}

impl AccessChange {
    /// `widen_access:<table>[.<column>].<role>.<verb>`.
    pub fn key(&self) -> String {
        let target = match &self.column {
            Some(column) => format!("{}.{column}", self.table),
            None => self.table.clone(),
        };
        format!("widen_access:{target}.{}.{}", self.role, self.verb)
    }
}

/// The refusal of a push that widens access it was given no consent to widen.
pub fn refusal(changes: &[AccessChange]) -> Option<String> {
    let widened: Vec<&str> = changes
        .iter()
        .filter(|c| c.widened)
        .map(|c| c.message.as_str())
        .collect();
    (!widened.is_empty()).then(|| {
        format!(
            "{} change(s) widen access to existing tables: {}. Use --force to proceed.",
            widened.len(),
            widened.join("; ")
        )
    })
}

/// Every change of access `diff` comes with, in the order of the schema's models.
pub fn changes(
    ast: &SchemaAst,
    state: &State,
    previous: &Previous,
    schema: &str,
    diff: &DiffOutput,
) -> Vec<AccessChange> {
    let now = crate::access_summary::summarize(ast, &state.catalog, schema);
    let tables = TablesBefore::of(diff);
    let existed = |table: &str| state.db.tables.iter().any(|t| t.name == table);
    let before = previous.ast().map(|was| Before {
        ast: was,
        access: crate::access_summary::summarize(was, &state.catalog, schema),
    });
    let mut out = Vec::new();
    for entry in &now {
        let was_called = tables.name(&entry.table);
        if !existed(was_called) {
            continue;
        }
        let known = before.as_ref().and_then(|b| b.of(was_called, &entry.role));
        match known {
            Some((was, model)) => {
                let after = ast.models.iter().find(|m| db_table_name(m) == entry.table);
                table_changes(entry, was, model.zip(after), &mut out);
                if let Some(models) = model.zip(after) {
                    field_changes(entry, was, models, diff, &mut out);
                }
            }
            None => out.extend(against_the_database(entry, was_called, state, schema)),
        }
    }
    out
}

/// The schema of the last push, and what each role had by it.
struct Before<'a> {
    ast: &'a SchemaAst,
    access: Vec<RoleAccess>,
}

impl Before<'_> {
    /// What `role` had on `table`, with the table's model when it is one.
    fn of(&self, table: &str, role: &str) -> Option<(&RoleAccess, Option<&ModelAst>)> {
        let had = self
            .access
            .iter()
            .find(|e| e.table == table && e.role == role)?;
        let model = self.ast.models.iter().find(|m| db_table_name(m) == table);
        Some((had, model))
    }
}

/// The name each table has before the push, by the name it has after.
struct TablesBefore<'a>(BTreeMap<&'a str, &'a str>);

impl<'a> TablesBefore<'a> {
    fn of(diff: &'a DiffOutput) -> Self {
        let renamed = diff.operations.iter().filter_map(|op| match op {
            Operation::RenameTable { from, to, .. } => Some((to.as_str(), from.as_str())),
            _ => None,
        });
        TablesBefore(renamed.collect())
    }

    fn name<'t>(&self, table: &'t str) -> &'t str
    where
        'a: 't,
    {
        self.0.get(table).copied().unwrap_or(table)
    }
}

/// The verbs `entry` reaches that `was` did not, and those whose rule moved.
fn table_changes(
    entry: &RoleAccess,
    was: &RoleAccess,
    models: Option<(&ModelAst, &ModelAst)>,
    out: &mut Vec<AccessChange>,
) {
    let signed_in = signed_in(&entry.role);
    for reached in &entry.effective {
        let (role, table, verb) = (&entry.role, &entry.table, reached.verb);
        let change = |widened, message| AccessChange {
            table: table.clone(),
            column: None,
            role: role.clone(),
            verb: verb.to_string(),
            widened,
            message,
        };
        if !was.effective.iter().any(|e| e.verb == verb) {
            let message = format!("{role} can now {verb} {table}: {}", reached.rows);
            out.push(change(true, message));
            continue;
        }
        // A link's rows follow its ends', whose own changes are named.
        let Some((before, after)) = models else {
            continue;
        };
        let moves = bounds(before, verb)
            .into_iter()
            .zip(bounds(after, verb))
            .map(|(before, after)| compare(&before, &after, signed_in));
        match moves.fold(Move::Same, Move::and) {
            Move::Same | Move::Narrower => {}
            Move::Unordered => out.push(change(false, changed(role, verb, table))),
            Move::Wider => {
                let mut message = if reached.rows == ALL_ROWS {
                    format!(
                        "{role} can now {verb} all rows of {table}, not only those a rule allows"
                    )
                } else {
                    format!("{role} can now {verb} more rows of {table}")
                };
                if tenancy::of(before).is_some() && tenancy::of(after).is_none() {
                    message.push_str(&format!("; {table} is no longer kept to one tenant"));
                }
                out.push(change(true, message));
            }
        }
    }
}

/// The columns of `entry`'s table that `entry`'s role may now read or write where a rule kept them
/// from it, or whose rule moved. Only where the role had the table before and still has it: one it
/// gains is named already, columns and all.
fn field_changes(
    entry: &RoleAccess,
    was: &RoleAccess,
    (before, after): (&ModelAst, &ModelAst),
    diff: &DiffOutput,
    out: &mut Vec<AccessChange>,
) {
    let reaches = |access: &RoleAccess, verbs: &[&str]| {
        access.effective.iter().any(|e| verbs.contains(&e.verb))
    };
    let (rules_before, rules_after) = (platform_access(before), platform_access(after));
    for (column, was_ruled) in &rules_before.fields {
        let named = renamed_column(diff, &entry.table, column);
        // A dropped column has nothing left to read, and one dropped and added again holds nothing.
        if !after.fields.contains_key(named) || dropped(diff, &entry.table, column) {
            continue;
        }
        let ruled = rules_after.fields.get(named);
        let sides = [
            (
                "read",
                &["read"][..],
                &was_ruled.read,
                ruled.and_then(|r| r.read.as_ref()),
            ),
            (
                "write",
                &["create", "update"][..],
                &was_ruled.write,
                ruled.and_then(|r| r.write.as_ref()),
            ),
        ];
        for (verb, needs, was_rule, rule) in sides {
            if !reaches(entry, needs) || !reaches(was, needs) {
                continue;
            }
            let open = AccessRule::Public;
            let (was_rule, rule) = (was_rule.as_ref().unwrap_or(&open), rule.unwrap_or(&open));
            let role = &entry.role;
            let target = format!("{}.{named}", entry.table);
            let (widened, message) = match compare(was_rule, rule, signed_in(role)) {
                Move::Same | Move::Narrower => continue,
                Move::Unordered => (false, changed(role, verb, &target)),
                Move::Wider if *rule == open => (
                    true,
                    format!("{role} can now {verb} {target} with no rule of its own"),
                ),
                Move::Wider => (true, format!("{role} can now {verb} {target} on more rows")),
            };
            out.push(AccessChange {
                table: entry.table.clone(),
                column: Some(named.to_string()),
                role: role.clone(),
                verb: verb.to_string(),
                widened,
                message,
            });
        }
    }
}

/// What `column` of `table` is called after the push.
fn renamed_column<'a>(diff: &'a DiffOutput, table: &str, column: &'a str) -> &'a str {
    diff.operations
        .iter()
        .find_map(|op| match op {
            Operation::RenameColumn {
                table: at,
                from,
                to,
                ..
            } if at == table && from == column => Some(to.as_str()),
            _ => None,
        })
        .unwrap_or(column)
}

/// Whether the push drops `column` of `table`.
fn dropped(diff: &DiffOutput, table: &str, column: &str) -> bool {
    diff.operations.iter().any(|op| {
        matches!(op, Operation::DropColumn { table: at, column: c, .. } if at == table && c == column)
    })
}

/// `entry` against the grants and policies the database has, for a table no recorded schema
/// declares: one adopted by this push, or every table when the last push's schema was lost. A
/// policy's text does not say which rule it was, so this knows a verb gained and a table opened to
/// every row, and no more.
fn against_the_database(
    entry: &RoleAccess,
    table: &str,
    state: &State,
    schema: &str,
) -> Vec<AccessChange> {
    let ruled = state.db.rls_enabled_tables.iter().any(|t| t == table);
    let had_all_rows = |verb: &str| {
        !ruled
            || state.catalog.policies.iter().any(|p| {
                p.schema == schema
                    && p.table == table
                    && p.permissive
                    && (p.command == "*" || Some(p.command.as_str()) == command(verb))
                    && p.roles
                        .iter()
                        .any(|r| *r == entry.role || r == PUBLIC || r == "public")
                    && p.using_expr
                        .as_ref()
                        .or(p.check_expr.as_ref())
                        .map(String::as_str)
                        == Some("true")
            })
    };
    let (role, at) = (&entry.role, &entry.table);
    entry
        .effective
        .iter()
        .filter_map(|reached| {
            let verb = reached.verb;
            let message = if !entry.before.contains(&verb) {
                format!("{role} can now {verb} {at}: {}", reached.rows)
            } else if reached.rows == ALL_ROWS && !had_all_rows(verb) {
                format!("{role} can now {verb} all rows of {at}, not only those a rule allows")
            } else {
                return None;
            };
            Some(AccessChange {
                table: at.clone(),
                column: None,
                role: role.clone(),
                verb: verb.to_string(),
                widened: true,
                message,
            })
        })
        .collect()
}

/// `polcmd` for a rule verb.
fn command(verb: &str) -> Option<&'static str> {
    match verb {
        "read" => Some("r"),
        "create" => Some("a"),
        "update" => Some("w"),
        "delete" => Some("d"),
        _ => None,
    }
}

fn changed(role: &str, verb: &str, target: &str) -> String {
    format!(
        "{role}'s access to {verb} {target} changed: one rule replaces another, and which rows \
         each allows cannot be compared"
    )
}

fn signed_in(role: &str) -> bool {
    role == "authenticated"
}

/// The rules a verb of `model` passes: the rows it may touch and, for an update, what it may make
/// of them. Each is held to the caller's tenant on a tenanted model.
fn bounds(model: &ModelAst, verb: &str) -> Vec<AccessRule> {
    let access: &AccessAst = platform_access(model);
    let rules = match verb {
        "read" => vec![&access.read],
        "create" => vec![&access.create],
        "delete" => vec![&access.delete],
        _ if access.update_check.is_some() => vec![&access.update, &access.update_check],
        _ => vec![&access.update, &access.update],
    };
    rules
        .into_iter()
        .map(|rule| {
            let rule = rule.clone().unwrap_or(AccessRule::Private);
            match tenancy::of(model) {
                Some(tenancy) => AccessRule::All {
                    rules: vec![rule, same_tenant_rule(tenancy)],
                },
                None => rule,
            }
        })
        .collect()
}

/// Which way a rule moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Move {
    Same,
    Narrower,
    Wider,
    Unordered,
}

impl Move {
    /// Two bounds that both hold: wider when either is, since that side lets more through.
    fn and(self, other: Move) -> Move {
        use Move::*;
        match (self, other) {
            (Wider, _) | (_, Wider) => Wider,
            (Unordered, _) | (_, Unordered) => Unordered,
            (Narrower, _) | (_, Narrower) => Narrower,
            (Same, Same) => Same,
        }
    }
}

fn compare(before: &AccessRule, after: &AccessRule, signed_in: bool) -> Move {
    let widens = implies(before, after, signed_in);
    let narrows = implies(after, before, signed_in);
    match (widens, narrows) {
        (true, true) => Move::Same,
        (true, false) => Move::Wider,
        (false, true) => Move::Narrower,
        (false, false) => Move::Unordered,
    }
}

/// Whether every row and caller `a` lets through, `b` does too, as far as the rules' own shape
/// shows it. False says it could not be shown, not that it is not so.
fn implies(a: &AccessRule, b: &AccessRule, signed_in: bool) -> bool {
    use AccessRule::*;
    let step = |a: &AccessRule, b: &AccessRule| implies(a, b, signed_in);
    let (a, b) = (plain(a), plain(b));
    let (a, b) = (a.as_ref(), b.as_ref());
    if a == b {
        return true;
    }
    match (a, b) {
        (Private, _) | (_, Public) => return true,
        (_, Authenticated) if signed_in => return true,
        _ => {}
    }
    // The splits that lose nothing first: every way into `a`, and every condition of `b`.
    if let Any { rules } = a {
        return rules.iter().all(|r| step(r, b));
    }
    if let All { rules } = b {
        return rules.iter().all(|r| step(a, r));
    }
    let by_a = matches!(a, All { rules } if rules.iter().any(|r| step(r, b)));
    let by_b = matches!(b, Any { rules } if rules.iter().any(|r| step(a, r)));
    by_a || by_b
        || match (a, b) {
            (Role { roles: a }, Role { roles: b }) => a.iter().all(|r| b.contains(r)),
            (Owner { .. } | Role { .. } | MemberOf { .. }, Authenticated) => true,
            (Not { rule: a }, Not { rule: b }) => step(b, a),
            _ => false,
        }
}

/// `rule` with a join of nothing, or of one rule, as what it comes to.
fn plain(rule: &AccessRule) -> Cow<'_, AccessRule> {
    match rule {
        AccessRule::Any { rules } | AccessRule::All { rules } if rules.len() == 1 => {
            plain(&rules[0])
        }
        _ => Cow::Borrowed(rule),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AccessRule::*;

    fn owner() -> AccessRule {
        Owner {
            field: "owner_id".into(),
        }
    }

    fn role(roles: &[&str]) -> AccessRule {
        Role {
            roles: roles.iter().map(|r| r.to_string()).collect(),
        }
    }

    #[test]
    fn rules_are_ordered_by_their_shape() {
        let any = |rules: Vec<AccessRule>| Any { rules };
        let all = |rules: Vec<AccessRule>| All { rules };
        let not = |rule: AccessRule| Not {
            rule: Box::new(rule),
        };
        for (before, after, expected) in [
            (owner(), Public, Move::Wider),
            (Public, owner(), Move::Narrower),
            (owner(), role(&["admin"]), Move::Unordered),
            (role(&["admin"]), role(&["editor", "admin"]), Move::Wider),
            (owner(), any(vec![role(&["admin"]), owner()]), Move::Wider),
            (
                any(vec![owner(), role(&["a"])]),
                any(vec![role(&["a"]), owner()]),
                Move::Same,
            ),
            (
                all(vec![owner(), role(&["a"])]),
                all(vec![role(&["a"]), owner()]),
                Move::Same,
            ),
            (all(vec![owner(), role(&["a"])]), role(&["a"]), Move::Wider),
            (any(vec![owner()]), owner(), Move::Same),
            (not(role(&["a"])), not(role(&["a", "b"])), Move::Narrower),
            (Private, owner(), Move::Wider),
        ] {
            assert_eq!(
                compare(&before, &after, true),
                expected,
                "{before:?} to {after:?}"
            );
        }
    }

    /// Every caller of the `authenticated` role is signed in, so the two rules let the same
    /// callers through there and only `anon` gains.
    #[test]
    fn signed_in_and_public_are_one_rule_to_a_signed_in_caller() {
        assert_eq!(compare(&Authenticated, &Public, true), Move::Same);
        assert_eq!(compare(&Authenticated, &Public, false), Move::Wider);
    }
}
