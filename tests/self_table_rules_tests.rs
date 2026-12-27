//! Rules whose subquery reads a table the row's own column could be mistaken for.
//!
//! `In<"boss_id", Rows<"sr_node", "id">>` on `sr_node` reads the table inside a test about one of
//! its rows, and `Owner<"team">` compares the row's `team_id` inside a subquery over a team table
//! that may have a `team_id` of its own. In both, the row's column resolved to the table being
//! searched, so the test compared a row of that table with itself: once any one row satisfied it,
//! every row was admitted, a NULL key included, and until then none was.
//!
//! Each rule is asked everywhere one is printed: the masked columns of both tiers, the `can_*`
//! functions, the row policies with their `WITH CHECK`, a filter inside another rule, a junction's
//! policies and a drafts model's edit check.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push;

const A: &str = "aaaaaaaa-0000-0000-0000-0000000000a1";
const B: &str = "bbbbbbbb-0000-0000-0000-0000000000b2";

#[derive(Clone, Copy, PartialEq)]
enum Tier {
    Extension,
    Views,
}

// ---------------------------------------------------------------------------------------------
// The schema
// ---------------------------------------------------------------------------------------------

fn column(kind: &str, pg_type: &str) -> Value {
    json!({ "kind": kind, "required": false,
            "annotations": { "db": { "pgType": pg_type, "unique": false } } })
}

fn uuid() -> Value {
    column("uuid", "UUID")
}

fn uuid_key() -> Value {
    let mut id = uuid();
    id["primaryKey"] = json!(true);
    id["required"] = json!(true);
    id["default"] = json!({ "kind": "genRandomUuid" });
    id
}

fn user_id() -> Value {
    let mut id = uuid();
    id["annotations"]["db"]["authUserId"] = json!(true);
    id
}

fn belongs_to(target: &str, column: &str) -> Value {
    json!({ "kind": "relation", "cardinality": "belongsTo", "target": target,
            "annotations": { "db": { "foreignKey": column } } })
}

fn model(name: &str, table: &str, fields: Value, access: Value) -> Value {
    json!({ "name": name, "fields": fields,
            "options": { "timestamps": false, "softDelete": false },
            "annotations": { "db": { "tableName": table, "indexes": [] },
                             "platform": { "access": access } } })
}

/// `In<column, Rows<table, "id", filter>>`.
fn in_rows(column: &str, table: &str, filter: Option<Value>) -> Value {
    let mut source = json!({ "kind": "rows", "table": table, "column": "id" });
    if let Some(filter) = filter {
        source["where"] = filter;
    }
    json!({ "type": "in", "column": column, "source": source })
}

fn owner(field: &str) -> Value {
    json!({ "type": "owner", "field": field })
}

fn public() -> Value {
    json!({ "type": "public" })
}

/// The row's boss is a node the caller owns.
fn my_boss() -> Value {
    in_rows("boss_id", "sr_node", Some(owner("owner_id")))
}

/// The nodes, whose masked columns are named for the rule each holds.
fn node() -> Value {
    let nested = in_rows("parent_id", "sr_project", Some(owner("owner_id")));
    let masked = |rule: Value| json!({ "read": rule });
    model(
        "SrNode",
        "sr_node",
        json!({
            "id": uuid_key(), "name": column("text", "TEXT"), "owner_id": user_id(),
            "boss_id": uuid(), "project_id": uuid(), "team": belongs_to("SrTeam", "team_id"),
            "any_boss": column("integer", "INTEGER"), "my_boss": column("integer", "INTEGER"),
            "nested": column("integer", "INTEGER"), "clash": column("integer", "INTEGER"),
            "title": column("text", "TEXT"),
            "tags": { "kind": "relation", "cardinality": "manyToMany", "target": "SrTag",
                      "through": "sr_node_tags" }
        }),
        json!({
            "read": public(), "create": my_boss(), "update": my_boss(), "delete": owner("team"),
            "fields": {
                "any_boss": masked(in_rows("boss_id", "sr_node", None)),
                "my_boss": masked(my_boss()),
                "nested": masked(in_rows("project_id", "sr_project", Some(nested))),
                "clash": masked(owner("team")),
                "title": { "write": my_boss() }
            }
        }),
    )
}

/// Nodes, projects and documents that refer to their own table, and a team with a `team_id`.
fn fixture() -> Value {
    let owned = |mut fields: Value| {
        fields["id"] = uuid_key();
        fields["owner_id"] = user_id();
        fields
    };
    let readers = json!({ "read": public(), "update": owner("owner_id") });
    let team = model(
        "SrTeam",
        "sr_team",
        owned(json!({ "team_id": uuid() })),
        readers.clone(),
    );
    let project = model(
        "SrProject",
        "sr_project",
        owned(json!({ "parent_id": uuid() })),
        readers,
    );
    let document = model(
        "SrDoc",
        "sr_doc",
        owned(
            json!({ "name": column("text", "TEXT"), "by_parent": column("integer", "INTEGER"),
                      "parent": belongs_to("SrDoc", "parent_id") }),
        ),
        json!({ "read": public(), "update": owner("owner_id"), "delete": owner("parent"),
                "fields": { "by_parent": { "read": owner("parent") } } }),
    );
    let tag = model(
        "SrTag",
        "sr_tag",
        json!({ "id": uuid_key() }),
        json!({ "read": public() }),
    );
    json!({ "astVersion": 2, "models": [team, project, document, tag, node()] })
}

fn parsed(doc: &Value) -> SchemaAst {
    parser::parse(&doc.to_string()).expect("the fixture parses")
}

/// A key ending in `n`, for a row of `table` (`1` nodes, `2` projects, `3` teams, `4` documents).
fn id(table: u8, n: u8) -> String {
    format!("0000000{table}-0000-0000-0000-00000000000{n}")
}

/// `id` as a literal, or `NULL` for row `0`.
fn lit(table: u8, n: u8) -> String {
    match n {
        0 => "NULL".to_string(),
        n => format!("'{}'", id(table, n)),
    }
}

/// In every table one row satisfies its own test (`Self`, project 3, team 1, document 4), which is
/// what once let every other row through. `Lost` has a boss that is no row.
fn seed() -> String {
    let nodes = [
        ("Top", A, 1, 0, 1, 1),
        ("Mid", B, 2, 1, 2, 2),
        ("Low", A, 3, 2, 3, 0),
        ("Free", A, 4, 0, 0, 0),
        ("Lost", B, 5, 9, 0, 0),
        ("Self", A, 6, 6, 0, 0),
    ];
    let mut sql = String::new();
    for (table, name, prefix, rows) in [
        (
            "sr_project",
            "parent_id",
            2,
            vec![(A, 1, 0), (B, 2, 1), (A, 3, 3)],
        ),
        ("sr_team", "team_id", 3, vec![(A, 1, 1), (B, 2, 0)]),
        (
            "sr_doc",
            "parent_id",
            4,
            vec![(A, 1, 0), (B, 2, 1), (B, 3, 2), (A, 4, 4)],
        ),
    ] {
        for (owner, n, parent) in rows {
            let (key, parent) = (lit(prefix, n), lit(prefix, parent));
            sql.push_str(&format!(
                "INSERT INTO public.{table} (id, owner_id, {name}) VALUES ({key}, '{owner}', {parent});\n"
            ));
        }
    }
    for (name, owner, n, boss, project, team) in nodes {
        let (key, boss, project, team) = (lit(1, n), lit(1, boss), lit(2, project), lit(3, team));
        sql.push_str(&format!(
            "INSERT INTO public.sr_node (id, name, owner_id, boss_id, project_id, team_id,
                                         any_boss, my_boss, nested, clash, title)
             VALUES ({key}, '{name}', '{owner}', {boss}, {project}, {team}, 7, 7, 7, 7, 'x');\n"
        ));
    }
    sql.push_str(
        "UPDATE public.sr_doc SET by_parent = 7, name = 'd' || right(id::text, 1) WHERE true;",
    );
    sql
}

async fn pushed(pool: &PgPool, tier: Tier) {
    if tier == Tier::Extension {
        assert!(
            common::mask_extension_available(pool).await,
            "tier 1 needs supatype_mask"
        );
    }
    common::push(pool, &parsed(&fixture()))
        .await
        .unwrap_or_else(|e| panic!("the push applies: {e:#}"));
    common::exec(pool, &seed()).await.expect("seed");
}

// ---------------------------------------------------------------------------------------------
// What each rule answers
// ---------------------------------------------------------------------------------------------

/// Whom each masked column, and the function behind it, shows to A and to B.
fn shown() -> Vec<(&'static str, &'static str, [Vec<&'static str>; 2])> {
    let bosses = vec!["Low", "Mid", "Self"];
    vec![
        ("sr_node", "any_boss", [bosses.clone(), bosses]),
        ("sr_node", "my_boss", [vec!["Mid", "Self"], vec!["Low"]]),
        ("sr_node", "nested", [vec!["Low", "Mid"], vec![]]),
        ("sr_node", "clash", [vec!["Top"], vec!["Mid"]]),
        ("sr_doc", "by_parent", [vec!["d2", "d4"], vec!["d3"]]),
    ]
}

/// The first column of `sql`, run as `sub` with `role`'s rights and rolled back, or its error.
async fn names(
    pool: &PgPool,
    sub: &str,
    role: Option<&str>,
    sql: &str,
) -> Result<Vec<String>, String> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(json!({ "role": "authenticated", "sub": sub }).to_string())
        .execute(&mut *tx)
        .await
        .expect("set the claims");
    if let Some(role) = role {
        sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
            .execute(&mut *tx)
            .await
            .expect("assume the role");
    }
    let rows = sqlx::query_scalar(sql).fetch_all(&mut *tx).await;
    let _ = tx.rollback().await;
    let mut rows: Vec<String> = rows.map_err(|e| e.to_string())?;
    rows.sort();
    Ok(rows)
}

/// The masked columns as `authenticated` reads them through `served`, the tier's API schema.
async fn masked_columns_answer(pool: &PgPool, served: &str) {
    for (table, column, by_caller) in shown() {
        for (sub, expected) in [A, B].into_iter().zip(by_caller) {
            let sql = format!("SELECT name FROM {served}.{table} WHERE {column} = 7");
            // The extension refuses a masked column in WHERE; read it and filter outside.
            let sql = match served {
                "public" => format!(
                    "WITH r AS MATERIALIZED (SELECT name, {column} AS v FROM public.{table})
                     SELECT name FROM r WHERE v = 7"
                ),
                _ => sql,
            };
            let read = names(pool, sub, Some("authenticated"), &sql).await;
            assert_eq!(read, Ok(owned(&expected)), "{table}.{column} as {sub}");
        }
    }
}

fn owned(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// Every `can_*` function of a rule, asked of every row.
async fn functions_answer(pool: &PgPool) {
    let mut asked: Vec<(&str, String, [Vec<&str>; 2])> = shown()
        .into_iter()
        .map(|(table, column, by)| (table, format!("can_read_{table}__{column}"), by))
        .collect();
    let mine = || [vec!["Mid", "Self"], vec!["Low"]];
    asked.push(("sr_node", "can_write_sr_node__title".into(), mine()));
    asked.push(("sr_node", "can_update_sr_node".into(), mine()));
    asked.push(("sr_node", "can_create_sr_node".into(), mine()));
    asked.push((
        "sr_node",
        "can_delete_sr_node".into(),
        [vec!["Top"], vec!["Mid"]],
    ));
    asked.push((
        "sr_doc",
        "can_delete_sr_doc".into(),
        [vec!["d2", "d4"], vec!["d3"]],
    ));
    for (table, function, by_caller) in asked {
        for (sub, expected) in [A, B].into_iter().zip(by_caller) {
            let sql = format!("SELECT t.name FROM public.{table} t WHERE public.{function}(t)");
            let read = names(pool, sub, None, &sql).await;
            assert_eq!(read, Ok(owned(&expected)), "{function} as {sub}");
        }
    }
}

/// The row policies: which rows a caller may change, move and make.
///
/// The engine's own policies are taken off `sr_node` first. Postgres refuses any policy that reads
/// its own table while a `SELECT` policy there holds a subquery, as the Studio policies' claim
/// lookup does, so with them every such statement fails with "infinite recursion detected in
/// policy" and nothing is learnt about what the rule itself admits.
async fn policies_answer(pool: &PgPool, served: &str) {
    common::exec(
        pool,
        "DO $$ DECLARE p name; BEGIN
           FOR p IN SELECT polname FROM pg_policy WHERE polrelid = 'public.sr_node'::regclass
                      AND polcmd IN ('r', '*') AND pg_get_expr(polqual, polrelid) <> 'true' LOOP
             EXECUTE format('DROP POLICY %I ON public.sr_node', p);
           END LOOP; END $$",
    )
    .await
    .expect("only the app's rules are left");
    let node = format!("{served}.sr_node");
    let run = |sub: &'static str, sql: String| async move {
        names(pool, sub, Some("authenticated"), &sql).await
    };
    let update = format!("UPDATE {node} SET name = name WHERE true RETURNING name");
    assert_eq!(
        run(A, update.clone()).await,
        Ok(owned(&["Mid", "Self"])),
        "update as A"
    );
    assert_eq!(run(B, update).await, Ok(owned(&["Low"])), "update as B");

    // A makes a row under Top, which is A's, and moves Mid from Top to Low, which is A's too.
    // Neither may go under Mid, which is B's, nor under nobody.
    for (boss, allowed) in [(1, true), (3, true), (2, false), (0, false)] {
        let boss = lit(1, boss);
        let insert =
            format!("INSERT INTO {node} (name, boss_id) VALUES ('New', {boss}) RETURNING name");
        let moved = format!("UPDATE {node} SET boss_id = {boss} WHERE name = 'Mid' RETURNING name");
        for sql in [insert, moved] {
            let done = run(A, sql.clone()).await;
            assert_eq!(done.is_ok(), allowed, "{sql}: {done:?}");
            if let Err(e) = done {
                assert!(e.contains("row-level security"), "{sql}: {e}");
            }
        }
    }
}

/// The delete policy, `Owner` through a team whose table has the link's column too.
async fn deletes_answer(pool: &PgPool, served: &str) {
    let delete = format!("DELETE FROM {served}.sr_node WHERE true RETURNING name");
    for (sub, expected) in [(A, "Top"), (B, "Mid")] {
        let gone = names(pool, sub, Some("authenticated"), &delete).await;
        assert_eq!(gone, Ok(owned(&[expected])), "delete as {sub}");
    }
}

/// A node may be tagged by whoever may update it, which the junction's policy asks of the node.
async fn a_junction_answers(pool: &PgPool, served: &str) {
    let tag = id(5, 1);
    common::exec(
        pool,
        &format!("INSERT INTO public.sr_tag (id) VALUES ('{tag}')"),
    )
    .await
    .expect("a tag");
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT attname::text FROM pg_attribute WHERE attrelid = 'public.sr_node_tags'::regclass
           AND attnum > 0 AND NOT attisdropped ORDER BY attname",
    )
    .fetch_all(pool)
    .await
    .expect("the junction");
    let (node, tagged) = (&columns[0], &columns[1]);
    assert!(
        node.contains("node") && tagged.contains("tag"),
        "{columns:?}"
    );
    for (n, allowed) in [(2, true), (6, true), (3, false), (1, false), (4, false)] {
        let sql = format!(
            "INSERT INTO {served}.sr_node_tags ({node}, {tagged}) VALUES ('{}', '{tag}')
             RETURNING {node}::text",
            id(1, n)
        );
        let done = names(pool, A, Some("authenticated"), &sql).await;
        assert_eq!(done.is_ok(), allowed, "node {n}: {done:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// What is printed: no database
// ---------------------------------------------------------------------------------------------

/// Everything a first push of `doc` runs.
fn printed(doc: &Value) -> String {
    push::fresh_migration(&parsed(doc), "public", false)
        .expect("the schema plans")
        .up()
}

/// No statement, a drafts model's edit check included, compares a table's column with itself or
/// leaves the row's key to resolve to the table searched.
#[test]
fn nothing_printed_compares_a_table_with_itself() {
    let mut drafted = fixture();
    // A model with drafts may mask no column.
    drafted["models"][4]["options"]["versions"] = json!({ "drafts": true, "keep": 5 });
    drafted["models"][4]["annotations"]["platform"]["access"]["fields"] = json!({});
    drafted["publishing"] = json!({"draftVisibility":["admin","developer","editor"],"previewDefaultTtl":900,"previewMaxRecordTtl":604800,"previewMaxProjectTtl":86400,"previewAllowProjectScope":true});
    let sql = printed(&fixture()) + &printed(&drafted);
    for wrong in [
        r#""sr_node"."id" = "sr_node"."boss_id""#,
        r#""sr_project"."id" = "sr_project"."parent_id""#,
        r#""sr_doc"."id" = "parent_id""#,
        r#""sr_doc"."id" = "sr_doc"."parent_id""#,
        r#""sr_team"."id" = "team_id""#,
    ] {
        assert!(!sql.contains(wrong), "still printed: {wrong}");
    }
    let edits = &sql[sql.find("can_edit_sr_node").expect("the edit check")..];
    let edits = &edits[..edits.find("GRANT").expect("its end")];
    assert!(
        edits.contains(r#""rule_source"."id" = "sr_node"."boss_id""#),
        "{edits}"
    );
}

/// A source is given another name only where the row goes by its own, and a table that is itself
/// called that other name gets a second one.
#[test]
fn only_a_table_that_is_its_own_source_is_renamed() {
    let mut doc = fixture();
    let link = r#"FROM "public"."sr_project" WHERE "sr_project"."id" = "sr_node"."project_id""#;
    assert!(
        printed(&doc).contains(link),
        "a rule on another table changed its text"
    );

    doc["models"][1]["annotations"]["db"]["tableName"] = json!("rule_source");
    let renamed = in_rows("parent_id", "rule_source", None);
    let nested = in_rows("project_id", "rule_source", Some(renamed));
    doc["models"][4]["annotations"]["platform"]["access"]["fields"]["nested"] =
        json!({ "read": nested });
    let sql = printed(&doc);
    let inner = r#"AS "rule_source_2" WHERE "rule_source_2"."id" = "rule_source"."parent_id""#;
    assert!(sql.contains(inner), "{sql}");
}

async fn settled(pool: &PgPool, doc: &Value) {
    let ast = parsed(doc);
    let plan = push::prepare(pool, &ast, "public").await.expect("plan");
    assert!(
        !plan.reconcile.has_changes(),
        "{:?}",
        plan.reconcile.actions
    );
}

#[tokio::test]
async fn the_masks_compare_the_row_under_tier_one() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Extension).await;
        masked_columns_answer(&pool, "public").await;
        settled(&pool, &fixture()).await;
    })
    .await;
}

#[tokio::test]
async fn the_masks_compare_the_row_under_tier_two() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Views).await;
        masked_columns_answer(&pool, "api").await;
        settled(&pool, &fixture()).await;
    })
    .await;
}

#[tokio::test]
async fn the_can_functions_compare_the_row() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Views).await;
        functions_answer(&pool).await;
    })
    .await;
}

#[tokio::test]
async fn the_policies_compare_the_row_under_tier_one() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Extension).await;
        deletes_answer(&pool, "public").await;
        a_junction_answers(&pool, "public").await;
        policies_answer(&pool, "public").await;
    })
    .await;
}

#[tokio::test]
async fn the_policies_compare_the_row_under_tier_two() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Views).await;
        deletes_answer(&pool, "api").await;
        a_junction_answers(&pool, "api").await;
        policies_answer(&pool, "api").await;
    })
    .await;
}
