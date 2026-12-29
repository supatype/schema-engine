//! `MemberOf`: membership declared once on the members model, read by rules anywhere.
//!
//! The first half needs no database: the AST contract the CLI emits, every refusal the validator
//! makes, the SQL a rule renders to, and what the grants analysis does with it. The second half
//! pushes the schema to Postgres and asks it as real callers, because a policy that renders well
//! and answers wrongly is the failure this feature exists to prevent.

mod common;

use serde_json::{json, Value};
use sqlx::PgPool;
use supatype_engine::generator::sql::{grants, membership, rls};
use supatype_engine::parser::{self, ast::AccessRule, ast::SchemaAst};
use supatype_engine::push;

// ---------------------------------------------------------------------------------------------
// Schema builders
// ---------------------------------------------------------------------------------------------

fn field(kind: &str, pg: &str) -> Value {
    json!({ "kind": kind, "required": false, "annotations": { "db": { "pgType": pg } } })
}

fn key_field() -> Value {
    json!({ "kind": "uuid", "primaryKey": true, "required": true,
            "default": { "kind": "genRandomUuid" },
            "annotations": { "db": { "pgType": "UUID" } } })
}

fn model(name: &str, table: &str, fields: Value, options: Value, access: Value) -> Value {
    json!({
        "name": name, "fields": fields, "options": options,
        "annotations": { "db": { "tableName": table, "indexes": [] },
                         "platform": { "access": access } }
    })
}

fn ranked() -> Value {
    json!({ "user": "user_id", "group": "org_id", "role": "role",
            "roles": ["member", "writer", "admin"] })
}

fn member_of(min_role: Option<&str>) -> Value {
    let mut rule = json!({ "type": "memberOf", "column": "org_id" });
    if let Some(role) = min_role {
        rule["minRole"] = json!(role);
    }
    rule
}

/// The members model, declaring `membership` and guarded by `access`.
fn org_members(membership: Value, access: Value) -> Value {
    model(
        "OrgMember",
        "org_members",
        json!({ "id": key_field(), "user_id": field("uuid", "UUID"),
                "org_id": field("uuid", "UUID"), "role": field("text", "TEXT") }),
        json!({ "membership": membership }),
        access,
    )
}

/// `docs`, readable by any member, writable by a writer, deletable by an admin.
fn docs(access: Value) -> Value {
    model(
        "Doc",
        "docs",
        json!({ "id": key_field(), "org_id": field("uuid", "UUID"),
                "title": field("text", "TEXT") }),
        json!({}),
        access,
    )
}

fn tiered_docs() -> Value {
    docs(json!({
        "read": member_of(None),
        "create": member_of(Some("writer")),
        "update": member_of(Some("writer")),
        "delete": member_of(Some("admin")),
    }))
}

fn doc(models: Vec<Value>) -> Value {
    json!({ "astVersion": 2, "models": models })
}

fn try_parse(models: Vec<Value>) -> anyhow::Result<SchemaAst> {
    parser::parse(&doc(models).to_string())
}

fn parsed(models: Vec<Value>) -> SchemaAst {
    try_parse(models).expect("the schema parses")
}

/// The usual pair: a members table open to signed-in callers, and tiered docs.
fn standard() -> SchemaAst {
    parsed(vec![
        org_members(ranked(), json!({ "read": { "type": "authenticated" } })),
        tiered_docs(),
    ])
}

fn refusal(models: Vec<Value>) -> String {
    match try_parse(models) {
        Ok(_) => panic!("the schema was accepted, but it should have been refused"),
        Err(e) => format!("{e:#}"),
    }
}

// ---------------------------------------------------------------------------------------------
// The contract, rendering and grants: no database
// ---------------------------------------------------------------------------------------------

/// Section 9 of the plan, as the CLI will write it.
#[test]
fn the_cli_contract_parses_to_the_ast() {
    let ast = standard();
    let members = ast.models.iter().find(|m| m.name == "OrgMember").unwrap();
    let declared = members
        .options
        .membership
        .as_ref()
        .expect("membership read");
    assert_eq!(declared.user, "user_id");
    assert_eq!(declared.group, "org_id");
    assert_eq!(declared.role.as_deref(), Some("role"));
    assert_eq!(
        declared.roles.as_deref(),
        Some(&["member".to_string(), "writer".into(), "admin".into()][..])
    );

    let doc = ast.models.iter().find(|m| m.name == "Doc").unwrap();
    let update = doc.access().update.clone().expect("update rule");
    assert_eq!(
        update,
        AccessRule::MemberOf {
            column: "org_id".into(),
            min_role: Some("writer".into()),
            table: None,
        }
    );
    assert_eq!(
        serde_json::to_value(&update).unwrap(),
        json!({ "type": "memberOf", "column": "org_id", "minRole": "writer" })
    );
}

#[test]
fn a_rule_may_name_its_members_table() {
    let rule = json!({ "type": "memberOf", "column": "org_id", "table": "org_members" });
    let ast = parsed(vec![
        org_members(ranked(), json!({})),
        docs(json!({ "read": rule })),
    ]);
    let doc = ast.models.iter().find(|m| m.name == "Doc").unwrap();
    assert!(matches!(
        doc.access().read,
        Some(AccessRule::MemberOf { table: Some(ref t), .. }) if t == "org_members"
    ));
}

fn render(rule: &AccessRule) -> String {
    let ast = standard();
    let model = ast.models.iter().find(|m| m.name == "Doc").unwrap();
    rls::access_rule_to_expr(&ast, model, rule, "public")
}

#[test]
fn the_policy_calls_the_lookup_in_a_subquery_the_planner_runs_once() {
    let rule = AccessRule::MemberOf {
        column: "org_id".into(),
        min_role: Some("writer".into()),
        table: None,
    };
    assert_eq!(
        render(&rule),
        r#""docs"."org_id" = ANY (ARRAY(SELECT "_supatype"."groups_of_org_members"('writer')))"#
    );
    let any = AccessRule::MemberOf {
        column: "org_id".into(),
        min_role: None,
        table: None,
    };
    assert_eq!(
        render(&any),
        r#""docs"."org_id" = ANY (ARRAY(SELECT "_supatype"."groups_of_org_members"()))"#
    );
}

#[test]
fn a_role_is_written_as_a_literal() {
    let ast = parsed(vec![
        org_members(
            json!({ "user": "user_id", "group": "org_id", "role": "role",
                    "roles": ["it's", "admin"] }),
            json!({}),
        ),
        docs(json!({ "read": member_of(Some("it's")) })),
    ]);
    let sql = membership::generate(&ast, "public");
    assert!(sql.contains("WHEN 'it''s' THEN 1"), "{sql}");
}

#[test]
fn the_two_functions_are_rendered_for_the_plans_example() {
    let sql = membership::generate(&standard(), "public");
    let expected_groups = r#"CREATE OR REPLACE FUNCTION "_supatype"."groups_of_org_members"(min_role text DEFAULT NULL)
  RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $groups$
  SELECT m."org_id" FROM "public"."org_members" AS m
  WHERE m."user_id" = (SELECT _supatype.jwt_uid())
    AND (CASE m."role"::text WHEN 'member' THEN 1 WHEN 'writer' THEN 2 WHEN 'admin' THEN 3 ELSE 0 END
         >= CASE WHEN min_role IS NULL THEN 1 ELSE CASE min_role WHEN 'member' THEN 1 WHEN 'writer' THEN 2 WHEN 'admin' THEN 3 ELSE 99 END END)
$groups$;"#;
    assert!(sql.contains(expected_groups), "{sql}");
    assert!(
        sql.contains(
            r#"CREATE OR REPLACE FUNCTION "_supatype"."is_member_of_org_members"(group_id uuid, min_role text DEFAULT NULL)
  RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $check$"#
        ),
        "{sql}"
    );
    for signature in [
        r#""_supatype"."groups_of_org_members"(text)"#,
        r#""_supatype"."is_member_of_org_members"(uuid, text)"#,
    ] {
        assert!(
            sql.contains(&format!("REVOKE ALL ON FUNCTION {signature} FROM PUBLIC;")),
            "{signature}\n{sql}"
        );
        assert!(
            sql.contains(&format!(
                "GRANT EXECUTE ON FUNCTION {signature} TO anon, authenticated, service_role;"
            )),
            "{signature}\n{sql}"
        );
    }
}

#[test]
fn a_membership_without_roles_ignores_the_minimum_role() {
    let ast = parsed(vec![
        org_members(json!({ "user": "user_id", "group": "org_id" }), json!({})),
        docs(json!({ "read": member_of(None) })),
    ]);
    let sql = membership::generate(&ast, "public");
    assert!(!sql.contains("CASE"), "{sql}");
    assert!(!sql.contains("min_role IS NULL"), "{sql}");
}

#[test]
fn the_functions_follow_the_schema_they_are_generated_for() {
    let sql = membership::generate(&standard(), "tenant");
    assert!(sql.contains(r#"FROM "tenant"."org_members" AS m"#), "{sql}");
    assert!(!sql.contains(r#""public""#), "{sql}");
}

fn anon_privileges(ast: &SchemaAst, table: &str) -> Vec<&'static str> {
    grants::table_grants(ast, false)
        .into_iter()
        .find(|g| g.table == table && g.role == "anon")
        .unwrap_or_else(|| panic!("no anon grant on {table}"))
        .privileges
}

#[test]
fn member_of_alone_never_keeps_a_privilege_for_anon() {
    let privileges = anon_privileges(&standard(), "docs");
    assert!(privileges.is_empty(), "anon kept {privileges:?} on docs");
}

#[test]
fn member_of_beside_public_keeps_anon_able_to_read() {
    let either = json!({ "type": "any", "rules": [{ "type": "public" }, member_of(None)] });
    let ast = parsed(vec![
        org_members(ranked(), json!({})),
        docs(json!({ "read": either })),
    ]);
    assert!(anon_privileges(&ast, "docs").contains(&"SELECT"));
}

#[test]
fn a_membership_declaration_asks_for_one_index_on_user_group_and_role() {
    let index = |ast: &SchemaAst| {
        let members = parser::membership::declared(ast)
            .into_iter()
            .next()
            .expect("one members model");
        rls::membership_index_create_sql("public", members.table(), &members.lookup_index_columns())
    };
    assert_eq!(
        index(&standard()),
        r#"CREATE INDEX IF NOT EXISTS "idx_org_members_user_id_org_id_role_rls" ON "public"."org_members" ("user_id", "org_id", "role");"#
    );
    let plain = parsed(vec![
        org_members(json!({ "user": "user_id", "group": "org_id" }), json!({})),
        docs(json!({ "read": member_of(None) })),
    ]);
    assert_eq!(
        index(&plain),
        r#"CREATE INDEX IF NOT EXISTS "idx_org_members_user_id_org_id_rls" ON "public"."org_members" ("user_id", "org_id");"#
    );
}

// ---------------------------------------------------------------------------------------------
// Refusals (plan 3.5 and the contract)
// ---------------------------------------------------------------------------------------------

fn members_with(membership: Value) -> Vec<Value> {
    vec![org_members(membership, json!({})), tiered_docs()]
}

#[test]
fn a_user_column_the_model_lacks_is_refused() {
    let m = json!({ "user": "who", "group": "org_id" });
    let message = refusal(members_with(m));
    assert!(
        message.contains("membership.user") && message.contains("\"who\""),
        "{message}"
    );
}

#[test]
fn a_group_column_the_model_lacks_is_refused() {
    let message = refusal(members_with(json!({ "user": "user_id", "group": "team" })));
    assert!(
        message.contains("membership.group") && message.contains("\"team\""),
        "{message}"
    );
}

#[test]
fn a_role_column_the_model_lacks_is_refused() {
    let m = json!({ "user": "user_id", "group": "org_id", "role": "rank", "roles": ["a"] });
    let message = refusal(members_with(m));
    assert!(
        message.contains("membership.role") && message.contains("\"rank\""),
        "{message}"
    );
}

#[test]
fn a_user_column_that_is_not_a_uuid_is_refused() {
    let m = json!({ "user": "role", "group": "org_id" });
    let message = refusal(members_with(m));
    assert!(
        message.contains("membership.user") && message.contains("uuid"),
        "{message}"
    );
}

#[test]
fn role_without_roles_is_refused() {
    let m = json!({ "user": "user_id", "group": "org_id", "role": "role" });
    let message = refusal(members_with(m));
    assert!(message.contains("`role` but not `roles`"), "{message}");
}

#[test]
fn roles_without_role_is_refused() {
    let m = json!({ "user": "user_id", "group": "org_id", "roles": ["member"] });
    let message = refusal(members_with(m));
    assert!(message.contains("`roles` but not `role`"), "{message}");
}

#[test]
fn an_empty_roles_list_is_refused() {
    let m = json!({ "user": "user_id", "group": "org_id", "role": "role", "roles": [] });
    let message = refusal(members_with(m));
    assert!(message.contains("roles is empty"), "{message}");
}

#[test]
fn a_repeated_role_is_refused() {
    let m = json!({ "user": "user_id", "group": "org_id", "role": "role",
                    "roles": ["member", "admin", "member"] });
    let message = refusal(members_with(m));
    assert!(message.contains("\"member\" more than once"), "{message}");
}

#[test]
fn a_member_of_column_of_another_type_is_refused() {
    let wrong = model(
        "Note",
        "notes",
        json!({ "id": key_field(), "org_id": field("text", "TEXT") }),
        json!({}),
        json!({ "read": member_of(None) }),
    );
    let message = refusal(vec![org_members(ranked(), json!({})), wrong]);
    assert!(
        message.contains("MemberOf<\"org_id\">") && message.contains("same type"),
        "{message}"
    );
}

#[test]
fn a_member_of_column_the_model_lacks_is_refused() {
    let rule = json!({ "type": "memberOf", "column": "tenant" });
    let message = refusal(vec![
        org_members(ranked(), json!({})),
        docs(json!({ "read": rule })),
    ]);
    assert!(message.contains("no column \"tenant\""), "{message}");
}

#[test]
fn a_minimum_role_the_membership_does_not_list_is_refused() {
    let rule = member_of(Some("owner"));
    let message = refusal(vec![
        org_members(ranked(), json!({})),
        docs(json!({ "read": rule })),
    ]);
    assert!(
        message.contains("\"owner\" is not one of the roles"),
        "{message}"
    );
}

#[test]
fn a_minimum_role_with_no_roles_declared_is_refused() {
    let plain = json!({ "user": "user_id", "group": "org_id" });
    let message = refusal(vec![
        org_members(plain, json!({})),
        docs(json!({ "read": member_of(Some("admin")) })),
    ]);
    assert!(message.contains("declares no `roles`"), "{message}");
}

#[test]
fn a_rule_with_no_members_model_is_refused() {
    let message = refusal(vec![docs(json!({ "read": member_of(None) }))]);
    assert!(
        message.contains("no model declares `membership`"),
        "{message}"
    );
}

fn second_members_model() -> Value {
    model(
        "TeamMember",
        "team_members",
        json!({ "id": key_field(), "user_id": field("uuid", "UUID"),
                "org_id": field("uuid", "UUID") }),
        json!({ "membership": { "user": "user_id", "group": "org_id" } }),
        json!({}),
    )
}

#[test]
fn two_members_models_and_no_table_is_refused() {
    let message = refusal(vec![
        org_members(ranked(), json!({})),
        second_members_model(),
        docs(json!({ "read": member_of(None) })),
    ]);
    assert!(
        message.contains("several models") && message.contains("org_members, team_members"),
        "{message}"
    );
}

#[test]
fn two_members_models_are_fine_when_the_rule_names_one() {
    let rule = json!({ "type": "memberOf", "column": "org_id", "table": "team_members" });
    parsed(vec![
        org_members(ranked(), json!({})),
        second_members_model(),
        docs(json!({ "read": rule })),
    ]);
}

#[test]
fn a_table_that_declares_no_membership_is_refused() {
    let rule = json!({ "type": "memberOf", "column": "org_id", "table": "docs" });
    let message = refusal(vec![
        org_members(ranked(), json!({})),
        docs(json!({ "read": rule })),
    ]);
    assert!(
        message.contains("\"docs\"") && message.contains("org_members"),
        "{message}"
    );
}

/// Both functions carry the table's name, `is_member_of_` being the longer prefix: a table of 50
/// bytes fits and one of 51 does not.
#[test]
fn a_table_name_that_overflows_a_helper_name_is_refused_not_truncated() {
    let long = |n: usize| {
        let table = "t".repeat(n);
        model(
            "Members",
            &table,
            json!({ "id": key_field(), "user_id": field("uuid", "UUID"),
                    "org_id": field("uuid", "UUID") }),
            json!({ "membership": { "user": "user_id", "group": "org_id" } }),
            json!({}),
        )
    };
    try_parse(vec![long(50)]).expect("50 bytes fits");
    let message = format!("{:#}", try_parse(vec![long(51)]).unwrap_err());
    assert!(
        message.contains("too long for membership") && message.contains("64 bytes"),
        "{message}"
    );
}

#[test]
fn a_rule_nested_in_others_is_checked_too() {
    let nested = json!({ "type": "any", "rules": [
        { "type": "public" },
        { "type": "not", "rule": member_of(Some("owner")) } ] });
    for clause in ["read", "update", "updateCheck"] {
        let message = refusal(vec![
            org_members(ranked(), json!({})),
            docs(json!({ clause: nested.clone() })),
        ]);
        assert!(
            message.contains("\"owner\" is not one of the roles"),
            "{clause}: {message}"
        );
    }
}

#[test]
fn a_bucket_rule_cannot_use_it() {
    let bucket = json!({ "id": "files", "public": true, "accessMode": "public",
                         "access": { "read": member_of(None) } });
    let src = json!({ "astVersion": 2, "models": [org_members(ranked(), json!({}))],
                      "storageBuckets": [bucket] });
    let message = format!("{:#}", parser::parse(&src.to_string()).unwrap_err());
    assert!(message.contains("MemberOf"), "{message}");
}

// ---------------------------------------------------------------------------------------------
// Against Postgres
// ---------------------------------------------------------------------------------------------

const ORG1: &str = "11111111-1111-1111-1111-111111111111";
const ORG2: &str = "22222222-2222-2222-2222-222222222222";
const MEMBER: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const WRITER: &str = "aaaaaaaa-0000-0000-0000-000000000002";
const ADMIN: &str = "aaaaaaaa-0000-0000-0000-000000000003";
const ODD: &str = "aaaaaaaa-0000-0000-0000-000000000004";
const OTHER_ORG: &str = "aaaaaaaa-0000-0000-0000-000000000005";
const STRANGER: &str = "aaaaaaaa-0000-0000-0000-000000000009";

async fn pushed(pool: &PgPool, ast: &SchemaAst) {
    common::push(pool, ast).await.expect("the schema pushes");
}

/// Members of org 1 in each role (one holding a role the schema does not list), a member of org 2,
/// and a document in each org.
async fn seed(pool: &PgPool) {
    common::exec(
        pool,
        &format!(
            "INSERT INTO public.org_members (user_id, org_id, role) VALUES
               ('{MEMBER}', '{ORG1}', 'member'), ('{WRITER}', '{ORG1}', 'writer'),
               ('{ADMIN}', '{ORG1}', 'admin'), ('{ODD}', '{ORG1}', 'owner'),
               ('{OTHER_ORG}', '{ORG2}', 'admin');
             INSERT INTO public.docs (org_id, title) VALUES ('{ORG1}', 'one'), ('{ORG2}', 'two');"
        ),
    )
    .await
    .expect("seed");
}

/// A transaction running as `role`, signed in as `user` when given, as PostgREST runs a request.
async fn begin_as<'p>(
    pool: &'p PgPool,
    user: Option<&str>,
    role: &str,
) -> sqlx::Transaction<'p, sqlx::Postgres> {
    let claims = match user {
        Some(sub) => json!({ "sub": sub, "role": role }),
        None => json!({ "role": role }),
    };
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(claims.to_string())
        .execute(&mut *tx)
        .await
        .expect("claims");
    sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .expect("role");
    tx
}

fn describe(e: &sqlx::Error) -> String {
    match e.as_database_error() {
        Some(db) => format!("{} {}", db.code().unwrap_or_default(), db.message()),
        None => e.to_string(),
    }
}

/// The text column `sql` selects, as `user` signed in as `authenticated`, rolled back after.
async fn read_as(pool: &PgPool, user: Option<&str>, sql: &str) -> Result<Vec<String>, String> {
    let role = if user.is_some() {
        "authenticated"
    } else {
        "anon"
    };
    let mut tx = begin_as(pool, user, role).await;
    let rows = sqlx::query_scalar::<_, String>(sql)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| describe(&e));
    let _ = tx.rollback().await;
    rows
}

/// How many rows the write `sql` touched for `user`, rolled back after.
async fn written_as(pool: &PgPool, user: &str, sql: &str) -> Result<u64, String> {
    let mut tx = begin_as(pool, Some(user), "authenticated").await;
    let done = sqlx::query(sql)
        .execute(&mut *tx)
        .await
        .map(|r| r.rows_affected())
        .map_err(|e| describe(&e));
    let _ = tx.rollback().await;
    done
}

const TITLES: &str = "SELECT title FROM public.docs ORDER BY title";
const RENAME: &str = "UPDATE public.docs SET title = title || '!' WHERE true";
const REMOVE: &str = "DELETE FROM public.docs WHERE true";

#[tokio::test(flavor = "multi_thread")]
async fn a_member_reads_their_own_org_and_no_other() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        assert_eq!(
            read_as(&pool, Some(MEMBER), TITLES).await,
            Ok(vec!["one".into()])
        );
        assert_eq!(
            read_as(&pool, Some(OTHER_ORG), TITLES).await,
            Ok(vec!["two".into()])
        );
        assert_eq!(read_as(&pool, Some(STRANGER), TITLES).await, Ok(vec![]));
        // Anon holds no privilege on the table at all, so it is refused rather than shown nothing.
        let anon = read_as(&pool, None, TITLES).await;
        assert!(
            anon.as_ref().map_or(true, |rows| rows.is_empty()),
            "{anon:?}"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_writer_updates_but_cannot_delete() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        assert_eq!(written_as(&pool, WRITER, RENAME).await, Ok(1));
        assert_eq!(written_as(&pool, WRITER, REMOVE).await, Ok(0));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_member_cannot_write() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        assert_eq!(written_as(&pool, MEMBER, RENAME).await, Ok(0));
        assert_eq!(written_as(&pool, MEMBER, REMOVE).await, Ok(0));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_updates_and_deletes() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        assert_eq!(written_as(&pool, ADMIN, RENAME).await, Ok(1));
        assert_eq!(written_as(&pool, ADMIN, REMOVE).await, Ok(1));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_the_schema_does_not_list_gets_nothing_at_any_minimum() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        assert_eq!(written_as(&pool, ODD, RENAME).await, Ok(0));
        assert_eq!(written_as(&pool, ODD, REMOVE).await, Ok(0));
        let lowest =
            format!("SELECT _supatype.is_member_of_org_members('{ORG1}'::uuid, 'member')::text");
        assert_eq!(
            read_as(&pool, Some(ODD), &lowest).await,
            Ok(vec!["false".into()])
        );
    })
    .await;
}

/// A hand-written function guards itself in one line, as the plan promises.
async fn make_guarded_function(pool: &PgPool) {
    common::exec(
        pool,
        "CREATE FUNCTION public.rename_doc(p_org uuid, p_min text) RETURNS text
           LANGUAGE plpgsql AS $$
         BEGIN
           IF NOT _supatype.is_member_of_org_members(p_org, p_min) THEN
             RAISE EXCEPTION 'not allowed' USING ERRCODE = '42501';
           END IF;
           RETURN 'ok';
         END $$;
         GRANT EXECUTE ON FUNCTION public.rename_doc(uuid, text) TO authenticated, anon;",
    )
    .await
    .expect("function");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_check_answers_from_inside_a_hand_written_function() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        make_guarded_function(&pool).await;
        let call = |org: &str, min: &str| format!("SELECT public.rename_doc('{org}', '{min}')");
        let ok = Ok(vec!["ok".to_string()]);
        assert_eq!(
            read_as(&pool, Some(WRITER), &call(ORG1, "writer")).await,
            ok
        );
        assert_eq!(read_as(&pool, Some(ADMIN), &call(ORG1, "writer")).await, ok);
        for (user, org, min) in [
            (WRITER, ORG1, "admin"),
            (WRITER, ORG2, "member"),
            (STRANGER, ORG1, "member"),
            (WRITER, ORG1, "bogus"),
        ] {
            let refused = read_as(&pool, Some(user), &call(org, min)).await;
            assert!(
                refused.as_ref().is_err_and(|e| e.contains("not allowed")),
                "{user} {org} {min}: {refused:?}"
            );
        }
        let anon = read_as(&pool, None, &call(ORG1, "member")).await;
        assert!(
            anon.as_ref().is_err_and(|e| e.contains("not allowed")),
            "{anon:?}"
        );
    })
    .await;
}

/// The members table guarded by the membership it lists: what `Rows<>` cannot express.
fn self_guarded() -> SchemaAst {
    parsed(vec![
        org_members(ranked(), json!({ "read": member_of(None) })),
        tiered_docs(),
    ])
}

#[tokio::test(flavor = "multi_thread")]
async fn a_members_table_guarded_by_its_own_membership_pushes_and_works() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &self_guarded()).await;
        seed(&pool).await;
        let teammates = "SELECT user_id::text FROM public.org_members ORDER BY user_id";
        let seen = read_as(&pool, Some(MEMBER), teammates)
            .await
            .expect("a member reads the table");
        assert_eq!(
            seen,
            [MEMBER, WRITER, ADMIN, ODD].map(String::from).to_vec()
        );
        assert_eq!(
            read_as(&pool, Some(OTHER_ORG), teammates).await,
            Ok(vec![OTHER_ORG.into()])
        );
        assert_eq!(read_as(&pool, Some(STRANGER), teammates).await, Ok(vec![]));
        // The same rule on the documents reads through the guarded table without recursion.
        assert_eq!(
            read_as(&pool, Some(MEMBER), TITLES).await,
            Ok(vec!["one".into()])
        );
    })
    .await;
}

/// The same shape written with `Rows<>` is what push refuses today.
#[test]
fn the_rows_version_of_that_guard_is_refused_and_points_at_member_of() {
    let rows = json!({ "type": "in", "column": "org_id", "source": {
        "kind": "rows", "table": "org_members", "column": "org_id",
        "where": { "type": "compare", "op": "eq",
                   "left": { "kind": "column", "name": "user_id" }, "right": { "kind": "authUid" } } } });
    let ast = parsed(vec![model(
        "OrgMember",
        "org_members",
        json!({ "id": key_field(), "user_id": field("uuid", "UUID"),
                "org_id": field("uuid", "UUID") }),
        json!({}),
        json!({ "read": rows }),
    )]);
    let message = match push::fresh_migration(&ast, "public", false) {
        Ok(_) => panic!("a members table reading itself was planned"),
        Err(e) => format!("{e:#}"),
    };
    assert!(message.contains("Access rules loop"), "{message}");
    assert!(
        message.contains("`membership`") && message.contains("`MemberOf<>`"),
        "{message}"
    );
}

#[test]
fn the_member_of_version_of_that_guard_plans() {
    push::fresh_migration(&self_guarded(), "public", false).expect("the guarded table plans");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_affordance_functions_answer_the_same_rule() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        let can = |verb: &str| {
            format!("SELECT can_{verb}_docs(d)::text FROM public.docs d WHERE d.title = 'one'")
        };
        // Reading `docs` is allowed to a writer; the affordance reports what they could do.
        for (user, verb, answer) in [
            (WRITER, "update", "true"),
            (WRITER, "delete", "false"),
            (ADMIN, "delete", "true"),
            (MEMBER, "update", "false"),
        ] {
            let got = read_as(&pool, Some(user), &can(verb)).await;
            assert_eq!(got, Ok(vec![answer.to_string()]), "{user} {verb}");
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_lookup_runs_once_per_query_not_per_row() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        let plan = read_as(&pool, Some(MEMBER), "EXPLAIN SELECT title FROM public.docs")
            .await
            .expect("explain")
            .join("\n");
        assert!(plan.contains("InitPlan"), "{plan}");
        assert!(
            !plan.contains("SubPlan"),
            "the lookup runs per row:\n{plan}"
        );
    })
    .await;
}

async fn function_exists(pool: &PgPool, signature: &str) -> bool {
    sqlx::query_scalar::<_, bool>("SELECT to_regprocedure($1) IS NOT NULL")
        .bind(signature)
        .fetch_one(pool)
        .await
        .expect("catalog")
}

async fn index_exists(pool: &PgPool, name: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = $1)",
    )
    .bind(name)
    .fetch_one(pool)
    .await
    .expect("catalog")
}

const GROUPS: &str = "_supatype.groups_of_org_members(text)";
const CHECK: &str = "_supatype.is_member_of_org_members(uuid, text)";
const LOOKUP_INDEX: &str = "idx_org_members_user_id_org_id_role_rls";

#[tokio::test(flavor = "multi_thread")]
async fn push_creates_the_functions_and_index_and_a_second_push_changes_nothing() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        assert!(function_exists(&pool, GROUPS).await);
        assert!(function_exists(&pool, CHECK).await);
        assert!(index_exists(&pool, LOOKUP_INDEX).await);
        let ast = standard();
        let again = push::prepare(&pool, &ast, "public").await.expect("plan");
        assert!(
            !again.has_changes(),
            "a second push wanted to change something"
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_membership_drops_both_functions_and_the_index() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        let plain = parsed(vec![
            org_members(json!(null), json!({ "read": { "type": "authenticated" } })),
            docs(json!({ "read": { "type": "authenticated" } })),
        ]);
        common::push_consenting(&pool, &plain)
            .await
            .expect("the plain schema pushes");
        assert!(!function_exists(&pool, GROUPS).await, "the lookup stayed");
        assert!(!function_exists(&pool, CHECK).await, "the check stayed");
        assert!(!index_exists(&pool, LOOKUP_INDEX).await, "the index stayed");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_functions_are_callable_by_the_api_roles_and_not_by_public() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        for role in ["anon", "authenticated", "service_role"] {
            for signature in [GROUPS, CHECK] {
                let allowed = sqlx::query_scalar::<_, bool>(
                    "SELECT has_function_privilege($1, $2, 'EXECUTE')",
                )
                .bind(role)
                .bind(signature)
                .fetch_one(&pool)
                .await
                .expect("privilege");
                assert!(allowed, "{role} cannot run {signature}");
            }
        }
        let public_holds = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) a
              WHERE p.oid = to_regprocedure($1) AND a.grantee = 0)",
        )
        .bind(GROUPS)
        .fetch_one(&pool)
        .await
        .expect("acl");
        assert!(!public_holds, "PUBLIC may still run the lookup");
    })
    .await;
}

/// Anonymous callers reach the lookup through a rule like `Any<[Public, MemberOf]>`, and the
/// missing grant would fail their whole query: here they simply have no groups.
#[tokio::test(flavor = "multi_thread")]
async fn anon_reads_a_public_or_member_rule_without_an_error() {
    common::with_integration_pool(|pool| async move {
        let either = json!({ "type": "any", "rules": [{ "type": "public" }, member_of(None)] });
        let ast = parsed(vec![
            org_members(ranked(), json!({ "read": { "type": "authenticated" } })),
            docs(json!({ "read": either })),
        ]);
        pushed(&pool, &ast).await;
        seed(&pool).await;
        assert_eq!(
            read_as(&pool, None, TITLES).await,
            Ok(vec!["one".into(), "two".into()])
        );
    })
    .await;
}

/// A member holding a role the schema does not list is no member at all: it fails closed for a
/// plain `MemberOf<"org_id">` read and for the check with no minimum, not only for ranked checks.
#[tokio::test(flavor = "multi_thread")]
async fn a_role_the_schema_does_not_list_is_no_member_even_with_no_minimum() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, &standard()).await;
        seed(&pool).await;
        assert_eq!(read_as(&pool, Some(ODD), TITLES).await, Ok(vec![]));
        let any = format!("SELECT _supatype.is_member_of_org_members('{ORG1}'::uuid)::text");
        assert_eq!(
            read_as(&pool, Some(ODD), &any).await,
            Ok(vec!["false".into()])
        );
        assert_eq!(
            read_as(&pool, Some(MEMBER), &any).await,
            Ok(vec!["true".into()])
        );
    })
    .await;
}

#[test]
fn a_channel_rule_cannot_use_it() {
    let channel = json!({
        "name": "Lobby", "pattern": "lobby", "params": [],
        "access": { "join": member_of(None) }
    });
    let src = json!({ "astVersion": 2, "models": [org_members(ranked(), json!({}))],
                      "channels": [channel] });
    let message = format!("{:#}", parser::parse(&src.to_string()).unwrap_err());
    assert!(
        message.contains("MemberOf") && message.contains("channel"),
        "{message}"
    );
}

// ---------------------------------------------------------------------------------------------
// The push role on Cloud
// ---------------------------------------------------------------------------------------------

/// A role shaped like a Cloud project's own: not a superuser, `BYPASSRLS`, owner of `public` and
/// `_supatype`, with `USAGE` on `auth` (which the platform's admin owns) but no `CREATE` there.
/// Returns its name and a pool connected as it.
async fn cloud_push_role(admin: &PgPool) -> (String, PgPool) {
    let role = common::ephemeral_name("cloud_push");
    common::exec(
        admin,
        &format!(
            "CREATE ROLE {role} LOGIN PASSWORD 'cloud' NOSUPERUSER BYPASSRLS;
             CREATE SCHEMA IF NOT EXISTS _supatype;
             ALTER SCHEMA public OWNER TO {role};
             ALTER SCHEMA _supatype OWNER TO {role};
             DO $grant$ BEGIN
               EXECUTE format('GRANT CREATE ON DATABASE %I TO {role}', current_database());
             END $grant$;
             CREATE SCHEMA IF NOT EXISTS auth;
             REVOKE CREATE ON SCHEMA auth FROM PUBLIC, {role};
             GRANT USAGE ON SCHEMA auth TO {role};"
        ),
    )
    .await
    .expect("create the Cloud push role");
    let options = admin.connect_options().as_ref().clone();
    let pool = PgPool::connect_with(options.username(&role).password("cloud"))
        .await
        .expect("connect as the Cloud push role");
    (role, pool)
}

/// A schema pushed by the Cloud role works for the callers, and a members table guarding itself
/// still reads without recursion there. Before the helpers moved to `_supatype` the push stopped
/// at `permission denied for schema auth`.
#[tokio::test(flavor = "multi_thread")]
async fn a_push_by_the_cloud_role_creates_the_helpers_and_the_self_guard_still_works() {
    common::with_integration_pool(|admin| async move {
        let (role, pool) = cloud_push_role(&admin).await;
        let pushed_as_cloud = common::push(&pool, &self_guarded()).await.map(|_| ());
        if pushed_as_cloud.is_ok() {
            seed(&admin).await;
        }
        let teammates = "SELECT user_id::text FROM public.org_members ORDER BY user_id";
        let member_sees = read_as(&admin, Some(MEMBER), teammates).await;
        let stranger_sees = read_as(&admin, Some(STRANGER), teammates).await;
        let docs_seen = read_as(&admin, Some(MEMBER), TITLES).await;
        pool.close().await;
        let _ = common::exec(
            &admin,
            &format!("DROP OWNED BY {role}; DROP ROLE IF EXISTS {role};"),
        )
        .await;

        pushed_as_cloud.expect("the Cloud role's push succeeds");
        assert_eq!(
            member_sees,
            Ok([MEMBER, WRITER, ADMIN, ODD].map(String::from).to_vec())
        );
        assert_eq!(stranger_sees, Ok(vec![]));
        assert_eq!(docs_seen, Ok(vec!["one".into()]));
    })
    .await;
}
