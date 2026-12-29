//! The inline companions of tier 1's field read functions, and the set helpers they call.
//!
//! `can_read_<table>__<column>` runs once per row, so a rule that reads another table cost a lookup
//! per row. Beside each such function the engine makes `_supatype.mask_inline_<hash>`, one
//! expression meaning the same, which `supatype_mask` places in the query so the other table is
//! read once per statement. These tests call both as the API roles do and compare every row's
//! answer, because a companion that answered differently would unmask a value or hide one, and
//! follow the companions through a schema's life, because a stale one must never be left to answer.

mod common;

use std::collections::BTreeSet;

use serde_json::{json, Value};
use sqlx::{PgConnection, PgPool};
use supatype_engine::introspector::fingerprint::ObjectKind;
use supatype_engine::ledger::reconcile::Action;
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push::{self, ApplyOptions};

const A: &str = "aaaaaaaa-0000-0000-0000-0000000000a1";
const B: &str = "bbbbbbbb-0000-0000-0000-0000000000b2";
/// Owns no team and belongs to none.
const EDITOR: &str = "cccccccc-0000-0000-0000-0000000000c3";

#[derive(Clone, Copy, Debug, PartialEq)]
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

fn uuid_key() -> Value {
    json!({ "kind": "uuid", "primaryKey": true, "naturalKey": true, "required": true,
            "annotations": { "db": { "pgType": "UUID", "unique": false } } })
}

fn user_id() -> Value {
    json!({ "kind": "uuid", "required": true,
            "annotations": { "db": { "pgType": "UUID", "unique": false, "authUserId": true } } })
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

fn rows(table: &str, key: &str, filter: Option<Value>) -> Value {
    let mut source = json!({ "kind": "rows", "table": table, "column": key });
    if let Some(filter) = filter {
        source["where"] = filter;
    }
    source
}

fn in_rows(column: &str, table: &str, key: &str, filter: Option<Value>) -> Value {
    json!({ "type": "in", "column": column, "source": rows(table, key, filter) })
}

fn owner(field: &str) -> Value {
    json!({ "type": "owner", "field": field })
}

fn admin() -> Value {
    json!({ "type": "role", "roles": ["admin"] })
}

fn eq(column: &str, right: Value) -> Value {
    json!({ "type": "compare", "op": "eq",
            "left": { "kind": "column", "name": column }, "right": right })
}

fn literal(value: Value) -> Value {
    json!({ "kind": "literal", "value": value })
}

fn not(rule: Value) -> Value {
    json!({ "type": "not", "rule": rule })
}

fn my_teams() -> Value {
    in_rows("team_id", "mi_team", "id", None)
}

/// The staff's masked columns, each with the read rule it is named for.
fn staff_rules() -> Vec<(&'static str, Value)> {
    vec![
        ("in_rows", my_teams()),
        ("same_rule", my_teams()),
        (
            "exists_rows",
            json!({ "type": "exists", "source": rows("mi_team", "id", None) }),
        ),
        ("owner_through", owner("team")),
        (
            "in_filtered",
            in_rows(
                "team_id",
                "mi_team",
                "id",
                Some(eq("name", literal(json!("Red")))),
            ),
        ),
        (
            "in_owned_filter",
            in_rows("project_id", "mi_project", "id", Some(owner("team"))),
        ),
        (
            "mixed",
            json!({ "type": "any", "rules": [
                admin(),
                { "type": "all", "rules": [
                    not(my_teams()),
                    eq("name", literal(json!("Ben's"))),
                    { "type": "nullCheck", "operand": { "kind": "column", "name": "team_id" },
                      "isNull": false }
                ] }
            ] }),
        ),
        ("not_mine", not(my_teams())),
        ("not_owner", not(owner("team"))),
        ("member", json!({ "type": "memberOf", "column": "team_id" })),
        ("managed", in_rows("manager_id", "mi_staff", "id", None)),
        (
            "managed_by_ann",
            in_rows(
                "manager_id",
                "mi_staff",
                "id",
                Some(eq("name", literal(json!("Ann")))),
            ),
        ),
        (
            "managed_by_managed",
            in_rows(
                "manager_id",
                "mi_staff",
                "id",
                Some(in_rows("manager_id", "mi_staff", "id", None)),
            ),
        ),
        (
            "not_managed",
            not(in_rows("manager_id", "mi_staff", "id", None)),
        ),
    ]
}

/// Teams only their owner reads, projects, and staff everyone reads with the masked columns `rules`
/// gives. A team has a `team_id` too, naming another team, so that a rule through a staff row's own
/// `team_id` shows whether it is the row's that is compared.
fn fixture_with(rules: &[(&str, Value)]) -> Value {
    let team = model(
        "MiTeam",
        "mi_team",
        json!({ "id": uuid_key(), "name": column("text", "TEXT"),
                "code": column("integer", "INTEGER"), "owner_id": user_id(),
                "team_id": column("uuid", "UUID") }),
        json!({ "read": owner("owner_id") }),
    );
    let project = model(
        "MiProject",
        "mi_project",
        json!({ "id": uuid_key(), "team": belongs_to("MiTeam", "team_id") }),
        json!({ "read": { "type": "public" } }),
    );
    let mut member = model(
        "MiMember",
        "mi_member",
        json!({ "id": uuid_key(), "user_id": column("uuid", "UUID"),
                "team_id": column("uuid", "UUID") }),
        json!({ "read": { "type": "private" } }),
    );
    member["options"]["membership"] = json!({ "user": "user_id", "group": "team_id" });
    let mut fields = json!({
        "id": uuid_key(), "name": column("text", "TEXT"),
        "team": belongs_to("MiTeam", "team_id"),
        "project_id": column("uuid", "UUID"), "manager_id": column("uuid", "UUID"),
        "team_code": column("integer", "INTEGER")
    });
    let mut access = json!({});
    for (name, rule) in rules {
        fields[*name] = column("integer", "INTEGER");
        access[*name] = json!({ "read": rule });
    }
    let staff = model(
        "MiStaff",
        "mi_staff",
        fields,
        json!({ "read": { "type": "public" }, "fields": access }),
    );
    json!({ "astVersion": 2, "models": [team, project, member, staff] })
}

fn parsed(doc: &Value) -> SchemaAst {
    parser::parse(&doc.to_string()).expect("the fixture parses")
}

fn with_rules(rules: &[(&str, Value)]) -> SchemaAst {
    parsed(&fixture_with(rules))
}

/// Alice's team Red and Bob's Blue, a project in each, and staff in Red, in Blue and in no team.
const SEED: &str = "
    INSERT INTO public.mi_team (id, name, code, owner_id) VALUES
      ('11111111-0000-0000-0000-000000000001', 'Red', 1, '{A}'),
      ('22222222-0000-0000-0000-000000000002', 'Blue', 2, '{B}');
    UPDATE public.mi_team SET team_id = CASE name WHEN 'Red' THEN id END WHERE true;
    INSERT INTO public.mi_project (id, team_id) SELECT id, id FROM public.mi_team;
    INSERT INTO public.mi_member (id, user_id, team_id)
      SELECT gen_random_uuid(), '{A}', id FROM public.mi_team WHERE name = 'Blue';
    INSERT INTO public.mi_staff (id, name, team_id, project_id, manager_id, team_code) VALUES
      ('00000000-0000-0000-0000-000000000001', 'Ann', '11111111-0000-0000-0000-000000000001',
       '11111111-0000-0000-0000-000000000001', NULL, 1),
      ('00000000-0000-0000-0000-000000000002', 'Ben''s', '22222222-0000-0000-0000-000000000002',
       '22222222-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001', 2),
      ('00000000-0000-0000-0000-000000000003', 'Cat', NULL, NULL,
       '00000000-0000-0000-0000-000000000003', NULL);";

async fn pushed(pool: &PgPool, tier: Tier, ast: &SchemaAst) {
    if tier == Tier::Extension {
        assert!(
            common::mask_extension_available(pool).await,
            "tier 1 needs supatype_mask"
        );
    }
    push_all(pool, ast).await;
    common::exec(pool, &SEED.replace("{A}", A).replace("{B}", B))
        .await
        .expect("seed");
}

/// A push of `ast`, consenting to what it asks about, as a migration that drops a column must.
async fn push_all(pool: &PgPool, ast: &SchemaAst) {
    let options = ApplyOptions {
        overwrite_drift: true,
        ..common::consenting()
    };
    common::push_with(pool, ast, options)
        .await
        .unwrap_or_else(|e| panic!("the push applies: {e:#}"));
}

/// What a push of `ast` would change, as `Action key`.
async fn changes(pool: &PgPool, ast: &SchemaAst) -> Vec<String> {
    let plan = push::prepare(pool, ast, "public").await.expect("plan");
    plan.reconcile
        .actions
        .iter()
        .filter(|a| a.is_change())
        .map(|a| format!("{} {}", verb(a), a.key().name))
        .collect()
}

fn verb(action: &Action) -> String {
    let shown = format!("{action:?}");
    let end = shown.find(' ').unwrap_or(shown.len());
    shown[..end].to_string()
}

/// `team.code`, which `code_rule`'s column reads, as a bigint rather than an integer.
fn retyped(rules: &[(&str, Value)]) -> SchemaAst {
    let mut doc = fixture_with(rules);
    doc["models"][0]["fields"]["code"] = column("bigInt", "BIGINT");
    parsed(&doc)
}

fn code_rule() -> [(&'static str, Value); 1] {
    [("by_code", in_rows("team_code", "mi_team", "code", None))]
}

/// The key a rule reads changing type gives its set helper another return type, which `CREATE OR
/// REPLACE` refuses.
async fn a_source_key_changes_type(tier: Tier) {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, tier, &with_rules(&code_rule())).await;
        let after = retyped(&code_rule());
        push_all(&pool, &after).await;
        assert_eq!(changes(&pool, &after).await, Vec::<String>::new());
    })
    .await;
}

#[tokio::test]
async fn a_source_key_changes_type_tier_one() {
    a_source_key_changes_type(Tier::Extension).await;
}

#[tokio::test]
async fn a_source_key_changes_type_tier_two() {
    a_source_key_changes_type(Tier::Views).await;
}

/// Studio shows a Studio user the members table the app's rules hide from them, and must not make
/// them a member by it. It takes a lookup whose owner policies apply to, as a plain role's push leaves.
async fn studio_makes_no_member(tier: Tier, staff: &'static str) {
    common::with_integration_pool(|pool| async move {
        let rule = json!({ "type": "memberOf", "column": "team_id" });
        pushed(&pool, tier, &with_rules(&[("member", rule)])).await;
        common::exec(&pool, "UPDATE public.mi_staff SET member = 7 WHERE true")
            .await
            .expect("fill the masked column");
        let owner = common::ephemeral_name("plain_owner");
        common::exec(
            &pool,
            &format!(
                "CREATE ROLE {owner};
                 GRANT authenticated TO {owner};
                 GRANT USAGE, CREATE ON SCHEMA _supatype TO {owner};
                 GRANT SELECT ON public.mi_member TO {owner};
                 ALTER FUNCTION _supatype.groups_of_mi_member(text) OWNER TO {owner};"
            ),
        )
        .await
        .expect("hand the lookup to a plain role");
        let mut conn = as_caller(&pool, &claims(Some(A), Some("read"))).await;
        let shown: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT name FROM (SELECT name, member FROM {staff} OFFSET 0) s WHERE member IS NOT NULL"
        ))
        .fetch_all(&mut *conn)
        .await
        .expect("read the masked column");
        conn.rollback().await.expect("roll back");
        common::exec(&pool, &format!("REASSIGN OWNED BY {owner} TO CURRENT_USER; DROP OWNED BY {owner}; DROP ROLE {owner}"))
            .await
            .expect("drop the plain role");
        assert_eq!(shown, Vec::<String>::new());
    })
    .await;
}

#[tokio::test]
async fn studio_makes_no_member_tier_one() {
    studio_makes_no_member(Tier::Extension, "public.mi_staff").await;
}

#[tokio::test]
async fn studio_makes_no_member_tier_two() {
    studio_makes_no_member(Tier::Views, "api.mi_staff").await;
}

/// `field`, declared as renamed from `from`.
fn renamed(mut field: Value, from: &str) -> Value {
    field["annotations"]["db"]["renamedFrom"] = json!(from);
    field
}

// ---------------------------------------------------------------------------------------------
// What is emitted: no database
// ---------------------------------------------------------------------------------------------

fn emitted(rules: &[(&str, Value)]) -> String {
    emitted_for(&fixture_with(rules))
}

fn emitted_for(doc: &Value) -> String {
    supatype_engine::generator::sql::mask_inline::generate(&parsed(doc), "public")
}

/// One rule's helper, companion and owner block, whole. The companion's name is the hash of the
/// read function's body, which `the_companions_answer_as_the_read_functions` takes from the
/// catalog.
#[test]
fn an_in_rows_rule_is_emitted_as_a_set_helper_and_one_expression() {
    let sql = emitted(&[("in_rows", my_teams())]);
    let name = |prefix: &str| {
        let rest = &sql[sql.find(prefix).expect("named")..];
        rest[..rest.find('"').expect("quoted")].to_string()
    };
    let (set, inline) = (name("rule_set_"), name("mask_inline_"));
    assert_eq!(set.len(), "rule_set_".len() + 12);
    assert_eq!(inline.len(), "mask_inline_".len() + 32);
    let expected = format!(
        r#"CREATE OR REPLACE FUNCTION "_supatype"."{set}"() RETURNS SETOF "public"."mi_team"."id"%TYPE
  LANGUAGE sql STABLE SECURITY INVOKER
  SET search_path = pg_catalog, pg_temp SET supatype.in_rule = 'on' AS $rule$
    SELECT "mi_team"."id" FROM "public"."mi_team";
  $rule$;
REVOKE ALL ON FUNCTION "_supatype"."{set}"() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."{set}"() TO anon, authenticated, service_role;

CREATE OR REPLACE FUNCTION "_supatype"."{inline}"("mi_staff" "public"."mi_staff")
  RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER AS $mask$
    SELECT COALESCE((COALESCE("mi_staff"."team_id" IN (SELECT "_supatype"."{set}"()), false)), false)
  $mask$;
REVOKE ALL ON FUNCTION "_supatype"."{inline}"("public"."mi_staff") FROM PUBLIC;
GRANT EXECUTE ON FUNCTION "_supatype"."{inline}"("public"."mi_staff") TO anon, authenticated, service_role;

"#
    );
    assert!(
        sql.starts_with(&expected),
        "{sql}\n--- expected\n{expected}"
    );
    assert!(
        sql[expected.len()..].starts_with("DO $mask_inline_owner$"),
        "{sql}"
    );
}

/// No body names a relation: what a companion reads of another table it asks of a helper.
#[test]
fn no_companion_names_a_relation() {
    let sql = emitted(&staff_rules());
    let bodies: Vec<&str> = sql.split("$mask$").skip(1).step_by(2).collect();
    assert_eq!(
        bodies.len(),
        staff_rules().len() - 1,
        "same_rule shares one"
    );
    for body in bodies {
        assert!(!body.contains("FROM \""), "{body}");
        assert!(!body.contains("\"public\""), "{body}");
    }
}

/// The rules a companion could answer differently, or could not be made for, get none, and nor does
/// a rule that reads no other table: the extension then calls the read function.
#[test]
fn a_rule_with_any_doubt_gets_no_companion() {
    let handle = Some(eq("handle", literal(json!("red"))));
    let unknown = in_rows("team_id", "mi_team", "id", handle);
    let nested = json!({ "type": "any", "rules": [admin(), not(unknown.clone())] });
    let bare = json!({ "type": "nullCheck", "operand": { "kind": "column", "name": "team_id" },
                       "isNull": true });
    for (why, rule) in [
        ("a filter on a column of no known type", unknown),
        ("the same inside other rules", nested),
        ("roles", admin()),
        ("the row's own columns", bare),
    ] {
        assert_eq!(emitted(&[("c", rule)]), "", "{why}");
    }
}

/// A filter comparing a column of an extension's type reads its operator through the caller's
/// `search_path`, which a helper does not have: `citext` would compare as `text`, by case.
#[test]
fn a_filter_on_an_extensions_type_gets_no_companion() {
    let filter = Some(eq("handle", literal(json!("red"))));
    let mut doc = fixture_with(&[("c", in_rows("team_id", "mi_team", "id", filter))]);
    let mut emitted_with = |handle: Value| {
        doc["models"][0]["fields"]["handle"] = handle;
        emitted_for(&doc)
    };
    assert_ne!(emitted_with(column("text", "TEXT")), "");
    let citext = json!({ "kind": "custom", "plugin": "p", "fieldType": "handle", "tsType": "string",
                         "required": false,
                         "annotations": { "db": { "pgType": "CITEXT", "unique": false } } });
    assert_eq!(emitted_with(citext), "");
}

/// A helper returning a link is named for the type of the key it holds, whatever that type is.
#[test]
fn a_helper_returning_a_link_is_named_for_its_keys_type() {
    let helper = |key: &str, (kind, pg_type): (&str, &str)| {
        let mut doc = fixture_with(&[("c", in_rows("team_id", "mi_team", "day_id", None))]);
        keyed_by(&mut doc, key, (kind, pg_type));
        doc["models"][0]["fields"]["day"] = belongs_to("MiDay", "day_id");
        doc["models"][3]["fields"]["team_id"] = column(kind, pg_type);
        without(&mut doc, 3, "team");
        let sql = emitted_for(&doc);
        let at = sql.find("rule_set_").expect("a helper");
        sql[at..at + "rule_set_".len() + 12].to_string()
    };
    let (date, timestamp) = (("date", "DATE"), ("timestamp", "TIMESTAMP"));
    assert_ne!(helper("id", date), helper("id", timestamp));
    let (integer, big) = (("integer", "INTEGER"), ("bigInt", "BIGINT"));
    assert_ne!(helper("day", integer), helper("day", big));
}

/// Takes the field `name` off the fixture's model at `index`.
fn without(doc: &mut Value, index: usize, name: &str) {
    let fields = doc["models"][index]["fields"].as_object_mut().unwrap();
    fields.remove(name).expect("the fixture has it");
}

/// Adds the model `MiDay`, keyed by a column of the given name and type.
fn keyed_by(doc: &mut Value, name: &str, (kind, pg_type): (&str, &str)) {
    let mut key = column(kind, pg_type);
    key["primaryKey"] = json!(true);
    key["required"] = json!(true);
    let read = json!({ "read": { "type": "public" } });
    let day = model("MiDay", "mi_day", json!({ name: key }), read);
    doc["models"].as_array_mut().unwrap().push(day);
}

/// A column with only a write rule is read by everyone, and a write function is never inlined.
#[test]
fn a_write_rule_gets_no_companion() {
    let mut doc = fixture_with(&[("c", my_teams())]);
    doc["models"][3]["annotations"]["platform"]["access"]["fields"]["c"] =
        json!({ "write": my_teams() });
    assert_eq!(emitted_for(&doc), "");
}

// ---------------------------------------------------------------------------------------------
// What they answer
// ---------------------------------------------------------------------------------------------

/// The companion each read function's body names, where there is one, by masked column.
const COMPANIONS: &str = "
    SELECT split_part(r.proname, '__', 2) AS col, r.proname::text AS reader, c.proname::text AS inline
      FROM pg_proc r
      LEFT JOIN pg_proc c ON c.pronamespace = '_supatype'::regnamespace
       AND c.proargtypes = r.proargtypes
       AND c.proname = 'mask_inline_'
           || left(encode(sha256(convert_to(r.prosrc, 'UTF8')), 'hex'), 32)
     WHERE r.pronamespace = 'public'::regnamespace AND r.proname LIKE 'can\\_read\\_%\\_\\_%'
     ORDER BY 1";

async fn companions(pool: &PgPool) -> Vec<(String, String, Option<String>)> {
    sqlx::query_as(COMPANIONS)
        .fetch_all(pool)
        .await
        .expect("read the companions")
}

/// The staff `function` admits for a caller, by name, or why it could not say. The rows are read as
/// the superuser and handed over: a caller's own whole-row reference to the table is masked, which
/// would ask every column's rule and not only `function`'s.
async fn admitted(
    pool: &PgPool,
    (role, claims): (&str, &Value),
    function: &str,
) -> Result<Vec<String>, String> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(claims.to_string())
        .execute(&mut *tx)
        .await
        .expect("set the claims");
    let rows: Value = sqlx::query_scalar("SELECT jsonb_agg(to_jsonb(s)) FROM public.mi_staff s")
        .fetch_one(&mut *tx)
        .await
        .expect("read the rows");
    sqlx::raw_sql(&format!("SET LOCAL ROLE {role}"))
        .execute(&mut *tx)
        .await
        .expect("assume the role");
    let answers: Vec<(String, Option<bool>)> = sqlx::query_as(&format!(
        "SELECT s.name, {function}(s) FROM jsonb_populate_recordset(NULL::public.mi_staff, $1) s
          ORDER BY s.name"
    ))
    .bind(rows)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    let _ = tx.rollback().await;
    assert!(answers.iter().all(|a| a.1.is_some()), "{function} is NULL");
    Ok(answers
        .into_iter()
        .filter(|a| a.1 == Some(true))
        .map(|a| a.0)
        .collect())
}

fn claims(sub: Option<&str>, studio: Option<&str>) -> Value {
    let mut claims = json!({ "role": "authenticated" });
    if let Some(sub) = sub {
        claims["sub"] = json!(sub);
    }
    if let Some(level) = studio {
        claims["supatype_studio"] = json!(level);
    }
    claims
}

/// Whom each rule shows, for Alice, Bob and a user of no team, in the order of [`staff_rules`].
/// Alice owns Red and is a member of Blue; Bob owns Blue.
fn expected() -> Vec<(&'static str, [Vec<&'static str>; 3])> {
    let all = vec!["Ann", "Ben's", "Cat"];
    vec![
        ("in_rows", [vec!["Ann"], vec!["Ben's"], vec![]]),
        ("same_rule", [vec!["Ann"], vec!["Ben's"], vec![]]),
        ("exists_rows", [all.clone(), all.clone(), vec![]]),
        ("owner_through", [vec!["Ann"], vec!["Ben's"], vec![]]),
        ("in_filtered", [vec!["Ann"], vec![], vec![]]),
        ("in_owned_filter", [vec!["Ann"], vec!["Ben's"], vec![]]),
        ("mixed", [vec!["Ben's"], vec![], vec!["Ben's"]]),
        (
            "not_mine",
            [vec!["Ben's", "Cat"], vec!["Ann", "Cat"], all.clone()],
        ),
        ("not_owner", [vec!["Ben's", "Cat"], vec!["Ann", "Cat"], all]),
        ("member", [vec!["Ben's"], vec![], vec![]]),
        ("managed", [(); 3].map(|()| vec!["Ben's", "Cat"])),
        ("managed_by_ann", [(); 3].map(|()| vec!["Ben's"])),
        ("managed_by_managed", [(); 3].map(|()| vec!["Cat"])),
        ("not_managed", [(); 3].map(|()| vec!["Ann"])),
    ]
}

/// Every companion answers, for every row and every caller, what its read function answers: two
/// owners, a user of no team, each of them in Studio, whose wider read of the teams must not widen
/// a rule, and the anonymous and service roles.
#[tokio::test]
async fn the_companions_answer_as_the_read_functions() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Extension, &with_rules(&staff_rules())).await;
        // The image grants it every table; a database made here has only what the push gives.
        common::exec(
            &pool,
            "GRANT SELECT ON ALL TABLES IN SCHEMA public TO service_role",
        )
        .await
        .expect("the image's own grant");
        let found = companions(&pool).await;
        assert_eq!(found.len(), staff_rules().len());
        for (column, shown) in expected() {
            let (_, reader, inline) = found.iter().find(|f| f.0 == column).expect("ruled");
            let inline = inline
                .as_deref()
                .unwrap_or_else(|| panic!("{column} has no companion"));
            let (reader, inline) = (
                format!("public.\"{reader}\""),
                format!("_supatype.\"{inline}\""),
            );
            for (sub, expected) in [A, B, EDITOR].into_iter().zip(&shown) {
                for studio in [None, Some("read"), Some("write")] {
                    let caller = ("authenticated", &claims(Some(sub), studio));
                    for function in [&reader, &inline] {
                        let names = admitted(&pool, caller, function).await;
                        let names = names.unwrap_or_else(|e| panic!("{function} {sub}: {e}"));
                        assert_eq!(&names, expected, "{function} {sub} {studio:?}");
                    }
                }
            }
            for role in ["service_role", "anon"] {
                let caller = (role, &json!({ "role": role }));
                let main = admitted(&pool, caller, &reader).await;
                let inlined = admitted(&pool, caller, &inline).await;
                assert_eq!(main, inlined, "{column} as {role}");
                assert_eq!(
                    main.is_ok(),
                    role == "service_role" || column == "member" || column.contains("managed"),
                    "{column} as {role}: {main:?}"
                );
            }
        }
    })
    .await;
}

/// A masked read through the extension answers as the rules say, whichever way it asks.
#[tokio::test]
async fn a_masked_read_shows_what_the_rules_say() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Extension, &with_rules(&staff_rules())).await;
        common::exec(&pool, &fill_sql())
            .await
            .expect("fill the masked columns");
        for (i, sub) in [A, B, EDITOR].into_iter().enumerate() {
            let mut conn = as_caller(&pool, &claims(Some(sub), Some("read"))).await;
            for (column, shown) in expected() {
                let names: Vec<String> = sqlx::query_scalar(&format!(
                    "SELECT q.name FROM (SELECT name, {column} AS v FROM public.mi_staff) q
                      WHERE q.v IS NOT NULL ORDER BY name"
                ))
                .fetch_all(&mut *conn)
                .await
                .expect("read the masked column");
                assert_eq!(names, shown[i], "{column} {sub}");
            }
        }
    })
    .await;
}

/// Stores something in every masked column, so that a NULL read back is the mask's.
fn fill_sql() -> String {
    let fill: Vec<String> = staff_rules()
        .iter()
        .map(|r| format!("{} = 7", r.0))
        .collect();
    format!("UPDATE public.mi_staff SET {} WHERE true", fill.join(", "))
}

/// Twenty thousand staff over two hundred teams, beside the few of [`SEED`]: every fourth team is
/// Alice's and the next Bob's, some staff are in no team, and some have a manager who is gone.
const CROWD: &str = "
    INSERT INTO public.mi_team (id, name, code, owner_id, team_id)
      SELECT md5('team' || n)::uuid, 'Team ' || n, n,
             CASE n % 4 WHEN 0 THEN '{A}' WHEN 1 THEN '{B}' ELSE md5('owner' || n) END::uuid,
             CASE n % 3 WHEN 0 THEN md5('team' || n)::uuid END
        FROM generate_series(1, 198) n;
    INSERT INTO public.mi_project (id, team_id)
      SELECT id, id FROM public.mi_team WHERE name LIKE 'Team %';
    INSERT INTO public.mi_member (id, user_id, team_id)
      SELECT gen_random_uuid(), '{A}', id FROM public.mi_team WHERE code % 5 = 0;
    INSERT INTO public.mi_staff (id, name, team_id, project_id, manager_id)
      SELECT md5('staff' || n)::uuid, 'Staff ' || n,
             CASE WHEN n % 220 BETWEEN 1 AND 198 THEN md5('team' || n % 220)::uuid END,
             md5('team' || n % 230)::uuid,
             CASE n % 3 WHEN 0 THEN NULL WHEN 1 THEN md5('staff' || n / 2)::uuid
                        ELSE md5('gone')::uuid END
        FROM generate_series(1, 19997) n;";

/// The rules [`a_large_read_goes_through_the_companions`] reads, one of each way to ask another table:
/// calling a function twenty thousand times is slow, which is why there are companions.
const ASKED_OF_THE_CROWD: [&str; 6] = [
    "in_rows",
    "exists_rows",
    "owner_through",
    "mixed",
    "member",
    "managed_by_managed",
];

/// Whether this image's extension places companions in the query. Asked of a table, a predicate and
/// a companion made here by hand, so a companion of the engine's that is not taken can never pass
/// for an extension that takes none.
async fn extension_inlines(pool: &PgPool) -> bool {
    let probe = "
        CREATE TABLE public.probe (a integer);
        INSERT INTO public.probe VALUES (1);
        ANALYZE public.probe;
        CREATE FUNCTION public.probe_read(probe public.probe) RETURNS boolean
          LANGUAGE sql STABLE COST 1000000 AS 'SELECT (SELECT true) FROM (SELECT 1) AS one';
        SECURITY LABEL FOR supatype ON COLUMN public.probe.a IS 'MASK READ public.probe_read';
        DO $$ BEGIN EXECUTE format(
          'CREATE FUNCTION _supatype.%I(probe public.probe) RETURNS boolean LANGUAGE sql STABLE
             AS ''SELECT true''',
          (SELECT 'mask_inline_' || left(encode(sha256(convert_to(prosrc, 'UTF8')), 'hex'), 32)
             FROM pg_proc WHERE proname = 'probe_read'));
        END $$;
        GRANT SELECT ON public.probe TO authenticated;
        GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA _supatype TO authenticated;
        GRANT EXECUTE ON FUNCTION public.probe_read(public.probe) TO authenticated;";
    common::exec(pool, probe).await.expect("make the probe");
    let mut conn = as_caller(pool, &claims(None, None)).await;
    !plan(&mut conn, "SELECT a FROM public.probe")
        .await
        .contains("probe_read")
}

/// A transaction of the `authenticated` role's, with these claims.
async fn as_caller(pool: &PgPool, claims: &Value) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(claims.to_string())
        .execute(&mut *tx)
        .await
        .expect("set the claims");
    sqlx::raw_sql("SET LOCAL ROLE authenticated")
        .execute(&mut *tx)
        .await
        .expect("assume the role");
    tx
}

async fn plan(conn: &mut PgConnection, query: &str) -> String {
    let lines: Vec<String> = sqlx::query_scalar(&format!("EXPLAIN (VERBOSE, COSTS OFF) {query}"))
        .fetch_all(conn)
        .await
        .unwrap_or_else(|e| panic!("explain {query}: {e}"));
    lines.join("\n")
}

/// Reads one masked column of the whole table as a caller, and says whose it was shown.
async fn shown_of_all(pool: &PgPool, column: &str, claims: &Value, inlines: bool) -> Vec<String> {
    let mut conn = as_caller(pool, claims).await;
    let all = format!("SELECT name, {column} AS v FROM public.mi_staff");
    let reader = format!("can_read_mi_staff__{column}");
    if inlines {
        let whole = plan(&mut conn, &all).await;
        assert!(!whole.contains(&reader), "{column} is called:\n{whole}");
        let once = match column {
            "exists_rows" | "member" => "InitPlan",
            _ => "hashed SubPlan",
        };
        assert!(whole.contains(once), "{column}:\n{whole}");
    }
    let one = plan(&mut conn, &format!("{all} WHERE id = '{A}'")).await;
    assert!(one.contains(&reader), "{column} by key:\n{one}");
    assert!(!one.contains("rule_set_"), "{column} by key:\n{one}");
    sqlx::query_scalar(&format!(
        "SELECT q.name FROM ({all}) q WHERE q.v IS NOT NULL ORDER BY q.name"
    ))
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_else(|e| panic!("read {column}: {e}"))
}

/// [`SEED`] and [`CROWD`], every masked column filled, and analyzed, without which the extension takes
/// a table for one too large to read whole.
async fn crowded(pool: &PgPool) {
    pushed(pool, Tier::Extension, &with_rules(&staff_rules())).await;
    let crowd = CROWD.replace("{A}", A).replace("{B}", B);
    for sql in [crowd.as_str(), &fill_sql(), "ANALYZE"] {
        common::exec(pool, sql).await.expect("fill the tables");
    }
}

/// Over a large analyzed table the extension reads each rule through its companion, shows an app
/// user and a Studio user exactly the rows the read function admits, and goes on calling the
/// function for a read by primary key. The rows are compared on every image; how they were planned
/// only on one whose extension takes companions at all.
#[tokio::test]
async fn a_large_read_goes_through_the_companions() {
    common::with_integration_pool(|pool| async move {
        crowded(&pool).await;
        let inlines = extension_inlines(&pool).await;
        if !inlines {
            eprintln!("SKIP the plans: this image's supatype_mask takes no companions");
        }
        for column in ASKED_OF_THE_CROWD {
            for studio in [None, Some("read")] {
                let claims = claims(Some(A), studio);
                let shown = shown_of_all(&pool, column, &claims, inlines).await;
                let reader = format!("public.can_read_mi_staff__{column}");
                let admitted = admitted(&pool, ("authenticated", &claims), &reader).await;
                let admitted = admitted.unwrap_or_else(|e| panic!("{reader}: {e}"));
                let (many, of) = (shown.len(), admitted.len());
                assert!(
                    shown == admitted,
                    "{column} {studio:?}: {many} shown, {of} admitted"
                );
                let some = column == "exists_rows" || (1..20_000).contains(&many);
                assert!(some, "{column} tells rows apart: {many}");
            }
        }
    })
    .await;
}

/// What the extension requires of a companion before it trusts one, and what keeps anyone else
/// from calling one or its helpers.
#[tokio::test]
async fn a_companion_is_what_the_extension_takes() {
    common::with_integration_pool(|pool| async move {
        pushed(&pool, Tier::Extension, &with_rules(&staff_rules())).await;
        let other = common::ephemeral_name("mi_owner");
        // Another role made the read function first, and a replacement leaves it the owner.
        common::exec(
            &pool,
            &format!(
                "CREATE ROLE {other} NOLOGIN;
             ALTER FUNCTION public.can_read_mi_staff__in_rows(public.mi_staff) OWNER TO {other}"
            ),
        )
        .await
        .expect("give the function another owner");
        let mut rules = staff_rules();
        rules.push(("one_more", admin()));
        push_all(&pool, &with_rules(&rules)).await;
        let faults: Vec<String> = sqlx::query_scalar(
            "SELECT p.proname::text FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang
              WHERE p.pronamespace = '_supatype'::regnamespace
                AND (p.proname LIKE 'mask\\_inline\\_%' OR p.proname LIKE 'rule\\_set\\_%')
                AND (l.lanname <> 'sql' OR p.provolatile <> 's' OR p.prosecdef
                     OR (p.proname LIKE 'mask%') <> (p.proconfig IS NULL)
                     OR (p.proname LIKE 'mask%' AND (p.pronargs <> 1
                         OR p.proargnames[1] <> 'mi_staff' OR p.prorettype <> 'boolean'::regtype))
                     OR NOT has_function_privilege('anon', p.oid, 'EXECUTE')
                     OR NOT has_function_privilege('authenticated', p.oid, 'EXECUTE')
                     OR NOT has_function_privilege('service_role', p.oid, 'EXECUTE')
                     OR EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl,
                          acldefault('f', p.proowner))) a WHERE a.grantee = 0))",
        )
        .fetch_all(&pool)
        .await
        .expect("read the functions");
        assert_eq!(faults, Vec::<String>::new());
        let owners: Vec<(String, bool)> = sqlx::query_as(&format!(
            "SELECT f.col, (SELECT proowner FROM pg_proc WHERE proname = f.reader)
                         = (SELECT proowner FROM pg_proc WHERE proname = f.inline)
               FROM ({COMPANIONS}) f WHERE f.inline IS NOT NULL AND f.col <> 'same_rule'"
        ))
        .fetch_all(&pool)
        .await
        .expect("read the owners");
        assert_eq!(owners.len(), staff_rules().len() - 1);
        assert!(owners.iter().all(|o| o.1), "{owners:?}");
        common::exec(
            &pool,
            &format!("DROP OWNED BY {other} CASCADE; DROP ROLE {other}"),
        )
        .await
        .expect("take the role away");
    })
    .await;
}

// ---------------------------------------------------------------------------------------------
// Their life
// ---------------------------------------------------------------------------------------------

/// Every companion and set helper there is, by name.
async fn made(pool: &PgPool) -> BTreeSet<String> {
    sqlx::query_scalar::<_, String>(
        "SELECT proname::text FROM pg_proc WHERE pronamespace = '_supatype'::regnamespace
            AND (proname LIKE 'mask\\_inline\\_%' OR proname LIKE 'rule\\_set\\_%')",
    )
    .fetch_all(pool)
    .await
    .expect("list the functions")
    .into_iter()
    .collect()
}

/// After a push of `ast` under tier 1: the companions there are exactly those of the read functions
/// there are, the helpers exactly those they call, and another push has nothing to do.
async fn settled(pool: &PgPool, ast: &SchemaAst, with_companion: &[&str]) {
    let found = companions(pool).await;
    let having: Vec<&str> = found
        .iter()
        .filter(|f| f.2.is_some())
        .map(|f| f.0.as_str())
        .collect();
    assert_eq!(having, with_companion, "{found:?}");
    let mut wanted: BTreeSet<String> = found.into_iter().filter_map(|f| f.2).collect();
    let called: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT m[1] FROM pg_proc p, regexp_matches(p.prosrc, 'rule_set_[0-9a-f]+', 'g') m
          WHERE p.proname LIKE 'mask\\_inline\\_%'",
    )
    .fetch_all(pool)
    .await
    .expect("read the helpers called");
    wanted.extend(called);
    assert_eq!(
        made(pool).await,
        wanted,
        "one was left behind, or never made"
    );
    assert_eq!(changes(pool, ast).await, Vec::<String>::new());
}

fn two_rules() -> Vec<(&'static str, Value)> {
    vec![
        ("exists_rows", staff_rules()[2].1.clone()),
        ("in_rows", my_teams()),
    ]
}

#[tokio::test]
async fn companions_follow_their_rules() {
    common::with_integration_pool(|pool| async move {
        let first = with_rules(&two_rules());
        pushed(&pool, Tier::Extension, &first).await;
        settled(&pool, &first, &["exists_rows", "in_rows"]).await;
        let before = made(&pool).await;

        let mut rules = two_rules();
        rules[1].1 = staff_rules()[4].1.clone();
        let changed = with_rules(&rules);
        push_all(&pool, &changed).await;
        settled(&pool, &changed, &["exists_rows", "in_rows"]).await;
        assert_eq!(before.difference(&made(&pool).await).count(), 2);

        supatype_engine::state::migration_history::apply_rollback(&pool, "public")
            .await
            .expect("roll the change back");
        assert_eq!(
            made(&pool).await,
            before,
            "the rollback puts the old ones back"
        );
        settled(&pool, &first, &["exists_rows", "in_rows"]).await;

        let fewer = with_rules(&[("exists_rows", rules[0].1.clone()), ("in_rows", admin())]);
        push_all(&pool, &fewer).await;
        settled(&pool, &fewer, &["exists_rows"]).await;

        let none = with_rules(&[("exists_rows", admin()), ("in_rows", admin())]);
        push_all(&pool, &none).await;
        settled(&pool, &none, &[]).await;
    })
    .await;
}

/// A database that loses or gains the masking extension changes tier, and each tier's functions go
/// with it.
#[tokio::test]
async fn a_change_of_tier_takes_its_functions_with_it() {
    common::with_integration_pool(|pool| async move {
        let ast = with_rules(&two_rules());
        pushed(&pool, Tier::Extension, &ast).await;
        let tier_one = made(&pool).await;

        common::exec(&pool, "DROP EXTENSION supatype_mask CASCADE")
            .await
            .expect("lose the extension");
        push_all(&pool, &ast).await;
        let tier_two = made(&pool).await;
        assert_eq!(tier_two.len(), 2, "{tier_two:?}");
        assert!(tier_two.iter().all(|n| n.starts_with("rule_set_")));
        assert!(tier_two.is_disjoint(&tier_one));
        assert_eq!(changes(&pool, &ast).await, Vec::<String>::new());

        assert!(common::mask_extension_available(&pool).await);
        push_all(&pool, &ast).await;
        assert_eq!(made(&pool).await, tier_one);
        settled(&pool, &ast, &["exists_rows", "in_rows"]).await;
    })
    .await;
}

/// A companion or helper edited or dropped by hand is access drift, put back only with consent.
#[tokio::test]
async fn a_hand_edit_is_seen_and_put_right() {
    common::with_integration_pool(|pool| async move {
        let ast = with_rules(&two_rules());
        pushed(&pool, Tier::Extension, &ast).await;
        let names = made(&pool).await;
        let named = |prefix: &str| {
            names
                .iter()
                .find(|n| n.starts_with(prefix))
                .unwrap()
                .clone()
        };
        let (inline, set) = (named("mask_inline_"), named("rule_set_"));
        for edit in [
            format!(
                "CREATE OR REPLACE FUNCTION _supatype.{inline}(mi_staff public.mi_staff)
                   RETURNS boolean LANGUAGE sql STABLE AS 'SELECT true'"
            ),
            format!("GRANT EXECUTE ON FUNCTION _supatype.{inline}(public.mi_staff) TO PUBLIC"),
            format!("DROP FUNCTION _supatype.{inline}(public.mi_staff)"),
            format!("ALTER FUNCTION _supatype.{set}() SECURITY DEFINER"),
            format!("DROP FUNCTION _supatype.{set}()"),
        ] {
            common::exec(&pool, &edit).await.expect("the hand edit");
            let plan = push::prepare(&pool, &ast, "public").await.expect("plan");
            let seen = plan.reconcile.actions.iter().any(|a| {
                a.is_change()
                    && a.key().kind == ObjectKind::Function
                    && (a.key().name.starts_with(&inline) || a.key().name.starts_with(&set))
            });
            assert!(seen, "not seen: {edit}");
            if !edit.starts_with("DROP") {
                common::apply_with_consent(&pool, plan, &ast).await;
            }
            push_all(&pool, &ast).await;
            settled(&pool, &ast, &["exists_rows", "in_rows"]).await;
        }
    })
    .await;
}

/// A database the previous engine pushed has none of these functions: the next push makes them and
/// touches nothing else.
#[tokio::test]
async fn a_database_without_companions_gets_only_them() {
    common::with_integration_pool(|pool| async move {
        let ast = with_rules(&two_rules());
        pushed(&pool, Tier::Extension, &ast).await;
        for name in made(&pool).await {
            let row = if name.starts_with("mask_") {
                "public.mi_staff"
            } else {
                ""
            };
            common::exec(&pool, &format!("DROP FUNCTION _supatype.{name}({row})"))
                .await
                .expect("drop it");
        }
        common::exec(
            &pool,
            "DELETE FROM _supatype.managed_objects
              WHERE name LIKE 'mask\\_inline\\_%' OR name LIKE 'rule\\_set\\_%'",
        )
        .await
        .expect("forget them");
        let planned = changes(&pool, &ast).await;
        assert_eq!(planned.len(), 4, "{planned:?}");
        assert!(
            planned
                .iter()
                .all(|c| c.starts_with("Create mask_inline_") || c.starts_with("Create rule_set_")),
            "{planned:?}"
        );
        common::push(&pool, &ast)
            .await
            .expect("no consent is needed");
        settled(&pool, &ast, &["exists_rows", "in_rows"]).await;
    })
    .await;
}

/// The tables under a companion change shape: both sides of the rule renamed, then the masked
/// table itself, then the columns dropped with their rule.
#[tokio::test]
async fn the_tables_still_migrate() {
    common::with_integration_pool(|pool| async move {
        let rules = vec![code_rule()[0].clone(), ("in_rows", my_teams())];
        pushed(&pool, Tier::Extension, &with_rules(&rules)).await;

        let by_number = in_rows("team_number", "mi_team", "number", None);
        let rules = [("by_code", by_number), ("in_rows", my_teams())];
        let mut doc = fixture_with(&rules);
        let number = renamed(column("integer", "INTEGER"), "code");
        doc["models"][0]["fields"]["number"] = number;
        without(&mut doc, 0, "code");
        let link = renamed(column("integer", "INTEGER"), "team_code");
        doc["models"][3]["fields"]["team_number"] = link;
        without(&mut doc, 3, "team_code");
        let ast = parsed(&doc);
        push_all(&pool, &ast).await;
        settled(&pool, &ast, &["by_code", "in_rows"]).await;

        let db = &mut doc["models"][3]["annotations"]["db"];
        db["tableName"] = json!("mi_people");
        db["renamedFrom"] = json!("mi_staff");
        let ast = parsed(&doc);
        push_all(&pool, &ast).await;
        settled(&pool, &ast, &["by_code", "in_rows"]).await;
        let kept: i64 = sqlx::query_scalar("SELECT count(team_number) FROM public.mi_people")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(kept, 2, "the renames kept the rows' values");

        without(&mut doc, 0, "number");
        without(&mut doc, 3, "team_number");
        doc["models"][3]["annotations"]["platform"]["access"]["fields"]["by_code"] =
            json!({ "read": admin() });
        let ast = parsed(&doc);
        push_all(&pool, &ast).await;
        settled(&pool, &ast, &["in_rows"]).await;
    })
    .await;
}
