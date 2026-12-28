//! Queues, compiled to SQL.
//!
//! A `Queue<>` declaration becomes a `pg_topics` topic `queues.<q>_q`, read by the share group
//! `queues.<q>`, and a set of functions in `queues` that are the only way in for an API caller
//! (`queue_functions`). The queue tables get no API grants, and PostgREST serves only the
//! functions (`Content-Profile: queues`). What this shares with topics is in `messaging`.
//!
//! The group is bound to its topic at push, not left to the first receive: only a bound group holds
//! retention, so an unbound one would let a message nobody has received be dropped in silence.
//!
//! The functions, settings and `queues.config` are re-asserted on every push. Removing a queue,
//! and rebuilding one whose partitions change, are the differ's operations
//! (`differ::queue_diff`).

use super::auth_functions::for_each_api_role;
use super::messaging::{self, Shape, SqlFunction, QUEUE_SUFFIX};
use super::queue_functions::{self, LOCK_PREFIX};
use super::topics::EXTENSION;
use crate::parser::ast::{QueueAst, SchemaAst};
use crate::parser::messaging::split_duration;
use crate::parser::queues::SCHEMA;
use crate::parser::topics::{parse_retention, snake_name};
use crate::sql_quote::{do_block, quote_ident, quote_literal, quote_qualified};

/// The start of the comment on a queue table Supatype made.
pub const COMMENT_PREFIX: &str = "supatype:queue ";

/// The oldest `pg_topics` that judges a share group's caller by `current_user` and has the
/// settings setter and the dead letter delete.
pub const MIN_EXTENSION: [u32; 3] = [0, 2, 1];

/// The member the push binds a group with. It takes nothing.
const BIND_MEMBER: &str = "supatype:push";

/// The functions every push re-asserts whatever is declared.
pub const SHARED_FUNCTIONS: [&str; 11] = [
    "allowed",
    "member_id",
    "message_ref",
    "check_delay",
    "send",
    "receive",
    "settle",
    "release",
    "requeue",
    "delete_dead",
    "stats",
];

/// The functions a push re-asserts, in the order they are created.
pub fn functions(ast: &SchemaAst) -> Vec<SqlFunction> {
    let mut out = vec![queue_functions::allowed_function(ast)];
    out.extend(queue_functions::helpers());
    out.extend(
        ast.queues
            .iter()
            .map(|q| messaging::validator_function(SCHEMA, &snake_name(&q.name), &q.message)),
    );
    out.extend(queue_functions::operations());
    out
}

/// Everything a push re-asserts for queues, as one script. The caller emits it when the schema
/// declares a queue, or when a push drops one (the functions then lose its branch).
pub fn generate(ast: &SchemaAst) -> String {
    let functions = functions(ast);
    let mut parts = Vec::new();
    if !ast.queues.is_empty() {
        parts.push(format!(
            "CREATE EXTENSION IF NOT EXISTS {};",
            quote_ident(EXTENSION)
        ));
        parts.push(require_extension_sql());
    }
    parts.push(messaging::schema_sql(SCHEMA, "queues_schema_usage"));
    parts.push(config_table_sql());
    parts.extend(functions.iter().map(SqlFunction::create_sql));
    parts.push(messaging::grants_sql("queues_grants", &functions));
    for queue in &ast.queues {
        parts.push(create_queue_sql(queue));
        parts.push(shape_sql(queue));
    }
    parts.extend(config_rows_sql(ast));
    let mut out = parts.join("\n");
    out.push('\n');
    out
}

/// Refuses the push, by name, on a `pg_topics` too old for queues.
fn require_extension_sql() -> String {
    let [major, minor, patch] = MIN_EXTENSION;
    let min = quote_literal(&format!("{major}.{minor}.{patch}"));
    let body = format!(
        "\nDECLARE\n  v_version text := (SELECT extversion FROM pg_catalog.pg_extension WHERE extname = 'pg_topics');\nBEGIN\n  \
         IF pg_catalog.string_to_array(v_version, '.')::int[] < ARRAY[{major}, {minor}, {patch}] THEN\n    \
         RAISE EXCEPTION 'queues need pg_topics % or later, and this database has %. Run ALTER EXTENSION pg_topics UPDATE, or upgrade the Postgres image.', {min}, v_version\n      \
         USING ERRCODE = '0A000';\n  END IF;\nEND\n"
    );
    do_block("queues_version", &body)
}

/// The share group of the role that runs the statement, which the push and the wrappers share.
fn group_name_expr(snake: &str) -> String {
    let name = quote_literal(&format!("queues.{snake}"));
    format!("pg_catalog.format('%I.%s', current_user, {name})")
}

/// What the dispatcher and `queues.stats` read. No API role has a privilege on it.
fn config_table_sql() -> String {
    let table = quote_qualified(SCHEMA, "config");
    let revoke = for_each_api_role("queues_config_revoke", |role| {
        vec![format!("REVOKE ALL ON TABLE {table} FROM {role}")]
    });
    format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n  queue text PRIMARY KEY,\n  visibility interval NOT NULL,\n  \
         attempts int NOT NULL,\n  backoff interval NOT NULL,\n  retention interval NOT NULL,\n  \
         partitions int NOT NULL,\n  handler jsonb\n);\nREVOKE ALL ON TABLE {table} FROM PUBLIC;\n{revoke}"
    )
}

/// A declared duration as an SQL interval. `parser::queues` has checked it; a backoff may be zero.
fn interval(text: &str) -> String {
    let canonical = parse_retention(text).unwrap_or_else(|| {
        split_duration(text).map_or_else(|| text.to_string(), |(n, unit)| format!("{n} {unit}s"))
    });
    format!("{}::interval", quote_literal(&canonical))
}

/// The declared settings of one queue, each as SQL.
struct Settings {
    visibility: String,
    attempts: u32,
    backoff: String,
    retention: String,
}

impl Settings {
    fn of(queue: &QueueAst) -> Settings {
        Settings {
            visibility: interval(&queue.visibility),
            attempts: queue.attempts,
            backoff: interval(&queue.backoff),
            retention: interval(&queue.retention),
        }
    }
}

/// Makes the queue's topic and group when they are missing, brings their settings to the
/// declaration, writing only what differs, and binds the group.
fn create_queue_sql(queue: &QueueAst) -> String {
    let snake = snake_name(&queue.name);
    let settings = Settings::of(queue);
    let group = group_name_expr(&snake);
    let body = format!(
        "\nDECLARE\n  v_group text := {group};\n  v_floor text := {DURABILITY_FLOOR};\nBEGIN\n{}{}  \
         PERFORM topic.share_acquire({}, v_group, {}, 0);\nEND\n",
        topic_sql(&snake, queue.partitions, &settings.retention),
        group_sql(&snake, &settings),
        quote_literal(&queue_ref(&snake)),
        quote_literal(BIND_MEMBER),
    );
    do_block("queue_create", &body)
}

/// `queues.<q>_q`, as `pg_topics` takes it: unquoted, since every part is plain.
fn queue_ref(snake: &str) -> String {
    format!("{SCHEMA}.{snake}{QUEUE_SUFFIX}")
}

fn topic_row(snake: &str) -> String {
    format!(
        "FROM topic.topic_config AS c WHERE c.schema_name = 'queues' AND c.topic = {}",
        quote_literal(&format!("{snake}{QUEUE_SUFFIX}"))
    )
}

/// The durability floor a queue's topic asks for, decided by the server the push runs on.
/// `pg_topics` refuses `durable` where `failover_is_fenced` is off, and queues work there too: each
/// operation holds its own commit level (`queue_functions`), so the floor adds nothing it needs.
const DURABILITY_FLOOR: &str = "CASE WHEN COALESCE(pg_catalog.current_setting('pg_topics.failover_is_fenced', true)::boolean, false) \
     THEN 'durable' ELSE 'relaxed' END";

fn topic_sql(snake: &str, partitions: u32, retention: &str) -> String {
    let queue = quote_literal(&queue_ref(snake));
    let row = topic_row(snake);
    format!(
        "  IF NOT EXISTS (SELECT 1 {row}) THEN\n    \
         PERFORM topic.create_topic({queue}, band_count => {partitions}, retention => {retention}, min_durability => v_floor);\n  \
         ELSIF EXISTS (SELECT 1 {row} AND c.retention_interval <> {retention}) THEN\n    \
         PERFORM topic.set_retention({queue}, {retention});\n  END IF;\n  \
         IF EXISTS (SELECT 1 {row} AND c.max_share_hold IS DISTINCT FROM {retention}) THEN\n    \
         PERFORM topic.set_share_hold_limit({queue}, {retention});\n  END IF;\n  \
         IF EXISTS (SELECT 1 {row} AND c.min_durability <> v_floor) THEN\n    \
         PERFORM topic.set_durability({queue}, v_floor);\n  END IF;\n"
    )
}

fn group_sql(snake: &str, settings: &Settings) -> String {
    let group = quote_literal(&format!("{SCHEMA}.{snake}"));
    let row = format!(
        "FROM topic.share_groups AS g WHERE g.owner_role = current_user AND g.group_name = {group}"
    );
    let Settings {
        visibility,
        attempts,
        backoff,
        retention,
    } = settings;
    format!(
        "  IF NOT EXISTS (SELECT 1 {row}) THEN\n    \
         PERFORM topic.create_share_group({group}, {visibility}, {attempts}, {backoff}, {retention});\n  ELSE\n    \
         IF EXISTS (SELECT 1 {row} AND (g.lock_duration, g.delivery_limit, g.backoff) IS DISTINCT FROM ({visibility}, {attempts}, {backoff})) THEN\n      \
         PERFORM topic.set_share_settings(v_group, {visibility}, {attempts}, {backoff});\n    END IF;\n    \
         IF EXISTS (SELECT 1 {row} AND g.max_hold IS DISTINCT FROM {retention}) THEN\n      \
         PERFORM topic.set_share_max_hold(v_group, {retention});\n    END IF;\n  END IF;\n"
    )
}

fn shape_sql(queue: &QueueAst) -> String {
    messaging::shape_sql(&Shape {
        schema: SCHEMA,
        snake: &snake_name(&queue.name),
        constraint: "message_shape",
        comment: &format!("{COMMENT_PREFIX}{{}}"),
        tag: "queue_check",
    })
}

fn config_row(queue: &QueueAst) -> String {
    let settings = Settings::of(queue);
    let handler = queue.handler.as_ref().map_or_else(
        || "NULL".to_string(),
        |h| {
            format!(
                "{}::jsonb",
                quote_literal(&serde_json::json!(h).to_string())
            )
        },
    );
    format!(
        "({}, {}, {}, {}, {}, {}, {handler})",
        quote_literal(&snake_name(&queue.name)),
        settings.visibility,
        settings.attempts,
        settings.backoff,
        settings.retention,
        queue.partitions,
    )
}

/// `queues.config` made to hold exactly the declared queues.
fn config_rows_sql(ast: &SchemaAst) -> Vec<String> {
    let table = quote_qualified(SCHEMA, "config");
    if ast.queues.is_empty() {
        // The image refuses a DELETE with no WHERE clause (safeupdate).
        return vec![format!("DELETE FROM {table} WHERE true;")];
    }
    let names: Vec<String> = ast
        .queues
        .iter()
        .map(|q| quote_literal(&snake_name(&q.name)))
        .collect();
    let rows: Vec<String> = ast.queues.iter().map(config_row).collect();
    let columns = "visibility, attempts, backoff, retention, partitions, handler";
    let excluded = columns
        .split(", ")
        .map(|c| format!("EXCLUDED.{c}"))
        .collect::<Vec<_>>()
        .join(", ");
    vec![
        format!(
            "DELETE FROM {table} WHERE queue NOT IN ({});",
            names.join(", ")
        ),
        format!(
            "INSERT INTO {table} AS c (queue, {columns}) VALUES\n  {}\nON CONFLICT (queue) DO UPDATE SET ({columns}) = ({excluded})\n  \
             WHERE (c.visibility, c.attempts, c.backoff, c.retention, c.partitions, c.handler) IS DISTINCT FROM ({excluded});",
            rows.join(",\n  ")
        ),
    ]
}

/// Drops an empty queue's topic so the script after it makes it again with `partitions`. The count
/// and the drop are in the push's transaction, after the lock every `send` takes: an immediate
/// message is in the table and a delayed one in `topic.scheduled`, and neither can arrive between.
pub fn rebuild_queue_sql(snake: &str, partitions: u32) -> String {
    let table = quote_qualified(SCHEMA, &format!("{snake}{QUEUE_SUFFIX}"));
    let queue = quote_literal(&queue_ref(snake));
    let row = topic_row(snake);
    let group = group_name_expr(snake);
    let body = format!(
        "\nDECLARE\n  v_group text := {group};\n  v_from int;\nBEGIN\n  \
         SELECT c.band_count INTO v_from {row};\n  IF v_from IS NULL OR v_from = {partitions} THEN\n    RETURN;\n  END IF;\n  \
         PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended({}, 0));\n  \
         LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE;\n{}  \
         PERFORM topic.drop_topic({queue});\nEND\n",
        quote_literal(&format!("{LOCK_PREFIX}{snake}")),
        refuse_held_sql(snake, partitions),
    );
    do_block("queue_rebuild", &body)
}

/// Raises when the queue holds any message. One not yet stamped, and one whose delayed publish
/// failed, are in no count of `share_lag`.
fn refuse_held_sql(snake: &str, partitions: u32) -> String {
    let table = quote_qualified(SCHEMA, &format!("{snake}{QUEUE_SUFFIX}"));
    let queue = quote_literal(&queue_ref(snake));
    let topic = quote_literal(&format!("{snake}{QUEUE_SUFFIX}"));
    format!(
        "  IF EXISTS (SELECT 1 FROM {table} AS m WHERE m.log_offset IS NULL)\n     \
         OR EXISTS (SELECT 1 FROM topic.scheduled_failed AS f WHERE f.schema_name = 'queues' AND f.topic = {topic})\n     \
         OR (SELECT l.available + l.acquired + l.delayed + l.dead FROM topic.share_lag({queue}, v_group) AS l) > 0 THEN\n    \
         RAISE EXCEPTION 'queues: queue % holds messages (waiting, received, delayed or dead-lettered), so its partitions cannot change from % to %. Let it drain, and requeue or delete its dead letters, or keep partitions at %.',\n      \
         {}, v_from, {partitions}, v_from USING ERRCODE = '55000';\n  END IF;\n",
        quote_literal(snake)
    )
}

/// The statements that drop a removed queue: its group with the dead letters, its topic with the
/// messages, its config row and its validator.
pub fn drop_queue_sql(snake: &str) -> String {
    format!(
        "SELECT topic.drop_share_group(pg_catalog.format('%I.%s', g.owner_role, g.group_name)) FROM topic.share_groups AS g WHERE g.owner_role = current_user AND g.group_name = {};\n\
         SELECT topic.drop_topic({});\nDELETE FROM {} WHERE queue = {};\n{}",
        quote_literal(&format!("{SCHEMA}.{snake}")),
        quote_literal(&queue_ref(snake)),
        quote_qualified(SCHEMA, "config"),
        quote_literal(snake),
        messaging::drop_validator_sql(SCHEMA, snake)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn ast(queues: Value) -> SchemaAst {
        crate::parser::parse(
            &json!({ "astVersion": 2, "models": [], "queues": queues }).to_string(),
        )
        .unwrap()
    }

    fn send_welcome() -> Value {
        json!([{
            "name": "send-welcome",
            "message": [
                { "name": "userId", "type": { "kind": "uuid" } },
                { "name": "locale", "type": { "kind": "literals", "values": ["en", "de"] } }
            ],
            "access": {
                "send": { "type": "any", "rules": [ { "type": "private" }, { "type": "role", "roles": ["api"] } ] },
                "receive": { "type": "role", "roles": ["worker"] }
            },
            "handler": { "function": "send-welcome" }
        }])
    }

    fn body(ast: &SchemaAst, name: &str) -> String {
        functions(ast)
            .into_iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no function {name}"))
            .body
    }

    fn position(sql: &str, needle: &str) -> usize {
        sql.find(needle)
            .unwrap_or_else(|| panic!("missing {needle}\n{sql}"))
    }

    #[test]
    fn the_functions_have_the_contracts_signatures() {
        let sql = generate(&ast(send_welcome()));
        for signature in [
            "\"queues\".\"send\"(queue text, message jsonb, delay interval DEFAULT NULL)\n  RETURNS void",
            "\"queues\".\"receive\"(queue text, member text, max_messages int DEFAULT 10)\n  RETURNS TABLE (id text, attempt int, message jsonb, sent_at timestamptz, visible_at timestamptz)",
            "\"queues\".\"settle\"(queue text, member text, acks jsonb)\n  RETURNS TABLE (id text, error text)",
            "\"queues\".\"release\"(queue text, member text)\n  RETURNS int",
            "\"queues\".\"requeue\"(queue text, id text)\n  RETURNS void",
            "\"queues\".\"delete_dead\"(queue text, ids text[])\n  RETURNS int",
            "\"queues\".\"stats\"()\n  RETURNS TABLE (queue text, available bigint, acquired bigint, delayed bigint, dead bigint, oldest_available_age interval, handler jsonb)",
            "\"queues\".\"allowed\"(queue text, operation text)\n  RETURNS boolean",
            "\"queues\".\"send_welcome_valid\"(value jsonb)\n  RETURNS boolean",
        ] {
            position(&sql, signature);
        }
    }

    #[test]
    fn every_operation_is_definer_with_temporary_objects_searched_last() {
        for f in functions(&ast(send_welcome())) {
            assert!(
                f.attributes.contains(crate::function_path::PINNED_PATH),
                "{}",
                f.name
            );
        }
        for f in functions(&ast(send_welcome())) {
            let operation = [
                "send",
                "receive",
                "settle",
                "release",
                "requeue",
                "delete_dead",
                "stats",
            ];
            if operation.contains(&f.name.as_str()) {
                assert!(f.attributes.contains("SECURITY DEFINER"), "{}", f.name);
            }
        }
    }

    #[test]
    fn the_rules_read_the_token_and_an_operation_without_one_is_the_service_roles() {
        let allowed = body(&ast(send_welcome()), "allowed");
        assert!(allowed.contains("WHEN 'send_welcome' THEN"), "{allowed}");
        assert!(
            allowed.contains("(SELECT _supatype.jwt_role()) = 'worker'"),
            "{allowed}"
        );
        assert!(
            allowed.contains("_supatype.jwt_claims() ->> 'role'"),
            "{allowed}"
        );
        let mut closed = send_welcome();
        closed[0]["access"] = json!({ "send": { "type": "public" } });
        let allowed = body(&ast(closed), "allowed");
        assert!(!allowed.contains("WHEN 'receive'"), "{allowed}");
        assert!(body(&ast(json!([])), "allowed").contains("SELECT FALSE"));
    }

    #[test]
    fn the_api_roles_get_the_consumer_calls_and_only_the_service_role_the_rest() {
        let sql = generate(&ast(send_welcome()));
        let granted = |name: &str, role: &str| {
            let start = format!("GRANT EXECUTE ON FUNCTION \"queues\".\"{name}\"(");
            sql.match_indices(&start).any(|(i, _)| {
                sql[i..]
                    .split('\'')
                    .next()
                    .unwrap()
                    .ends_with(&format!(" TO {role}"))
            })
        };
        for name in ["send", "receive", "settle", "release", "allowed"] {
            assert!(
                granted(name, "anon") && granted(name, "service_role"),
                "{name}\n{sql}"
            );
        }
        for name in ["requeue", "delete_dead", "stats"] {
            assert!(granted(name, "service_role"), "{name}");
            assert!(
                !granted(name, "anon") && !granted(name, "authenticated"),
                "{name}"
            );
        }
        for name in ["member_id", "message_ref", "check_delay"] {
            assert!(!granted(name, "service_role"), "{name}");
        }
        assert!(
            !sql.contains("GRANT SELECT") && !sql.contains("GRANT INSERT"),
            "{sql}"
        );
    }

    #[test]
    fn a_delayed_message_is_validated_and_locked_before_it_is_published() {
        let send = body(&ast(send_welcome()), "send");
        assert!(
            position(&send, "queues.allowed($1, 'send')") < position(&send, "SELECT queues.%I")
        );
        assert!(
            position(&send, "SELECT queues.%I") < position(&send, "pg_advisory_xact_lock_shared")
        );
        assert!(
            position(&send, "pg_advisory_xact_lock_shared") < position(&send, "topic.publish(")
        );
    }

    #[test]
    fn the_script_checks_the_extension_first_then_makes_and_binds_the_queue() {
        let sql = generate(&ast(send_welcome()));
        assert!(
            position(&sql, "ALTER EXTENSION pg_topics UPDATE") < position(&sql, "CREATE SCHEMA")
        );
        position(&sql, "ARRAY[0, 2, 1]");
        position(&sql, "topic.create_topic('queues.send_welcome_q', band_count => 4, retention => '7 days'::interval, min_durability => v_floor)");
        // The floor is the server's to decide, so the script reads the same wherever it was made.
        position(
            &sql,
            "current_setting('pg_topics.failover_is_fenced', true)",
        );
        position(
            &sql,
            "topic.set_durability('queues.send_welcome_q', v_floor)",
        );
        position(&sql, "topic.create_share_group('queues.send_welcome', '30 seconds'::interval, 5, '10 seconds'::interval, '7 days'::interval)");
        position(
            &sql,
            "topic.set_share_hold_limit('queues.send_welcome_q', '7 days'::interval)",
        );
        position(&sql, "topic.set_share_settings(");
        assert!(
            position(&sql, "topic.create_share_group(")
                < position(&sql, "PERFORM topic.share_acquire('queues.send_welcome_q'")
        );
        position(&sql, "CHECK (\"queues\".\"send_welcome_valid\"(value))");
        position(&sql, "supatype:queue ");
    }

    #[test]
    fn the_config_holds_the_settings_and_the_handlers_defaults() {
        let sql = generate(&ast(send_welcome()));
        position(&sql, "CREATE TABLE IF NOT EXISTS \"queues\".\"config\"");
        position(&sql, "('send_welcome', '30 seconds'::interval, 5, '10 seconds'::interval, '7 days'::interval, 4, '{\"function\":\"send-welcome\",\"batch\":10,\"timeout\":30000}'::jsonb)");
        position(
            &sql,
            "DELETE FROM \"queues\".\"config\" WHERE queue NOT IN ('send_welcome')",
        );
        let none = generate(&ast(json!([])));
        position(&none, "DELETE FROM \"queues\".\"config\" WHERE true;");
        assert!(!none.contains("ALTER EXTENSION"), "{none}");
    }

    #[test]
    fn a_rebuild_locks_the_sends_out_before_it_counts() {
        let sql = rebuild_queue_sql("send_welcome", 8);
        let lock = position(&sql, "pg_advisory_xact_lock(");
        let table = position(
            &sql,
            "LOCK TABLE \"queues\".\"send_welcome_q\" IN ACCESS EXCLUSIVE MODE",
        );
        let count = position(&sql, "topic.share_lag(");
        let drop = position(&sql, "topic.drop_topic('queues.send_welcome_q')");
        assert!(lock < table && table < count && count < drop, "{sql}");
        for place in [
            "log_offset IS NULL",
            "topic.scheduled_failed",
            "l.delayed + l.dead",
        ] {
            position(&sql, place);
        }
    }

    #[test]
    fn dropping_a_queue_removes_its_group_topic_config_and_validator() {
        let sql = drop_queue_sql("send_welcome");
        position(&sql, "topic.drop_share_group(");
        position(&sql, "topic.drop_topic('queues.send_welcome_q')");
        position(
            &sql,
            "DELETE FROM \"queues\".\"config\" WHERE queue = 'send_welcome'",
        );
        position(
            &sql,
            "DROP FUNCTION IF EXISTS \"queues\".\"send_welcome_valid\"(jsonb)",
        );
    }
}
