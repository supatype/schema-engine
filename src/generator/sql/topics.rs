//! Topics, compiled to SQL.
//!
//! A `Topic<>` declaration becomes a `pg_topics` queue table in the `topics` schema and a set of
//! functions, also in `topics`, that are the only way in for an API caller. The queue tables get no
//! API grants, and PostgREST serves only the functions (`Content-Profile: topics`).
//!
//! What this shares with queues, the rule checks and the reason every rule reads the token's claims
//! and never the session user first among them, is in `generator::sql::messaging`.
//!
//! **`pg_topics` is called around its own caller check.** `pg_topics` judges a caller by the
//! database role it was reached as, and every API caller is `authenticated`, which cannot tell a
//! `worker` from an `api`. So `publish` calls `topic.publish` as the owner after the declared rule
//! passed, and `read` and `commit` write the log's own tables (`topic.topic_band_position`,
//! `topic.topic_offsets`) directly, because `topic.fetch` and `topic.commit_offset` would refuse
//! the API role for want of `SELECT` on the queue table.
//!
//! Everything but the queue tables is re-asserted on every push, like the channel functions: the
//! functions hold every declaration, so removing a topic removes its branch. Creating, and
//! dropping, a queue table is the differ's business (`differ::topic_diff`).

use super::messaging::{self, case_over, service_or_rules, Grant, Shape, SqlFunction};
use crate::function_path::pinned_path;
use crate::parser::ast::{SchemaAst, TopicAst};
use crate::parser::topics::{camel_name, parse_retention, snake_name};
use crate::sql_quote::{do_block, quote_ident, quote_literal, quote_qualified};

/// The schema every topic object lives in, and the one PostgREST serves.
pub use crate::parser::topics::SCHEMA;

/// The extension that holds the log.
pub const EXTENSION: &str = "pg_topics";

pub use super::messaging::QUEUE_SUFFIX;

/// How long a claim, and each renewal, read and commit, holds a group.
pub const LEASE_SECONDS: u32 = 30;

/// The start of the comment on a queue table Supatype made. What follows is JSON: `{"key": ...}`.
pub const COMMENT_PREFIX: &str = "supatype:topic ";

pub const GRANTS_TAG: &str = "topics_grants";
pub const CREATE_TAG: &str = "topic_create";
pub const CHECK_TAG: &str = "topic_check";

/// The functions every push re-asserts whatever is declared, for the drift check to read.
pub const SHARED_FUNCTIONS: [&str; 9] = [
    "allowed",
    "group_allowed",
    "event_key",
    "hold",
    "publish",
    "claim",
    "read",
    "commit",
    "release",
];

/// Who holds a lease: the caller's user, or `service` for a token with none.
const HOLDER: &str = "COALESCE((SELECT _supatype.jwt_uid())::text, 'service')";

/// The name of a topic's queue table.
pub fn queue_name(topic: &TopicAst) -> String {
    format!("{}{QUEUE_SUFFIX}", snake_name(&topic.name))
}

/// `topics.<t>_q`, as `pg_topics` takes it: unquoted, since every part is plain.
fn queue_ref(topic: &TopicAst) -> String {
    format!("{SCHEMA}.{}", queue_name(topic))
}

/// The queue table's comment, which marks it as ours and records the key (a setting `pg_topics`
/// does not keep).
pub fn queue_comment(topic: &TopicAst) -> String {
    format!(
        "{COMMENT_PREFIX}{}",
        serde_json::json!({ "key": topic.key })
    )
}

/// The key a comment recorded, when the comment is one of ours.
pub fn key_from_comment(comment: &str) -> Option<Option<String>> {
    let json = comment.strip_prefix(COMMENT_PREFIX)?;
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    Some(
        value
            .get("key")
            .and_then(|k| k.as_str())
            .map(str::to_string),
    )
}

// ---------------------------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------------------------

/// The functions a push re-asserts, in the order they are created: the checks, each topic's
/// validator, then the operations that call them.
pub fn functions(ast: &SchemaAst) -> Vec<SqlFunction> {
    let mut out = vec![
        allowed_function(ast),
        group_allowed_function(ast),
        event_key_function(ast),
    ];
    out.extend(ast.topics.iter().map(validator_function));
    out.extend([
        hold_function(),
        publish_function(),
        claim_function(),
        read_function(),
        commit_function(),
        release_function(),
    ]);
    out
}

fn api_function(
    name: &str,
    args: &'static str,
    returns: &'static str,
    attributes: &'static str,
    body: String,
) -> SqlFunction {
    SqlFunction {
        schema: SCHEMA,
        name: name.to_string(),
        args,
        returns,
        attributes,
        body,
        grant: if name == "event_key" {
            Grant::Owner
        } else {
            Grant::Api
        },
    }
}

/// The topic name a validator is called by.
pub fn validator_name(topic: &TopicAst) -> String {
    messaging::validator_name(&snake_name(&topic.name))
}

fn validator_function(topic: &TopicAst) -> SqlFunction {
    messaging::validator_function(SCHEMA, &snake_name(&topic.name), &topic.event)
}

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

fn allowed_function(ast: &SchemaAst) -> SqlFunction {
    let body = case_over(ast.topics.iter().map(|t| {
        let operations = [
            ("publish", t.access.publish.as_ref()),
            ("subscribe", t.access.subscribe.as_ref()),
        ];
        let rules = operations
            .into_iter()
            .filter_map(|(op, rule)| rule.map(|r| (op, r)));
        (snake_name(&t.name), service_or_rules(rules))
    }));
    api_function(
        "allowed",
        "topic text, operation text",
        "boolean",
        // INVOKER: the rule reads the caller's token, which is the same under either, but a rule
        // must never be able to borrow the owner's privileges.
        concat!(
            "LANGUAGE sql STABLE SECURITY INVOKER SET search_path = ",
            pinned_path!()
        ),
        body,
    )
}

fn group_allowed_function(ast: &SchemaAst) -> SqlFunction {
    let body = case_over(ast.topics.iter().map(|t| {
        // By name, not as declared: the schema a push stores is `jsonb`, which keeps no key order,
        // and the drift check renders this body again from what was stored.
        let mut rules: Vec<_> = t
            .groups
            .iter()
            .map(|(n, rule)| (n.as_str(), rule))
            .collect();
        rules.sort_by_key(|(name, _)| *name);
        (snake_name(&t.name), service_or_rules(rules.into_iter()))
    }));
    api_function(
        "group_allowed",
        "topic text, group_name text",
        "boolean",
        concat!(
            "LANGUAGE sql STABLE SECURITY INVOKER SET search_path = ",
            pinned_path!()
        ),
        body,
    )
}

fn event_key_function(ast: &SchemaAst) -> SqlFunction {
    let arms: String = ast
        .topics
        .iter()
        .filter_map(|t| {
            let key = t.key.as_ref()?;
            Some(format!(
                "\n    WHEN {} THEN $2 ->> {}",
                quote_literal(&snake_name(&t.name)),
                quote_literal(key)
            ))
        })
        .collect();
    let body = if arms.is_empty() {
        "\n  SELECT NULL::text;\n".to_string()
    } else {
        format!("\n  SELECT CASE $1{arms}\n    ELSE NULL END;\n")
    };
    api_function(
        "event_key",
        "topic text, event jsonb",
        "text",
        concat!("LANGUAGE sql IMMUTABLE SET search_path = ", pinned_path!()),
        body,
    )
}

// ---------------------------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------------------------

/// Fills `@HOLDER@`, `@LEASE@` and `@SERVICE@` in a body template.
fn fill(template: &str) -> String {
    template
        .replace("@HOLDER@", HOLDER)
        .replace("@LEASE@", &format!("interval '{LEASE_SECONDS} seconds'"))
}

/// Moves the expiry of the lease the caller names, and only while that lease is live and the
/// caller's: read and commit call it first, and a consumer renews with it between reads. It
/// never changes the lease id, so a read or commit already carrying the id survives a renewal
/// that commits ahead of it.
fn hold_function() -> SqlFunction {
    api_function(
        "hold",
        "topic text, group_name text, lease uuid",
        "void",
        concat!(
            "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ",
            pinned_path!()
        ),
        fill(HOLD_BODY),
    )
}

const HOLD_BODY: &str = r#"
#variable_conflict use_column
DECLARE
  v_topic text := $1;
  v_group text := $2;
BEGIN
  IF NOT topics.allowed(v_topic, 'subscribe') OR NOT topics.group_allowed(v_topic, v_group) THEN
    RAISE EXCEPTION 'topics: not allowed to read group % of topic %', v_group, v_topic
      USING ERRCODE = '42501';
  END IF;
  UPDATE topics.leases AS l
     SET expires_at = pg_catalog.clock_timestamp() + @LEASE@
   WHERE l.topic = v_topic AND l.group_name = v_group AND l.lease_id = $3
     AND l.holder = @HOLDER@ AND l.expires_at > pg_catalog.clock_timestamp();
  IF NOT FOUND THEN
    RAISE EXCEPTION 'topics: the lease on group % of topic % is not held (it expired, or another reader took the group)', v_group, v_topic
      USING ERRCODE = 'PT409';
  END IF;
END
"#;

fn publish_function() -> SqlFunction {
    api_function(
        "publish",
        "topic text, event jsonb",
        "void",
        concat!(
            "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ",
            pinned_path!()
        ),
        fill(PUBLISH_BODY),
    )
}

const PUBLISH_BODY: &str = r#"
#variable_conflict use_column
BEGIN
  IF NOT topics.allowed($1, 'publish') THEN
    RAISE EXCEPTION 'topics.publish: not allowed to publish to topic %', $1
      USING ERRCODE = '42501';
  END IF;
  PERFORM topic.publish(pg_catalog.format('topics.%s_q', $1), $2, topics.event_key($1, $2));
END
"#;

fn claim_function() -> SqlFunction {
    api_function(
        "claim",
        "topic text, group_name text",
        "uuid",
        concat!(
            "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ",
            pinned_path!()
        ),
        fill(CLAIM_BODY),
    )
}

/// A claim is refused while another reader's lease is unexpired, or Kafka members are live in the
/// group. The same caller claiming again takes its own lease over with a new id, so a reader that
/// restarted before its lease expired is not locked out of its own group, and the reader it
/// replaced loses the group. That is why a claim is no renewal: `hold` is.
const CLAIM_BODY: &str = r#"
#variable_conflict use_column
DECLARE
  v_topic text := $1;
  v_group text := $2;
  v_lease uuid;
BEGIN
  IF NOT topics.allowed(v_topic, 'subscribe') OR NOT topics.group_allowed(v_topic, v_group) THEN
    RAISE EXCEPTION 'topics.claim: not allowed to read group % of topic %', v_group, v_topic
      USING ERRCODE = '42501';
  END IF;
  IF v_group = '' OR pg_catalog.starts_with(v_group, '__pg_topics_sync:') THEN
    RAISE EXCEPTION 'topics.claim: % is not a group name', v_group USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM topic.topic_group_members AS m
              WHERE m.group_name = v_group
                AND m.last_heartbeat_at + m.session_timeout_ms * interval '1 millisecond' > pg_catalog.clock_timestamp()) THEN
    RAISE EXCEPTION 'topics.claim: group busy, Kafka clients are live in group %', v_group
      USING ERRCODE = 'PT409';
  END IF;
  INSERT INTO topics.leases AS l (topic, group_name, lease_id, holder, expires_at)
  VALUES (v_topic, v_group, pg_catalog.gen_random_uuid(), @HOLDER@, pg_catalog.clock_timestamp() + @LEASE@)
  ON CONFLICT ON CONSTRAINT leases_pkey DO UPDATE
    SET lease_id = EXCLUDED.lease_id, holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at
    WHERE l.expires_at <= pg_catalog.clock_timestamp() OR l.holder = EXCLUDED.holder
  RETURNING l.lease_id INTO v_lease;
  IF v_lease IS NULL THEN
    RAISE EXCEPTION 'topics.claim: group busy, another reader holds group % of topic %', v_group, v_topic
      USING ERRCODE = 'PT409';
  END IF;
  RETURN v_lease;
END
"#;

fn read_function() -> SqlFunction {
    api_function(
        "read",
        "topic text, group_name text, lease uuid, max_events int DEFAULT 100",
        "TABLE (band int, log_offset bigint, key text, event jsonb, published_at timestamptz)",
        concat!(
            "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ",
            pinned_path!()
        ),
        fill(READ_BODY),
    )
}

/// Stamped events only (`log_offset` is null until the stamper has numbered a row), from the later
/// of the group's committed position and the band's oldest offset, each band in offset order. A
/// group with no position starts at the oldest event.
const READ_BODY: &str = r#"
#variable_conflict use_column
DECLARE
  v_queue text := $1 || '_q';
BEGIN
  PERFORM topics.hold($1, $2, $3);
  RETURN QUERY EXECUTE pg_catalog.format($sql$
    SELECT q.band::int, q.log_offset, q.key::text, q.value, q.published_at
      FROM topics.%I AS q
      JOIN (SELECT p.band, GREATEST(COALESCE(o.committed_offset, 0), p.oldest_offset, 0) AS start
              FROM topic.topic_band_position AS p
              LEFT JOIN topic.topic_offsets AS o
                ON o.schema_name = p.schema_name AND o.topic = p.topic
               AND o.group_name = $2 AND o.band = p.band
             WHERE p.schema_name = 'topics' AND p.topic = $1) AS s
        ON s.band = q.band AND q.log_offset >= s.start
     WHERE q.log_offset IS NOT NULL
     ORDER BY q.band, q.log_offset
     LIMIT $3
  $sql$, v_queue) USING v_queue, $2, LEAST(GREATEST(COALESCE($4, 100), 1), 1000);
END
"#;

fn commit_function() -> SqlFunction {
    api_function(
        "commit",
        "topic text, group_name text, lease uuid, positions jsonb",
        "void",
        concat!(
            "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ",
            pinned_path!()
        ),
        fill(COMMIT_BODY),
    )
}

/// `positions` maps each band to the next offset to read (Kafka's convention, `-1` meaning none
/// is kept as the absence of a row). Written to `topic.topic_offsets`, so the group shows in
/// `topic.consumer_lag` beside Kafka groups. A position past the band's end is cut to it.
const COMMIT_BODY: &str = r#"
#variable_conflict use_column
DECLARE
  v_queue text := $1 || '_q';
  v_count int;
BEGIN
  PERFORM topics.hold($1, $2, $3);
  IF pg_catalog.jsonb_typeof($4) IS DISTINCT FROM 'object'
     OR EXISTS (SELECT 1 FROM pg_catalog.jsonb_each($4) AS e
                 WHERE e.key !~ '^[0-9]{1,5}$' OR pg_catalog.jsonb_typeof(e.value) <> 'number'
                    OR e.value::text !~ '^[0-9]{1,18}$') THEN
    RAISE EXCEPTION 'topics.commit: positions maps each band to the next offset to read, such as {"0": 41}'
      USING ERRCODE = '22023';
  END IF;
  INSERT INTO topic.topic_groups (group_name, owner_role) VALUES ($2, current_user)
  ON CONFLICT DO NOTHING;
  INSERT INTO topic.topic_offsets AS o
    (schema_name, topic, group_name, band, owner_role, committed_offset, generation_id)
  SELECT 'topics', v_queue, $2, p.band, current_user, LEAST(e.value::text::bigint, p.next_offset), 0
    FROM pg_catalog.jsonb_each($4) AS e
    JOIN topic.topic_band_position AS p
      ON p.schema_name = 'topics' AND p.topic = v_queue AND p.band = e.key::int
  ON CONFLICT ON CONSTRAINT topic_offsets_pkey DO UPDATE SET committed_offset = EXCLUDED.committed_offset;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  IF v_count <> (SELECT pg_catalog.count(*) FROM pg_catalog.jsonb_each($4)) THEN
    RAISE EXCEPTION 'topics.commit: topic % has no such band', $1 USING ERRCODE = '22023';
  END IF;
END
"#;

fn release_function() -> SqlFunction {
    api_function(
        "release",
        "topic text, group_name text, lease uuid",
        "void",
        concat!(
            "LANGUAGE sql SECURITY DEFINER SET search_path = ",
            pinned_path!()
        ),
        fill(RELEASE_BODY),
    )
}

const RELEASE_BODY: &str = r#"
  DELETE FROM topics.leases AS l
   WHERE l.topic = $1 AND l.group_name = $2 AND l.lease_id = $3 AND l.holder = @HOLDER@;
"#;

// ---------------------------------------------------------------------------------------------
// The script
// ---------------------------------------------------------------------------------------------

/// The leases table: who reads which group. No API role has a privilege on it.
fn leases_sql() -> String {
    let table = quote_qualified(SCHEMA, "leases");
    format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n  topic text NOT NULL,\n  group_name text NOT NULL,\n  \
         lease_id uuid NOT NULL,\n  holder text NOT NULL,\n  expires_at timestamptz NOT NULL,\n  \
         PRIMARY KEY (topic, group_name)\n);\nREVOKE ALL ON TABLE {table} FROM PUBLIC;"
    )
}

/// The block that makes a topic's queue table when it is missing, and brings the settings
/// `pg_topics` can change in place (retention, durability) to the declaration.
fn create_topic_sql(topic: &TopicAst) -> String {
    let queue = quote_literal(&queue_ref(topic));
    let name = quote_literal(&queue_name(topic));
    let retention = format!(
        "{}::interval",
        quote_literal(
            &parse_retention(&topic.retention).unwrap_or_else(|| topic.retention.clone())
        )
    );
    let durability = quote_literal(topic.durability.as_str());
    let config = |column: &str| {
        format!(
            "(SELECT c.{column} FROM topic.topic_config AS c WHERE c.schema_name = {} AND c.topic = {name})",
            quote_literal(SCHEMA)
        )
    };
    let body = format!(
        "\nBEGIN\n  IF {} IS NULL THEN\n    PERFORM topic.create_topic({queue}, band_count => {}, retention => {retention}, min_durability => {durability});\n  \
         ELSE\n    IF {} <> {retention} THEN\n      PERFORM topic.set_retention({queue}, {retention});\n    END IF;\n    \
         IF {} <> {durability} THEN\n      PERFORM topic.set_durability({queue}, {durability});\n    END IF;\n  END IF;\nEND\n",
        config("topic"),
        topic.bands,
        config("retention_interval"),
        config("min_durability"),
    );
    do_block(CREATE_TAG, &body)
}

fn shape_sql(topic: &TopicAst) -> String {
    messaging::shape_sql(&Shape {
        schema: SCHEMA,
        snake: &snake_name(&topic.name),
        constraint: "event_shape",
        comment: &queue_comment(topic),
        tag: CHECK_TAG,
    })
}

/// Everything a push re-asserts for topics, as one script. The caller emits it when the schema
/// declares a topic, or when a push drops one (the functions then lose its branch).
pub fn generate(ast: &SchemaAst) -> String {
    let functions = functions(ast);
    let mut parts = vec![
        format!("CREATE EXTENSION IF NOT EXISTS {};", quote_ident(EXTENSION)),
        messaging::schema_sql(SCHEMA, "topics_schema_usage"),
        leases_sql(),
    ];
    parts.extend(functions.iter().map(SqlFunction::create_sql));
    parts.push(messaging::grants_sql(GRANTS_TAG, &functions));
    for topic in &ast.topics {
        parts.push(create_topic_sql(topic));
        parts.push(shape_sql(topic));
    }
    let mut out = parts.join("\n");
    out.push('\n');
    out
}

/// The statements that drop a topic's queue table and forget its readers, for a topic that is
/// removed or made again. `pg_topics` removes its own control rows and every group's position.
pub fn drop_topic_sql(snake: &str) -> String {
    let queue = format!("{SCHEMA}.{snake}{QUEUE_SUFFIX}");
    format!(
        "SELECT topic.drop_topic({});\nDELETE FROM {} WHERE topic = {};",
        quote_literal(&queue),
        quote_qualified(SCHEMA, "leases"),
        quote_literal(snake)
    )
}

/// The statements that drop a removed topic's validator, once its table is gone.
pub fn drop_validator_sql(snake: &str) -> String {
    messaging::drop_validator_sql(SCHEMA, snake)
}

/// The `name` the client calls a topic by, which is also the key of `SupatypeTopics`.
pub fn client_name(topic: &TopicAst) -> String {
    camel_name(&topic.name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ast(topics: serde_json::Value) -> SchemaAst {
        let mut ast =
            crate::parser::parse(&json!({ "astVersion": 2, "models": [] }).to_string()).unwrap();
        ast.topics = serde_json::from_value(topics).unwrap();
        ast
    }

    fn order_events() -> serde_json::Value {
        json!([{
            "name": "order-events",
            "event": [
                { "name": "orderId", "type": { "kind": "uuid" } },
                { "name": "total", "type": { "kind": "number" } }
            ],
            "key": "orderId",
            "access": {
                "publish": { "type": "any", "rules": [ { "type": "private" }, { "type": "role", "roles": ["api"] } ] },
                "subscribe": { "type": "role", "roles": ["worker"] }
            },
            "groups": { "fulfilment": { "type": "role", "roles": ["worker"] } }
        }])
    }

    fn body(ast: &SchemaAst, name: &str) -> String {
        functions(ast)
            .into_iter()
            .find(|f| f.name == name)
            .expect("function")
            .body
    }

    #[test]
    fn group_rules_read_the_same_whatever_order_the_stored_schema_keeps() {
        let mut declared = order_events();
        let worker = json!({ "type": "role", "roles": ["worker"] });
        declared[0]["groups"] = json!({ "fulfilment": worker, "audit": worker });
        let mut stored = declared.clone();
        stored[0]["groups"] = json!({ "audit": worker, "fulfilment": worker });
        assert_eq!(
            body(&ast(declared), "group_allowed"),
            body(&ast(stored), "group_allowed")
        );
    }

    #[test]
    fn rules_read_the_token_and_never_the_session_user() {
        let sql = generate(&ast(order_events()));
        assert!(!sql.contains("current_user ="), "{sql}");
        assert!(sql.contains("_supatype.jwt_claims() ->> 'role'"), "{sql}");
        let allowed = body(&ast(order_events()), "allowed");
        assert!(
            allowed.contains("(SELECT _supatype.jwt_role()) = 'api'"),
            "{allowed}"
        );
        assert!(allowed.contains("WHEN 'order_events' THEN"), "{allowed}");
    }

    #[test]
    fn an_operation_without_a_rule_is_the_service_roles_alone() {
        let mut topics = order_events();
        topics[0]["access"] = json!({ "publish": { "type": "public" } });
        let allowed = body(&ast(topics), "allowed");
        assert!(allowed.contains("WHEN 'publish' THEN"), "{allowed}");
        assert!(!allowed.contains("WHEN 'subscribe'"), "{allowed}");
    }

    #[test]
    fn a_group_must_be_declared_for_the_api() {
        let allowed = body(&ast(order_events()), "group_allowed");
        assert!(allowed.contains("WHEN 'fulfilment' THEN"), "{allowed}");
        assert!(allowed.contains("service_role"), "{allowed}");
    }

    #[test]
    fn the_key_function_names_each_keyed_topic() {
        let key = body(&ast(order_events()), "event_key");
        assert!(
            key.contains("WHEN 'order_events' THEN $2 ->> 'orderId'"),
            "{key}"
        );
        assert!(body(&ast(json!([])), "event_key").contains("NULL::text"));
    }

    #[test]
    fn a_schema_with_no_topics_denies_everything() {
        let none = ast(json!([]));
        assert!(body(&none, "allowed").contains("SELECT FALSE"));
        assert!(body(&none, "group_allowed").contains("SELECT FALSE"));
    }

    #[test]
    fn every_function_pins_temporary_objects_searched_last() {
        for f in functions(&ast(order_events())) {
            assert!(
                f.attributes.contains(crate::function_path::PINNED_PATH),
                "{}",
                f.name
            );
        }
    }

    #[test]
    fn the_script_creates_the_extension_schema_table_functions_and_topic() {
        let sql = generate(&ast(order_events()));
        let at = |needle: &str| {
            sql.find(needle)
                .unwrap_or_else(|| panic!("missing {needle}\n{sql}"))
        };
        assert!(
            at("CREATE EXTENSION IF NOT EXISTS \"pg_topics\"")
                < at("CREATE SCHEMA IF NOT EXISTS \"topics\"")
        );
        assert!(
            at("CREATE TABLE IF NOT EXISTS \"topics\".\"leases\"")
                < at("CREATE OR REPLACE FUNCTION \"topics\".\"allowed\"")
        );
        assert!(
            at("\"order_events_valid\"") < at("CREATE OR REPLACE FUNCTION \"topics\".\"publish\"")
        );
        assert!(sql.contains("topic.create_topic('topics.order_events_q', band_count => 4, retention => '7 days'::interval, min_durability => 'durable')"), "{sql}");
        assert!(sql.contains("ADD CONSTRAINT \"order_events_event_shape\" CHECK (\"topics\".\"order_events_valid\"(value))"), "{sql}");
        assert!(
            sql.contains("supatype:topic {\"key\":\"orderId\"}"),
            "{sql}"
        );
    }

    #[test]
    fn the_api_roles_may_call_the_operations_and_nothing_else() {
        let sql = generate(&ast(order_events()));
        for f in [
            "publish",
            "claim",
            "read",
            "commit",
            "release",
            "hold",
            "allowed",
            "group_allowed",
        ] {
            assert!(
                sql.contains(&format!("GRANT EXECUTE ON FUNCTION \"topics\".\"{f}\"(")),
                "{f}"
            );
        }
        assert!(
            !sql.contains("GRANT EXECUTE ON FUNCTION \"topics\".\"event_key\"("),
            "{sql}"
        );
        assert!(
            !sql.contains("GRANT SELECT")
                && !sql.contains("GRANT INSERT")
                && !sql.contains("ON TABLE \"topics\".\"leases\" TO"),
            "{sql}"
        );
    }

    #[test]
    fn a_comment_round_trips_the_key() {
        let a = ast(order_events());
        assert_eq!(
            key_from_comment(&queue_comment(&a.topics[0])),
            Some(Some("orderId".into()))
        );
        let mut keyless = a.topics[0].clone();
        keyless.key = None;
        assert_eq!(key_from_comment(&queue_comment(&keyless)), Some(None));
        assert_eq!(key_from_comment("something else"), None);
    }

    #[test]
    fn dropping_a_topic_forgets_its_leases() {
        let sql = drop_topic_sql("order_events");
        assert!(
            sql.contains("topic.drop_topic('topics.order_events_q')"),
            "{sql}"
        );
        assert!(
            sql.contains("DELETE FROM \"topics\".\"leases\" WHERE topic = 'order_events'"),
            "{sql}"
        );
    }
}
