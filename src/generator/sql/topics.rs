//! Topics, compiled to SQL.
//!
//! A `Topic<>` declaration becomes a `pg_topics` queue table in the `topics` schema and a set of
//! functions, also in `topics`, that are the only way in for an API caller. The queue tables get no
//! API grants, and PostgREST serves only the functions (`Content-Profile: topics`).
//!
//! **Access is the token's, never the session's.** The functions that touch `pg_topics` are
//! `SECURITY DEFINER`, so inside them `current_user` is the owner and a rule that read it would
//! always pass. Every rule, and the service role's bypass, reads the caller's claims through
//! `_supatype.jwt_role()` and `jwt_claims()` instead (the same readers `Role<>` uses on a model).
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
//!
//! **Every function pins `search_path` to empty** and every name in a body is schema-qualified (or
//! lives in `pg_catalog`, which is always searched).

use super::auth_functions::for_each_api_role;
use super::rls::{role_matches, AUTH_ROLE, AUTH_UID};
use super::topic_validator::validator_expr;
use crate::parser::ast::{AccessRule, SchemaAst, TopicAst};
use crate::parser::topics::{camel_name, parse_retention, snake_name};
use crate::sql_quote::{do_block, dollar_quote, quote_ident, quote_literal, quote_qualified};

/// The schema every topic object lives in, and the one PostgREST serves.
pub use crate::parser::topics::SCHEMA;

/// The extension that holds the log.
pub const EXTENSION: &str = "pg_topics";

/// The suffix `topic.create_topic` requires on a queue table's name.
pub const QUEUE_SUFFIX: &str = "_q";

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

/// The caller's service role, from the token. The top-level `role` claim, which only the auth
/// server writes, and not `jwt_role()`, which prefers `app_metadata.role`.
const SERVICE: &str = "COALESCE((SELECT _supatype.jwt_claims() ->> 'role'), '') = 'service_role'";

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

/// One emitted function: everything `CREATE OR REPLACE FUNCTION` needs, and the body kept apart so
/// the drift check can compare it with `pg_proc.prosrc`.
#[derive(Debug, Clone)]
pub struct TopicFunction {
    pub name: String,
    /// The declared argument list, as written.
    pub args: &'static str,
    pub returns: &'static str,
    /// The part between the return type and `AS`.
    pub attributes: &'static str,
    pub body: String,
    /// Whether the API roles may call it. A validator, the pure check a CHECK runs, keeps the
    /// default; the internal helpers are for the owner alone.
    pub api: bool,
}

impl TopicFunction {
    fn qualified(&self) -> String {
        quote_qualified(SCHEMA, &self.name)
    }

    /// The argument types alone, for a `GRANT` or `REVOKE` signature: `text, text, uuid, int`.
    fn signature(&self) -> String {
        let types = self
            .args
            .split(',')
            .filter_map(|arg| arg.split_whitespace().nth(1))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{}({types})", self.qualified())
    }

    /// The `CREATE OR REPLACE`, then the privileges taken from `PUBLIC`: a function in a schema is
    /// executable by everyone by default, and these are for the API roles named in [`grants_sql`].
    pub fn create_sql(&self) -> String {
        let create = format!(
            "CREATE OR REPLACE FUNCTION {}({})\n  RETURNS {} {} AS {};",
            self.qualified(),
            self.args,
            self.returns,
            self.attributes,
            dollar_quote(&self.body, "topics")
        );
        if self.name.ends_with("_valid") {
            return create;
        }
        format!(
            "{create}\nREVOKE ALL ON FUNCTION {} FROM PUBLIC;",
            self.signature()
        )
    }
}

/// The functions a push re-asserts, in the order they are created: the checks, each topic's
/// validator, then the operations that call them.
pub fn functions(ast: &SchemaAst) -> Vec<TopicFunction> {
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
) -> TopicFunction {
    TopicFunction {
        name: name.to_string(),
        args,
        returns,
        attributes,
        body,
        api: name != "event_key",
    }
}

/// The topic name a validator is called by.
pub fn validator_name(topic: &TopicAst) -> String {
    format!("{}_valid", snake_name(&topic.name))
}

fn validator_function(topic: &TopicAst) -> TopicFunction {
    TopicFunction {
        name: validator_name(topic),
        args: "value jsonb",
        returns: "boolean",
        attributes: "LANGUAGE sql IMMUTABLE SET search_path = ''",
        body: format!("\n  SELECT {};\n", validator_expr(topic)),
        api: false,
    }
}

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

/// A rule as a boolean expression over the caller's token. `parser::topics` has already refused
/// every node that needs a row, so those render `FALSE` here: denied, never granted.
fn rule_expr(rule: &AccessRule) -> String {
    match rule {
        AccessRule::Public => "TRUE".to_string(),
        AccessRule::Private => "FALSE".to_string(),
        AccessRule::Authenticated => format!("{AUTH_UID} IS NOT NULL"),
        AccessRule::Role { roles } => role_matches(AUTH_ROLE, roles),
        AccessRule::Any { rules } => join(rules, "OR", "FALSE"),
        AccessRule::All { rules } => join(rules, "AND", "TRUE"),
        AccessRule::Not { rule } => format!("NOT ({})", rule_expr(rule)),
        _ => "FALSE".to_string(),
    }
}

fn join(rules: &[AccessRule], op: &str, empty: &str) -> String {
    if rules.is_empty() {
        return empty.to_string();
    }
    let parts: Vec<String> = rules
        .iter()
        .map(|r| format!("({})", rule_expr(r)))
        .collect();
    parts.join(&format!(" {op} "))
}

/// A rule's verdict as `TRUE` or `FALSE`: a rule that answers unknown is a denial.
fn verdict(rule: &AccessRule) -> String {
    format!("COALESCE(({}), FALSE)", rule_expr(rule))
}

/// `SELECT CASE $1 WHEN ... END` over the declared topics, `FALSE` for any other.
fn case_over_topics(ast: &SchemaAst, arm: impl Fn(&TopicAst) -> String) -> String {
    if ast.topics.is_empty() {
        return "\n  SELECT FALSE;\n".to_string();
    }
    let arms: Vec<String> = ast
        .topics
        .iter()
        .map(|t| {
            format!(
                "    WHEN {} THEN {}",
                quote_literal(&snake_name(&t.name)),
                arm(t)
            )
        })
        .collect();
    format!(
        "\n  SELECT COALESCE(CASE $1\n{}\n    ELSE FALSE END, FALSE);\n",
        arms.join("\n")
    )
}

/// The service role, or the verdict of the `WHEN`s on the second argument. With no `WHEN` there is no
/// rule, and `CASE $2 ELSE FALSE END` is not SQL.
fn service_or_case(whens: &str) -> String {
    if whens.is_empty() {
        return format!("({SERVICE})");
    }
    format!("({SERVICE}) OR CASE $2{whens} ELSE FALSE END")
}

fn allowed_function(ast: &SchemaAst) -> TopicFunction {
    let body = case_over_topics(ast, |t| {
        let operations = [
            ("publish", t.access.publish.as_ref()),
            ("subscribe", t.access.subscribe.as_ref()),
        ];
        let whens: String = operations
            .iter()
            .filter_map(|(op, rule)| {
                rule.map(|r| format!(" WHEN {} THEN {}", quote_literal(op), verdict(r)))
            })
            .collect();
        service_or_case(&whens)
    });
    api_function(
        "allowed",
        "topic text, operation text",
        "boolean",
        // INVOKER: the rule reads the caller's token, which is the same under either, but a rule
        // must never be able to borrow the owner's privileges.
        "LANGUAGE sql STABLE SECURITY INVOKER SET search_path = ''",
        body,
    )
}

fn group_allowed_function(ast: &SchemaAst) -> TopicFunction {
    let body = case_over_topics(ast, |t| {
        let whens: String = t
            .groups
            .iter()
            .map(|(name, rule)| format!(" WHEN {} THEN {}", quote_literal(name), verdict(rule)))
            .collect();
        service_or_case(&whens)
    });
    api_function(
        "group_allowed",
        "topic text, group_name text",
        "boolean",
        "LANGUAGE sql STABLE SECURITY INVOKER SET search_path = ''",
        body,
    )
}

fn event_key_function(ast: &SchemaAst) -> TopicFunction {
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
        "LANGUAGE sql IMMUTABLE SET search_path = ''",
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
fn hold_function() -> TopicFunction {
    api_function(
        "hold",
        "topic text, group_name text, lease uuid",
        "void",
        "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''",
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

fn publish_function() -> TopicFunction {
    api_function(
        "publish",
        "topic text, event jsonb",
        "void",
        "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''",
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

fn claim_function() -> TopicFunction {
    api_function(
        "claim",
        "topic text, group_name text",
        "uuid",
        "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''",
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

fn read_function() -> TopicFunction {
    api_function(
        "read",
        "topic text, group_name text, lease uuid, max_events int DEFAULT 100",
        "TABLE (band int, log_offset bigint, key text, event jsonb, published_at timestamptz)",
        "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''",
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

fn commit_function() -> TopicFunction {
    api_function(
        "commit",
        "topic text, group_name text, lease uuid, positions jsonb",
        "void",
        "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ''",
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

fn release_function() -> TopicFunction {
    api_function(
        "release",
        "topic text, group_name text, lease uuid",
        "void",
        "LANGUAGE sql SECURITY DEFINER SET search_path = ''",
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

fn schema_sql() -> String {
    let schema = quote_ident(SCHEMA);
    let usage = for_each_api_role("topics_schema_usage", |role| {
        vec![format!("GRANT USAGE ON SCHEMA {schema} TO {role}")]
    });
    format!("CREATE SCHEMA IF NOT EXISTS {schema};\n{usage}")
}

/// The leases table: who reads which group. No API role has a privilege on it.
fn leases_sql() -> String {
    let table = quote_qualified(SCHEMA, "leases");
    format!(
        "CREATE TABLE IF NOT EXISTS {table} (\n  topic text NOT NULL,\n  group_name text NOT NULL,\n  \
         lease_id uuid NOT NULL,\n  holder text NOT NULL,\n  expires_at timestamptz NOT NULL,\n  \
         PRIMARY KEY (topic, group_name)\n);\nREVOKE ALL ON TABLE {table} FROM PUBLIC;"
    )
}

/// `EXECUTE` on each function the API calls, for each API role that exists.
fn grants_sql(functions: &[TopicFunction]) -> String {
    let signatures: Vec<String> = functions
        .iter()
        .filter(|f| f.api)
        .map(|f| f.signature())
        .collect();
    for_each_api_role(GRANTS_TAG, |role| {
        signatures
            .iter()
            .map(|sig| format!("GRANT EXECUTE ON FUNCTION {sig} TO {role}"))
            .collect()
    })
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

/// The comment that marks the table as ours, and the CHECK that holds every producer to the
/// declared shape (added once; the validator it calls is replaced on every push).
fn shape_sql(topic: &TopicAst) -> String {
    let table = quote_qualified(SCHEMA, &queue_name(topic));
    let constraint = format!("{}_event_shape", snake_name(&topic.name));
    let validator = quote_qualified(SCHEMA, &validator_name(topic));
    let comment = format!(
        "COMMENT ON TABLE {table} IS {};",
        quote_literal(&queue_comment(topic))
    );
    let body = format!(
        "\nBEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid = {}::pg_catalog.regclass AND conname = {}) THEN\n    \
         ALTER TABLE {table} ADD CONSTRAINT {} CHECK ({validator}(value));\n  END IF;\nEND\n",
        quote_literal(&table),
        quote_literal(&constraint),
        quote_ident(&constraint),
    );
    format!("{comment}\n{}", do_block(CHECK_TAG, &body))
}

/// Everything a push re-asserts for topics, as one script. The caller emits it when the schema
/// declares a topic, or when a push drops one (the functions then lose its branch).
pub fn generate(ast: &SchemaAst) -> String {
    let functions = functions(ast);
    let mut parts = vec![
        format!("CREATE EXTENSION IF NOT EXISTS {};", quote_ident(EXTENSION)),
        schema_sql(),
        leases_sql(),
    ];
    parts.extend(functions.iter().map(TopicFunction::create_sql));
    parts.push(grants_sql(&functions));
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
    format!(
        "DROP FUNCTION IF EXISTS {}(jsonb);",
        quote_qualified(SCHEMA, &format!("{snake}_valid"))
    )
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
    fn every_function_pins_an_empty_search_path() {
        for f in functions(&ast(order_events())) {
            assert!(f.attributes.contains("SET search_path = ''"), "{}", f.name);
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
