//! The bodies of the `queues.*` functions. Every one that reaches `pg_topics` is `SECURITY
//! DEFINER` and checks its rule first; the share group is then used as its owner, which
//! `pg_topics` 0.2.1 judges by `current_user`.
//!
//! The group is always named with its owner (`"owner".queues.<q>`): the owner is a superuser, to
//! whom every group of that name belongs, so a group of the same name made by another role would
//! otherwise make the name ambiguous.

use super::messaging::{case_over, service_or_rules, Grant, SqlFunction, SERVICE};
use crate::function_path::pinned_path;
use crate::parser::ast::{QueueAst, SchemaAst};
use crate::parser::queues::SCHEMA;
use crate::parser::topics::snake_name;

/// What the advisory lock that holds sends out of a rebuild is keyed by, before the queue's name.
pub const LOCK_PREFIX: &str = "supatype.queues.";

/// The largest message `queues.send` takes, in bytes of its `jsonb` text. A consumer's batch is
/// built in the server's memory, so one message cannot be allowed to be any size.
pub const MAX_MESSAGE_BYTES: u32 = 1024 * 1024;

const DEFINER: &str = concat!(
    "LANGUAGE plpgsql SECURITY DEFINER SET search_path = ",
    pinned_path!()
);

struct Operation {
    name: &'static str,
    args: &'static str,
    returns: &'static str,
    attributes: &'static str,
    grant: Grant,
    body: &'static str,
}

impl Operation {
    fn function(&self) -> SqlFunction {
        SqlFunction {
            schema: SCHEMA,
            name: self.name.to_string(),
            args: self.args,
            returns: self.returns,
            attributes: self.attributes,
            body: fill(self.body),
            grant: self.grant,
        }
    }
}

/// What every operation that writes runs first: its transaction commits no less safely than an
/// ordinary write does, whatever the caller's session or role has `synchronous_commit` set to. A
/// queue on a server that is not fenced asks `pg_topics` for its `relaxed` floor, which raises
/// nothing, so the functions hold this themselves. `remote_apply` is left as it is.
const COMMIT: &str =
    "IF pg_catalog.current_setting('synchronous_commit') IN ('off', 'local', 'remote_write') THEN
    PERFORM pg_catalog.set_config('synchronous_commit', 'on', true);
  END IF;";

/// Fills `@TOPIC@`, `@GROUP@`, `@LOCK@`, `@SERVICE@`, `@COMMIT@` and `@MAX_BYTES@` in a body
/// template. `$1` is the queue.
fn fill(template: &str) -> String {
    template
        .replace("@TOPIC@", "pg_catalog.format('queues.%s_q', $1)")
        .replace(
            "@GROUP@",
            "pg_catalog.format('%I.queues.%s', current_user, $1)",
        )
        .replace(
            "@LOCK@",
            &format!("pg_catalog.hashtextextended('{LOCK_PREFIX}' || $1, 0)"),
        )
        .replace("@MAX_BYTES@", &MAX_MESSAGE_BYTES.to_string())
        .replace("@SERVICE@", SERVICE)
        .replace("@COMMIT@", COMMIT)
}

/// Each queue's `allowed` arm: the service role, or the declared rule of the operation.
pub fn allowed_function(ast: &SchemaAst) -> SqlFunction {
    SqlFunction {
        schema: SCHEMA,
        name: "allowed".to_string(),
        args: "queue text, operation text",
        returns: "boolean",
        // INVOKER: a rule must never be able to borrow the owner's privileges.
        attributes: concat!(
            "LANGUAGE sql STABLE SECURITY INVOKER SET search_path = ",
            pinned_path!()
        ),
        body: case_over(ast.queues.iter().map(arm)),
        grant: Grant::Api,
    }
}

fn arm(queue: &QueueAst) -> (String, String) {
    let operations = [
        ("send", queue.access.send.as_ref()),
        ("receive", queue.access.receive.as_ref()),
    ];
    let rules = operations
        .into_iter()
        .filter_map(|(op, rule)| rule.map(|r| (op, r)));
    (snake_name(&queue.name), service_or_rules(rules))
}

/// The helpers the operations call, which no API role may.
pub fn helpers() -> [SqlFunction; 3] {
    [MEMBER_ID, MESSAGE_REF, CHECK_DELAY].map(|o| o.function())
}

pub fn operations() -> [SqlFunction; 7] {
    [SEND, RECEIVE, SETTLE, RELEASE, REQUEUE, DELETE_DEAD, STATS].map(|o| o.function())
}

/// The member as `pg_topics` holds it: the caller, then the name the caller gave. Written as a
/// JSON array so no subject and name can spell another pair. A token with no subject is named by
/// its role, so two such callers share a member only when they give the same name.
const MEMBER_ID: Operation = Operation {
    name: "member_id",
    args: "member text",
    returns: "text",
    attributes: concat!("LANGUAGE plpgsql STABLE SET search_path = ", pinned_path!()),
    grant: Grant::Owner,
    body: r#"
DECLARE
  v_claims jsonb := _supatype.jwt_claims();
BEGIN
  IF $1 IS NULL OR pg_catalog.char_length($1) NOT BETWEEN 1 AND 200 THEN
    RAISE EXCEPTION 'queues: a member is from 1 to 200 characters' USING ERRCODE = '22023';
  END IF;
  IF COALESCE(v_claims ->> 'sub', '') <> '' THEN
    RETURN pg_catalog.jsonb_build_array('sub', v_claims ->> 'sub', $1)::text;
  END IF;
  RETURN pg_catalog.jsonb_build_array('role', v_claims ->> 'role', $1)::text;
END
"#,
};

/// A message id taken apart. Only the spelling `receive` writes is accepted, so an id that comes
/// back in an error is the one that was sent.
const MESSAGE_REF: Operation = Operation {
    name: "message_ref",
    args: "id text",
    returns: "TABLE (band int, log_offset bigint)",
    attributes: concat!(
        "LANGUAGE plpgsql IMMUTABLE SET search_path = ",
        pinned_path!()
    ),
    grant: Grant::Owner,
    body: r#"
#variable_conflict use_column
BEGIN
  IF $1 IS NULL OR $1 !~ '^(0|[1-9][0-9]{0,3}):(0|[1-9][0-9]{0,17})$' THEN
    RAISE EXCEPTION 'queues: % is not a message id (such as "2:418")', COALESCE($1, 'null')
      USING ERRCODE = '22023';
  END IF;
  RETURN QUERY SELECT pg_catalog.split_part($1, ':', 1)::int, pg_catalog.split_part($1, ':', 2)::bigint;
END
"#,
};

/// A delay a caller asks for, in `send` or in a retry: a time, and no longer than the queue keeps
/// anything. `infinity` would hold a message for ever, where nothing counts or expires it.
const CHECK_DELAY: Operation = Operation {
    name: "check_delay",
    args: "queue text, delay interval",
    returns: "void",
    attributes: concat!("LANGUAGE plpgsql STABLE SET search_path = ", pinned_path!()),
    grant: Grant::Owner,
    body: r#"
DECLARE
  v_retention interval;
BEGIN
  SELECT c.retention INTO v_retention FROM queues.config AS c WHERE c.queue = $1;
  IF NOT pg_catalog.isfinite($2) OR $2 > v_retention THEN
    RAISE EXCEPTION 'queues: a delay of % is not allowed on queue %, whose limit is its retention of %',
      $2, $1, v_retention USING ERRCODE = '22023';
  END IF;
END
"#,
};

/// The message is validated here as well as by the table's CHECK, because a delayed one waits in
/// `topic.scheduled`, which has none. The shared lock keeps a rebuild from counting the queue
/// while this transaction's message is still to commit.
const SEND: Operation = Operation {
    name: "send",
    args: "queue text, message jsonb, delay interval DEFAULT NULL",
    returns: "void",
    attributes: DEFINER,
    grant: Grant::Api,
    body: r#"
#variable_conflict use_column
DECLARE
  v_valid boolean;
  v_bytes int;
BEGIN
  @COMMIT@
  IF NOT queues.allowed($1, 'send') THEN
    RAISE EXCEPTION 'queues.send: not allowed to send to queue %', $1 USING ERRCODE = '42501';
  END IF;
  v_bytes := pg_catalog.octet_length($2::text);
  IF v_bytes > @MAX_BYTES@ THEN
    RAISE EXCEPTION 'queues.send: the message for queue % is % bytes, and the limit is @MAX_BYTES@',
      $1, v_bytes USING ERRCODE = '54000';
  END IF;
  IF $3 IS NOT NULL THEN
    PERFORM queues.check_delay($1, $3);
  END IF;
  EXECUTE pg_catalog.format('SELECT queues.%I($1)', $1 || '_valid') INTO v_valid USING $2;
  IF v_valid IS NOT TRUE THEN
    RAISE EXCEPTION 'queues.send: the message does not have the shape queue % declares', $1
      USING ERRCODE = '23514';
  END IF;
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(@LOCK@);
  PERFORM topic.publish(@TOPIC@, $2, NULL, NULL,
    CASE WHEN $3 IS NOT NULL THEN pg_catalog.clock_timestamp() + $3 END);
END
"#,
};

const RECEIVE: Operation = Operation {
    name: "receive",
    args: "queue text, member text, max_messages int DEFAULT 10",
    returns:
        "TABLE (id text, attempt int, message jsonb, sent_at timestamptz, visible_at timestamptz)",
    attributes: DEFINER,
    grant: Grant::Api,
    body: r#"
#variable_conflict use_column
BEGIN
  @COMMIT@
  IF NOT queues.allowed($1, 'receive') THEN
    RAISE EXCEPTION 'queues.receive: not allowed to receive from queue %', $1 USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT a.band::text || ':' || a.log_offset::text, a.delivery_count, a.value, a.published_at, a.lock_until
      FROM topic.share_acquire(@TOPIC@, @GROUP@, queues.member_id($2),
                               LEAST(GREATEST(COALESCE($3, 10), 1), 1000)) AS a;
END
"#,
};

const SETTLE: Operation = Operation {
    name: "settle",
    args: "queue text, member text, acks jsonb",
    returns: "TABLE (id text, error text)",
    attributes: DEFINER,
    grant: Grant::Api,
    body: r#"
#variable_conflict use_column
DECLARE
  v_member text;
  v_acks jsonb;
  v_shape text := 'queues.settle: acks is [{"id", "kind", "after"?, "reason"?}], kind being ack, retry, dead or renew';
BEGIN
  @COMMIT@
  IF NOT queues.allowed($1, 'receive') THEN
    RAISE EXCEPTION 'queues.settle: not allowed to receive from queue %', $1 USING ERRCODE = '42501';
  END IF;
  v_member := queues.member_id($2);
  IF pg_catalog.jsonb_typeof($3) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION '%', v_shape USING ERRCODE = '22023';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_catalog.jsonb_array_elements($3) AS e(a)
              WHERE COALESCE(e.a ->> 'kind', '') NOT IN ('ack', 'retry', 'dead', 'renew')) THEN
    RAISE EXCEPTION '%', v_shape USING ERRCODE = '22023';
  END IF;
  PERFORM queues.check_delay($1, (e.a ->> 'after')::interval)
     FROM pg_catalog.jsonb_array_elements($3) AS e(a) WHERE e.a ->> 'after' IS NOT NULL;
  SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
           'band', r.band, 'offset', r.log_offset,
           'kind', CASE e.a ->> 'kind' WHEN 'ack' THEN 'accept' WHEN 'retry' THEN 'release'
                                       WHEN 'dead' THEN 'reject' ELSE 'renew' END,
           'after', e.a ->> 'after', 'reason', e.a ->> 'reason')), '[]'::jsonb)
    INTO v_acks
    FROM pg_catalog.jsonb_array_elements($3) AS e(a)
   CROSS JOIN LATERAL queues.message_ref(e.a ->> 'id') AS r;
  RETURN QUERY
    SELECT a.band::text || ':' || a.log_offset::text, a.error
      FROM topic.share_ack(@TOPIC@, @GROUP@, v_member, v_acks) AS a;
END
"#,
};

const RELEASE: Operation = Operation {
    name: "release",
    args: "queue text, member text",
    returns: "int",
    attributes: DEFINER,
    grant: Grant::Api,
    body: r#"
#variable_conflict use_column
BEGIN
  @COMMIT@
  IF NOT queues.allowed($1, 'receive') THEN
    RAISE EXCEPTION 'queues.release: not allowed to receive from queue %', $1 USING ERRCODE = '42501';
  END IF;
  RETURN topic.share_release_member(@GROUP@, queues.member_id($2));
END
"#,
};

const REQUEUE: Operation = Operation {
    name: "requeue",
    args: "queue text, id text",
    returns: "void",
    attributes: DEFINER,
    grant: Grant::Service,
    body: r#"
#variable_conflict use_column
DECLARE
  v_ref record;
BEGIN
  @COMMIT@
  IF NOT (@SERVICE@) THEN
    RAISE EXCEPTION 'queues.requeue: only the service role may requeue' USING ERRCODE = '42501';
  END IF;
  IF NOT queues.allowed($1, 'receive') THEN
    RAISE EXCEPTION 'queues.requeue: % is not a declared queue', $1 USING ERRCODE = '22023';
  END IF;
  SELECT * INTO v_ref FROM queues.message_ref($2);
  PERFORM pg_catalog.pg_advisory_xact_lock_shared(@LOCK@);
  PERFORM topic.share_requeue(@TOPIC@, @GROUP@, v_ref.band, v_ref.log_offset);
END
"#,
};

const DELETE_DEAD: Operation = Operation {
    name: "delete_dead",
    args: "queue text, ids text[]",
    returns: "int",
    attributes: DEFINER,
    grant: Grant::Service,
    body: r#"
#variable_conflict use_column
BEGIN
  @COMMIT@
  IF NOT (@SERVICE@) THEN
    RAISE EXCEPTION 'queues.delete_dead: only the service role may delete dead letters' USING ERRCODE = '42501';
  END IF;
  IF NOT queues.allowed($1, 'receive') THEN
    RAISE EXCEPTION 'queues.delete_dead: % is not a declared queue', $1 USING ERRCODE = '22023';
  END IF;
  RETURN (
    SELECT COALESCE(pg_catalog.sum(topic.share_dead_delete(@TOPIC@, @GROUP@, d.band, d.offsets)), 0)::int
      FROM (SELECT r.band, pg_catalog.array_agg(r.log_offset) AS offsets
              FROM pg_catalog.unnest($2) AS u(id)
             CROSS JOIN LATERAL queues.message_ref(u.id) AS r
             GROUP BY r.band) AS d);
END
"#,
};

const STATS: Operation = Operation {
    name: "stats",
    args: "",
    returns: "TABLE (queue text, available bigint, acquired bigint, delayed bigint, dead bigint, oldest_available_age interval, handler jsonb)",
    attributes: DEFINER,
    grant: Grant::Service,
    body: r#"
#variable_conflict use_column
BEGIN
  IF NOT (@SERVICE@) THEN
    RAISE EXCEPTION 'queues.stats: only the service role may read the counts' USING ERRCODE = '42501';
  END IF;
  RETURN QUERY
    SELECT c.queue, l.available, l.acquired, l.delayed, l.dead, l.oldest_available_age, c.handler
      FROM queues.config AS c
     CROSS JOIN LATERAL topic.share_lag(pg_catalog.format('queues.%s_q', c.queue),
                                        pg_catalog.format('%I.queues.%s', current_user, c.queue)) AS l
     ORDER BY c.queue;
END
"#,
};
