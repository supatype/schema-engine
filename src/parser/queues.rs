//! Queue declarations: the checks the engine makes again after the CLI, over what
//! `parser::messaging` shares with topics.

use super::ast::{QueueAst, QueueHandlerAst, SchemaAst};
use super::messaging::{self, Declared, Kind, MAX_BANDS};
use anyhow::{bail, Result};

/// The schema every queue function lives in.
pub const SCHEMA: &str = "queues";

const KIND: Kind = Kind {
    title: "Queue",
    carries: "message",
};
const MAX_BATCH: u32 = 100;
/// `delivery_limit` is a Postgres `int`.
const MAX_ATTEMPTS: u32 = i32::MAX as u32;

/// Refuses a schema's queue declarations that cannot be compiled safely.
pub fn validate(ast: &SchemaAst) -> Result<()> {
    messaging::validate_distinct(KIND, ast.queues.iter().map(|q| q.name.as_str()))?;
    for queue in &ast.queues {
        let declared = declared(queue);
        messaging::validate_name(declared)?;
        messaging::validate_shape(declared, &queue.message)?;
        validate_settings(queue)?;
        validate_access(queue)?;
        if let Some(handler) = &queue.handler {
            validate_handler(declared, handler)?;
        }
    }
    Ok(())
}

fn declared(queue: &QueueAst) -> Declared<'_> {
    Declared {
        kind: KIND,
        name: &queue.name,
    }
}

fn validate_settings(queue: &QueueAst) -> Result<()> {
    let declared = declared(queue);
    if queue.partitions == 0 || queue.partitions > MAX_BANDS {
        bail!(
            "{declared}: partitions must be from 1 to {MAX_BANDS}, not {}",
            queue.partitions
        );
    }
    if queue.attempts == 0 || queue.attempts > MAX_ATTEMPTS {
        bail!(
            "{declared}: attempts must be from 1 to {MAX_ATTEMPTS}, not {}",
            queue.attempts
        );
    }
    for (setting, text) in [
        ("visibility", &queue.visibility),
        ("retention", &queue.retention),
    ] {
        if messaging::parse_duration(text).is_none() {
            return Err(messaging::not_a_duration(declared, setting, text));
        }
    }
    // A backoff of nothing is a message that returns at once.
    if messaging::split_duration(&queue.backoff).is_none() {
        return Err(messaging::not_a_duration(
            declared,
            "backoff",
            &queue.backoff,
        ));
    }
    Ok(())
}

fn validate_access(queue: &QueueAst) -> Result<()> {
    for (op, rule) in [
        ("send", &queue.access.send),
        ("receive", &queue.access.receive),
    ] {
        if let Some(rule) = rule {
            messaging::validate_rule(declared(queue), &format!("the {op} rule"), rule)?;
        }
    }
    Ok(())
}

fn validate_handler(declared: Declared, handler: &QueueHandlerAst) -> Result<()> {
    if handler.function.is_empty() || handler.function.chars().any(char::is_control) {
        bail!("{declared}: the handler names no function");
    }
    if handler.batch == 0 || handler.batch > MAX_BATCH {
        bail!(
            "{declared}: the handler's batch must be from 1 to {MAX_BATCH}, not {}",
            handler.batch
        );
    }
    if handler.timeout == 0 {
        bail!("{declared}: the handler's timeout must be at least 1 millisecond");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn base() -> Value {
        json!({
            "name": "send-welcome",
            "message": [
                { "name": "userId", "type": { "kind": "uuid" } },
                { "name": "locale", "type": { "kind": "literals", "values": ["en", "de"] } }
            ]
        })
    }

    fn document(queues: Vec<Value>) -> Value {
        json!({ "astVersion": 2, "models": [], "queues": queues })
    }

    fn check(queues: Vec<Value>) -> Result<()> {
        let ast = crate::parser::v2::deserialize_schema(&document(queues))?;
        validate(&ast)
    }

    fn with(key: &str, to: Value) -> Value {
        let mut value = base();
        value[key] = to;
        value
    }

    fn refusal(value: Value) -> String {
        check(vec![value]).expect_err("refused").to_string()
    }

    #[test]
    fn the_defaults_are_filled_in() {
        let ast = crate::parser::parse(&document(vec![base()]).to_string()).unwrap();
        let queue = &ast.queues[0];
        assert_eq!(queue.visibility, "30 seconds");
        assert_eq!(queue.attempts, 5);
        assert_eq!(queue.backoff, "10 seconds");
        assert_eq!(queue.retention, "7 days");
        assert_eq!(queue.partitions, 4);
        assert!(queue.handler.is_none() && queue.access.send.is_none());
        let handled = crate::parser::parse(
            &document(vec![with("handler", json!({ "function": "send-welcome" }))]).to_string(),
        )
        .unwrap();
        let handler = handled.queues[0].handler.clone().expect("a handler");
        assert_eq!((handler.batch, handler.timeout), (10, 30_000));
    }

    #[test]
    fn a_queue_survives_the_round_trip_through_the_stored_schema() {
        let ast = crate::parser::parse(&document(vec![base()]).to_string()).unwrap();
        let stored = crate::parser::v2::serialize_schema(&ast);
        let again = crate::parser::v2::deserialize_schema(&stored).unwrap();
        assert_eq!(again.queues, ast.queues);
    }

    #[test]
    fn a_bad_name_is_refused_as_a_queues() {
        for name in ["Send", "1send", "send--x", "send-", "s'end", ""] {
            let message = refusal(with("name", json!(name)));
            assert!(message.contains("queue name"), "{name}: {message}");
        }
        assert!(refusal(with("name", json!("a".repeat(46)))).contains("longer than 45"));
    }

    #[test]
    fn two_queues_with_one_snake_name_are_refused() {
        let message = check(vec![base(), with("name", json!("send_welcome"))])
            .expect_err("refused")
            .to_string();
        assert!(message.contains("another queue"), "{message}");
    }

    #[test]
    fn a_queue_and_a_topic_may_share_a_name() {
        let mut doc = document(vec![base()]);
        doc["topics"] = json!([{ "name": "send-welcome", "event": base()["message"] }]);
        crate::parser::parse(&doc.to_string()).expect("different schemas");
    }

    #[test]
    fn the_message_is_checked_as_a_message() {
        let refused = refusal(with("message", json!([])));
        assert!(
            refused.contains("the message declares no fields"),
            "{refused}"
        );
    }

    #[test]
    fn partitions_attempts_and_handler_have_bounds() {
        for bad in [0, 1025] {
            assert!(refusal(with("partitions", json!(bad))).contains("partitions must be"));
        }
        assert!(refusal(with("attempts", json!(0))).contains("attempts must be"));
        assert!(refusal(with("attempts", json!(3_000_000_000_u32))).contains("attempts must be"));
        for batch in [0, 101] {
            let handler = json!({ "function": "f", "batch": batch });
            assert!(refusal(with("handler", handler)).contains("batch must be"));
        }
        let handler = json!({ "function": "f", "timeout": 0 });
        assert!(refusal(with("handler", handler)).contains("timeout"));
        let handler = json!({ "function": "" });
        assert!(refusal(with("handler", handler)).contains("function"));
    }

    #[test]
    fn durations_need_a_count_and_a_unit_and_only_backoff_may_be_zero() {
        for setting in ["visibility", "backoff", "retention"] {
            for bad in ["soon", "7", "-1 days", "1 day; DROP"] {
                let message = refusal(with(setting, json!(bad)));
                assert!(message.contains(setting), "{setting} {bad}: {message}");
            }
        }
        for setting in ["visibility", "retention"] {
            assert!(refusal(with(setting, json!("0 seconds"))).contains(setting));
        }
        check(vec![with("backoff", json!("0 seconds"))]).expect("no wait at all");
    }

    #[test]
    fn row_bound_rules_are_refused() {
        let access = json!({ "send": { "type": "owner", "field": "userId" } });
        let message = refusal(with("access", access));
        assert!(
            message.contains("`Owner`") && message.contains("A queue has no row"),
            "{message}"
        );
        let access = json!({ "receive": { "type": "memberOf", "column": "org" } });
        assert!(refusal(with("access", access)).contains("the receive rule"));
    }
}
