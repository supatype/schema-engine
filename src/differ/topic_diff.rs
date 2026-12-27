//! What a push changes about topics.
//!
//! A queue table's bands, and the key that picks a band, are fixed when it is created: a log with
//! another band count or key would put an event for one key in a different band than the events
//! before it. So changing either drops the topic and makes it again, behind the same consent as any
//! destructive change, and says the log is lost. Retention and durability change in place.
//!
//! A topic the schema no longer declares is dropped (also with consent). One in `topics` that is
//! not Supatype's, which the queue table's comment tells, is left alone.
//!
//! The functions in `topics` are re-asserted on every push, so a hand edit is overwritten; the
//! drift check says so first, as it does for the channel functions.

use super::{Operation, Risk};
use crate::generator::sql::messaging::SqlFunction;
use crate::generator::sql::topics;
use crate::introspector::topics::LiveTopic;
use crate::parser::ast::{SchemaAst, TopicAst};
use crate::parser::topics::{retention_seconds, snake_name};
use crate::state::database_state::DatabaseState;
use std::collections::BTreeMap;

/// Adds the topic operations a push needs to `ops` and what it says about them to `warnings`.
pub fn diff(
    ast: &SchemaAst,
    db: &DatabaseState,
    previous: Option<&SchemaAst>,
    ops: &mut Vec<Operation>,
    warnings: &mut Vec<String>,
) {
    for topic in &ast.topics {
        let Some(live) = db.topics.iter().find(|l| l.name == snake_name(&topic.name)) else {
            continue;
        };
        if let Some(reason) = recreate_reason(topic, live) {
            warnings.push(reason.clone());
            ops.push(Operation::RecreateTopic {
                topic: live.name.clone(),
                reason,
                risk: Risk::Destructive,
            });
        }
        warnings.extend(in_place_notes(topic, live));
    }
    for live in &db.topics {
        if !ast.topics.iter().any(|t| snake_name(&t.name) == live.name) {
            warnings.push(removed_warning(live));
            ops.push(Operation::DropTopic {
                topic: live.name.clone(),
                risk: Risk::Destructive,
            });
        }
    }
    if let Some(previous) = previous {
        warnings.extend(topic_drift(previous, db));
    }
}

/// Why the topic must be made again, when it must: the settings `pg_topics` fixes at creation.
fn recreate_reason(topic: &TopicAst, live: &LiveTopic) -> Option<String> {
    let mut changes = Vec::new();
    if live.bands != topic.bands {
        changes.push(format!(
            "its bands change from {} to {}",
            live.bands, topic.bands
        ));
    }
    if live.key != topic.key {
        changes.push(format!(
            "its key changes from {} to {}",
            describe_key(live.key.as_deref()),
            describe_key(topic.key.as_deref())
        ));
    }
    if changes.is_empty() {
        return None;
    }
    Some(format!(
        "Topic '{}': {}. Bands and the key are fixed when a topic is created, so the push drops \
         the topic and creates it again. Its log, and every group's position in it, is lost.",
        topic.name,
        changes.join(" and ")
    ))
}

fn describe_key(key: Option<&str>) -> String {
    key.map_or_else(|| "none".to_string(), |k| format!("\"{k}\""))
}

/// What changes without losing the log, said so a shorter retention is not a surprise: events
/// older than the new retention are deleted by the next reap.
fn in_place_notes(topic: &TopicAst, live: &LiveTopic) -> Vec<String> {
    let declared = retention_seconds(&topic.retention).unwrap_or(live.retention_seconds);
    if declared >= live.retention_seconds {
        return Vec::new();
    }
    vec![format!(
        "Topic '{}': retention shortens to {}. Events older than that are deleted when the \
         topic's partitions are next reaped.",
        topic.name, topic.retention
    )]
}

fn removed_warning(live: &LiveTopic) -> String {
    format!(
        "Topic '{}' is no longer declared. The push drops it: its log, and every group's position \
         in it, is lost.",
        live.name
    )
}

fn topic_drift(previous: &SchemaAst, db: &DatabaseState) -> Vec<String> {
    drift_warnings(topics::functions(previous), &db.topic_functions)
}

/// A function whose live body is not what the previous schema rendered: edited by hand, or written
/// by an engine that rendered it differently. Either way the push replaces it, and says so. A
/// function the database does not have is not drift.
pub(super) fn drift_warnings(
    functions: Vec<SqlFunction>,
    live: &BTreeMap<String, String>,
) -> Vec<String> {
    functions
        .into_iter()
        .filter(|f| live.get(&f.name).is_some_and(|body| *body != f.body))
        .map(|f| {
            format!(
                "{}.{} was changed outside Supatype (by hand, or by an older engine). This push \
                 replaces it with what the schema declares.",
                f.schema, f.name
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn declared(bands: u32, key: Option<&str>, retention: &str) -> TopicAst {
        serde_json::from_value(json!({
            "name": "order-events",
            "event": [{ "name": "orderId", "type": { "kind": "uuid" } }],
            "key": key, "bands": bands, "retention": retention
        }))
        .unwrap()
    }

    fn live(bands: u32, key: Option<&str>, retention_seconds: i64) -> LiveTopic {
        LiveTopic {
            name: "order_events".into(),
            bands,
            retention_seconds,
            durability: "durable".into(),
            key: key.map(str::to_string),
        }
    }

    fn run(topic: TopicAst, live_topics: Vec<LiveTopic>) -> (Vec<Operation>, Vec<String>) {
        let mut ast =
            crate::parser::parse(&json!({ "astVersion": 2, "models": [] }).to_string()).unwrap();
        ast.topics = vec![topic];
        let db = DatabaseState {
            topics: live_topics,
            ..Default::default()
        };
        let (mut ops, mut warnings) = (Vec::new(), Vec::new());
        diff(&ast, &db, None, &mut ops, &mut warnings);
        (ops, warnings)
    }

    #[test]
    fn a_new_topic_changes_nothing_here() {
        let (ops, warnings) = run(declared(4, None, "7 days"), vec![]);
        assert!(ops.is_empty() && warnings.is_empty());
    }

    #[test]
    fn the_same_declaration_is_not_a_change() {
        let (ops, warnings) = run(
            declared(4, Some("orderId"), "7 days"),
            vec![live(4, Some("orderId"), 604_800)],
        );
        assert!(
            ops.is_empty() && warnings.is_empty(),
            "{ops:?} {warnings:?}"
        );
    }

    #[test]
    fn changed_bands_recreate_the_topic_destructively_and_say_the_log_is_lost() {
        let (ops, warnings) = run(declared(8, None, "7 days"), vec![live(4, None, 604_800)]);
        match ops.as_slice() {
            [Operation::RecreateTopic {
                topic,
                risk,
                reason,
            }] => {
                assert_eq!(topic, "order_events");
                assert_eq!(*risk, Risk::Destructive);
                assert!(reason.contains("bands change from 4 to 8"), "{reason}");
                assert!(
                    reason.contains("log") && reason.contains("lost"),
                    "{reason}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn a_changed_key_recreates_the_topic() {
        let (ops, _) = run(
            declared(4, Some("orderId"), "7 days"),
            vec![live(4, None, 604_800)],
        );
        assert!(
            matches!(ops.as_slice(), [Operation::RecreateTopic { .. }]),
            "{ops:?}"
        );
    }

    #[test]
    fn a_removed_topic_is_dropped_destructively() {
        let mut ast =
            crate::parser::parse(&json!({ "astVersion": 2, "models": [] }).to_string()).unwrap();
        ast.topics = vec![];
        let db = DatabaseState {
            topics: vec![live(4, None, 604_800)],
            ..Default::default()
        };
        let (mut ops, mut warnings) = (Vec::new(), Vec::new());
        diff(&ast, &db, None, &mut ops, &mut warnings);
        assert!(
            matches!(
                ops.as_slice(),
                [Operation::DropTopic {
                    risk: Risk::Destructive,
                    ..
                }]
            ),
            "{ops:?}"
        );
        assert!(warnings[0].contains("no longer declared"), "{warnings:?}");
    }

    #[test]
    fn a_shorter_retention_is_said_and_a_longer_one_is_not() {
        let (ops, warnings) = run(declared(4, None, "1 day"), vec![live(4, None, 604_800)]);
        assert!(ops.is_empty());
        assert!(warnings[0].contains("retention shortens"), "{warnings:?}");
        let (_, longer) = run(declared(4, None, "30 days"), vec![live(4, None, 604_800)]);
        assert!(longer.is_empty());
    }
}
