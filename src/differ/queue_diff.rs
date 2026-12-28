//! What a push changes about queues.
//!
//! Visibility, attempts, backoff and retention change in place, by the queue script every push
//! runs. Partitions are fixed when a topic is created, so a queue with another count is dropped
//! and made again, which the push refuses while the queue holds any message: nothing is lost, so
//! no consent is asked for. A queue the schema no longer declares is dropped, with consent.

use super::{topic_diff::drift_warnings, Operation, Risk};
use crate::generator::sql::queues;
use crate::introspector::queues::LiveQueue;
use crate::parser::ast::{QueueAst, SchemaAst};
use crate::parser::topics::{retention_seconds, snake_name};
use crate::state::database_state::DatabaseState;

/// Adds the queue operations a push needs to `ops` and what it says about them to `warnings`.
pub fn diff(
    ast: &SchemaAst,
    db: &DatabaseState,
    previous: Option<&SchemaAst>,
    ops: &mut Vec<Operation>,
    warnings: &mut Vec<String>,
) {
    for queue in &ast.queues {
        let Some(live) = db.queues.iter().find(|l| l.name == snake_name(&queue.name)) else {
            continue;
        };
        if live.partitions != queue.partitions {
            warnings.push(rebuild_warning(queue, live));
            ops.push(Operation::RebuildQueue {
                queue: live.name.clone(),
                partitions: queue.partitions,
                risk: Risk::Cautious,
            });
        }
        warnings.extend(retention_note(queue, live));
    }
    for live in &db.queues {
        if !ast.queues.iter().any(|q| snake_name(&q.name) == live.name) {
            warnings.push(removed_warning(live));
            ops.push(Operation::DropQueue {
                queue: live.name.clone(),
                risk: Risk::Destructive,
            });
        }
    }
    if let Some(previous) = previous {
        warnings.extend(drift_warnings(
            queues::functions(previous),
            &db.queue_functions,
        ));
    }
}

fn rebuild_warning(queue: &QueueAst, live: &LiveQueue) -> String {
    format!(
        "Queue '{}': partitions change from {} to {}. The push rebuilds the queue, and is refused \
         if it holds any message (waiting, received, delayed or dead-lettered).",
        queue.name, live.partitions, queue.partitions
    )
}

fn retention_note(queue: &QueueAst, live: &LiveQueue) -> Option<String> {
    let declared = retention_seconds(&queue.retention).unwrap_or(live.retention_seconds);
    (declared < live.retention_seconds).then(|| {
        format!(
            "Queue '{}': retention shortens to {}. Messages nobody finished in that time are \
             dead-lettered, and older dead letters are deleted.",
            queue.name, queue.retention
        )
    })
}

fn removed_warning(live: &LiveQueue) -> String {
    format!(
        "Queue '{}' is no longer declared. The push drops it: its messages and dead letters are \
         lost.",
        live.name
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn declared(partitions: u32, retention: &str) -> serde_json::Value {
        json!({
            "name": "send-welcome",
            "message": [{ "name": "userId", "type": { "kind": "uuid" } }],
            "partitions": partitions, "retention": retention
        })
    }

    fn live(partitions: u32, retention_seconds: i64) -> LiveQueue {
        LiveQueue {
            name: "send_welcome".into(),
            partitions,
            retention_seconds,
        }
    }

    fn ast(queues: Vec<serde_json::Value>) -> SchemaAst {
        crate::parser::parse(
            &json!({ "astVersion": 2, "models": [], "queues": queues }).to_string(),
        )
        .unwrap()
    }

    fn run(
        queues: Vec<serde_json::Value>,
        live_queues: Vec<LiveQueue>,
    ) -> (Vec<Operation>, Vec<String>) {
        let db = DatabaseState {
            queues: live_queues,
            ..Default::default()
        };
        let (mut ops, mut warnings) = (Vec::new(), Vec::new());
        diff(&ast(queues), &db, None, &mut ops, &mut warnings);
        (ops, warnings)
    }

    #[test]
    fn a_new_or_unchanged_queue_changes_nothing_here() {
        let (ops, warnings) = run(vec![declared(4, "7 days")], vec![]);
        assert!(ops.is_empty() && warnings.is_empty());
        let (ops, warnings) = run(vec![declared(4, "7 days")], vec![live(4, 604_800)]);
        assert!(
            ops.is_empty() && warnings.is_empty(),
            "{ops:?} {warnings:?}"
        );
    }

    #[test]
    fn changed_partitions_rebuild_the_queue_without_asking_for_consent() {
        let (ops, warnings) = run(vec![declared(8, "7 days")], vec![live(4, 604_800)]);
        match ops.as_slice() {
            [Operation::RebuildQueue {
                queue,
                partitions,
                risk,
            }] => {
                assert_eq!((queue.as_str(), *partitions), ("send_welcome", 8));
                assert_eq!(*risk, Risk::Cautious);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            warnings[0].contains("from 4 to 8") && warnings[0].contains("refused"),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_removed_queue_is_dropped_destructively() {
        let (ops, warnings) = run(vec![], vec![live(4, 604_800)]);
        assert!(
            matches!(
                ops.as_slice(),
                [Operation::DropQueue {
                    risk: Risk::Destructive,
                    ..
                }]
            ),
            "{ops:?}"
        );
        assert!(
            warnings[0].contains("no longer declared") && warnings[0].contains("dead letters"),
            "{warnings:?}"
        );
    }

    #[test]
    fn a_shorter_retention_is_said_and_a_longer_one_is_not() {
        let (ops, warnings) = run(vec![declared(4, "1 day")], vec![live(4, 604_800)]);
        assert!(ops.is_empty());
        assert!(warnings[0].contains("retention shortens"), "{warnings:?}");
        let (_, longer) = run(vec![declared(4, "30 days")], vec![live(4, 604_800)]);
        assert!(longer.is_empty());
    }

    #[test]
    fn a_function_edited_by_hand_is_reported() {
        let previous = ast(vec![declared(4, "7 days")]);
        let db = DatabaseState {
            queues: vec![live(4, 604_800)],
            queue_functions: [("send".to_string(), "edited".to_string())].into(),
            ..Default::default()
        };
        let (mut ops, mut warnings) = (Vec::new(), Vec::new());
        diff(&previous, &db, Some(&previous), &mut ops, &mut warnings);
        assert!(
            warnings[0].contains("queues.send was changed"),
            "{warnings:?}"
        );
    }
}
