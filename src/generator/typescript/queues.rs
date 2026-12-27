//! The `SupatypeQueues` entries of the client augmentation: one per declared queue, which is what
//! types `client.queues.<name>.send()` and `.consume()` from the declaration.
//!
//! ```ts
//! "sendWelcome": { name: "send_welcome"; message: { userId: string; ... } }
//! ```

use super::relationships::quote_key;
use super::topics::{object_type, string_literal};
use crate::parser::ast::{QueueAst, SchemaAst};
use crate::parser::topics::{camel_name, snake_name};

/// The `interface SupatypeQueues { ... }` block, or nothing when no queue is declared.
pub fn emit(ast: &SchemaAst, out: &mut String) {
    if ast.queues.is_empty() {
        return;
    }
    out.push_str("  interface SupatypeQueues {\n");
    for queue in &ast.queues {
        out.push_str(&entry(queue));
    }
    out.push_str("  }\n");
}

fn entry(queue: &QueueAst) -> String {
    format!(
        "    {}: {{\n      name: {}\n      message: {}\n    }}\n",
        quote_key(&camel_name(&queue.name)),
        string_literal(&snake_name(&queue.name)),
        object_type(&queue.message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn render(queues: serde_json::Value) -> String {
        let ast = crate::parser::parse(
            &json!({ "astVersion": 2, "models": [], "queues": queues }).to_string(),
        )
        .unwrap();
        let mut out = String::new();
        emit(&ast, &mut out);
        out
    }

    #[test]
    fn a_queue_is_one_entry_with_its_name_and_message() {
        let out = render(json!([{
            "name": "send-welcome",
            "message": [
                { "name": "userId", "type": { "kind": "uuid" } },
                { "name": "locale", "type": { "kind": "literals", "values": ["en", "de"] } }
            ]
        }]));
        assert_eq!(
            out,
            "  interface SupatypeQueues {\n    sendWelcome: {\n      name: \"send_welcome\"\n      \
             message: { userId: string; locale: \"en\" | \"de\" }\n    }\n  }\n"
        );
        assert_eq!(render(json!([])), "");
    }
}
