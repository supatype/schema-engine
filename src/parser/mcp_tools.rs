//! What a SQL tool may be, checked before any of it becomes SQL.
//!
//! The CLI refuses most bad tools first; the engine checks again because the body is spliced into
//! a `CREATE FUNCTION`. The one rule a database cannot enforce for us is that the body is a single
//! query: inside a `BEGIN ATOMIC` body Postgres takes several statements, so a body that closes the
//! wrapper's parenthesis early could add a statement of its own. The scan below reads the body the
//! way Postgres lexes it (strings, quoted names, dollar quotes, comments) and refuses a second
//! statement, an unbalanced parenthesis and anything left open.

use std::collections::BTreeSet;

use anyhow::{bail, Result};

use super::ast::{McpToolAst, SchemaAst};

/// The Postgres types a SQL tool's argument may take.
pub const ARG_TYPES: &[&str] = &[
    "text",
    "uuid",
    "integer",
    "bigint",
    "numeric",
    "boolean",
    "date",
    "timestamptz",
    "jsonb",
];

/// Postgres cuts an identifier at 63 bytes, so a longer name would silently become another one.
const MAX_NAME: usize = 63;

/// What a tool's body must be, said at the end of a refusal.
const ONE_QUERY: &str = "A SQL tool is exactly one SELECT (or WITH ... SELECT)";

/// Postgres takes at most 100 arguments in a function.
const MAX_ARGS: usize = 100;

/// Refuses a schema's SQL tool declarations that cannot be compiled safely.
pub fn validate(ast: &SchemaAst) -> Result<()> {
    let mut seen = BTreeSet::new();
    for tool in &ast.mcp_tools {
        validate_name(&tool.name, "McpTool name")?;
        if !seen.insert(tool.name.as_str()) {
            bail!("McpTool \"{}\" is declared twice", tool.name);
        }
        validate_args(tool)?;
        body_of(tool)?;
    }
    Ok(())
}

fn validate_name(name: &str, what: &str) -> Result<()> {
    let mut chars = name.chars();
    let starts = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !starts || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!(
            "{what} \"{name}\" must be letters, digits and underscores, and not start with a digit"
        );
    }
    if name.len() > MAX_NAME {
        bail!("{what} \"{name}\" is longer than {MAX_NAME} characters, which Postgres would cut");
    }
    Ok(())
}

fn validate_args(tool: &McpToolAst) -> Result<()> {
    if tool.args.len() > MAX_ARGS {
        bail!(
            "McpTool \"{}\": a function takes at most {MAX_ARGS} arguments",
            tool.name
        );
    }
    let mut seen = BTreeSet::new();
    for arg in &tool.args {
        validate_name(
            &arg.name,
            &format!("McpTool \"{}\": argument name", tool.name),
        )?;
        if !seen.insert(arg.name.as_str()) {
            bail!(
                "McpTool \"{}\": argument \"{}\" is declared twice",
                tool.name,
                arg.name
            );
        }
        if !ARG_TYPES.contains(&arg.kind.as_str()) {
            bail!(
                "McpTool \"{}\": argument \"{}\" has the type \"{}\", which a SQL tool may not take. \
                 Use one of: {}",
                tool.name,
                arg.name,
                arg.kind,
                ARG_TYPES.join(", ")
            );
        }
    }
    Ok(())
}

/// The tool's query as it is spliced into the function: the body without its trailing semicolon.
/// Refused when it is empty, holds more than one statement, closes a parenthesis it did not open,
/// or leaves a string, comment or parenthesis open.
pub fn body_of(tool: &McpToolAst) -> Result<String> {
    let refuse = |why: &str| {
        anyhow::anyhow!(
            "McpTool \"{}\": {why}. {ONE_QUERY}",
            tool.name
        )
    };
    let scan = scan(&tool.sql).map_err(refuse)?;
    match scan.statements {
        0 => Err(refuse("the SQL is empty")),
        1 => Ok(tool.sql[..scan.end_of_statement].trim().to_string()),
        _ => Err(refuse("the SQL holds more than one statement")),
    }
}

/// What [`scan`] found in a body.
struct Scan {
    /// Statements holding any code, separated by top-level semicolons.
    statements: usize,
    /// The byte where the first statement's code ends (before its semicolon, if any).
    end_of_statement: usize,
}

/// Reads `sql` as Postgres lexes it. `Err` is why the body cannot be one query.
fn scan(sql: &str) -> Result<Scan, &'static str> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    let mut depth = 0usize;
    let mut statements = 0usize;
    let mut code = false;
    let mut end_of_statement = n;
    while i < n {
        let c = bytes[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                while i < n && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => i = block_comment_end(bytes, i)?,
            b'\'' => {
                let escapes = i > 0
                    && matches!(bytes[i - 1], b'e' | b'E')
                    && (i < 2 || !is_word_byte(bytes[i - 2]));
                i = quoted_end(bytes, i, b'\'', escapes).ok_or("a string is never closed")?;
                code = true;
            }
            b'"' => {
                i = quoted_end(bytes, i, b'"', false).ok_or("a quoted name is never closed")?;
                code = true;
            }
            b'$' => {
                let after_word = i > 0 && is_word_byte(bytes[i - 1]);
                match dollar_tag_end(bytes, i).filter(|_| !after_word) {
                    Some(tag_end) => {
                        let tag = &sql[i..tag_end];
                        let close = sql[tag_end..]
                            .find(tag)
                            .ok_or("a dollar-quoted string is never closed")?;
                        i = tag_end + close + tag.len();
                    }
                    None => i += 1,
                }
                code = true;
            }
            b'(' => {
                depth += 1;
                code = true;
                i += 1;
            }
            b')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or("a parenthesis is closed that was never opened")?;
                code = true;
                i += 1;
            }
            b';' if depth == 0 => {
                if code {
                    if statements == 0 {
                        end_of_statement = i;
                    }
                    statements += 1;
                    code = false;
                }
                i += 1;
            }
            _ => {
                code = true;
                i += 1;
            }
        }
    }
    if depth != 0 {
        return Err("a parenthesis is never closed");
    }
    if code {
        if statements == 0 {
            end_of_statement = n;
        }
        statements += 1;
    }
    Ok(Scan {
        statements,
        end_of_statement,
    })
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// The byte after the `close` that ends the quote opened at `open`. A doubled `close` is one
/// character of the text; with `backslash`, so is a backslash and the byte after it.
fn quoted_end(bytes: &[u8], open: usize, close: u8, backslash: bool) -> Option<usize> {
    let mut i = open + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if backslash => i += 2,
            b if b == close => {
                if bytes.get(i + 1) == Some(&close) {
                    i += 2;
                } else {
                    return Some(i + 1);
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// The byte after a nested block comment opened at `open`.
fn block_comment_end(bytes: &[u8], open: usize) -> Result<usize, &'static str> {
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
            if depth == 0 {
                return Ok(i);
            }
        } else {
            i += 1;
        }
    }
    Err("a comment is never closed")
}

/// The byte after a `$tag$` opener at `at` (the tag empty or an identifier not starting with a
/// digit), or `None` when the `$` is something else, such as the `$1` of a parameter.
fn dollar_tag_end(bytes: &[u8], at: usize) -> Option<usize> {
    let mut j = at + 1;
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    let digit_first = j > at + 1 && bytes[at + 1].is_ascii_digit();
    (bytes.get(j) == Some(&b'$') && !digit_first).then_some(j + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::ast::McpToolArgAst;

    fn tool(sql: &str) -> McpToolAst {
        McpToolAst {
            name: "t".into(),
            args: Vec::new(),
            sql: sql.into(),
        }
    }

    fn body(sql: &str) -> Result<String> {
        body_of(&tool(sql))
    }

    #[test]
    fn one_select_passes_with_or_without_a_trailing_semicolon() {
        assert_eq!(body("select 1").unwrap(), "select 1");
        assert_eq!(body("  select 1 ;  -- done\n").unwrap(), "select 1");
        assert!(body("with x as (select 1) select * from x").is_ok());
    }

    #[test]
    fn a_semicolon_in_a_string_comment_or_dollar_quote_is_not_a_second_statement() {
        assert!(body("select ';' as a").is_ok());
        assert!(body("select \";\" from t").is_ok());
        assert!(body("select 1 -- ; drop table x\n").is_ok());
        assert!(body("select 1 /* ; /* nested ; */ ; */").is_ok());
        assert!(body("select $q$ ; $q$").is_ok());
        assert!(body("select $1").is_ok());
        assert!(body("select E'\\';' as a").is_ok());
    }

    #[test]
    fn a_second_statement_is_refused() {
        let e = body("select 1; select 2").unwrap_err().to_string();
        assert!(e.contains("more than one statement"), "{e}");
        assert!(body("select 1; drop table public.task").is_err());
    }

    #[test]
    fn a_body_that_closes_the_wrapper_early_is_refused() {
        assert!(body("select 1) r; drop table public.task; select 1 from (select 1").is_err());
        assert!(body("select (1").is_err());
    }

    #[test]
    fn what_is_left_open_is_refused() {
        assert!(body("select 'a").is_err());
        assert!(body("select /* a").is_err());
        assert!(body("select $q$ a").is_err());
        assert!(body("select \"a").is_err());
    }

    #[test]
    fn nothing_is_refused() {
        assert!(body("").is_err());
        assert!(body("  -- only a comment\n ;").is_err());
    }

    #[test]
    fn arguments_take_the_listed_types_only() {
        let mut t = tool("select 1");
        t.args.push(McpToolArgAst {
            name: "a".into(),
            kind: "money".into(),
        });
        assert!(validate_args(&t).is_err());
        t.args[0].kind = "uuid".into();
        assert!(validate_args(&t).is_ok());
    }

    #[test]
    fn names_are_plain_identifiers_postgres_keeps_whole() {
        assert!(validate_name("entity_impact", "n").is_ok());
        assert!(validate_name("1st", "n").is_err());
        assert!(validate_name("a-b", "n").is_err());
        assert!(validate_name(&"a".repeat(64), "n").is_err());
    }
}
