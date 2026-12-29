//! The `CHECK` expressions a field type carries, as distinct from a declared bound.
//!
//! One source for the generator, which writes them inline on the column, and for the desired
//! object set, which has to know what a push creates. Two copies of a regex drift; one does not.

use super::localized;
use crate::parser::accessors::is_localized;
use crate::parser::ast::FieldAst;
use crate::sql_quote::{quote_ident, quote_literal};

/// What an `Email` must match.
const EMAIL_PATTERN: &str = r"^[^@]+@[^@]+\.[^@]+$";
/// What a `URL` must start with.
const URL_PATTERN: &str = "^https?://";

/// The check `field`'s type puts on `column`, or none. On a localized column it holds each
/// locale's value to it.
pub fn type_check_expr(column: &str, field: &FieldAst) -> Option<String> {
    let localized = is_localized(field);
    let matches = |pattern: &str| {
        if localized {
            localized::matches_check(column, pattern)
        } else {
            format!("{} ~* {}", quote_ident(column), quote_literal(pattern))
        }
    };
    match field {
        FieldAst::Email(_) => Some(matches(EMAIL_PATTERN)),
        FieldAst::Url(_) => Some(matches(URL_PATTERN)),
        FieldAst::Enum(f) if localized => Some(localized::in_check(column, &f.values)),
        FieldAst::Enum(f) => Some(enum_check_expr(column, &f.values)),
        FieldAst::Publishable if column == "status" => {
            Some(publishable_status_check_expr().to_string())
        }
        _ => None,
    }
}

/// The `IN` list a TEXT enum column is held to. A value is a string literal, so a `'` in it is
/// doubled: written bare, `it's` ended the literal and the migration failed (or said something
/// else).
fn enum_check_expr(column: &str, values: &[String]) -> String {
    let vals = values
        .iter()
        .map(|v| quote_literal(v))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{} IN ({vals})", quote_ident(column))
}

/// The states a `Publishable` model's `status` column may hold.
pub fn publishable_status_check_expr() -> &'static str {
    "\"status\" IN ('draft', 'published', 'scheduled', 'archived')"
}

/// The states a versions table's `status` column may hold.
pub fn versions_status_check_expr() -> &'static str {
    "\"status\" IN ('draft', 'published')"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_enum_value_with_a_quote_is_escaped() {
        let values = vec!["plain".to_string(), "it's".to_string()];
        assert_eq!(
            enum_check_expr("kind", &values),
            "\"kind\" IN ('plain', 'it''s')"
        );
    }
}
