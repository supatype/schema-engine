//! A localized column's own SQL. The column is JSONB holding a value per locale, so what a plain
//! column of the kind takes bare (a default, the filler of an added column) goes in under the
//! default locale here, and a check of the value applies to each locale's.

use serde_json::{json, Value};

use super::constraint_helpers::HELPER_SCHEMA;
use super::migration::render_default;
use crate::parser::ast::{DefaultValueAst, FieldAst};
use crate::sql_quote::{quote_ident, quote_literal};

/// `value` as `locale`'s in a locale map, as a `jsonb` literal.
fn map_literal(locale: &str, value: &Value) -> String {
    format!(
        "{}::jsonb",
        quote_literal(&json!({ locale: value }).to_string())
    )
}

/// The default of a localized column: the declared value as `locale`'s, or as it is when it is a
/// locale map already. `exact` says the kind's values are strings in JSON, as a decimal's and
/// money's are so that no digit is lost.
pub(super) fn default_sql(default: &DefaultValueAst, locale: &str, exact: bool) -> String {
    match default {
        DefaultValueAst::Value {
            value: map @ Value::Object(_),
        } => format!("{}::jsonb", quote_literal(&map.to_string())),
        DefaultValueAst::Value {
            value: Value::Number(n),
        } if exact => map_literal(locale, &json!(n.to_string())),
        DefaultValueAst::Value { value } => map_literal(locale, value),
        expression => format!(
            "jsonb_build_object({}, {})",
            quote_literal(locale),
            render_default(expression)
        ),
    }
}

/// `filler`, the value a plain column of `field`'s kind would be added with, for a localized one.
pub(super) fn filler_sql(field: &FieldAst, filler: &str, locale: &str) -> String {
    let value = match (field, filler) {
        // An empty locale map already.
        (FieldAst::Json(_), _) => return filler.to_string(),
        (FieldAst::Enum(f), _) => json!(f.values.first()),
        (FieldAst::Decimal(_) | FieldAst::Money(_), _) => json!(filler),
        (_, "''") => json!(""),
        (_, "0") => json!(0),
        (_, "false") => json!(false),
        (_, expression) => {
            return format!(
                "jsonb_build_object({}, {expression})",
                quote_literal(locale)
            )
        }
    };
    map_literal(locale, &value)
}

/// `column`'s value in every locale matches `pattern`, ignoring case.
pub(super) fn matches_check(column: &str, pattern: &str) -> String {
    format!(
        "{HELPER_SCHEMA}.localized_matches({}, {})",
        quote_ident(column),
        quote_literal(pattern)
    )
}

/// `column`'s value in every locale is one of `values`.
pub(super) fn in_check(column: &str, values: &[String]) -> String {
    let values: Vec<String> = values.iter().map(|v| quote_literal(v)).collect();
    format!(
        "{HELPER_SCHEMA}.localized_in({}, ARRAY[{}]::text[])",
        quote_ident(column),
        values.join(", ")
    )
}

/// The text of `source` in one language: its default locale's, or the first locale that has any.
pub(super) fn text_in_one_locale(source: &str, locale: &str) -> String {
    format!(
        "COALESCE({source} ->> {}, jsonb_path_query_first({source}, '$.* ? (@ != null)') #>> '{{}}')",
        quote_literal(locale)
    )
}
