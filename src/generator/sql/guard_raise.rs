//! The refusal a guard trigger raises, one shape for every guard.
//!
//! A guard (the Studio guard, the key guard) refuses a write with SQLSTATE `P0001`, which PostgREST
//! answers with a 400, and says which table and column, why, and what to do instead. The shape is
//! one block of `RAISE EXCEPTION USING`; each guard supplies what it says.

/// What a guard says when it refuses a write. Every field is SQL: a quoted literal, or an
/// expression a guard computes (the Studio guard names the columns it found changed).
pub struct GuardRefusal {
    pub message: String,
    pub detail: String,
    pub hint: String,
    pub table: String,
    pub column: String,
}

impl GuardRefusal {
    /// The `RAISE EXCEPTION USING` statement, each line indented from `indent`, ending in a
    /// newline.
    pub fn raise_sql(&self, indent: &str) -> String {
        let Self {
            message,
            detail,
            hint,
            table,
            column,
        } = self;
        format!(
            "{indent}RAISE EXCEPTION USING\n{indent}  ERRCODE = 'P0001',\n{indent}  MESSAGE = {message},\n{indent}  DETAIL = {detail},\n{indent}  HINT = {hint},\n{indent}  TABLE = {table},\n{indent}  COLUMN = {column};\n"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_statement_names_every_part_at_the_indent_given() {
        let sql = GuardRefusal {
            message: "'m'".into(),
            detail: "'d'".into(),
            hint: "'h'".into(),
            table: "'t'".into(),
            column: "changed[1]".into(),
        }
        .raise_sql("  ");
        assert_eq!(
            sql,
            "  RAISE EXCEPTION USING\n    ERRCODE = 'P0001',\n    MESSAGE = 'm',\n    DETAIL = 'd',\n    HINT = 'h',\n    TABLE = 't',\n    COLUMN = changed[1];\n"
        );
    }
}
