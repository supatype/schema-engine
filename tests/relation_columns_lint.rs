//! Nothing outside the parser reads a relation's one foreign key column by hand.
//!
//! A relation to a model with a composite key has several link columns, so `foreign_key` and
//! `references` (one column each) are wrong for it. Every reader goes through
//! `parser::accessors::relation_columns` instead, which answers for both shapes. This test reads
//! the engine's source and fails on a new use of `.foreign_key`, `.references` or
//! `db_foreign_key(` outside `src/parser`.
//!
//! [`ALLOWED`] lists the files that still read them, each to be moved onto the accessor. A file
//! that no longer reads any of them must be taken off the list, so it only ever shrinks.

use std::fs;
use std::path::{Path, PathBuf};

/// Files outside `src/parser` that still read one column by hand, until their piece moves over.
const ALLOWED: &[&str] = &[
    "src/generator/openapi/mod.rs",
    "src/generator/seed_model.rs",
    "src/generator/sql/graphql_names.rs",
    "src/generator/sql/migration.rs",
    "src/generator/studio/mod.rs",
    "src/generator/typescript/admin.rs",
    "src/generator/typescript/relationships.rs",
    "src/legacy_names.rs",
    "src/seed/errors.rs",
    "src/seed/execute.rs",
    "src/seed/validate.rs",
];

/// The reads this test forbids, as the text that spells them.
const READS: &[&str] = &[".foreign_key", ".references", "db_foreign_key("];

#[test]
fn nothing_reads_one_foreign_key_column_outside_the_parser() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut reading = Vec::new();
    for file in rust_files(&root.join("src")) {
        let rel = file
            .strip_prefix(root)
            .expect("under the crate root")
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("src/parser/") {
            continue;
        }
        let source = fs::read_to_string(&file).expect("source reads");
        if source.lines().any(reads_one_column) {
            reading.push(rel);
        }
    }
    let new: Vec<&String> = reading
        .iter()
        .filter(|f| !ALLOWED.contains(&f.as_str()))
        .collect();
    assert!(
        new.is_empty(),
        "these files read a relation's one foreign key column; use \
         parser::accessors::relation_columns instead:\n{new:#?}"
    );
    let stale: Vec<&&str> = ALLOWED
        .iter()
        .filter(|f| !reading.iter().any(|r| r == **f))
        .collect();
    assert!(
        stale.is_empty(),
        "these files no longer read one; take them off ALLOWED:\n{stale:#?}"
    );
}

/// The scan itself: each read is caught, and a name that only starts like one is not. A method
/// of that name (`ch.foreign_key(table, columns)`) is a call, not a read of the field.
#[test]
fn the_scan_tells_a_read_from_a_lookalike() {
    for read in [
        "let key = rel.foreign_key.clone();",
        "rel.references.as_deref()",
        "db_foreign_key(field, name)",
    ] {
        assert!(reads_one_column(read), "{read} is a read");
    }
    for lookalike in [
        "rel.foreign_keys.len()",
        "column.references_column",
        "// rel.foreign_key is the one column",
        "let foreign_key = 1;",
        "ch.foreign_key(&junction.name, &columns)",
    ] {
        assert!(!reads_one_column(lookalike), "{lookalike} is not a read");
    }
}

/// Whether a line of source reads one of [`READS`], comments aside.
fn reads_one_column(line: &str) -> bool {
    if line.trim_start().starts_with("//") {
        return false;
    }
    READS.iter().any(|read| {
        line.match_indices(read).any(|(at, _)| {
            let next = line[at + read.len()..].chars().next();
            read.ends_with('(')
                || !next.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '(')
        })
    })
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).expect("directory reads") {
        let path = entry.expect("entry reads").path();
        if path.is_dir() {
            out.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    out
}
