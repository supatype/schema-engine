//! The push ledger: `_supatype.managed_objects`, one row per object a push owns.
//!
//! Phase 3 of the managed-object ownership plan (`plans/Managed-Object-Ownership-Plan.md`, 3.2).
//! The ledger is the authority on what Supatype created (D1); comments belong to the user. A row
//! records two things about an object, compared two ways (D6, Drizzle's split):
//!
//! - `desired_sql` and its hash `desired_fp`: the `CREATE` this engine wrote at the last push.
//!   Compared text to text against this push's `CREATE`; when it differs, our intent changed and
//!   the object is replaced.
//! - `live_def` and its hash `live_fp`: the structural fingerprint read from the catalog after the
//!   last apply (D5). Compared against the catalog now; when it differs, someone changed the object
//!   outside Supatype, which is drift.
//!
//! Keyed by name, never OID, so it survives a dump and restore. Lives in `_supatype`, which
//! PostgREST does not expose, so the data plane cannot read or write it. The reconcile that reads
//! these rows is [`reconcile`]; this module is only the storage.

pub mod compare;
pub mod drift;
pub mod probe;
pub mod reconcile;
pub mod stranded;
pub mod undo;
pub mod unrecorded;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use crate::desired::statements::{head, split_statements};
use crate::desired::ObjectKey;
use crate::introspector::fingerprint::{hash, normalise_sql, ObjectKind};

const SCHEMA: &str = "_supatype";

/// How a row came to be ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Created by a push, or found stamped `supatype:managed` and taken over.
    Managed,
    /// Found unstamped under our name with the structure we wanted (D2), or handed over by `adopt`.
    Adopted,
    /// Taken back by `adopt --release`. Left alone by every push; kept so D2 does not re-adopt it.
    Released,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Managed => "managed",
            Status::Adopted => "adopted",
            Status::Released => "released",
        }
    }

    pub const ALL: [Status; 3] = [Status::Managed, Status::Adopted, Status::Released];

    pub fn parse(text: &str) -> Option<Status> {
        Self::ALL.into_iter().find(|s| s.as_str() == text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerRow {
    pub key: ObjectKey,
    pub desired_fp: String,
    pub desired_sql: String,
    pub live_fp: String,
    pub live_def: String,
    pub status: Status,
    /// The `_supatype.migrations` row that last changed this object, once one has.
    pub migration_id: Option<i32>,
}

impl LedgerRow {
    /// Whether `create_sql` is what this row recorded as intended. Compared by the recorded
    /// statement as well as its fingerprint, so a row an older engine wrote, whose statement still
    /// carried an ownership stamp, matches the same statement without one (Phase 6).
    pub fn intends(&self, create_sql: &str) -> bool {
        let wanted = desired_fingerprint(self.key.kind, create_sql);
        wanted == self.desired_fp || wanted == desired_fingerprint(self.key.kind, &self.desired_sql)
    }
}

/// The hash of what we intend: the normalised `CREATE` text without its `COMMENT ON` statements.
/// Our own text both times, so no deparse normalisation is involved; and comments are the user's
/// (plan section 6), never part of what a push intends.
pub fn desired_fingerprint(kind: ObjectKind, create_sql: &str) -> String {
    hash(kind, &[&normalise_sql(&without_comments(create_sql))])
}

/// `sql` without its `COMMENT ON ... ;` statements. Split the way the attribution splits a push
/// (`desired::statements`), so a `;` inside a literal (an older engine's stamp holds several), a
/// quoted identifier or a dollar-quoted body does not end a statement, and only a statement that
/// starts with `COMMENT ON` goes: a function whose body mentions `COMMENT ON` keeps its body.
fn without_comments(sql: &str) -> String {
    split_statements(sql)
        .into_iter()
        .filter(|statement| !is_comment(head(statement)))
        .collect()
}

/// Whether a statement's head is `COMMENT ON`, in any case and with any whitespace between.
fn is_comment(head: &str) -> bool {
    let mut words = head.split_whitespace();
    matches!(
        (words.next(), words.next()),
        (Some(a), Some(b)) if a.eq_ignore_ascii_case("COMMENT") && b.eq_ignore_ascii_case("ON")
    )
}

pub fn create_table_sql() -> String {
    format!(
        r#"CREATE TABLE IF NOT EXISTS {SCHEMA}.managed_objects (
    kind          TEXT NOT NULL,
    schema_name   TEXT NOT NULL,
    parent        TEXT NOT NULL DEFAULT '',
    name          TEXT NOT NULL,
    desired_fp    TEXT NOT NULL,
    desired_sql   TEXT NOT NULL,
    live_fp       TEXT NOT NULL,
    live_def      TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('managed', 'adopted', 'released')),
    migration_id  INT REFERENCES {SCHEMA}.migrations (id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (kind, schema_name, parent, name)
)"#
    )
}

/// The kinds keyed by the table they sit on: the row's `parent` is the table, or for a security
/// label `table` or `table.column`.
pub(crate) const ON_A_TABLE: &[ObjectKind] = &[
    ObjectKind::Column,
    ObjectKind::PrimaryKey,
    ObjectKind::ForeignKey,
    ObjectKind::Unique,
    ObjectKind::Check,
    ObjectKind::Index,
    ObjectKind::Trigger,
    ObjectKind::Policy,
    ObjectKind::RlsAttributes,
    ObjectKind::TableGrant,
    ObjectKind::SecurityLabel,
    ObjectKind::ReplicaIdentity,
];

/// The table `key` sits on, for a kind in [`ON_A_TABLE`]; `None` for any other kind.
pub(crate) fn table_of(key: &ObjectKey) -> Option<&str> {
    if !ON_A_TABLE.contains(&key.kind) {
        return None;
    }
    let table = match key.kind {
        ObjectKind::SecurityLabel => key.parent.split('.').next().unwrap_or_default(),
        _ => key.parent.as_str(),
    };
    (!table.is_empty()).then_some(table)
}

/// A ledger row's table, in SQL: a security label's parent is `table` or `table.column`.
const TABLE_OF_ROW: &str =
    "CASE WHEN kind = 'security_label' THEN split_part(parent, '.', 1) ELSE parent END";

/// Removes every released row on a table that no longer exists and that the schema does not
/// declare. A push never touches a released row, so one whose table was dropped (by hand, or by
/// rolling back the push that made it under an engine before the rollback refused that) would
/// stay forever, describing nothing. A row on a declared table that does not exist yet is an
/// object released before the push that makes its table, and stays.
pub async fn forget_released_on_missing_tables(
    conn: &mut PgConnection,
    schema: &str,
    declared: &[&str],
) -> Result<()> {
    let kinds: Vec<&str> = ON_A_TABLE.iter().map(|k| k.as_str()).collect();
    sqlx::query(&format!(
        "DELETE FROM {SCHEMA}.managed_objects m
          WHERE status = 'released'
            AND kind = ANY($1)
            AND parent <> ''
            AND NOT (schema_name = $2 AND {TABLE_OF_ROW} = ANY($3))
            AND to_regclass(format('%I.%I', schema_name, {TABLE_OF_ROW})) IS NULL"
    ))
    .bind(&kinds)
    .bind(schema)
    .bind(declared)
    .execute(&mut *conn)
    .await
    .context("remove released ledger rows whose table is gone")?;
    Ok(())
}

type Row = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<i32>,
);

/// [`load`], or no rows when the table does not exist yet: a `diff` or `doctor` against a
/// database no push has bootstrapped.
///
/// Asks the catalog first rather than reading and catching the error: a failed read aborts the
/// transaction it runs in, and `migrate` plans in one, so every read after it failed too.
pub async fn load_if_present(conn: &mut PgConnection) -> Result<Vec<LedgerRow>> {
    let ledger = format!("{SCHEMA}.managed_objects");
    if !crate::db::relation_exists(conn, &ledger).await? {
        return Ok(Vec::new());
    }
    load(conn).await
}

/// Every row, in key order. A kind or status the running engine does not know (a row written by
/// a newer engine) is an error, not a skipped row: skipping it would make the reconcile treat the
/// object as unowned and create a second copy.
pub async fn load(conn: &mut PgConnection) -> Result<Vec<LedgerRow>> {
    load_rows(conn)
        .await
        .context("load the managed-object ledger")
        .and_then(decode_rows)
}

async fn load_rows(conn: &mut PgConnection) -> std::result::Result<Vec<Row>, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT kind, schema_name, parent, name, desired_fp, desired_sql, live_fp, live_def,
                status, migration_id
         FROM {SCHEMA}.managed_objects
         ORDER BY kind, schema_name, parent, name"
    ))
    .fetch_all(&mut *conn)
    .await
}

fn decode_rows(rows: Vec<Row>) -> Result<Vec<LedgerRow>> {
    rows.into_iter()
        .map(
            |(
                kind,
                schema,
                parent,
                name,
                desired_fp,
                desired_sql,
                live_fp,
                live_def,
                status,
                migration_id,
            )| {
                let kind = ObjectKind::parse(&kind).with_context(|| {
                    format!("ledger row {schema}.{parent}.{name}: unknown kind {kind:?}")
                })?;
                let status = Status::parse(&status).with_context(|| {
                    format!("ledger row {schema}.{parent}.{name}: unknown status {status:?}")
                })?;
                Ok(LedgerRow {
                    key: ObjectKey {
                        kind,
                        schema,
                        parent,
                        name,
                    },
                    desired_fp,
                    desired_sql,
                    live_fp,
                    live_def,
                    status,
                    migration_id,
                })
            },
        )
        .collect()
}

/// The four key columns as parallel arrays, the shape every batch statement binds.
struct KeyColumns<'a> {
    kinds: Vec<&'static str>,
    schemas: Vec<&'a str>,
    parents: Vec<&'a str>,
    names: Vec<&'a str>,
}

fn key_columns<'a>(keys: impl Iterator<Item = &'a ObjectKey>) -> KeyColumns<'a> {
    let mut out = KeyColumns {
        kinds: Vec::new(),
        schemas: Vec::new(),
        parents: Vec::new(),
        names: Vec::new(),
    };
    for k in keys {
        out.kinds.push(k.kind.as_str());
        out.schemas.push(&k.schema);
        out.parents.push(&k.parent);
        out.names.push(&k.name);
    }
    out
}

/// Joins a row `m` to the unnested key arrays `$1` to `$4`.
const KEY_MATCH: &str = "UNNEST($1::text[], $2::text[], $3::text[], $4::text[]) \
     AS k(kind, schema_name, parent, name) \
     WHERE m.kind = k.kind AND m.schema_name = k.schema_name \
       AND m.parent = k.parent AND m.name = k.name";

/// [`upsert`] for rows a push writes after its migration committed (an index built concurrently,
/// a key validated): each is dated when its migration was applied, as the rows written in that
/// migration's transaction are, so a rollback of it still counts them as the push's own and not as
/// recorded again since (`undo::rewritten_since`).
pub async fn upsert_after_commit(conn: &mut PgConnection, rows: &[LedgerRow]) -> Result<()> {
    upsert(conn, rows).await?;
    let keys = key_columns(rows.iter().map(|r| &r.key));
    sqlx::query(&format!(
        "UPDATE {SCHEMA}.managed_objects m SET updated_at = mig.applied_at
           FROM {SCHEMA}.migrations mig, {KEY_MATCH} AND mig.id = m.migration_id"
    ))
    .bind(&keys.kinds)
    .bind(&keys.schemas)
    .bind(&keys.parents)
    .bind(&keys.names)
    .execute(&mut *conn)
    .await
    .context("date the rows as their migration")?;
    Ok(())
}

/// Insert or replace rows by key, in one statement.
pub async fn upsert(conn: &mut PgConnection, rows: &[LedgerRow]) -> Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    let keys = key_columns(rows.iter().map(|r| &r.key));
    let desired_fps: Vec<&str> = rows.iter().map(|r| r.desired_fp.as_str()).collect();
    let desired_sqls: Vec<&str> = rows.iter().map(|r| r.desired_sql.as_str()).collect();
    let live_fps: Vec<&str> = rows.iter().map(|r| r.live_fp.as_str()).collect();
    let live_defs: Vec<&str> = rows.iter().map(|r| r.live_def.as_str()).collect();
    let statuses: Vec<&str> = rows.iter().map(|r| r.status.as_str()).collect();
    let migrations: Vec<Option<i32>> = rows.iter().map(|r| r.migration_id).collect();

    sqlx::query(&format!(
        "INSERT INTO {SCHEMA}.managed_objects
            (kind, schema_name, parent, name, desired_fp, desired_sql, live_fp, live_def, status,
             migration_id)
         SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[],
                              $6::text[], $7::text[], $8::text[], $9::text[], $10::int[])
         ON CONFLICT (kind, schema_name, parent, name) DO UPDATE SET
            desired_fp = EXCLUDED.desired_fp,
            desired_sql = EXCLUDED.desired_sql,
            live_fp = EXCLUDED.live_fp,
            live_def = EXCLUDED.live_def,
            status = EXCLUDED.status,
            migration_id = COALESCE(EXCLUDED.migration_id, {SCHEMA}.managed_objects.migration_id),
            updated_at = NOW()"
    ))
    .bind(&keys.kinds)
    .bind(&keys.schemas)
    .bind(&keys.parents)
    .bind(&keys.names)
    .bind(&desired_fps)
    .bind(&desired_sqls)
    .bind(&live_fps)
    .bind(&live_defs)
    .bind(&statuses)
    .bind(&migrations)
    .execute(&mut *conn)
    .await
    .context("write the managed-object ledger")?;
    Ok(())
}

/// Remove rows by key.
pub async fn delete(conn: &mut PgConnection, keys: &[ObjectKey]) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let keys = key_columns(keys.iter());
    sqlx::query(&format!(
        "DELETE FROM {SCHEMA}.managed_objects m USING {KEY_MATCH}"
    ))
    .bind(&keys.kinds)
    .bind(&keys.schemas)
    .bind(&keys.parents)
    .bind(&keys.names)
    .execute(&mut *conn)
    .await
    .context("delete from the managed-object ledger")?;
    Ok(())
}

/// Point rows at the migration that changed them, once its `_supatype.migrations` row exists.
pub async fn set_migration(
    conn: &mut PgConnection,
    keys: &[ObjectKey],
    migration_id: i32,
) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let keys = key_columns(keys.iter());
    sqlx::query(&format!(
        "UPDATE {SCHEMA}.managed_objects m SET migration_id = $5, updated_at = NOW() FROM {KEY_MATCH}"
    ))
    .bind(&keys.kinds)
    .bind(&keys.schemas)
    .bind(&keys.parents)
    .bind(&keys.names)
    .bind(migration_id)
    .execute(&mut *conn)
    .await
    .context("link ledger rows to their migration")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAMPED: &str =
        "ALTER TABLE \"public\".\"posts\" ADD CONSTRAINT \"posts_slug_key\" UNIQUE (\"slug\");\n\
        COMMENT ON CONSTRAINT \"posts_slug_key\" ON \"public\".\"posts\" IS \
        'supatype:managed;kind=unique_constraint;table=posts;fields=slug;v=1';";
    const PLAIN: &str =
        "ALTER TABLE \"public\".\"posts\" ADD CONSTRAINT \"posts_slug_key\" UNIQUE (\"slug\");";

    #[test]
    fn a_comment_is_no_part_of_what_is_intended_semicolons_and_all() {
        assert_eq!(
            normalise_sql(&without_comments(STAMPED)),
            normalise_sql(PLAIN)
        );
        let quoted = "COMMENT ON TABLE t IS 'it''s; ours';CREATE INDEX i ON t (a);";
        assert_eq!(without_comments(quoted), "CREATE INDEX i ON t (a);");
    }

    /// Only a statement that starts with `COMMENT ON` is a comment. The text inside a function
    /// body, or a literal that says it, is part of what is intended, and a change to it is a
    /// change of intent.
    #[test]
    fn comment_on_inside_a_body_or_literal_is_not_a_comment() {
        let function = "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $fn$\nBEGIN\n  \
            EXECUTE 'COMMENT ON TABLE t IS ''x''';\n  PERFORM 1;\nEND\n$fn$;\n\
            COMMENT ON FUNCTION f() IS 'mine; really';";
        let kept = without_comments(function);
        assert!(kept.contains("PERFORM 1"), "{kept}");
        assert!(kept.contains("EXECUTE 'COMMENT ON TABLE t"), "{kept}");
        assert!(!kept.contains("mine; really"), "{kept}");
        let other = function.replace("PERFORM 1", "PERFORM 2");
        assert_ne!(
            desired_fingerprint(ObjectKind::Function, function),
            desired_fingerprint(ObjectKind::Function, &other),
            "a change inside the body after the text `COMMENT ON ` is a change"
        );
        // A comment statement in another case, after a leading line comment, still goes.
        assert_eq!(
            without_comments("CREATE INDEX i ON t (a);\n-- note\ncomment  on INDEX i IS 'x';"),
            "CREATE INDEX i ON t (a);"
        );
    }

    #[test]
    fn a_row_an_older_engine_wrote_with_a_stamp_intends_the_statement_without_it() {
        let key = ObjectKey {
            kind: ObjectKind::Unique,
            schema: "public".into(),
            parent: "posts".into(),
            name: "posts_slug_key".into(),
        };
        let row = LedgerRow {
            key,
            // As the engine fingerprinted it before comments were left out.
            desired_fp: hash(ObjectKind::Unique, &[&normalise_sql(STAMPED)]),
            desired_sql: STAMPED.into(),
            live_fp: String::new(),
            live_def: String::new(),
            status: Status::Managed,
            migration_id: None,
        };
        assert!(row.intends(PLAIN));
        assert!(!row.intends("ALTER TABLE \"public\".\"posts\" ADD CONSTRAINT \"posts_slug_key\" UNIQUE (\"title\");"));
    }
}
