//! What this engine supports of the ownership contract, for a caller (the CLI, a control plane)
//! to ask before it relies on a flag: `GET /capabilities` and `supatype-engine capabilities` both
//! answer `{"features": [...]}`. A caller refuses a feature that is not listed rather than
//! dropping its flag, since an engine that does not know a field ignores it.

/// Each feature, as the contract names it.
pub const FEATURES: &[&str] = &[
    // `adopt` with `keys` / `--key`: adopt only the named conflicts.
    "adopt_keys",
    // `adopt` with `keys: []` / `--adopt-none`: release or reclaim without adopting anything.
    "adopt_none",
    // `adopt` with `release` / `--release`.
    "release",
    // `adopt` with `reclaim` / `--reclaim`.
    "reclaim",
    // `doctor` with `rebaseline` / `--rebaseline`.
    "rebaseline",
    // `doctor --rebaseline` with `accept_access_drift` / `--accept-access-drift`.
    "accept_access_drift",
    // `doctor --rebaseline` with `keys` / `--key`: record only the drift the preview listed, or
    // refuse with HTTP 409 `drift_changed` (the binary's `{"status":"refused","reason":
    // "drift_changed"}` line) naming what is `unseen` and what is `gone`.
    "rebaseline_keys",
    // `push` with `overwrite_drift` / `--overwrite-drift`.
    "overwrite_drift",
    // A writer refused while another holds the engine's lock: HTTP 409 `engine_busy`, and the
    // binary's `{"status":"refused","reason":"engine_busy"}` line.
    "engine_busy",
    // A field's `identity` and `generated` (identity-contract): identity and stored generated
    // columns, created, changed and introspected (`isIdentity`, `generationExpression`, ...). An
    // engine without it parses neither key and makes a plain column.
    "identity_columns",
    // `migrate` with `record` / `--record`: the file records the history and the ledger, as a push
    // does, by rehearsing the push under its locks; plain `migrate` takes none (IN-A).
    "migrate_record",
    // A push on tables with rows takes no lock that stops reads or writes for longer than a moment:
    // short lock waits with retries, indexes built and rebuilt concurrently, keys, checks and
    // `NOT NULL` validated after commit, and unchanged policies, triggers and views left alone
    // (IN-C, LK7). Its lock and after-commit failures are HTTP 409 `lock_unavailable` and
    // `validation_failed` (LK6).
    "online_ddl",
    // `push` with the audit trail: `pushed_by`, `pushed_via`, `pushed_from` and
    // `pushed_by_verified` (`--pushed-by`, ...), recorded on the migration row with the renames
    // the push applied from the schema's rename journal (`renameJournal`).
    "push_audit",
    // `push` with `run_hooks` / `--run-hooks`: after-hooks run on the rows the push rewrites. Without
    // it the push's transaction carries the skip-hooks marker (`hooks_marker`), as a seed's does.
    "run_hooks",
    // `channels` and `realtime` in the AST (astVersion 3): private realtime channels, compiled to
    // `_supatype.realtime_channel_access` and its companions, with `realtime_send` and the outbox.
    // An engine without it reads neither key, so a CLI refuses to send them.
    "private_channels",
    // `mcp_tools` in the AST: each SQL tool becomes a function the engine owns in `supatype_mcp`,
    // checked for anything that could write or leave the database. An engine without it ignores
    // the key and creates nothing, so a CLI refuses to send SQL tools to one.
    "mcp_sql_tools",
    // `push` and `rollback` with `--expect-latest` / `--expect-no-migrations`: refused once the engine
    // holds its lock, applying or undoing no migration, when the newest applied migration is not the expected one.
    // The mismatch is the binary's `{"status":"refused","reason":"expected_latest_mismatch"}` line
    // and HTTP 409 `expected_latest_mismatch`, naming `expected` and `actual`.
    "expect_latest",
    // `push` with `--consent <key>` / `--consent-none` (`consent` on the server's `/push`): approve
    // the destructive, backfill or large-rewrite items `diff` lists under `consent` by key instead of `--force`.
    // The plan is read again under the lock; items other than exactly those refuse with the binary's
    // `{"status":"refused","reason":"consent_changed"}` line and HTTP 409, naming `unconsented` and
    // `missing`. `diff` carries the `consent` list only from an engine that lists this.
    "consent_keys",
    // `queues` in the AST: each becomes a `pg_topics` share group and the `queues.*` functions.
    // An engine without it ignores the key and creates nothing, so a CLI refuses to send queues.
    "queues",
    // `emails` in the AST: a push makes the `email` schema the server keeps designs in. An engine
    // without it ignores the key and makes nothing, so a CLI refuses to send emails.
    "emails",
];

/// The capabilities document. `version` is the build's own (`build.rs`): the crate version for a
/// release, a `-dev` pre-release with the commit otherwise, so a caller can tell builds apart.
pub fn capabilities() -> serde_json::Value {
    serde_json::json!({ "version": env!("ENGINE_VERSION"), "features": FEATURES })
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_document_lists_every_feature_this_engine_supports() {
        assert_eq!(
            super::capabilities().to_string(),
            format!(
                r#"{{"version":"{}","features":["adopt_keys","adopt_none","release","reclaim","rebaseline","accept_access_drift","rebaseline_keys","overwrite_drift","engine_busy","identity_columns","migrate_record","online_ddl","push_audit","run_hooks","private_channels","mcp_sql_tools","expect_latest","consent_keys","queues","emails"]}}"#,
                env!("ENGINE_VERSION")
            )
        );
    }
}
