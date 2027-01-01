//! One push, for the CLI, the server and the tests alike.
//!
//! Phase 3c and 3d of the managed-object ownership plan (`plans/Managed-Object-Ownership-Plan.md`,
//! section 4). `main.rs` and `server/routes.rs` once carried their own copies of the push and the
//! tests pushed a third way; this is the one implementation.
//!
//! Three steps, because the CLI confirms risky operations before anything is written
//! and `diff` wants the plan without the bootstrap:
//!
//! 1. [`plan`]: everything that reads. Introspect, diff against the live catalog and the previous
//!    schema, build the desired set, load the ledger, reconcile the kinds that have moved onto it
//!    (`MOVED_KINDS`), and ask the database about any same-named object the reconcile could not
//!    place (`ledger::probe`).
//! 2. [`prepare`]: the bootstrap (the engine's own tables, the project-schema guard, Studio
//!    state), then [`plan`].
//! 3. [`apply`]: everything that writes, in one transaction, or nothing: the migration body, the
//!    reconcile's statements, the history row, the ledger rows for every object of a moved kind.
//!    It first re-reads the ledger and the live objects inside that transaction and refuses if
//!    they are not what [`plan`] decided against.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, Context, Result};
use sqlx::{Executor, PgConnection, PgPool, Postgres, Transaction};

use crate::access_changes;
use crate::access_summary::{self, RoleAccess};
use crate::baseline_versions::Baseline;
use crate::desired::{
    desired_objects_for, security_relevant, statements, FieldEnforcement, ObjectKey,
};
use crate::differ::consent::{Consent, ConsentChanged};
use crate::differ::rewrites::{self, TableRewrite};
use crate::differ::{self, DiffOutput, FieldMaskingTier, Operation};
use crate::drafts_on::DraftsOn;
use crate::flat_blocks::BlockMove;
use crate::generator::sql::migration::{self, Migration};
use crate::generator::sql::migration_errors::{self, CheckSite};
use crate::generator::sql::online::{AfterCommit, OnlineTables};
use crate::generator::sql::{
    block_validators, constraint_helpers, field_views, grants, increment, mask_inline, membership,
    rls, storage, versions,
};
use crate::generator::typescript::admin;
use crate::introspector::fingerprint::{
    fingerprints, holding_nothing, ObjectFingerprint, ObjectKind,
};
use crate::introspector::{self, catalog, catalog::CatalogState};
use crate::ledger::{self, drift, probe, reconcile, unrecorded, LedgerRow};
use crate::online::{online_tables, table_sizes, EngineSession};
use crate::parser::ast::SchemaAst;
use crate::state::database_state::DatabaseState;
use crate::state::migration_history;
use crate::state::refused_push::{self, RefusalReason};

/// The kinds the reconcile owns. A kind joins this list in the PR that moves it, and from that PR
/// on the reconcile is its differ: check constraints since Phase 3d, foreign keys since 4.1,
/// triggers and their `_platform` functions since 4.2, indexes since 4.3, cron jobs since 4.4,
/// views since 4.6, security labels since 4.7a, policies since 4.7b, grants since 4.7c, RLS
/// enablement since 4.8, columns since 4.9 (recorded; the column differ alters them), primary keys,
/// the engine's schemas and serial sequences since 4.10, tables (recorded; the table differ makes,
/// renames and drops them) and unique constraints since 4.11, and a table's replica identity (F68).
pub const MOVED_KINDS: &[ObjectKind] = &[
    ObjectKind::Check,
    ObjectKind::ForeignKey,
    ObjectKind::Function,
    ObjectKind::Trigger,
    ObjectKind::Index,
    ObjectKind::CronJob,
    ObjectKind::View,
    ObjectKind::SecurityLabel,
    ObjectKind::Policy,
    ObjectKind::TableGrant,
    ObjectKind::RlsAttributes,
    ObjectKind::Column,
    ObjectKind::PrimaryKey,
    ObjectKind::Schema,
    ObjectKind::Sequence,
    ObjectKind::Table,
    ObjectKind::Unique,
    ObjectKind::ReplicaIdentity,
];

/// Advisory lock keys shared with the CLI and the realtime worker (`packages/cli`,
/// `packages/realtime`, `schema-push-lock`). Realtime skips WAL polls while this is held.
pub(crate) const PUSH_LOCK_CLASS: i32 = 872014;
const PUSH_LOCK_ID: i32 = 1;
/// The engine's own mutual exclusion, on the same class and the next id: a push, a writing `adopt`
/// and `doctor --rebaseline` each take it for their transaction and refuse while another holds it.
/// Separate from [`PUSH_LOCK_ID`], which the CLI holds from another session around the push it
/// runs, so refusing on that one would refuse every such push. Only this engine takes this key.
pub(crate) const ENGINE_LOCK_ID: i32 = 2;

/// Refused because of another push, adopt, rebaseline or rollback. A type, so a caller can tell it
/// from a failed push and retry: the HTTP server answers it with 409 and [`ENGINE_BUSY`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineBusy {
    /// Another writer holds `ENGINE_LOCK_ID`.
    Running,
    /// Another writer committed after this push was planned and before it took the lock: the plan
    /// was decided against a ledger that no longer exists.
    LandedSincePlan,
}

/// The HTTP refusal reason for [`EngineBusy`].
pub const ENGINE_BUSY: &str = "engine_busy";

impl std::fmt::Display for EngineBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EngineBusy::Running => {
                "another push, adopt, rebaseline or rollback is running on this database; try \
                 again. Nothing was applied."
            }
            EngineBusy::LandedSincePlan => {
                "another change landed on this database (a push, adopt, rebaseline or rollback) \
                 after this one was planned, so nothing was applied. Run it again to plan it \
                 against the database as it is now."
            }
        })
    }
}

impl std::error::Error for EngineBusy {}

/// What a push has read and decided, before anything is written.
pub struct Plan<'a> {
    pub ast: Cow<'a, SchemaAst>,
    pub schema: String,
    /// Decided together with `reconcile`, so not to be edited between `prepare` and `apply`: a
    /// change to what is pushed is a change to the schema, planned again. (Declining a guessed
    /// rename once edited this after the reconcile was computed, and the push built functions for
    /// a table that was never created; renames are declared now, D1.)
    pub diff: DiffOutput,
    pub reconcile: reconcile::Plan,
    /// What `reconcile` was decided from, checked again inside the apply's transaction.
    inputs: ReconcileInputs,
    /// Which of the tables the push changes hold rows, and what an earlier push left to finish:
    /// what decides the statements that run online (IN-C 2).
    pub online: OnlineTables,
    /// The `Blocks` columns holding entries in the flat shape, which the migration moves to
    /// `{ type, data }` last in its transaction.
    pub block_moves: Vec<BlockMove>,
    /// The drafts models with records lacking a version, which the migration gives version 1
    /// after the block moves, so a version holds the moved shape.
    pub baselines: Vec<Baseline>,
    /// Models this push turns drafts on for, whose rows it keeps published.
    pub drafts_on: Vec<DraftsOn>,
    /// What each API role may do on each model's table now and once this plan applies: what
    /// `diff` shows, so a rule meant to be public that gives `anon` nothing is seen (issue 16).
    pub access: Vec<RoleAccess>,
}

/// The heading of the migration's section that moves flat block entries.
const BLOCK_MOVES_HEADER: &str =
    "block entries kept in the flat shape, moved to { type, data, meta? } (0.7.0)";

/// The heading of the migration's section that keeps rows published as drafts are turned on.
const DRAFTS_ON_HEADER: &str = "drafts turned on: rows already there stay published";

/// The heading of the migration's section that writes version 1 of records that have none.
const BASELINES_HEADER: &str =
    "records of a drafts model with no version, given version 1 from the live row";

/// The ledger and the live objects a reconcile was decided from, each in key order.
///
/// The plan reads them on a pooled connection before the apply's transaction begins, and the CLI
/// may wait on a confirmation between the two. A push or a hand edit landing in that gap would
/// otherwise be overwritten by statements decided against a database that no longer exists: a
/// drop of an object that has since become someone else's, a ledger row written over one just
/// recorded. [`ReconcileInputs::assert_current`] compares them with a re-read inside the apply's
/// transaction, once the push lock is taken, and refuses when they moved.
struct ReconcileInputs {
    ledger: Vec<LedgerRow>,
    fingerprints: Vec<ObjectFingerprint>,
}

impl ReconcileInputs {
    fn of(state: &State) -> ReconcileInputs {
        let mut ledger = state.ledger.clone();
        ledger.sort_by(|a, b| a.key.cmp(&b.key));
        let mut fingerprints = state.fingerprints.clone();
        fingerprints.sort();
        ReconcileInputs {
            ledger,
            fingerprints,
        }
    }

    /// Refuse when `now` is not what the plan was decided from, naming what moved. Only the
    /// engine's writers write the ledger, so a ledger that moved means one of them committed in
    /// between: refused as [`EngineBusy::LandedSincePlan`], which a caller retries, like the
    /// refusal it would have had if it had come a moment earlier (E14a).
    fn assert_current(&self, now: &State) -> Result<()> {
        let now = ReconcileInputs::of(now);
        let ledger_key = |r: &LedgerRow| r.key.clone();
        if !moved(&self.ledger, &now.ledger, ledger_key).is_empty() {
            return Err(EngineBusy::LandedSincePlan.into());
        }
        let moved = moved(
            &self.fingerprints,
            &now.fingerprints,
            ObjectFingerprint::key,
        );
        if moved.is_empty() {
            return Ok(());
        }
        let shown: Vec<String> = moved.iter().take(10).cloned().collect();
        bail!(
            "The database changed after this push was planned, so nothing was applied: {}{}. \
             Another push or a change outside Supatype landed in between. Run the push again to \
             plan it against the database as it is now.",
            shown.join(", "),
            match moved.len() - shown.len() {
                0 => String::new(),
                more => format!(" and {more} more"),
            }
        )
    }
}

/// The keys whose entry differs between `was` and `is`, present in one and not the other included.
fn moved<T: PartialEq>(was: &[T], is: &[T], key: impl Fn(&T) -> ObjectKey) -> BTreeSet<String> {
    let was: BTreeMap<ObjectKey, &T> = was.iter().map(|item| (key(item), item)).collect();
    let is: BTreeMap<ObjectKey, &T> = is.iter().map(|item| (key(item), item)).collect();
    was.keys()
        .chain(is.keys())
        .filter(|k| was.get(*k) != is.get(*k))
        .map(ToString::to_string)
        .collect()
}

impl Plan<'_> {
    /// The diff as the CLI has always printed it, plus the reconcile's actions under `reconcile`:
    /// one definition for `supatype diff` and the server's `/diff`.
    pub fn to_json(&self) -> Result<serde_json::Value> {
        let mut json = serde_json::to_value(&self.diff)?;
        json["reconcile"] = serde_json::to_value(&self.reconcile.actions)?;
        json["blockConversions"] = self.block_moves.iter().map(BlockMove::to_json).collect();
        json["baselineVersions"] = self.baselines.iter().map(Baseline::to_json).collect();
        json["access"] = serde_json::to_value(&self.access)?;
        json["consent"] = serde_json::to_value(self.diff.consent_items())?;
        Ok(json)
    }

    /// Whether applying this plan writes a migration: a DDL operation, a reconcile change or block
    /// entries to move.
    pub fn has_changes(&self) -> bool {
        !self.diff.operations.is_empty()
            || self.reconcile.has_changes()
            || !self.block_moves.is_empty()
            || !self.baselines.is_empty()
            || !self.drafts_on.is_empty()
    }

    /// The one migration this plan is: what `supatype migrate` prints, what `apply` runs and what
    /// the history records. On a table with rows an index is built, and a key or check validated,
    /// after the transaction commits.
    pub fn migration(&self, consent: &Consent) -> Result<Migration> {
        let migration = Migration::render_online(
            &self.diff,
            &self.reconcile.actions,
            consent,
            &self.schema,
            &self.ast,
            &self.online,
        )?;
        Ok(self.with_data_sections(migration))
    }

    /// [`Plan::migration`] with every statement in the transaction, as `migrate --record`
    /// rehearses it.
    pub fn migration_in_transaction(&self, consent: &Consent) -> Result<Migration> {
        let migration = Migration::render_online(
            &self.diff,
            &self.reconcile.actions,
            consent,
            &self.schema,
            &self.ast,
            &OnlineTables::default(),
        )?;
        Ok(self.with_data_sections(migration))
    }

    /// `migration` with the block moves, the rows kept published and then the baseline versions
    /// last in its transaction.
    fn with_data_sections(&self, migration: Migration) -> Migration {
        let moves = self
            .block_moves
            .iter()
            .flat_map(|m| m.statements(&self.schema))
            .collect();
        let kept = self
            .drafts_on
            .iter()
            .flat_map(|d| d.statements(&self.schema))
            .collect();
        let baselines = self
            .baselines
            .iter()
            .flat_map(|b| b.statements(&self.schema))
            .collect();
        migration
            .with_data_section(BLOCK_MOVES_HEADER, moves)
            .with_data_section(DRAFTS_ON_HEADER, kept)
            .with_data_section(BASELINES_HEADER, baselines)
    }
}

/// What `apply` was asked to do beyond the plan.
#[derive(Debug, Default)]
pub struct ApplyOptions {
    /// What the push may do that needs consent: `Refuse` (the default), `All` (`--force`) or
    /// the items approved by key. Under `Keys` the plan is read again once the engine's lock is
    /// held, and a push whose items are not exactly these is refused with
    /// [`crate::differ::consent::ConsentChanged`], nothing applied. `Keys` of none approves
    /// nothing and still refuses an item that appeared.
    pub consent: Consent,
    /// Roll back when the post-apply catalog does not match the schema.
    pub strict: bool,
    pub name: Option<String>,
    pub schema_sources: Option<Vec<u8>>,
    pub schema_sources_manifest: Option<serde_json::Value>,
    /// Put back a policy, grant, label or RLS attribute changed or removed outside Supatype (plan
    /// 3.5). Without it the push refuses with [`drift::SecurityDrift`].
    pub overwrite_drift: bool,
    /// Let the server's after-hooks run on the rows this push rewrites (a column conversion, a
    /// flat block move, a baseline version). Without it the migration's transaction carries the
    /// skip marker ([`crate::hooks_marker`]), because a schema change is not a change anyone's
    /// hooks should act on.
    pub run_hooks: bool,
    /// Who pushed, through what and from where: recorded on the migration row, applied or failed
    /// (`state::audit`), with the renames the push applies.
    pub audit: crate::state::audit::PushAudit,
    /// The newest applied migration the caller saw when it planned. Checked once the engine's lock
    /// is held and before anything is applied: a history that moved is refused with
    /// [`migration_history::ExpectedLatestMismatch`]. `None` checks nothing.
    pub expect_latest: Option<migration_history::ExpectedLatest>,
}

#[derive(Debug)]
pub enum Outcome {
    /// Nothing to apply. The re-asserted layers were refreshed and Studio metadata written.
    UpToDate { warnings: Vec<String> },
    Applied {
        name: String,
        operations: usize,
        /// The schema's own warnings, then what the database looked like once applied.
        warnings: Vec<String>,
        /// Each API role's access before and after, as the plan had it: what `supatype dev` prints
        /// of it is the lines that changed.
        access: Vec<RoleAccess>,
    },
}

impl Outcome {
    /// The shape the CLI prints on stdout and the server returns: one definition, read by
    /// `packages/cli`.
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Outcome::UpToDate { warnings } => serde_json::json!({
                "status": "up_to_date",
                "operations": 0,
                "admin_refreshed": true,
                "warnings": warnings,
            }),
            Outcome::Applied {
                name,
                operations,
                warnings,
                access,
            } => serde_json::json!({
                "status": "applied",
                "name": name,
                "operations": operations,
                "warnings": warnings,
                "access": access,
            }),
        }
    }
}

/// What the catalog holds, read the one way the push reads it: before apply, to reconcile, and
/// after apply, to record.
struct Live {
    db: DatabaseState,
    catalog: CatalogState,
    fingerprints: Vec<ObjectFingerprint>,
}

/// Read under a pinned `search_path` (`introspector::pin_search_path`), so a fingerprint does not
/// depend on the session's, and with the session's put back after, error or not.
async fn live(conn: &mut PgConnection, schema: &str) -> Result<Live> {
    let saved = introspector::pin_search_path(conn).await?;
    let read = read_live(conn, schema).await;
    let restored = introspector::restore_search_path(conn, &saved).await;
    let live = read?;
    restored?;
    Ok(live)
}

async fn read_live(conn: &mut PgConnection, schema: &str) -> Result<Live> {
    let db = introspector::introspect_connection(conn, schema).await?;
    let catalog = catalog::read(conn, schema).await?;
    let fingerprints = fingerprints(&db, &catalog);
    Ok(Live {
        db,
        catalog,
        fingerprints,
    })
}

/// What a push reads before it decides, read once: the live state, its catalog and fingerprints,
/// and the ledger (empty where no push has made one), with the ledger's word on which tables are
/// ours already in the state (Phase 4.11). `doctor`, `adopt` and `--rebaseline` read through this
/// too, so they see exactly what a push would.
pub struct State {
    pub db: DatabaseState,
    pub catalog: CatalogState,
    pub fingerprints: Vec<ObjectFingerprint>,
    pub ledger: Vec<LedgerRow>,
}

impl State {
    /// A state from parts already read, for a caller with no connection (a test, a report).
    pub fn of(mut db: DatabaseState, catalog: CatalogState, ledger: Vec<LedgerRow>) -> State {
        db.set_table_ownership(&ledger);
        let fingerprints = fingerprints(&db, &catalog);
        State {
            db,
            catalog,
            fingerprints,
            ledger,
        }
    }
}

/// The state of `schema` as a push reads it, once the database is known to be `schema`'s project
/// ([`migration_history::assert_project_schema_on`]): every command reads through here, so none
/// of them can read, or write, another project's database.
pub async fn read_state(conn: &mut PgConnection, schema: &str) -> Result<State> {
    migration_history::assert_project_schema_on(conn, schema).await?;
    let Live {
        mut db,
        catalog,
        fingerprints,
    } = live(conn, schema).await?;
    let ledger = ledger::load_if_present(conn).await?;
    db.set_table_ownership(&ledger);
    Ok(State {
        db,
        catalog,
        fingerprints,
        ledger,
    })
}

/// The tables the migration drops, as keys, so the reconcile lets their owned objects go with
/// them instead of altering a table that will be gone.
fn dropped_tables(diff: &DiffOutput, schema: &str) -> BTreeSet<ObjectKey> {
    diff.operations
        .iter()
        .filter_map(|op| match op {
            Operation::DropTable { table, .. }
            | Operation::ReshapeVersionsTable {
                versions_table: table,
                ..
            } => Some(ObjectKey {
                kind: ObjectKind::Table,
                schema: schema.to_string(),
                parent: String::new(),
                name: table.clone(),
            }),
            _ => None,
        })
        .collect()
}

/// Reads and decides, writing nothing. For a database no push has touched the ledger is simply
/// empty. Fails when a declared table exists unmanaged (the error downcasts to
/// [`migration::UnmanagedModelTables`], so a caller can name the tables).
pub async fn plan<'a>(pool: &PgPool, ast: &'a SchemaAst, schema: &str) -> Result<Plan<'a>> {
    let mut conn = pool.acquire().await?;
    match plan_on(&mut conn, ast, schema).await {
        Ok(plan) => Ok(plan),
        Err(e) => Err(busy_if_waiting_on_a_writer(pool, e).await),
    }
}

/// [`plan`] on `conn` alone, the schema of the last push read on it too: for a caller that has
/// bootstrapped in a transaction of its own, whose locks a second connection would wait on.
pub(crate) async fn plan_on<'a>(
    conn: &mut PgConnection,
    ast: &'a SchemaAst,
    schema: &str,
) -> Result<Plan<'a>> {
    // Always the live catalog. A snapshot from the last push cannot see what changed outside
    // Supatype since, so `diff` showed one plan and push applied another.
    // Which tables are ours is the ledger's to say (Phase 4.11), so the table and column differs
    // drop, rename and attach rules only where it does: `read_state` puts that in the state.
    let Sized {
        state,
        mut diff,
        reconcile,
        sizes,
    } = sized_on(conn, ast, schema).await?;
    let online = online_tables(&state, &reconcile, &sizes, schema);
    let block_moves = crate::flat_blocks::plan(conn, ast, (&state, &mut diff), schema).await?;
    crate::versions_reshape::plan(conn, &mut diff, schema).await?;
    let drafts_on = crate::drafts_on::plan(conn, ast, &mut diff, schema).await?;
    let baselines = crate::baseline_versions::plan(conn, ast, &mut diff, schema).await?;

    Ok(Plan {
        online,
        block_moves,
        baselines,
        drafts_on,
        access: access_summary::summarize(ast, &state.catalog, schema),
        // Rendered with the names the ledger records, as the decision was (F2d).
        ast: with_recorded_names(ast, &state.ledger, schema),
        schema: schema.to_string(),
        diff,
        reconcile,
        inputs: ReconcileInputs::of(&state),
    })
}

/// What a plan reads before it counts anything in the data: the state, the diff with its rewrites
/// flagged, the reconcile, and each table's size.
struct Sized {
    state: State,
    diff: DiffOutput,
    reconcile: reconcile::Plan,
    sizes: BTreeMap<String, crate::online::TableSize>,
}

/// The decision against the live catalog and the table sizes it needs to flag rewrites.
async fn sized_on(conn: &mut PgConnection, ast: &SchemaAst, schema: &str) -> Result<Sized> {
    let (state, decision) = read_and_decide(conn, ast, schema).await?;
    let Decision {
        mut diff,
        reconcile,
        ..
    } = decision;

    // An unchanged schema produces an empty diff, so the renderer's own check would never run and
    // the push would report success while a declared table sat in the API with none of its rules
    // applied. Checked here, before the CLI asks anything about a push it is going to refuse.
    migration::assert_no_unmanaged_model_tables(&diff)?;

    let sizes = table_sizes(conn, schema, &diff, &reconcile).await?;
    flag_rewrites(&mut diff, &sizes);
    crate::backfills::plan(conn, &mut diff, ast, schema, &sizes).await?;
    Ok(Sized {
        state,
        diff,
        reconcile,
        sizes,
    })
}

/// The diff of [`plan_on`] and nothing else: everything [`DiffOutput::consent_items`] reads (the
/// operations, the flagged rewrites, the filled rows and the counted versions reshapes), without the scans of the
/// flat block entries and the baseline versions, which only add warnings and which a check made
/// under the engine's lock does not need to hold it for.
pub async fn diff_for_consent_on(
    conn: &mut PgConnection,
    ast: &SchemaAst,
    schema: &str,
) -> Result<DiffOutput> {
    let Sized { mut diff, .. } = sized_on(conn, ast, schema).await?;
    crate::versions_reshape::plan(conn, &mut diff, schema).await?;
    Ok(diff)
}

/// The operations of `diff` that rewrite a table under a lock, each with the table's estimated
/// rows from `sizes`, and a warning for each.
fn flag_rewrites(diff: &mut DiffOutput, sizes: &BTreeMap<String, crate::online::TableSize>) {
    let estimates: BTreeMap<String, i64> = sizes.iter().map(|(t, s)| (t.clone(), s.rows)).collect();
    diff.rewrites = rewrites::rewrites(diff, &estimates);
    let flagged: Vec<String> = diff.rewrites.iter().map(TableRewrite::message).collect();
    diff.warnings.extend(flagged);
}

/// What a push decides against `state`: the migration diff, gated on the ledger, and the reconcile,
/// with the desired set they were made from. `doctor`, `adopt`, `--rebaseline` and the check after
/// a push all start here too, so none of them can disagree with a push.
pub struct Decision {
    pub diff: DiffOutput,
    pub reconcile: reconcile::Plan,
    pub desired: Vec<crate::desired::DesiredObject>,
}

/// The schema a state was read from. A state built by hand (a test) may not name its schema.
fn project_schema(state: &State) -> &str {
    match state.db.schema.as_str() {
        "" => "public",
        named => named,
    }
}

/// `ast` with the names the ledger records for its keys, checks and indexes, which keep them
/// (F2d), or `ast` itself when the ledger records none. A released row is the user's, and its name
/// is not one of ours.
pub fn with_recorded_names<'a>(
    ast: &'a SchemaAst,
    ledger: &[LedgerRow],
    schema: &str,
) -> Cow<'a, SchemaAst> {
    let mut recorded = crate::managed::RecordedNames::default();
    for row in ledger
        .iter()
        .filter(|r| r.key.schema == schema && r.status != ledger::Status::Released)
    {
        let group = match row.key.kind {
            ObjectKind::PrimaryKey => "pkey",
            ObjectKind::Unique => "key",
            ObjectKind::ForeignKey => "fkey",
            ObjectKind::Check => "check",
            ObjectKind::Index => "index",
            _ => continue,
        };
        // A check covers no columns the catalog states; it is told apart by the expression its
        // statement records, which lets a model rule keep the name recorded for it (CK1).
        let covers = match row.key.kind {
            ObjectKind::Check => crate::desired::statements::check_expression(&row.desired_sql),
            _ => reconcile::parse_definition(&row.live_def)
                .get("columns")
                .copied(),
        };
        recorded.record(&row.key.parent, group, &row.key.name, covers);
    }
    if recorded.is_empty() {
        return Cow::Borrowed(ast);
    }
    let mut ast = ast.clone();
    ast.recorded_names = recorded;
    Cow::Owned(ast)
}

/// [`Decision`] without asking the database anything: an unstamped same-named check the database
/// would deparse to ours is still a conflict here. `previous` is the schema of the last push, for
/// telling a renamed table or column from a dropped and added one.
pub fn decide(ast: &SchemaAst, state: &State, previous: Option<&SchemaAst>) -> Result<Decision> {
    decide_naming(ast, state, previous, false)
}

/// [`decide`]; with `previous_unknown`, where pushes were applied and their schema cannot be read,
/// the access functions are also known by the names this schema gives them (`can_*`), since an
/// older engine named them the same way. They are then Supatype's, compared with nothing, and so
/// replaced only with consent (`ledger::unrecorded`), rather than refused as someone else's.
fn decide_naming(
    ast: &SchemaAst,
    state: &State,
    previous: Option<&SchemaAst>,
    previous_unknown: bool,
) -> Result<Decision> {
    let schema = project_schema(state);
    let recorded = with_recorded_names(ast, &state.ledger, schema);
    let kept = serials_kept(&recorded, &state.db);
    let ast = kept.as_ref().unwrap_or(&recorded);
    let mut diff = differ::diff_with_previous(ast, &state.db, previous)?;
    // D4: the column differ drops only a column the ledger records as ours. One someone added to
    // a managed table, one released with `adopt --release`, or one an older engine made that this
    // push has not recorded yet, stays.
    // A column adopted with `supatype adopt --key column:<table>.<column>` while the schema does not
    // declare it is kept: Supatype knows of it (and a narrowed write grant includes it), but has
    // no definition to bring it to.
    // A table this push renames still has its rows under its old name, so its columns are
    // looked up there.
    let renamed_from: BTreeMap<String, String> = diff
        .operations
        .iter()
        .filter_map(|op| match op {
            Operation::RenameTable { from, to, .. } => Some((to.clone(), from.clone())),
            _ => None,
        })
        .collect();
    let recorded_as = |table: &str| {
        renamed_from
            .get(table)
            .cloned()
            .unwrap_or_else(|| table.to_string())
    };
    let adopted: BTreeSet<(&str, &str)> = state
        .ledger
        .iter()
        .filter(|r| {
            r.key.kind == ObjectKind::Column
                && r.key.schema == schema
                && r.status == ledger::Status::Adopted
        })
        .map(|r| (r.key.parent.as_str(), r.key.name.as_str()))
        .collect();
    diff.operations.retain(|op| {
        !matches!(op, Operation::DropColumn { table, column, .. }
            if adopted.contains(&(recorded_as(table).as_str(), column.as_str())))
    });
    diff.summary = differ::DiffSummary::of(&diff.operations);
    diff.leave_released_columns(|table, column| {
        state.db.column_owned(&recorded_as(table), column) == Some(false)
    });
    diff.keep_columns_not_ours(|table, column| {
        state.db.column_owned(&recorded_as(table), column) == Some(true)
    });
    let narrowed = NarrowedColumns::of(ast, state, &diff, schema);
    diff.warnings.extend(narrowed.warnings());
    let mut desired = desired_here(&diff, &state.catalog, schema, ast)?;
    narrowed.grant_adopted(&mut desired, ast, &diff, schema);
    // `PUBLIC`'s grant of nothing on a table that exists already holds what it asks for, as a
    // recorded one does: on a table an older engine made, it is not missing. An API role holding
    // nothing where the schema grants it something is still missing, and granted.
    let on_live_tables = desired.iter().map(|d| &d.key).filter(|k| {
        k.kind == ObjectKind::TableGrant
            && k.name == grants::PUBLIC
            && k.schema == schema
            && state.db.tables.iter().any(|t| t.name == k.parent)
    });
    let live = with_grants_of_nothing(
        &state.fingerprints,
        state.ledger.iter().map(|r| &r.key).chain(on_live_tables),
    );
    let mut named = named_by_the_engine(previous, &state.db, schema);
    if previous_unknown {
        let by_this_schema = named_by_the_engine(Some(ast), &state.db, schema);
        named.extend(by_this_schema.into_iter().filter(security_relevant));
    }
    let mut reconcile =
        reconcile_desired(&diff, &state.ledger, &live, &desired, schema, ast, &named)?;
    reconcile.actions.extend(previously_declared_columns(
        state, previous, &desired, schema,
    ));
    diff.warnings.extend(rebuild_warnings(&reconcile));
    Ok(Decision {
        diff,
        reconcile,
        desired,
    })
}

/// F2(a), said in the plan: each foreign key the push drops and makes again, unchanged, because
/// the key it references is rebuilt.
fn rebuild_warnings(plan: &reconcile::Plan) -> Vec<String> {
    plan.actions
        .iter()
        .filter_map(|action| match action {
            reconcile::Action::Rebuild { key, because, .. } => Some(format!(
                "{key} references {because}, which this push drops and makes again: the foreign \
                 key is dropped before it and made again after it, unchanged"
            )),
            _ => None,
        })
        .collect()
}

/// `ast` with each `AutoIncrement` field whose column is a live `SERIAL` declared as the serial it
/// is, or `None` when there is none.
///
/// `AutoIncrement` made a serial before it meant an identity column generated by default, and a
/// column made then satisfies it: the push, the ledger and doctor see the declaration that made it,
/// so nothing about it changes, is re-recorded or is reported, on this push or any other. An
/// explicit `Identity` is not this, and converts it.
///
/// A new column takes its table's style (decision D8): on a table numbered by a serial and by no
/// identity it is a serial too, so the table does not mix the two; on a new table, or one with an
/// identity column, it is an identity column.
fn serials_kept(ast: &SchemaAst, db: &DatabaseState) -> Option<SchemaAst> {
    use crate::introspector::tables::DbColumn;
    use crate::parser::ast::FieldAst;
    let serial = |c: &DbColumn| {
        !c.is_identity
            && c.default
                .as_deref()
                .is_some_and(|d| d.starts_with("nextval("))
    };
    let is_serial = |table: &str, column: &str| {
        db.tables.iter().find(|t| t.name == table).is_some_and(|t| {
            match t.columns.iter().find(|c| c.name == column) {
                Some(c) => serial(c),
                None => t.columns.iter().any(serial) && !t.columns.iter().any(|c| c.is_identity),
            }
        })
    };
    let mut kept = None;
    for (m, model) in ast.models.iter().enumerate() {
        for (name, field) in &model.fields {
            let serial = match field {
                FieldAst::Integer(f) if f.auto_increment => ("SERIAL", f),
                FieldAst::BigInt(f) if f.auto_increment => ("BIGSERIAL", f),
                _ => continue,
            };
            let columns = crate::parser::accessors::column_names_for(name, field);
            if !columns.iter().any(|c| is_serial(model.table_name(), c)) {
                continue;
            }
            let (pg_type, f) = serial;
            let mut f = f.clone();
            f.identity = None;
            f.auto_increment = false;
            f.pg_type = pg_type.to_string();
            f.annotations.db.pg_type = pg_type.to_string();
            let field = if pg_type == "SERIAL" {
                FieldAst::Serial(f)
            } else {
                FieldAst::BigSerial(f)
            };
            let out = kept.get_or_insert_with(|| ast.clone());
            out.models[m].fields.insert(name.clone(), field);
        }
    }
    kept
}

/// The columns an older engine made that the schema has stopped declaring in the first push after
/// an upgrade: no row records them, so this push withholds their drop (D4), but the last push's
/// schema declared them on a table that is ours, so they are recorded here, with the `CREATE` that
/// schema asked for, and the next push drops them. A column no schema declared is never claimed.
fn previously_declared_columns(
    state: &State,
    previous: Option<&SchemaAst>,
    desired: &[crate::desired::DesiredObject],
    schema: &str,
) -> Vec<reconcile::Action> {
    let Some(previous) = previous else {
        return Vec::new();
    };
    let Ok(before) = desired_objects_for(previous, schema, FieldEnforcement::Labels) else {
        return Vec::new();
    };
    let wanted: BTreeSet<&ObjectKey> = desired.iter().map(|d| &d.key).collect();
    let live: BTreeSet<ObjectKey> = state
        .fingerprints
        .iter()
        .filter(|f| f.kind == ObjectKind::Column)
        .map(ObjectFingerprint::key)
        .collect();
    before
        .into_iter()
        .filter(|d| {
            let key = &d.key;
            key.kind == ObjectKind::Column
                && live.contains(key)
                && !wanted.contains(key)
                && state.db.column_owned(&key.parent, &key.name).is_none()
                && state
                    .db
                    .tables
                    .iter()
                    .any(|t| t.name == key.parent && state.db.owns_table(t))
        })
        .map(|d| reconcile::Action::Adopt {
            key: d.key,
            reason: reconcile::AdoptReason::PreviouslyDeclared,
            create_sql: d.create_sql,
            comment: None,
            renamed_from: None,
            status: ledger::Status::Managed,
        })
        .collect()
}

/// Everything a push knows before it writes: [`read_state`] on `conn` (a transaction, for a caller
/// that then writes), then [`decide_probed`] against the schema of the last push, read on `conn`
/// too.
pub async fn read_and_decide(
    conn: &mut PgConnection,
    ast: &SchemaAst,
    schema: &str,
) -> Result<(State, Decision)> {
    let state = read_state(conn, schema).await?;
    let previous = migration_history::load_previous_schema(conn).await?;
    let mut decision = decide_probed(conn, ast, &state, &previous).await?;
    let changes = access_changes::changes(ast, &state, &previous, schema, &decision.diff);
    let said = changes.iter().map(|change| change.message.clone());
    decision.diff.warnings.extend(said);
    decision.diff.access_changes = changes;
    Ok((state, decision))
}

/// [`decide`], then asking the database to settle what it can. A same-named check it proves
/// equivalent to ours is adopted rather than refused (`ledger::probe`); a probe the database cannot
/// run (a read-only role or a standby, which cannot make the temporary table; a declared check on a
/// column the table does not have yet) proves nothing, so those objects stay conflicts: `doctor`
/// must still report, and a push still refuses them by name rather than failing on the probe. Then
/// every access object no row records is compared with what made it (`ledger::unrecorded`), and
/// one that cannot be compared counts as changed.
pub async fn decide_probed(
    conn: &mut PgConnection,
    ast: &SchemaAst,
    state: &State,
    previous: &unrecorded::Previous,
) -> Result<Decision> {
    let unknown = matches!(
        previous,
        unrecorded::Previous::Missing | unrecorded::Previous::Unreadable(_)
    );
    let mut decision = decide_naming(ast, state, previous.ast(), unknown)?;
    let proven = match probe::equivalent(conn, &decision.reconcile).await {
        Ok(proven) => proven,
        Err(e) => {
            tracing::warn!("equivalence probe not run, conflicts stand: {e:#}");
            BTreeSet::new()
        }
    };
    decision.reconcile.adopt_equivalent(&proven);
    let inputs = unrecorded::Inputs {
        ast,
        state,
        previous,
    };
    unrecorded::settle(conn, inputs, &mut decision).await;
    Ok(decision)
}

/// The reconcile for this push: the desired set against `ledger` and `live`, knowing which
/// objects the migration's own statements create and which tables it drops.
fn reconcile_with(
    diff: &DiffOutput,
    ledger: &[LedgerRow],
    live: &[ObjectFingerprint],
    catalog: &CatalogState,
    schema: &str,
    ast: &SchemaAst,
) -> Result<reconcile::Plan> {
    let desired = desired_here(diff, catalog, schema, ast)?;
    let live = with_grants_of_nothing(live, ledger.iter().map(|r| &r.key));
    reconcile_desired(diff, ledger, &live, &desired, schema, ast, &BTreeSet::new())
}

/// What a push of `ast` desires on this database. What the database can hold decides it (plan
/// section 10): without `pg_cron` the cron jobs are not desired, as the layer says so at apply time
/// and there is nothing to record; a grant to an API role this database does not have is desired
/// nowhere. `PUBLIC` is everywhere.
fn desired_here(
    diff: &DiffOutput,
    catalog: &CatalogState,
    schema: &str,
    ast: &SchemaAst,
) -> Result<Vec<crate::desired::DesiredObject>> {
    let fields = match diff.field_masking {
        FieldMaskingTier::Views => FieldEnforcement::Views(&diff.field_view_plan),
        FieldMaskingTier::None | FieldMaskingTier::Extension => FieldEnforcement::Labels,
    };
    let mut desired = desired_objects_for(ast, schema, fields)?;
    crate::desired::refuse_policy_loops(&desired, schema)?;
    desired.retain(|d| match d.key.kind {
        ObjectKind::CronJob => catalog.cron_available,
        // The views' owner is made by the very push that grants to it, so it is desired wherever
        // tier 2 asks for it; `PUBLIC` is everywhere.
        ObjectKind::TableGrant => {
            d.key.name == grants::PUBLIC
                || catalog.granted_roles.contains(&d.key.name)
                || field_views::is_api_owner(&d.key.name)
        }
        _ => true,
    });
    sequences_as_created(&mut desired, &catalog.sequences, schema);
    Ok(desired)
}

/// The desired sequences under the names Postgres actually gave them. A serial's sequence is
/// named by Postgres when its column is created, free of whatever the schema held at that moment,
/// so the name the engine predicts from the schema alone can be another serial's: `order.item_id`
/// and `order_item.id` both make `order_item_id_seq`, and which one has it depends on which table
/// was created first, possibly pushes apart. A sequence is known by the column that owns it, so
/// one whose column exists takes its live name; one still to be made, whose predicted name a live
/// sequence holds, is predicted again free of every name in use, as Postgres will choose it. The
/// push then records each under the name it found ([`record_ledger`]).
fn sequences_as_created(
    desired: &mut [crate::desired::DesiredObject],
    live: &[catalog::DbSequence],
    schema: &str,
) {
    let live: Vec<&catalog::DbSequence> = live.iter().filter(|s| s.schema == schema).collect();
    let live_name = |owner: &str| {
        live.iter()
            .find(|s| s.owned_by.as_deref() == Some(owner))
            .map(|s| s.name.clone())
    };
    let owner = |d: &crate::desired::DesiredObject| d.structure.get("owned_by").cloned();
    let before: Vec<String> = desired.iter().map(|d| d.key.name.clone()).collect();
    let mut unresolved = Vec::new();
    for (i, d) in desired.iter_mut().enumerate() {
        if d.key.kind != ObjectKind::Sequence || d.key.schema != schema {
            continue;
        }
        let Some(owner) = owner(d) else { continue };
        match live_name(&owner) {
            Some(name) => rename_sequence(d, schema, &owner, &name),
            None => unresolved.push(i),
        }
    }
    let mut taken = crate::managed::NameChooser::default();
    for s in &live {
        taken.claim(&s.name);
    }
    for (i, d) in desired.iter().enumerate() {
        let relation = matches!(
            d.key.kind,
            ObjectKind::Table | ObjectKind::Index | ObjectKind::Sequence | ObjectKind::View
        );
        if relation && d.key.schema == schema && !unresolved.contains(&i) {
            taken.claim(&d.key.name);
        }
    }
    for i in unresolved {
        let d = &mut desired[i];
        let Some(owner) = owner(d) else { continue };
        let Some((table, column)) = owner.split_once('.') else {
            continue;
        };
        if live.iter().all(|s| s.name != d.key.name) {
            taken.claim(&d.key.name);
            continue;
        }
        let name = taken.choose(table, Some(column), "seq");
        rename_sequence(d, schema, &owner, &name);
    }
    sequence_grants_follow(desired, &before, schema);
}

/// Each sequence's grants under the name its sequence was given above (`before` holds every
/// object's name before that).
fn sequence_grants_follow(
    desired: &mut [crate::desired::DesiredObject],
    before: &[String],
    schema: &str,
) {
    let renamed: BTreeMap<String, String> = desired
        .iter()
        .zip(before)
        .filter(|(d, was)| d.key.kind == ObjectKind::Sequence && d.key.name != **was)
        .map(|(d, was)| (was.clone(), d.key.name.clone()))
        .collect();
    for d in desired.iter_mut() {
        if d.key.kind != ObjectKind::TableGrant || d.key.schema != schema {
            continue;
        }
        let Some(name) = renamed.get(&d.key.parent) else {
            continue;
        };
        let was = crate::sql_quote::quote_qualified(schema, &d.key.parent);
        d.create_sql = d
            .create_sql
            .replace(&was, &crate::sql_quote::quote_qualified(schema, name));
        d.key.parent = name.clone();
    }
}

fn rename_sequence(d: &mut crate::desired::DesiredObject, schema: &str, owner: &str, name: &str) {
    let Some((table, column)) = owner.split_once('.') else {
        return;
    };
    d.key.name = name.to_string();
    d.create_sql = crate::desired::sequence_owned_by_sql(schema, name, table, column);
}

/// The `table.column` a sequence's recorded `ALTER SEQUENCE ... OWNED BY` names.
fn sequence_owner(create_sql: &str) -> Option<String> {
    let (_, target) = create_sql.rsplit_once(" OWNED BY ")?;
    let parts: Vec<&str> = target
        .trim_end()
        .trim_end_matches(';')
        .split("\".\"")
        .collect();
    match parts.as_slice() {
        [_, table, column] => Some(format!(
            "{}.{}",
            table.trim_matches('"'),
            column.trim_matches('"')
        )),
        _ => None,
    }
}

/// The columns of model tables whose write privilege a field rule narrows that the schema does not
/// declare (#63). A narrowed grant names the declared columns, so such a column gets no write
/// privilege for the narrowed role: one the ledger has no row for was added outside Supatype and
/// is reported, with how to include it; one adopted (`supatype adopt --key column:<table>.<column>`) is
/// granted beside the declared ones.
pub struct NarrowedColumns {
    /// `(table, column)` adopted while undeclared, in the table's column order.
    adopted: Vec<(String, String)>,
    /// `(table, column, roles)` with no row, and the narrowed roles it gets no write grant for.
    pub ungranted: Vec<(String, String, Vec<String>)>,
}

impl NarrowedColumns {
    pub fn of(ast: &SchemaAst, state: &State, diff: &DiffOutput, schema: &str) -> NarrowedColumns {
        let status = |table: &str, column: &str| {
            state
                .ledger
                .iter()
                .find(|r| {
                    r.key.kind == ObjectKind::Column
                        && r.key.schema == schema
                        && r.key.parent == table
                        && r.key.name == column
                })
                .map(|r| r.status)
        };
        let mut adopted = Vec::new();
        let mut ungranted: Vec<(String, String, Vec<String>)> = Vec::new();
        for grant in grants::table_grants(ast, views(diff)) {
            if grant.narrowed.is_empty() {
                continue;
            }
            let Some(table) = state.db.tables.iter().find(|t| t.name == grant.table) else {
                continue;
            };
            for column in &table.columns {
                if grant.columns.contains(&column.name) {
                    continue;
                }
                let at = (grant.table.clone(), column.name.clone());
                match status(&grant.table, &column.name) {
                    Some(ledger::Status::Adopted) if !adopted.contains(&at) => adopted.push(at),
                    None => match ungranted
                        .iter_mut()
                        .find(|(t, c, _)| (t, c) == (&at.0, &at.1))
                    {
                        Some((_, _, roles)) => roles.push(grant.role.to_string()),
                        None => ungranted.push((at.0, at.1, vec![grant.role.to_string()])),
                    },
                    _ => {}
                }
            }
        }
        NarrowedColumns { adopted, ungranted }
    }

    /// One line per column added outside Supatype that a narrowed grant leaves unwritable.
    pub fn warnings(&self) -> Vec<String> {
        self.ungranted
            .iter()
            .map(|(table, column, roles)| ungranted_message(table, column, roles))
            .collect()
    }

    /// The narrowed grants of `desired` with the adopted columns of their table added to the
    /// columns they grant on.
    fn grant_adopted(
        &self,
        desired: &mut [crate::desired::DesiredObject],
        ast: &SchemaAst,
        diff: &DiffOutput,
        schema: &str,
    ) {
        if self.adopted.is_empty() {
            return;
        }
        for mut grant in grants::table_grants(ast, views(diff)) {
            if grant.narrowed.is_empty() {
                continue;
            }
            let extra = self
                .adopted
                .iter()
                .filter(|(t, _)| *t == grant.table)
                .map(|(_, c)| c.clone());
            grant.columns.extend(extra);
            if let Some(d) = desired.iter_mut().find(|d| {
                d.key.kind == ObjectKind::TableGrant
                    && d.key.schema == schema
                    && d.key.parent == grant.table
                    && d.key.name == grant.role
            }) {
                d.create_sql = grant.create_sql(schema);
            }
        }
    }
}

/// What push and doctor say of a column added outside Supatype on a table whose write grant a
/// field rule narrows.
pub fn ungranted_message(table: &str, column: &str, roles: &[String]) -> String {
    format!(
        "column {table}.{column} was added outside Supatype and has no write grant for {}; run \
         `supatype adopt --key column:{table}.{column}` to include it",
        roles.join(", ")
    )
}

/// Whether field rules are enforced by the `api` views, whose base tables hold nothing.
fn views(diff: &DiffOutput) -> bool {
    matches!(diff.field_masking, FieldMaskingTier::Views)
}

fn reconcile_desired(
    diff: &DiffOutput,
    ledger: &[LedgerRow],
    live: &[ObjectFingerprint],
    desired: &[crate::desired::DesiredObject],
    schema: &str,
    ast: &SchemaAst,
    named_by_the_engine: &BTreeSet<ObjectKey>,
) -> Result<reconcile::Plan> {
    let created_by_parent = created_by_parent(diff, schema, ast)?;
    let dropped_tables = dropped_tables(diff, schema);
    let renamed_tables = renamed_tables(diff, schema);
    Ok(reconcile::reconcile(reconcile::Inputs {
        desired,
        ledger,
        live,
        created_by_parent: &created_by_parent,
        dropped_tables: &dropped_tables,
        location,
        named_by_the_engine,
        renamed_tables: &renamed_tables,
        kinds: MOVED_KINDS,
    }))
}

/// Refuse when the reconcile renames objects with a table rename the diff no longer holds: the CLI
/// may edit the diff between `prepare` and `apply` (a declined rename), and those renames would then
/// run against a table that was never renamed. Planning again decides them against the diff as it
/// is.
fn assert_renames_still_planned(plan: &Plan<'_>) -> Result<()> {
    let renamed = renamed_tables(&plan.diff, &plan.schema);
    let stale: Vec<String> = plan
        .reconcile
        .actions
        .iter()
        .filter_map(|action| match action {
            // A rename on a table that keeps its name (a check named by an older rule, CK1)
            // rests on no table rename.
            reconcile::Action::Rename { key, from, .. }
                if from.parent != key.parent
                    && renamed
                        .iter()
                        .all(|(table, to)| table.name != from.parent || *to != key.parent) =>
            {
                Some(from.to_string())
            }
            _ => None,
        })
        .collect();
    if stale.is_empty() {
        return Ok(());
    }
    bail!(
        "This push was planned with a table rename that is no longer part of it, so nothing was \
         applied ({}). Run the push again to plan it against the renames you confirmed.",
        stale.join(", ")
    )
}

/// The tables the migration renames, keyed by their key under the old name, with the new name, so
/// the reconcile renames what is on them rather than dropping and making it again.
fn renamed_tables(diff: &DiffOutput, schema: &str) -> BTreeMap<ObjectKey, String> {
    diff.operations
        .iter()
        .filter_map(|op| match op {
            Operation::RenameTable { from, to, .. } => Some((
                ObjectKey {
                    kind: ObjectKind::Table,
                    schema: schema.to_string(),
                    parent: String::new(),
                    name: from.clone(),
                },
                to.clone(),
            )),
            _ => None,
        })
        .collect()
}

/// Legacy ownership by engine naming (section 7): an older engine stamped nothing and the ledger
/// has no row, so an object it made is known only by its name. The functions, triggers and views
/// a push of the last push's schema would create, under either field enforcement, in the engine's
/// own schemas; in the project schema, the triggers and the `can_*` affordance functions, whose
/// names the engine derives from a model's table; and the masking labels that schema's field
/// rules set, the only labels under the masking provider an engine can be said to have made
/// (F15 (b)): one someone set by hand is theirs. The last push's schema, not this one's:
/// the engine made what that schema asked for, while a name only this schema asks for may be a
/// user's object, which still refuses the push. A user's object under any other name
/// (`can_do_things`, a `_platform` helper of their own) is never among them.
fn named_by_the_engine(
    previous: Option<&SchemaAst>,
    db: &DatabaseState,
    schema: &str,
) -> BTreeSet<ObjectKey> {
    let engine_named = |key: &ObjectKey| match key.kind {
        ObjectKind::Function | ObjectKind::Trigger | ObjectKind::View
            if catalog::OWNED_SCHEMAS.contains(&key.schema.as_str()) =>
        {
            true
        }
        ObjectKind::Trigger => key.schema == schema,
        ObjectKind::Function => key.schema == schema && key.name.starts_with("can_"),
        ObjectKind::SecurityLabel => key.name == rls::MASK_PROVIDER,
        _ => false,
    };
    let mut named = BTreeSet::new();
    let Some(previous) = previous else {
        return named;
    };
    let plan = field_views::field_view_plan(previous, db);
    for fields in [FieldEnforcement::Labels, FieldEnforcement::Views(&plan)] {
        if let Ok(objects) = desired_objects_for(previous, schema, fields) {
            named.extend(objects.into_iter().map(|d| d.key).filter(engine_named));
        }
    }
    // And the names 0.6.0 gave what Postgres cut to 63 bytes, which no name this engine
    // chooses matches (F8).
    named.extend(crate::legacy_names::engine_0_6_names(previous, schema));
    named
}

/// `live`, plus a fingerprint of "holds nothing" for every grant among `keys` the catalog has no
/// row for. A role with no privilege on a table has no `aclexplode` row, so without this a grant
/// of nothing the ledger recorded would read as dropped by hand on every push. Not on a relation
/// that is gone from a schema the catalog read: that grant is gone with it, and reading it as
/// "holds nothing" would make dropping it a hand edit to ask about, though nothing is left to drop.
fn with_grants_of_nothing<'k>(
    live: &[ObjectFingerprint],
    keys: impl Iterator<Item = &'k ObjectKey>,
) -> Vec<ObjectFingerprint> {
    let present: BTreeSet<ObjectKey> = live.iter().map(ObjectFingerprint::key).collect();
    let relations: BTreeSet<(&str, &str)> = live
        .iter()
        .filter(|f| {
            matches!(
                f.kind,
                ObjectKind::Table | ObjectKind::View | ObjectKind::Sequence
            )
        })
        .map(|f| (f.schema.as_str(), f.name.as_str()))
        .collect();
    let gone = |k: &ObjectKey| {
        relations.iter().any(|(schema, _)| *schema == k.schema)
            && !relations.contains(&(k.schema.as_str(), k.parent.as_str()))
    };
    let mut out = live.to_vec();
    out.extend(
        keys.filter(|k| k.kind == ObjectKind::TableGrant && !present.contains(k) && !gone(k))
            .map(holding_nothing),
    );
    out
}

/// What a live object's location says about whose it is when the ledger has no row (plan 3.4 and
/// section 5). Only the engine names bucket policies `storage_<label>_sel|ins|del`, so those are
/// ours outright; the engine's own schemas hold only what an engine put there. Not a label under
/// the masking provider: anyone with the extension can set one, and taking a person's mask off a
/// column because of where it sits would unmask it (F15 (b), E23). A label is ours by its row, or
/// by the last push's schema having set it ([`named_by_the_engine`]). Not `api` (F12) either: it is
/// the schema the API serves, where a project may keep views and functions of its own, so an object
/// there is ours only when the ledger or the last push's schema records it, and anything else under
/// one of our names is a conflict the push refuses until it is adopted.
fn location(key: &ObjectKey) -> reconcile::Location {
    let exclusive = key.kind == ObjectKind::Policy
        && storage::is_unmarked_bucket_policy(&key.schema, &key.parent, &key.name);
    let schema = key.schema.as_str();
    if exclusive {
        reconcile::Location::Exclusive
    } else if catalog::OWNED_SCHEMAS.contains(&schema) && schema != field_views::VIEW_SCHEMA {
        reconcile::Location::Owned
    } else {
        reconcile::Location::Neutral
    }
}

/// The migration a push of `ast` against an empty database would apply, with no database to ask:
/// the differ's operations and the reconcile's creations. For the tests that render fixtures a
/// database refuses; everything else goes through [`plan`].
pub fn fresh_migration(ast: &SchemaAst, schema: &str, force: bool) -> Result<Migration> {
    let diff = differ::diff(ast, &DatabaseState::default())?;
    // A database that can hold everything: `pg_cron` loaded and both API roles present.
    let catalog = CatalogState {
        cron_available: true,
        granted_roles: grants::GRANTED_ROLES.map(String::from).to_vec(),
        ..CatalogState::default()
    };
    let reconcile = reconcile_with(&diff, &[], &[], &catalog, schema, ast)?;
    Migration::render(&diff, &reconcile.actions, force, schema, ast)
}

/// The objects of a moved kind that the migration's own statements create: a check declared
/// inline in a `CREATE TABLE` or an `ADD COLUMN`, and everything the versions layer writes, which
/// the migration re-asserts as one script because its policies name the functions it defines a
/// line earlier and both need the tables the operations make. Read off the rendered statements by
/// the same attribution Phase 2c proved against every fixture, so the reconcile asks nothing of
/// the AST and is right about whatever the renderer actually writes inline.
fn created_by_parent(
    diff: &DiffOutput,
    schema: &str,
    ast: &SchemaAst,
) -> Result<BTreeSet<ObjectKey>> {
    let mut rendered = Vec::new();
    for op in &diff.operations {
        // Every operation, not only the obvious parents: a versions table is created by its own
        // operation with its status check inline, and the attribution is what knows that.
        rendered.push(migration::render_operation(op, schema, ast)?);
    }
    rendered.push(versions::render_versions_layer(ast, schema)?);
    rendered.push(increment::render_increment_layer(
        ast,
        schema,
        diff.field_masking,
    ));
    rendered.push(membership::generate(ast, schema));
    rendered.push(rls::generate_can_functions(ast, schema));
    if !views(diff) {
        rendered.push(mask_inline::generate(ast, schema));
    }
    rendered.push(field_views::render_field_views(
        ast,
        &diff.field_view_plan,
        schema,
    ));
    rendered.push(constraint_helpers::generate());
    rendered.push(block_validators::generate(ast));

    let mut keys = BTreeSet::new();
    for sql in rendered {
        for statement in statements::attribute_all(schema, statements::split_statements(&sql)) {
            keys.extend(
                statement
                    .attribution
                    .keys()
                    .iter()
                    .filter(|k| MOVED_KINDS.contains(&k.kind))
                    .cloned(),
            );
        }
    }
    Ok(keys)
}

/// The bootstrap where it is needed, the ledger's dead released rows removed, then [`plan`]. What
/// a push runs.
///
/// Refused at once with [`EngineBusy::Running`] while another writer holds the engine's lock:
/// planning behind it would only wait on the locks it holds, and the apply would be refused anyway
/// (A4-N1). The apply takes the lock itself, so this is the early answer, not the guard.
pub async fn prepare<'a>(pool: &PgPool, ast: &'a SchemaAst, schema: &str) -> Result<Plan<'a>> {
    migration_history::bootstrap_internal_state(pool)
        .await
        .context("Failed to bootstrap _supatype internal state")?;
    if engine_lock_held(pool).await? {
        return Err(EngineBusy::Running.into());
    }
    forget_released_on_missing_tables(pool, ast, schema).await?;
    plan(pool, ast, schema).await
}

/// [`ledger::forget_released_on_missing_tables`] for the tables `ast` declares, before planning so
/// the plan reads the ledger without them. A write, so in a writer's transaction under the
/// engine's lock, and only once the database is known to be `schema`'s project.
async fn forget_released_on_missing_tables(
    pool: &PgPool,
    ast: &SchemaAst,
    schema: &str,
) -> Result<()> {
    let declared: Vec<&str> = ast
        .models
        .iter()
        .map(|m| m.table_name())
        .chain(ast.junction_tables.iter().map(|j| j.name.as_str()))
        .collect();
    crate::online::retrying(pool, &ForgetReleased { schema, declared }).await
}

/// One attempt of [`forget_released_on_missing_tables`], committed by
/// [`crate::online::with_retries`].
struct ForgetReleased<'a> {
    schema: &'a str,
    declared: Vec<&'a str>,
}

impl crate::online::Attempt for ForgetReleased<'_> {
    type Out = ();

    fn run<'t>(&'t self, tx: &'t mut PgConnection) -> crate::online::Running<'t, ()> {
        Box::pin(async move {
            migration_history::assert_project_schema_on(tx, self.schema).await?;
            ledger::forget_released_on_missing_tables(tx, self.schema, &self.declared).await
        })
    }
}

/// Refuses a plan with a conflict: an object under a name the schema needs that Supatype did not
/// create.
pub(crate) fn refuse_conflicts(plan: &Plan<'_>) -> Result<()> {
    let conflicts: Vec<String> = plan
        .reconcile
        .conflicts()
        .map(|a| a.key().to_string())
        .collect();
    if !conflicts.is_empty() {
        bail!(
            "{} object(s) exist under a name this schema needs, and were not created by Supatype: \
             {}. Run `supatype adopt` to take them over, or rename them.",
            conflicts.len(),
            conflicts.join(", ")
        );
    }
    Ok(())
}

pub async fn apply(pool: &PgPool, plan: Plan<'_>, opts: ApplyOptions) -> Result<Outcome> {
    if let Some(refusal) = refusal_before_apply(&plan, &opts)? {
        record_refusal(pool, &plan, &opts, &refusal).await;
        return Err(refusal.error);
    }

    let outcome = if !plan.has_changes() {
        up_to_date(pool, plan, &opts).await?
    } else {
        apply_migration(pool, plan, opts).await?
    };
    match &outcome {
        Outcome::UpToDate { .. } => {
            tracing::info!("Schema is up to date; Studio metadata refreshed.")
        }
        Outcome::Applied {
            name, operations, ..
        } => tracing::info!(name = %name, ops = operations, "Migration applied"),
    }
    Ok(outcome)
}

/// A push refused before it wrote anything, with what to record about it.
struct PreApplyRefusal {
    reason: RefusalReason,
    /// The objects in the way, for a conflict or a security drift.
    objects: Vec<String>,
    error: anyhow::Error,
}

/// The refusals a push makes before it writes anything, in the order it makes them: an object in
/// the way, access changed outside Supatype (plan 3.5), and a change that drops data, fills existing
/// rows, widens access or rewrites a large table without consent. A rename the plan no longer holds is refused too,
/// and returned as an error rather than recorded: it is a stale plan, not a schema the database
/// refused.
fn refusal_before_apply(plan: &Plan<'_>, opts: &ApplyOptions) -> Result<Option<PreApplyRefusal>> {
    if let Err(error) = refuse_conflicts(plan) {
        let conflicts = plan.reconcile.conflicts().map(|a| a.key().to_string());
        let objects = conflicts.collect();
        let reason = RefusalReason::Conflicts;
        return Ok(Some(PreApplyRefusal {
            reason,
            objects,
            error,
        }));
    }
    if let Some(refusal) = stranded_refusal(plan) {
        return Ok(Some(refusal));
    }
    assert_renames_still_planned(plan)?;
    if let Some(refusal) = drift_refusal(plan, opts.overwrite_drift) {
        return Ok(Some(refusal));
    }
    let Err(error) = migration::assert_consent(&plan.diff, &opts.consent) else {
        return Ok(None);
    };
    // Keys not covering the plan is a stale approval, not a refused schema: returned as the
    // `consent_changed` refusal it is, without a record and before the lock is taken.
    if error.is::<ConsentChanged>() {
        return Err(error);
    }
    let reason = if plan.diff.summary.is_destructive {
        RefusalReason::Destructive
    } else if !plan.diff.backfills.is_empty() {
        RefusalReason::Backfill
    } else if plan.diff.access_changes.iter().any(|c| c.widened) {
        RefusalReason::WidenAccess
    } else {
        RefusalReason::Rewrite
    };
    let objects = Vec::new();
    Ok(Some(PreApplyRefusal {
        reason,
        objects,
        error,
    }))
}

/// A foreign key Supatype did not create, over a column this push drops: it cannot be put back
/// after the key it depends on is replaced, so the push stops before it changes anything.
fn stranded_refusal(plan: &Plan<'_>) -> Option<PreApplyRefusal> {
    let stranded = ledger::stranded::stranded_foreign_keys(
        &plan.reconcile,
        &plan.inputs.fingerprints,
        &plan.diff.operations,
    );
    if stranded.is_empty() {
        return None;
    }
    let error = anyhow::anyhow!(
        "{} foreign key(s) not created by Supatype reference a column this push drops: {}. Drop them, or point them at the new key, and push again.",
        stranded.len(),
        stranded.join(", ")
    );
    Some(PreApplyRefusal {
        reason: RefusalReason::Conflicts,
        objects: stranded,
        error,
    })
}

/// Plan 3.5: access changed outside Supatype is put back only with consent (`overwrite_drift`).
fn drift_refusal(plan: &Plan<'_>, overwrite_drift: bool) -> Option<PreApplyRefusal> {
    let drifted = drift::security_drift(&plan.reconcile);
    if overwrite_drift || drifted.is_empty() {
        return None;
    }
    let objects = drifted.iter().map(|o| o.key.to_string()).collect();
    let error = drift::SecurityDrift { objects: drifted }.into();
    let reason = RefusalReason::SecurityDrift;
    Some(PreApplyRefusal {
        reason,
        objects,
        error,
    })
}

/// Record `refusal` in the history as `refused`, with the migration the push would have applied.
/// Best effort: the push is refused whether or not the record is written.
async fn record_refusal(
    pool: &PgPool,
    plan: &Plan<'_>,
    opts: &ApplyOptions,
    refusal: &PreApplyRefusal,
) {
    let migration = match plan.migration(&Consent::All) {
        Ok(migration) => migration,
        Err(e) => return eprintln!("Warning: could not record the refused push: {e}"),
    };
    let refused = refused_push::RefusedPush {
        hash: &migration.hash,
        sql: &migration.recorded_up(),
        error: &refusal.error.to_string(),
        reason: refusal.reason,
        operations: refused_push::named_operations(refusal.reason, &plan.diff, &refusal.objects),
        rename_candidates: &plan.diff.rename_candidates,
        audit: &opts.audit,
    };
    if let Err(e) = refused_push::record(pool, &refused).await {
        eprintln!("Warning: could not record the refused push: {e}");
    }
}

/// The steady-state push. Applied at all because the publishing layer, the trigger functions and
/// the storage rules are exactly the kind of change that produces no DDL: widening
/// `draft_visibility` alters no table, so a steady-state push is the only push that will ever
/// carry it, and skipping it would mean a security setting that reads as applied and is not.
async fn up_to_date(pool: &PgPool, plan: Plan<'_>, opts: &ApplyOptions) -> Result<Outcome> {
    let refresh = Refresh::of(&plan, &opts.audit)?;

    // These are writes too: under the engine's lock like any other, and only to the database the
    // plan found up to date. The keys and checks an earlier push left `NOT VALID` are validated
    // once they have committed.
    let session = EngineSession::open(pool).await?;
    let mut session = assert_expectations(session, &plan, &Expectations::of(opts)).await?;
    let mut after = AfterCommit::default();
    for key in &plan.online.unvalidated {
        after.validate(key.clone());
    }
    let mut tool_warnings = Vec::new();
    let done = match crate::online::with_retries(pool, &mut session, &refresh).await {
        Ok(warnings) => {
            tool_warnings = warnings;
            crate::online::run_after_commit(&mut session, &after, &plan.schema, None).await
        }
        Err(e) => Err(e),
    };
    session.close().await;
    crate::online::finished(done?, None)?;
    let mut warnings = plan.diff.warnings;
    warnings.extend(tool_warnings);
    Ok(Outcome::UpToDate { warnings })
}

/// One attempt of an up-to-date push's writes.
struct Refresh<'p> {
    plan: &'p Plan<'p>,
    storage_sql: String,
    versions_sql: String,
    /// The registry and function behind `supatype.increment`: every project has them.
    increment_sql: String,
    graphql_names_sql: String,
    /// The realtime channel functions and outbox, which a push re-asserts whether or not the
    /// schema changed: a hand edit of one is put back, and an engine that adds them reaches a
    /// project that has nothing else to apply.
    realtime_sql: String,
    /// The `topics` functions, the same way. Empty when no topic is declared: a push that drops one
    /// is not up to date, and renders them through the migration.
    topics_sql: String,
    /// The `queues` functions, settings and config, the same way.
    queues_sql: String,
    /// The `email` schema and its grants, the same way. Turning emails on is often the only
    /// change of a push, which this is then the only path to apply.
    emails_sql: String,
    admin_cfg: serde_json::Value,
    schema_snap: serde_json::Value,
    audit: &'p crate::state::audit::PushAudit,
}

impl<'p> Refresh<'p> {
    /// Every script an up-to-date push re-asserts, rendered before anything is applied, so a
    /// schema whose versioned models have no stated visibility fails the push rather than
    /// half-applying it.
    fn of(plan: &'p Plan<'p>, audit: &'p crate::state::audit::PushAudit) -> Result<Refresh<'p>> {
        // Without what is in place as this push wants it: dropping and making again a policy or a
        // trigger locks its table against every read and write (LK7).
        let settled = crate::generator::sql::settled::Settled::of(&plan.reconcile.actions, &[]);
        let versions_sql = settled.leave_out(
            &versions::render_versions_layer(&plan.ast, &plan.schema)?,
            &plan.schema,
        );
        let increment_sql = settled.leave_out(
            &increment::render_increment_layer(&plan.ast, &plan.schema, plan.diff.field_masking),
            &plan.schema,
        );
        Ok(Refresh {
            plan,
            storage_sql: storage::generate(&plan.ast)?,
            versions_sql,
            increment_sql,
            // A key's GraphQL names, written where an earlier engine left none or someone changed
            // them.
            graphql_names_sql: crate::generator::sql::graphql_names::graphql_names_sql(
                &plan.ast,
                &plan.schema,
            ),
            realtime_sql: crate::generator::sql::realtime::generate(&plan.ast, &plan.schema),
            topics_sql: if plan.ast.topics.is_empty() {
                String::new()
            } else {
                crate::generator::sql::topics::generate(&plan.ast)
            },
            queues_sql: if plan.ast.queues.is_empty() {
                String::new()
            } else {
                crate::generator::sql::queues::generate(&plan.ast)
            },
            emails_sql: crate::generator::sql::emails::generate(&plan.ast, &plan.schema)?,
            // AST-only changes (widgets, labels) still need admin_config and the snapshot so
            // Studio and tooling see the latest schema without a DDL migration.
            admin_cfg: admin::generate(&plan.ast)?,
            schema_snap: crate::generator::sql::studio_guard::stored_snapshot(&plan.ast)?,
            audit,
        })
    }

    /// The storage layer, the drafts and publishing layer and the GraphQL relation names.
    async fn run_scripts(&self, tx: &mut PgConnection) -> Result<()> {
        let scripts = [
            (&self.storage_sql, "Failed to apply storage schema/policies"),
            (
                &self.versions_sql,
                "Failed to apply drafts and publishing layer",
            ),
            (
                &self.increment_sql,
                "Failed to apply the increment function",
            ),
            (
                &self.graphql_names_sql,
                "Failed to name the relations for GraphQL",
            ),
            (
                &self.realtime_sql,
                "Failed to apply the realtime channel functions",
            ),
            (&self.topics_sql, "Failed to apply the topic functions"),
            (&self.queues_sql, "Failed to apply the queue functions"),
            (&self.emails_sql, "Failed to apply the email schema"),
        ];
        for (sql, failure) in scripts {
            if !sql.trim().is_empty() {
                (&mut *tx)
                    .execute(sqlx::raw_sql(sql))
                    .await
                    .context(failure)?;
            }
        }
        Ok(())
    }
}

impl crate::online::Attempt for Refresh<'_> {
    /// What the SQL tools' check has to say, which does not refuse.
    type Out = Vec<String>;

    fn run<'t>(&'t self, tx: &'t mut PgConnection) -> crate::online::Running<'t, Vec<String>> {
        Box::pin(async move {
            let plan = self.plan;
            let now = read_state(tx, &plan.schema)
                .await
                .context("Failed to re-read the database before applying")?;
            plan.inputs.assert_current(&now)?;
            reassert_auth_helpers(tx).await?;
            restate_rows(tx, &plan.reconcile, &now.fingerprints).await?;
            // A project an older engine pushed is handed to its owner by any push, changes or not.
            crate::database_owner::hand_to_owner(tx, &plan.schema).await?;
            crate::remote_calls::reassert(tx, !plan.ast.mcp_tools.is_empty()).await?;
            self.run_scripts(tx).await?;
            migration_history::refresh_metadata_on_up_to_date_push(
                tx,
                &self.admin_cfg,
                &self.schema_snap,
                self.audit,
            )
            .await
            .context("Failed to refresh Studio metadata on up-to-date push")?;
            // Last, so a refusal rolls back everything above; and on a push with nothing to apply
            // too, since what a tool calls can change under it without any push.
            check_sql_tools(tx, &plan.ast).await
        })
    }
}

/// F2(c) on a push with nothing to apply: each restated row rewritten to this push's statement,
/// with the object as the catalog holds it now, so the ledger stops recording an older engine's
/// wording. No migration changed anything, so no row is linked to one.
async fn restate_rows(
    tx: &mut PgConnection,
    plan: &reconcile::Plan,
    live: &[ObjectFingerprint],
) -> Result<()> {
    let live: BTreeMap<ObjectKey, &ObjectFingerprint> = live.iter().map(|f| (f.key(), f)).collect();
    let rows: Vec<LedgerRow> = plan
        .actions
        .iter()
        .filter_map(|action| match action {
            reconcile::Action::Restate {
                key,
                create_sql,
                status,
                ..
            } => live.get(key).map(|fp| LedgerRow {
                key: key.clone(),
                desired_fp: ledger::desired_fingerprint(key.kind, create_sql),
                desired_sql: create_sql.clone(),
                live_fp: fp.fingerprint.clone(),
                live_def: fp.definition.clone(),
                status: *status,
                migration_id: None,
            }),
            _ => None,
        })
        .collect();
    ledger::upsert(tx, &rows).await
}

/// Everything rendered for one push, kept together because the failure record needs the same
/// name, hash and statements the success record does.
struct Rendered {
    name: String,
    migration: Migration,
    /// What runs inside the transaction `apply` owns: the migration after the re-asserted storage
    /// layer. What the history stores as `sql_up`, on success and on failure alike, so the record
    /// holds the statement that failed.
    apply_body: String,
    sources: migration_history::AppliedMigrationSources,
    /// [`ApplyOptions::run_hooks`]: without it the transaction opens with the skip-hooks marker.
    run_hooks: bool,
}

/// The push's migration, with what runs online after commit (`online`) or all of it in the
/// transaction (a rehearsal, which cannot build an index concurrently).
fn render(plan: &Plan<'_>, opts: ApplyOptions, online: bool) -> Result<Rendered> {
    let migration = if online {
        plan.migration(&opts.consent)?
    } else {
        plan.migration_in_transaction(&opts.consent)?
    };
    // Millisecond precision so rapid retries do not collide on the name.
    let name = opts
        .name
        .unwrap_or_else(|| format!("push_{}", chrono::Utc::now().format("%Y%m%d_%H%M%S_%3f")));
    let apply_body = migration.apply_body();
    Ok(Rendered {
        name,
        apply_body,
        run_hooks: opts.run_hooks,
        sources: migration_history::AppliedMigrationSources {
            sql_down: Some(migration.down()),
            schema_sources: opts.schema_sources,
            schema_sources_manifest: opts.schema_sources_manifest,
            renames: crate::state::audit::applied_renames(
                &plan.ast.rename_journal,
                &plan.diff.operations,
            ),
            audit: opts.audit,
        },
        migration,
    })
}

/// What a push expects to still hold once the engine's lock is taken.
struct Expectations {
    expect_latest: Option<migration_history::ExpectedLatest>,
    consent: Consent,
}

impl Expectations {
    fn of(opts: &ApplyOptions) -> Self {
        Expectations {
            expect_latest: opts.expect_latest.clone(),
            consent: opts.consent.clone(),
        }
    }
}

/// The checks a push makes under the engine's lock, before anything is applied or recorded: the
/// newest applied migration is the one the caller expects, and the consent the caller gave still
/// matches the plan. The same two for a push with changes and one without.
async fn assert_expectations(
    session: EngineSession,
    plan: &Plan<'_>,
    expectations: &Expectations,
) -> Result<EngineSession> {
    let session = check_expected_latest(session, expectations.expect_latest.as_ref()).await?;
    check_consent(session, plan, &expectations.consent).await
}

/// Refuses with [`ConsentChanged`] unless, under `Keys`, the items needing consent are exactly
/// the keys in both the plan the SQL is rendered from and the plan read again on `session`, which
/// holds the engine's lock: an item that vanished in the gap would otherwise still run as a stale
/// statement. `Refuse` and `All` check nothing. A refusal closes the session.
async fn check_consent(
    mut session: EngineSession,
    plan: &Plan<'_>,
    consent: &Consent,
) -> Result<EngineSession> {
    let Consent::Keys(consented) = consent else {
        return Ok(session);
    };
    let checked = consent_is_exact(session.conn(), plan, consented).await;
    keep_unless_refused(session, checked).await
}

async fn consent_is_exact(
    conn: &mut PgConnection,
    plan: &Plan<'_>,
    consented: &BTreeSet<String>,
) -> Result<()> {
    use crate::differ::consent::{assert_covered, assert_exact};
    // Rendered from `plan`: every item in it must be approved. An approval it does not need is
    // harmless here (a rewrite flag follows row estimates, not the SQL) and is judged below.
    assert_covered(&plan.diff.consent_keys(), consented)?;
    let fresh = diff_for_consent_on(conn, &plan.ast, &plan.schema).await?;
    assert_exact(&fresh.consent_keys(), consented)?;
    Ok(())
}

/// Refuses with [`migration_history::ExpectedLatestMismatch`] unless the newest applied migration is
/// `expect`, read on `session`, which holds the engine's lock. A refusal closes the session, giving
/// the lock back, before anything is applied or recorded.
async fn check_expected_latest(
    mut session: EngineSession,
    expect: Option<&migration_history::ExpectedLatest>,
) -> Result<EngineSession> {
    let checked = migration_history::assert_expected_latest(session.conn(), expect).await;
    keep_unless_refused(session, checked).await
}

/// `session` when `checked` passed. Otherwise the session is closed, giving the engine's lock
/// back before the refusal is returned, and the refusal is.
async fn keep_unless_refused(session: EngineSession, checked: Result<()>) -> Result<EngineSession> {
    match checked {
        Ok(()) => Ok(session),
        Err(e) => {
            session.close().await;
            Err(e)
        }
    }
}

async fn apply_migration(pool: &PgPool, plan: Plan<'_>, opts: ApplyOptions) -> Result<Outcome> {
    let strict = opts.strict;
    let expectations = Expectations::of(&opts);
    let rendered = render(&plan, opts, true)?;
    // Locked before anything is written, so a refusal records no failed migration.
    let session = EngineSession::open(pool).await?;
    let mut session = assert_expectations(session, &plan, &expectations).await?;
    let committed = commit_migration(pool, &mut session, &plan, strict, &rendered).await;
    let unfinished = match &committed {
        Ok(applied) => Some(
            crate::online::run_after_commit(
                &mut session,
                &rendered.migration.after_commit,
                &plan.schema,
                Some(applied.migration_id),
            )
            .await,
        ),
        Err(_) => None,
    };
    session.close().await;
    let applied = committed?;
    save_studio_metadata(pool, &applied).await;
    // The migration is applied whatever ran after it; what did not is said, and the push fails.
    if let Some(unfinished) = unfinished {
        crate::online::finished(unfinished?, Some(&rendered.name))?;
    }
    Ok(applied_outcome(plan, rendered, applied))
}

/// What a push that applied its migration reports: what it counted, the plan's warnings, what the
/// database looked like once applied, and what it moved of each column's flat block entries.
fn applied_outcome(plan: Plan<'_>, rendered: Rendered, applied: Applied) -> Outcome {
    let operations = plan.diff.operations.len()
        + rendered.migration.reconciled
        + plan.block_moves.len()
        + plan.baselines.len()
        + plan.drafts_on.len();
    let mut warnings = plan.diff.warnings;
    warnings.extend(applied.drift_warnings);
    warnings.extend(applied.converted);
    Outcome::Applied {
        name: rendered.name,
        operations,
        warnings,
        access: plan.access,
    }
}

/// The migration's transaction, tried again while it gives up on a lock, under the engine's lock
/// `session` holds. A failure is recorded as a failed migration, unless the push was refused before
/// it began: another writer, or a name already used.
async fn commit_migration(
    pool: &PgPool,
    session: &mut EngineSession,
    plan: &Plan<'_>,
    strict: bool,
    rendered: &Rendered,
) -> Result<Applied> {
    // Asked again under the engine's lock, which no other writer can take now.
    migration_history::assert_name_unused(session.conn(), &rendered.name).await?;
    let attempt = Migrate {
        plan,
        strict,
        rendered,
    };
    let committed = crate::online::with_retries(pool, session, &attempt).await;
    if let Err(e) = &committed {
        if e.downcast_ref::<EngineBusy>().is_none() {
            record_failure(pool, rendered, e).await;
        }
    }
    committed
}

/// Studio reads its schema from `_supatype.schema_state`, which was once written only on the
/// up-to-date path, so any project whose last push applied a migration had none. A failure here
/// must not undo an applied migration, so it only warns.
async fn save_studio_metadata(pool: &PgPool, applied: &Applied) {
    if let Some((admin_cfg, schema_snap)) = applied.studio_metadata.as_ref() {
        if let Err(e) =
            migration_history::save_studio_metadata_if_present(pool, admin_cfg, schema_snap).await
        {
            eprintln!("Warning: failed to refresh Studio metadata: {e}");
        }
    }
}

/// Records a push that applied nothing as a failed migration, with the statements it would have
/// run and why it did not.
async fn record_failure(pool: &PgPool, rendered: &Rendered, e: &anyhow::Error) {
    let failed = migration_history::FailedMigration {
        name: &rendered.name,
        hash: &rendered.migration.hash,
        sql_up: &rendered.migration.recorded_up(),
        error: &e.to_string(),
        audit: &rendered.sources.audit,
    };
    if let Err(record_err) = migration_history::record_failed_migration(pool, failed).await {
        eprintln!("Warning: could not record failed migration: {record_err}");
    }
}

/// One attempt of a push's migration transaction.
struct Migrate<'p> {
    plan: &'p Plan<'p>,
    strict: bool,
    rendered: &'p Rendered,
}

impl crate::online::Attempt for Migrate<'_> {
    type Out = Applied;

    fn run<'t>(&'t self, tx: &'t mut PgConnection) -> crate::online::Running<'t, Applied> {
        Box::pin(within_transaction(
            tx,
            self.plan,
            self.strict,
            self.rendered,
        ))
    }
}

/// The migration a push would apply, applied in `tx` exactly as [`apply_migration`] applies it,
/// history, ledger and Studio metadata included, for a caller that then rolls `tx` back and keeps
/// what was written (`migrate_file`). Every statement runs in `tx`: an index is not built
/// concurrently, nor a key added `NOT VALID`. Returns the migration and the id its history row
/// took.
pub(crate) async fn rehearse(
    tx: &mut Transaction<'_, Postgres>,
    plan: &Plan<'_>,
    consent: Consent,
    name: String,
) -> Result<(Migration, i32)> {
    refuse_conflicts(plan)?;
    let rendered = render(
        plan,
        ApplyOptions {
            consent,
            name: Some(name),
            ..Default::default()
        },
        false,
    )?;
    let applied = within_transaction(tx, plan, false, &rendered).await?;
    if let Some((admin_cfg, schema_snap)) = applied.studio_metadata.as_ref() {
        migration_history::save_studio_metadata_if_present(&mut **tx, admin_cfg, schema_snap)
            .await?;
    }
    Ok((rendered.migration, applied.migration_id))
}

struct Applied {
    drift_warnings: Vec<String>,
    studio_metadata: Option<(serde_json::Value, serde_json::Value)>,
    /// The history row this push wrote.
    migration_id: i32,
    /// What the push moved of each column's flat block entries, as it reports it.
    converted: Vec<String>,
}

/// The writes, in order. Any error here rolls the whole transaction back and records a failed
/// migration with the same name, hash and batch.
async fn within_transaction(
    tx: &mut PgConnection,
    plan: &Plan<'_>,
    strict: bool,
    rendered: &Rendered,
) -> Result<Applied> {
    // First, so the listener knows before it meets a row: a conversion's UPDATE, a block move or a
    // baseline version would otherwise run after-hooks once per row. A transaction that rewrites
    // nothing carries it to no effect, so it is not worth predicting which ones will.
    if !rendered.run_hooks {
        crate::hooks_marker::skip_hooks(tx).await?;
    }
    // Counted in this transaction, before the move, so what is reported is what it moved.
    let mut converted = crate::flat_blocks::converted(tx, &plan.block_moves, &plan.schema).await?;
    converted.extend(crate::baseline_versions::created(tx, &plan.baselines, &plan.schema).await?);
    let tool_warnings = apply_statements(tx, plan, rendered).await?;
    let after = live(tx, &plan.schema)
        .await
        .context("Failed to introspect after migration")?;
    let schema_snap = crate::generator::sql::studio_guard::stored_snapshot(&plan.ast).ok();
    let admin_cfg = admin::generate(&plan.ast).ok();
    let metadata = (admin_cfg.clone(), schema_snap.clone());
    let migration_id = record_push(tx, plan, (rendered, &converted), &after, metadata).await?;
    let mut drift_warnings = tool_warnings;
    drift_warnings.extend(check_after_push(tx, (plan, rendered), after, strict).await?);
    Ok(Applied {
        drift_warnings,
        studio_metadata: admin_cfg.zip(schema_snap),
        migration_id,
        converted,
    })
}

/// The database as the next push will read it, compared with the schema: what differs, which in
/// strict mode rolls the push back. Checked last, with the rows just written.
async fn check_after_push(
    tx: &mut PgConnection,
    (plan, rendered): (&Plan<'_>, &Rendered),
    after: Live,
    strict: bool,
) -> Result<Vec<String>> {
    let deferred = rendered.migration.after_commit.unfinished_keys();
    let state = after_push(after, tx).await?;
    let check = differ::integrity::post_push(&plan.ast, &state, &deferred);
    if strict && !check.settled {
        bail!(
            "Push rolled back: post-apply schema drift in strict mode ({})",
            check.warnings.join("; ")
        );
    }
    Ok(check.warnings)
}

/// `sql_up` with each of `notes` after it as a comment, so the history says what the statements
/// did to the rows as well as what they were.
fn with_notes(sql_up: String, notes: &[String]) -> String {
    if notes.is_empty() {
        return sql_up;
    }
    let lines: Vec<String> = notes
        .iter()
        .map(|n| format!("-- {}", crate::sql_quote::comment_text(n)))
        .collect();
    format!("{sql_up}\n\n{}", lines.join("\n"))
}

/// What a push records once its statements ran: the history row, the ledger, the schema state
/// cache and the field enforcement in use. Returns the history row's id.
async fn record_push(
    tx: &mut PgConnection,
    plan: &Plan<'_>,
    (rendered, converted): (&Rendered, &[String]),
    after: &Live,
    (admin_cfg, schema_snap): (Option<serde_json::Value>, Option<serde_json::Value>),
) -> Result<i32> {
    let sql_up = with_notes(rendered.migration.recorded_up(), converted);
    let migration_id = migration_history::insert_applied_migration(
        &mut *tx,
        &rendered.name,
        &rendered.migration.hash,
        schema_snap,
        admin_cfg,
        &sql_up,
        &rendered.sources,
    )
    .await
    .context("Failed to record migration in history")?;
    refused_push::supersede(tx)
        .await
        .context("Failed to supersede earlier refused pushes")?;
    record_objects(tx, (plan, rendered), after, migration_id).await?;
    Ok(migration_id)
}

/// The ledger rows for what migration `migration_id` made, the schema state cache and the field
/// enforcement in use.
async fn record_objects(
    tx: &mut PgConnection,
    (plan, rendered): (&Plan<'_>, &Rendered),
    after: &Live,
    migration_id: i32,
) -> Result<()> {
    let recording = Recording {
        plan: &plan.reconcile,
        after: &after.fingerprints,
        sequences: &after.catalog.sequences,
        schema: &plan.schema,
        migration_id,
        deferred: &rendered.migration.after_commit.deferred_keys(),
    };
    record_ledger(tx, recording).await?;
    migration_history::save_schema_state(&mut *tx, &after.db)
        .await
        .context("Failed to save schema state cache")?;
    // Which mechanism is enforcing the field rules, probed rather than assumed. A failure here is
    // a missing diagnostic, not a broken push: the enforcement itself is the labels, which are
    // already applied in this transaction.
    if let Err(e) = migration_history::record_field_enforcement(tx, &plan.ast, &plan.schema).await {
        eprintln!("Warning: failed to record field-enforcement capability: {e}");
    }
    Ok(())
}

/// Re-reads what the reconcile was decided from, refuses if it moved, and runs the migration's
/// statements: first making sure a key to `auth.users` has an `auth.users` to point at, then, once
/// the statements have run (block moves included), that no row breaks a key or check they add
/// `NOT VALID`, which is validated after commit.
async fn apply_statements(
    tx: &mut PgConnection,
    plan: &Plan<'_>,
    rendered: &Rendered,
) -> Result<Vec<String>> {
    // The reconcile's inputs, read again inside this transaction: what it decided is applied only
    // to the database it decided it against.
    let now = read_state(tx, &plan.schema)
        .await
        .context("Failed to re-read the database before applying")?;
    plan.inputs.assert_current(&now)?;
    reassert_auth_helpers(tx).await?;
    crate::online::refuse_missing_auth_users(tx, &plan.reconcile.actions).await?;
    if let Err(e) = (&mut *tx)
        .execute(sqlx::raw_sql(&rendered.apply_body))
        .await
    {
        // A SQL tool that did not parse, or one that a change to a table or column it reads would
        // break, is named: the database's own error says only which function.
        let msg = crate::mcp_check::name_the_tool(&e, &rendered.apply_body).unwrap_or_else(|| {
            migration_errors::enrich_migration_error(
                &e.to_string(),
                Some(&plan.diff),
                &check_sites(&plan.reconcile),
            )
        });
        // A lock not taken is retried: its cause stays a database error the retry can tell.
        if crate::online::lock_timed_out(&anyhow::Error::from(e)) {
            return Err(LockTimeout(msg).into());
        }
        return Err(anyhow::anyhow!(msg).context("Failed to apply migration"));
    }
    // After the block moves in the script above, so rows they rewrite are counted as rewritten, and
    // before commit, so a refusal rolls the whole push back.
    crate::online::refuse_broken_rows(
        tx,
        &plan.reconcile.actions,
        &rendered.migration.after_commit.validations,
    )
    .await
    .context("Failed to apply migration")?;
    // Before the push reads back what it made, so the ledger records the owner it will keep.
    crate::database_owner::hand_to_owner(tx, &plan.schema).await?;
    crate::remote_calls::reassert(tx, !plan.ast.mcp_tools.is_empty()).await?;
    check_sql_tools(tx, &plan.ast).await
}

/// Every SQL tool, read back from the catalog on every push (a function a tool calls can be
/// replaced under it): refused when one calls something that writes, leaves the database or runs
/// as its owner, and a warning for each view a tool reads that runs as its owner.
pub(crate) async fn check_sql_tools(tx: &mut PgConnection, ast: &SchemaAst) -> Result<Vec<String>> {
    if ast.mcp_tools.is_empty() {
        return Ok(Vec::new());
    }
    let tools: Vec<&crate::parser::ast::McpToolAst> = ast.mcp_tools.iter().collect();
    crate::mcp_check::check(tx, &tools).await
}

/// An attempt that gave up waiting for a lock, said as the migration error it was.
#[derive(Debug)]
pub(crate) struct LockTimeout(pub String);

impl std::fmt::Display for LockTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Failed to apply migration: {}", self.0)
    }
}

impl std::error::Error for LockTimeout {}

/// The state after apply, with the ledger as this push has just recorded it.
async fn after_push(after: Live, tx: &mut PgConnection) -> Result<State> {
    let ledger = ledger::load(tx).await?;
    let Live {
        mut db,
        catalog,
        fingerprints,
    } = after;
    db.set_table_ownership(&ledger);
    Ok(State {
        db,
        catalog,
        fingerprints,
        ledger,
    })
}

/// The checks this push adds or replaces, for naming the rows that breach one when the apply
/// fails on it.
fn check_sites(plan: &reconcile::Plan) -> Vec<CheckSite<'_>> {
    plan.actions
        .iter()
        .filter(|a| a.key().kind == ObjectKind::Check)
        .filter_map(|a| {
            let key = a.key();
            Some(CheckSite {
                table: &key.parent,
                constraint: &key.name,
                expression: statements::check_expression(a.create_sql()?)?,
            })
        })
        .collect()
}

/// Plan section 4, steps 6 and 7: after apply, every object of a moved kind the reconcile named is
/// re-read from the catalog and its row written with the `CREATE` intended, the fingerprint found
/// and the migration that changed it; rows for objects dropped or already gone are removed.
/// What [`record_ledger`] records from: the reconcile, the catalog once applied, and the objects
/// this push puts in place only after it commits, whose rows are written then.
struct Recording<'r> {
    plan: &'r reconcile::Plan,
    after: &'r [ObjectFingerprint],
    sequences: &'r [catalog::DbSequence],
    schema: &'r str,
    migration_id: i32,
    deferred: &'r BTreeSet<ObjectKey>,
}

async fn record_ledger(tx: &mut PgConnection, recording: Recording<'_>) -> Result<()> {
    let Recording {
        plan,
        after,
        sequences,
        schema,
        migration_id,
        deferred,
    } = recording;
    if plan.actions.is_empty() {
        return Ok(());
    }
    // A grant of nothing leaves no catalog row to record, so it is recorded as holding nothing.
    let after = with_grants_of_nothing(after, plan.actions.iter().map(reconcile::Action::key));
    let live: BTreeMap<ObjectKey, &ObjectFingerprint> =
        after.iter().map(|f| (f.key(), f)).collect();
    let mut rows = Vec::new();
    let mut removed = Vec::new();
    for action in &plan.actions {
        let key = action.key();
        // Built after commit and recorded once it is valid; remembered below all the same, so a
        // rollback takes its row with it.
        if deferred.contains(key) {
            continue;
        }
        match action.row_after() {
            reconcile::RowAfter::Write { create_sql, status } => {
                // A sequence this push made is recorded under the name Postgres gave it, found by
                // its column: the name predicted for it may be another serial's.
                let (key, create_sql) = match created_sequence(key, create_sql, sequences, schema) {
                    Some((key, sql)) => (std::borrow::Cow::Owned(key), sql),
                    None => (std::borrow::Cow::Borrowed(key), create_sql.to_string()),
                };
                let key = key.as_ref();
                let create_sql = create_sql.as_str();
                let fp = live.get(key).with_context(|| {
                    format!("{key} was not found in the catalog after the push applied it")
                })?;
                rows.push(LedgerRow {
                    key: key.clone(),
                    desired_fp: ledger::desired_fingerprint(key.kind, create_sql),
                    desired_sql: create_sql.to_string(),
                    live_fp: fp.fingerprint.clone(),
                    live_def: fp.definition.clone(),
                    status,
                    migration_id: action.is_change().then_some(migration_id),
                });
            }
            reconcile::RowAfter::Remove => removed.push(key.clone()),
            reconcile::RowAfter::Leave => {}
        }
        // A renamed object's row under its old name goes; its new one was just written.
        removed.extend(action.found_as());
    }
    // What each row was before this push, so rolling the push back puts the ledger back too.
    let touched: Vec<ObjectKey> = rows
        .iter()
        .map(|r| r.key.clone())
        .chain(removed.iter().cloned())
        .chain(deferred.iter().cloned())
        .collect();
    ledger::undo::remember(tx, migration_id, &touched).await?;
    ledger::upsert(tx, &rows).await?;
    ledger::delete(tx, &removed).await
}

/// For a sequence row, the key and statement naming the sequence its column owns after apply,
/// when that is not the one the plan named.
fn created_sequence(
    key: &ObjectKey,
    create_sql: &str,
    sequences: &[catalog::DbSequence],
    schema: &str,
) -> Option<(ObjectKey, String)> {
    if key.kind != ObjectKind::Sequence {
        return None;
    }
    let owner = sequence_owner(create_sql)?;
    let actual = sequences
        .iter()
        .find(|s| s.schema == key.schema && s.owned_by.as_deref() == Some(owner.as_str()))?;
    if actual.name == key.name {
        return None;
    }
    let (table, column) = owner.split_once('.')?;
    let key = ObjectKey {
        name: actual.name.clone(),
        ..key.clone()
    };
    let sql = crate::desired::sequence_owned_by_sql(schema, &actual.name, table, column);
    Some((key, sql))
}

/// How long a writer's backend may sit idle inside its transaction before Postgres ends the
/// session. The engine sends a writer's statements back to back, so only a client that stopped
/// answering (frozen, or cut off with no reset) leaves it idle, holding the lock keys and every
/// table lock it took (E33: 15 minutes to over 2 hours).
const WRITER_IDLE_TIMEOUT: &str = "60s";

/// Asks a writer's backend to check every 5 s, while a statement runs, that its client is still
/// there (Postgres 14 and later). Postgres refuses any value but 0 with `invalid_parameter_value`
/// on a platform that cannot tell a closed socket from an idle one (Windows among them), and a
/// refusal would abort the writer's transaction, so the block absorbs it: refused, the writer is
/// bounded by its idle and lock timeouts alone. A `set_config` local to the transaction and made in
/// the block's protected section outlives the block when nothing fails there. The server is asked
/// rather than the platform guessed, since the engine and the database need not run on the same
/// one.
const WRITER_CLIENT_CHECK: &str = "DO $$ BEGIN
    IF current_setting('server_version_num')::int >= 140000 THEN
        PERFORM set_config('client_connection_check_interval', '5s', true);
    END IF;
EXCEPTION WHEN invalid_parameter_value THEN NULL;
END $$";

/// A writer's transaction: bounded by the timeouts above, holding [`ENGINE_LOCK_ID`] (or refused
/// with [`EngineBusy`]) and then [`PUSH_LOCK_ID`]. Push, adopt, rebaseline, rollback and the
/// bootstrap all begin here, so none of them can outlive a lost client. Each waits for a lock as
/// briefly as a push's attempt does (`online::PUSH_LOCK_TIMEOUT`, LK1): a backend waiting on a
/// lock cannot see that its client was killed, and every application query on that table queues
/// behind it while it waits.
pub(crate) async fn begin_writer(pool: &PgPool) -> Result<Transaction<'_, Postgres>> {
    begin_writer_on(pool, crate::online::PUSH_LOCK_TIMEOUT).await
}

/// A writer's transaction on `on` (a pool, or the session that holds the engine's lock), bounded
/// by [`bound_writer`] and holding both lock keys, waiting at most `lock_timeout` for each lock.
pub(crate) async fn begin_writer_on<'c>(
    on: impl sqlx::Acquire<'c, Database = Postgres>,
    lock_timeout: &str,
) -> Result<Transaction<'c, Postgres>> {
    let mut tx = sqlx::Acquire::begin(on)
        .await
        .context("begin the writer's transaction")?;
    bound_writer(&mut tx, lock_timeout).await?;
    take_engine_lock(&mut tx).await?;
    take_push_lock(&mut tx).await?;
    Ok(tx)
}

/// [`begin_writer`] and its backend's pid, for `online::fail_fast` to name what it waits on.
pub(crate) async fn begin_watched_writer(
    pool: &PgPool,
) -> Result<(Transaction<'_, Postgres>, i32)> {
    let mut tx = begin_writer(pool).await?;
    let pid = crate::online::backend_pid(&mut tx).await?;
    Ok((tx, pid))
}

/// Ends a writer's transaction with `result`: committed when it is `Ok`, rolled back now when it
/// is not.
///
/// A dropped transaction is rolled back too, but by sqlx in a background task some time later,
/// and until then the engine's lock stays held: the next writer on another pooled connection was
/// refused as [`EngineBusy::Running`] with nothing running. A refusal is an `Err` here, so it
/// gives the lock back before it is returned.
pub(crate) async fn finish_writer<T>(
    tx: Transaction<'_, Postgres>,
    result: Result<T>,
) -> Result<T> {
    match result {
        Ok(out) => {
            tx.commit()
                .await
                .context("commit the writer's transaction")?;
            Ok(out)
        }
        Err(error) => {
            if let Err(rollback) = tx.rollback().await {
                tracing::warn!("roll back the refused writer's transaction: {rollback}");
            }
            Err(error)
        }
    }
}

/// `SET LOCAL` for the writer's settings, so they end with its transaction: `lock_timeout` is how
/// long each statement waits for a lock, and [`WRITER_CLIENT_CHECK`] where the server allows it.
/// `standard_conforming_strings` is set here too, for a pool that `db::connect` did not open.
async fn bound_writer(tx: &mut PgConnection, lock_timeout: &str) -> Result<()> {
    sqlx::query(
        "SELECT set_config('idle_in_transaction_session_timeout', $1, true),
                set_config('lock_timeout', $2, true),
                set_config('standard_conforming_strings', 'on', true)",
    )
    .bind(WRITER_IDLE_TIMEOUT)
    .bind(lock_timeout)
    .execute(&mut *tx)
    .await
    .context("bound the writer's transaction")?;
    tx.execute(WRITER_CLIENT_CHECK)
        .await
        .context("ask the writer's backend to check its client")?;
    Ok(())
}

/// Whether another session holds the engine's own key, [`ENGINE_LOCK_ID`], in this database. Read
/// from `pg_locks`, so asking takes no lock and never waits.
pub(crate) async fn engine_lock_held(pool: &PgPool) -> Result<bool> {
    let sql = format!(
        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted
            AND classid = {PUSH_LOCK_CLASS} AND objid = {ENGINE_LOCK_ID} AND objsubid = 2
            AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))"
    );
    sqlx::query_scalar(&sql)
        .fetch_one(pool)
        .await
        .context("read whether the engine's lock is held")
}

/// A read that gave up waiting for a lock (`lock_not_available`, under a preview's lock timeout)
/// while another writer holds the engine's lock was waiting on that writer: said as
/// [`EngineBusy::Running`], as the writer would have been told. Any other error is `e` unchanged.
pub(crate) async fn busy_if_waiting_on_a_writer(pool: &PgPool, e: anyhow::Error) -> anyhow::Error {
    let waited = crate::online::lock_timed_out(&e);
    if waited && engine_lock_held(pool).await.unwrap_or(false) {
        return EngineBusy::Running.into();
    }
    e
}

/// The `auth.*` helpers, put back by every push inside its own transaction, best effort in a
/// savepoint: a migration that replaced them (the auth server's own) is undone by the next push,
/// and a failure leaves the push standing.
async fn reassert_auth_helpers(tx: &mut PgConnection) -> Result<()> {
    use sqlx::Connection;
    let mut savepoint = tx.begin().await?;
    match migration_history::reapply_auth_helpers(&mut savepoint, "auth").await {
        Ok(_) => savepoint.commit().await?,
        Err(e) => {
            savepoint.rollback().await?;
            eprintln!("Warning: failed to reapply auth helper functions: {e}");
        }
    }
    Ok(())
}

/// A signal to realtime, which skips WAL polls while anyone holds this transaction-level lock;
/// not mutual exclusion. The CLI may already hold it as a session lock from its own backend, so
/// the lock is tried rather than waited for: free, this push holds it until commit; held, the
/// holder is already keeping realtime away and this push proceeds. `adopt` and
/// `doctor --rebaseline` take it too, for their ledger writes.
pub(crate) async fn take_push_lock(tx: &mut PgConnection) -> Result<()> {
    sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_xact_lock($1, $2)")
        .bind(PUSH_LOCK_CLASS)
        .bind(PUSH_LOCK_ID)
        .fetch_one(&mut *tx)
        .await
        .context("try the schema-push advisory lock")?;
    Ok(())
}

/// [`ENGINE_LOCK_ID`] for this transaction, or [`EngineBusy`] when another session holds it. Tried,
/// never waited for: a second writer refuses at once rather than queueing behind the first.
pub(crate) async fn take_engine_lock(tx: &mut PgConnection) -> Result<()> {
    let taken = sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_xact_lock($1, $2)")
        .bind(PUSH_LOCK_CLASS)
        .bind(ENGINE_LOCK_ID)
        .fetch_one(&mut *tx)
        .await
        .context("try the engine's advisory lock")?;
    if !taken {
        return Err(EngineBusy::Running.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CC2: a push overtaken by another change says that change landed and to run it again,
    /// rather than reading as a busy engine to wait for.
    #[test]
    fn an_overtaken_push_says_another_change_landed_and_to_run_it_again() {
        let said = EngineBusy::LandedSincePlan.to_string();
        assert!(said.contains("another change landed"), "{said}");
        assert!(said.contains("Run it again"), "{said}");
        assert!(said.contains("nothing was applied"), "{said}");
        assert!(!said.contains("running"), "{said}");
    }

    fn sequence(name: &str, owned_by: Option<&str>) -> catalog::DbSequence {
        catalog::DbSequence {
            schema: "public".into(),
            name: name.into(),
            owned_by: owned_by.map(String::from),
            comment: None,
        }
    }

    /// `order_item.id` was created first and holds `order_item_id_seq`: the desired sequence of
    /// that column is known by its live name, and `order.item_id`'s, still to be created, is
    /// predicted free of it.
    #[test]
    fn a_desired_sequence_takes_the_name_its_column_has() {
        let doc = serde_json::json!({ "astVersion": 2, "models": [
            { "name": "Order", "fields": {
                "id": { "kind": "integer", "primaryKey": true, "required": true },
                "item_id": { "kind": "serial", "required": true } },
              "options": { "timestamps": false, "softDelete": false, "singleton": false },
              "annotations": { "db": { "tableName": "order", "indexes": [] }, "platform": {} } },
            { "name": "OrderItem", "fields": {
                "id": { "kind": "serial", "primaryKey": true, "required": true } },
              "options": { "timestamps": false, "softDelete": false, "singleton": false },
              "annotations": { "db": { "tableName": "order_item", "indexes": [] }, "platform": {} } }
        ]});
        let ast = crate::parser::parse(&doc.to_string()).unwrap();
        let mut desired = desired_objects_for(&ast, "public", FieldEnforcement::Labels).unwrap();
        sequences_as_created(
            &mut desired,
            &[sequence("order_item_id_seq", Some("order_item.id"))],
            "public",
        );
        let mut sequences: Vec<(String, String)> = desired
            .iter()
            .filter(|d| d.key.kind == ObjectKind::Sequence)
            .map(|d| (d.key.name.clone(), sequence_owner(&d.create_sql).unwrap()))
            .collect();
        sequences.sort();
        assert_eq!(
            sequences,
            [
                ("order_item_id_seq".to_string(), "order_item.id".to_string()),
                (
                    "order_item_id_seq1".to_string(),
                    "order.item_id".to_string()
                ),
            ]
        );
    }
    use crate::introspector::tables::{DbColumn, DbTable};
    use crate::ledger::Status;

    /// `posts` with a field rule that narrows `authenticated`'s update to every column but
    /// `locked`, on a database that can load the masking extension.
    fn narrowed() -> SchemaAst {
        crate::parser::parse(
            r#"{"astVersion":2,"models":[{"name":"Post","fields":{
                "id":{"kind":"integer","primaryKey":true,"required":true,"annotations":{"db":{"pgType":"INTEGER","unique":false}}},
                "title":{"kind":"text","required":true,"annotations":{"db":{"pgType":"TEXT","unique":false}}},
                "locked":{"kind":"text","annotations":{"db":{"pgType":"TEXT","unique":false}}}
              },"options":{"timestamps":false,"softDelete":false,"singleton":false},
              "annotations":{"db":{"tableName":"posts","indexes":[]},"platform":{"access":{
                "read":{"type":"public"},"update":{"type":"authenticated"},
                "fields":{"locked":{"write":{"type":"private"}}}}}}}]}"#,
        )
        .unwrap()
    }

    fn row(kind: ObjectKind, parent: &str, name: &str, status: Status) -> LedgerRow {
        LedgerRow {
            key: ObjectKey {
                kind,
                schema: "public".into(),
                parent: parent.into(),
                name: name.into(),
            },
            desired_fp: String::new(),
            desired_sql: String::new(),
            live_fp: String::new(),
            live_def: String::new(),
            status,
            migration_id: Some(1),
        }
    }

    /// `posts` live with the declared columns and `extra`, which the schema does not declare.
    fn state(extra: Option<Status>) -> State {
        let column = |name: &str| DbColumn {
            name: name.into(),
            data_type: "text".into(),
            udt_name: "text".into(),
            nullable: true,
            ..Default::default()
        };
        let db = DatabaseState {
            schema: "public".into(),
            tables: vec![DbTable {
                schema: "public".into(),
                name: "posts".into(),
                columns: ["id", "title", "locked", "extra"]
                    .into_iter()
                    .map(column)
                    .collect(),
                comment: None,
            }],
            extensions: vec![rls::MASK_EXTENSION.to_string()],
            ..Default::default()
        };
        let catalog = CatalogState {
            granted_roles: ["anon", "authenticated"].map(String::from).into(),
            ..Default::default()
        };
        let mut ledger = vec![row(ObjectKind::Table, "", "posts", Status::Managed)];
        ledger.extend(extra.map(|status| row(ObjectKind::Column, "posts", "extra", status)));
        State::of(db, catalog, ledger)
    }

    fn update_grant(decision: &Decision) -> &str {
        &decision
            .desired
            .iter()
            .find(|d| {
                d.key.kind == ObjectKind::TableGrant
                    && d.key.parent == "posts"
                    && d.key.name == "authenticated"
            })
            .expect("authenticated's grant")
            .create_sql
    }

    /// #63: a narrowed write grant names the declared columns, so a column added outside
    /// Supatype gets no write privilege from it. Push and doctor say so and how to include it;
    /// adopted, it is granted beside the declared ones, kept rather than dropped, and no longer
    /// reported.
    #[test]
    fn a_column_added_outside_supatype_is_flagged_until_adopted_then_granted() {
        let ast = narrowed();
        let flag = "column posts.extra was added outside Supatype and has no write grant for \
                    authenticated; run `supatype adopt --key column:posts.extra` to include it";

        let found = state(None);
        let decision = decide(&ast, &found, None).unwrap();
        assert!(
            decision.diff.warnings.iter().any(|w| w == flag),
            "{:?}",
            decision.diff.warnings
        );
        assert!(!update_grant(&decision).contains("'extra'"));
        let report = crate::differ::doctor::report_of(&ast, &found, &decision);
        assert!(
            report
                .unmanaged_drift
                .iter()
                .any(|i| i.name == "extra" && i.message == flag),
            "{report:#?}"
        );
        // Not ours: never dropped.
        assert!(!decision
            .diff
            .operations
            .iter()
            .any(|op| matches!(op, Operation::DropColumn { column, .. } if column == "extra")));

        let adopted = state(Some(Status::Adopted));
        let decision = decide(&ast, &adopted, None).unwrap();
        assert!(
            !decision
                .diff
                .warnings
                .iter()
                .any(|w| w.contains("posts.extra")),
            "{:?}",
            decision.diff.warnings
        );
        let grant = update_grant(&decision);
        assert!(
            grant.contains("'id', 'title', 'extra'"),
            "the adopted column is granted after the declared ones: {grant}"
        );
        assert!(!grant.contains("'locked'"), "{grant}");
        assert!(!decision
            .diff
            .operations
            .iter()
            .any(|op| matches!(op, Operation::DropColumn { column, .. } if column == "extra")));
        assert!(
            decision.reconcile.actions.iter().any(|a| matches!(
                a,
                reconcile::Action::Keep { key, .. } if key.kind == ObjectKind::Column && key.name == "extra"
            )),
            "the adopted column's row is kept: {:?}",
            decision.reconcile.actions
        );
        let report = crate::differ::doctor::report_of(&ast, &adopted, &decision);
        assert!(
            !report.unmanaged_drift.iter().any(|i| i.name == "extra"),
            "{report:#?}"
        );

        // Ours by a managed row, undeclared: still the differ's to drop, and not flagged.
        let managed = state(Some(Status::Managed));
        let decision = decide(&ast, &managed, None).unwrap();
        assert!(decision
            .diff
            .operations
            .iter()
            .any(|op| matches!(op, Operation::DropColumn { column, .. } if column == "extra")));
        assert!(!decision.diff.warnings.iter().any(|w| w == flag));
    }
}
