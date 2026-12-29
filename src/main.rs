mod seed_command;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use owo_colors::OwoColorize;
use std::io::{self, IsTerminal, Read};
use tracing::info;

/// What `push` may do that needs consent: `--force` is all of it, `--consent` and `--consent-none`
/// only the items named (none for the latter), and no flag none of it. `--force` with either of the
/// others is refused by clap, and again here.
fn push_consent(
    force: bool,
    keys: Vec<String>,
    none: bool,
) -> Result<supatype_engine::differ::consent::Consent> {
    let keys = (none || !keys.is_empty()).then(|| keys.into_iter().collect());
    supatype_engine::differ::consent::Consent::from_flags(force, keys)
}

/// What `push` was told to expect of the newest applied migration, if anything. The flags exclude
/// each other (clap), so at most one is set.
fn expected_latest(
    name: Option<String>,
    none_yet: bool,
) -> Option<supatype_engine::state::migration_history::ExpectedLatest> {
    supatype_engine::state::migration_history::ExpectedLatest::from_flags(name, none_yet)
        .expect("clap keeps the two flags apart")
}

/// `--schema` and `--auth-schema`: a plain identifier, refused before anything is read or
/// connected to (Q1, Q3).
fn schema_name(name: &str) -> Result<String, String> {
    supatype_engine::sql_quote::plain_schema_name(name).map(|()| name.to_string())
}

/// The licence this binary is distributed under, embedded so every copy carries the exact text
/// for its version, as the Business Source License requires.
const LICENSE: &str = include_str!("../LICENSE");

#[derive(Parser)]
#[command(
    name = "supatype-engine",
    version = env!("ENGINE_VERSION"),
    about = "Supatype schema engine",
    after_help = "Licensed under the Business Source License 1.1. \
                  Run `supatype-engine licence` for the terms."
)]
struct Cli {
    #[arg(long, short, global = true, help = "Input file path, or '-' for stdin")]
    input: Option<String>,

    #[arg(
        long,
        short,
        global = true,
        help = "Output file path, or '-' for stdout"
    )]
    output: Option<String>,

    #[arg(long, global = true, default_value = "warn")]
    log: String,

    #[command(subcommand)]
    command: Command,
}

/// `push`'s audit trail: who pushed, through what and from where, recorded on the migration row
/// (`state::audit`). The renames it applied are recorded from the schema's rename journal.
#[derive(clap::Args)]
struct AuditArgs {
    /// Who is pushing: a control plane passes the identity it authenticated
    #[arg(long)]
    pushed_by: Option<String>,
    /// The channel: cli, studio, cloud or self-host
    #[arg(long)]
    pushed_via: Option<supatype_engine::state::audit::PushChannel>,
    /// Where the push comes from: a host name or a CI run
    #[arg(long)]
    pushed_from: Option<String>,
    /// The author was authenticated by the caller, not merely claimed
    #[arg(long)]
    pushed_by_verified: bool,
}

impl From<AuditArgs> for supatype_engine::state::audit::PushAudit {
    fn from(args: AuditArgs) -> Self {
        Self {
            pushed_by: args.pushed_by,
            pushed_via: args.pushed_via,
            pushed_from: args.pushed_from,
            pushed_by_verified: args.pushed_by_verified,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Print what this engine supports of the ownership contract, as JSON
    Capabilities,
    /// Print the licence this engine is distributed under (Business Source License 1.1)
    #[command(alias = "license")]
    Licence,
    /// Parse and validate a schema AST
    Parse,
    /// Introspect current database state
    Introspect {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
    },
    /// Compute diff between target schema and current database state
    Diff {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
    },
    /// Print the migration a push would apply, planned without taking any lock an application
    /// waits on. Applies nothing, and the file records nothing: with `--record` it also carries the
    /// history and ledger writes that make applying it by hand a push.
    Migrate {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
        #[arg(long, help = "Allow destructive operations without prompting")]
        force: bool,
        /// Rehearse the push in a transaction that is rolled back, so the file also records the
        /// migration history and which objects are Supatype's. Takes the table locks a push takes.
        #[arg(long)]
        record: bool,
    },
    /// Apply schema to database and record in migration history
    Push {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
        #[arg(long, help = "Allow destructive operations without prompting")]
        force: bool,
        #[arg(long, help = "Human-readable name for the migration record")]
        name: Option<String>,
        #[arg(long, help = "Skip interactive confirmation prompts (for CI)")]
        non_interactive: bool,
        /// No longer does anything: the database is always read live. Accepted for one release so
        /// scripts that pass it keep working, and says so.
        #[arg(long, hide = true)]
        no_cache: bool,
        #[arg(
            long,
            help = "Fail push when post-apply drift remains (missing or stale managed objects)"
        )]
        strict: bool,
        #[arg(long, help = "Path to gzip-compressed tar of schema source files")]
        schema_sources_gz: Option<String>,
        #[arg(long, help = "Path to schema_sources manifest JSON")]
        schema_sources_manifest: Option<String>,
        #[arg(
            long,
            help = "Put back policies, grants, labels and RLS changed outside Supatype without asking"
        )]
        overwrite_drift: bool,
        #[arg(
            long,
            help = "Run after-hooks on the rows this push rewrites (they are skipped by default)"
        )]
        run_hooks: bool,
        #[arg(
            long,
            value_name = "NAME",
            conflicts_with = "expect_no_migrations",
            help = "Refuse, applying no migration, unless NAME is the newest applied migration once the engine's lock is held"
        )]
        expect_latest: Option<String>,
        #[arg(
            long,
            help = "Refuse, applying no migration, unless no migration has been applied yet (once the engine's lock is held)"
        )]
        expect_no_migrations: bool,
        #[arg(
            long,
            value_name = "KEY",
            conflicts_with_all = ["force", "consent_none"],
            help = "Approve this item that needs consent (a destructive change, existing rows filled, a large rewrite) by its key (repeatable; keys are listed under `consent` by diff). The plan is read again under the engine's lock, and the push is refused, applying nothing, unless it needs consent for exactly these items"
        )]
        consent: Vec<String>,
        #[arg(
            long,
            conflicts_with = "force",
            help = "Approve no item that needs consent, and refuse if one has appeared by the time the engine holds its lock"
        )]
        consent_none: bool,
        #[command(flatten)]
        audit: AuditArgs,
    },
    /// Generate typed client code (TypeScript by default; use --lang for other languages)
    Generate {
        /// Target language: typescript (default), python, go, php, swift, kotlin, dart
        #[arg(long, default_value = "typescript")]
        lang: String,
        /// Which artifact: types (default), seed, augmentation
        #[arg(long, default_value = "types")]
        artifact: String,
    },
    /// Generate trigger SQL (updated_at + slug)
    Triggers {
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
    },
    /// Generate RLS policy SQL
    Rls {
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
    },
    /// Generate storage schema SQL (bucket DDL + storage RLS)
    Storage,
    /// Generate PostgREST configuration
    Postgrest {
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
    },
    /// Generate admin panel configuration JSON
    Admin,
    /// Generate auth helper SQL functions (auth.uid, auth.role, auth.email, auth.jwt)
    AuthFunctions {
        #[arg(
            long,
            default_value = "",
            help = "Project reference for cloud mode (e.g., kxv4m2np)"
        )]
        project_ref: String,
        #[arg(
            long,
            default_value = "auth",
            value_parser = schema_name,
            help = "Schema where auth functions are created"
        )]
        auth_schema: String,
    },
    /// Generate SSO / OIDC provider schema SQL (_sso schema + oauth_* tables + RLS)
    Sso,
    /// Generate Studio metadata JSON for the Visual Schema Designer
    Studio,
    /// Generate OpenAPI 3.0 specification from the schema
    Openapi,
    /// List all recorded migrations from the database
    Migrations {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        /// When set, return schema source snapshot for this migration name
        #[arg(long)]
        name: Option<String>,
    },
    /// Roll back the last applied migration
    Rollback {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
        /// Refuse, undoing no migration, unless this migration is the newest applied one once the engine's
        /// lock is held. Guards against another writer landing after the caller chose what to undo.
        #[arg(long, value_name = "NAME")]
        expect_latest: Option<String>,
    },
    /// Report schema drift between AST and live database (read-only)
    Doctor {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
        #[arg(
            long,
            help = "Exit non-zero when a push would change or refuse something"
        )]
        strict: bool,
        /// Record every drifted object's live definition as its baseline, changing no object, and
        /// list each one (plan 3.2: after a Postgres upgrade reformats definitions).
        #[arg(long)]
        rebaseline: bool,
        /// With `--rebaseline`: record drift on policies, grants, labels and RLS too, which is
        /// otherwise refused and listed (plan 3.5).
        #[arg(long, requires = "rebaseline")]
        accept_access_drift: bool,
        /// With `--rebaseline`: a drifted object the preview listed, as doctor names it
        /// (`kind:table.name`). Repeatable. Given, the rebaseline records only if the drift it finds
        /// is exactly these objects, and otherwise writes nothing and says what changed (reason
        /// `drift_changed`); not given, it records whatever drift there is.
        #[arg(long = "key", requires = "rebaseline")]
        keys: Vec<String>,
        /// A push option, refused here with a pointer to `--accept-access-drift`: accepted by the
        /// parser only so the refusal can say so.
        #[arg(long, hide = true)]
        overwrite_drift: bool,
    },
    /// Apply a seed IR document to the database
    Seed {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
        #[arg(
            long,
            help = "Seed IR document, repeatable; applied in the order given"
        )]
        ir: Vec<String>,
        #[arg(long, help = "Environment name, for an `environment` condition")]
        environment: Option<String>,
        #[arg(long, help = "Run every document in one transaction")]
        atomic: bool,
        #[arg(
            long,
            help = "Skip a document already committed with this exact content"
        )]
        run_once: bool,
        #[arg(
            long,
            help = "Report what has been applied, and what has changed since"
        )]
        status: bool,
    },
    /// Hand objects a push refuses (their names are taken) to Supatype, or take objects back with
    /// `--release`. Writes ledger rows only; never edits an object.
    Adopt {
        #[arg(long, env = "DATABASE_URL")]
        database_url: String,
        #[arg(long, default_value = "public", value_parser = schema_name)]
        schema: String,
        #[arg(long, help = "Write the ledger rows instead of previewing them")]
        yes: bool,
        /// An object every push should leave alone, as doctor names it: `kind:table.name`, or
        /// `kind:name` for a table-level object. Repeatable.
        #[arg(long)]
        release: Vec<String>,
        /// A released object to hand back to Supatype, named the same way: the next push brings
        /// it to the schema again. Repeatable.
        #[arg(long)]
        reclaim: Vec<String>,
        /// With `--yes`: a conflict the preview listed, named the same way, or a column added
        /// outside the schema (`column:table.name`), which is adopted only when named. Only these
        /// are adopted, and nothing is if one of them is no longer a conflict. Repeatable; without
        /// it `--yes` adopts every conflict found when it runs.
        #[arg(long = "key")]
        keys: Vec<String>,
        /// With `--yes`: adopt no conflict at all, only `--release` and `--reclaim`. The binary's
        /// spelling of an empty `keys` list, which a repeated `--key` cannot express.
        #[arg(long, conflicts_with = "keys")]
        adopt_none: bool,
        /// No longer does anything: the database is always read live. Accepted for one release so
        /// scripts that pass it keep working, and says so.
        #[arg(long, hide = true)]
        no_cache: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    tracing_subscriber::fmt()
        .with_env_filter(&cli.log)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .init();

    info!(
        version = env!("ENGINE_VERSION"),
        target = env!("BUILD_TARGET"),
        "supatype-engine starting"
    );

    let input = match &cli.command {
        Command::Migrations { .. }
        | Command::Rollback { .. }
        | Command::Capabilities
        | Command::Licence => String::new(),
        Command::Seed { status: true, .. } => String::new(),
        _ => read_input(cli.input.as_deref())?,
    };

    let result = run(cli.command, input).await;
    // A refusal is said on stdout too, as one JSON line with its reason, so a caller reading the
    // result can tell it from a failure and act on it (`supatype_engine::refusal`). The message
    // still reaches stderr via the error, and the exit is non-zero.
    if let Some(refusal) = result.as_ref().err().and_then(supatype_engine::refusal::of) {
        println!("{}", refusal.line());
    }
    result
}

/// The command, once its input is read.
async fn run(command: Command, input: String) -> Result<()> {
    match command {
        Command::Capabilities => {
            println!("{}", supatype_engine::capabilities::capabilities());
        }
        Command::Licence => print!("{LICENSE}"),
        Command::Parse => {
            let ast = supatype_engine::parser::parse(&input)?;
            println!("{}", serde_json::to_string_pretty(&ast)?);
        }
        Command::Introspect {
            database_url,
            schema,
        } => {
            let pool = supatype_engine::db::connect(&database_url).await?;
            let state = supatype_engine::introspector::introspect(&pool, &schema).await?;
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Command::Diff {
            database_url,
            schema,
        } => {
            let ast = supatype_engine::parser::parse(&input)?;
            let pool = supatype_engine::db::connect_for_preview(&database_url).await?;
            // The plan a push would apply: the differ's operations and, under `reconcile`, what
            // the ledger would do about the kinds it owns.
            let plan = supatype_engine::push::plan(&pool, &ast, &schema).await?;
            println!("{}", serde_json::to_string_pretty(&plan.to_json()?)?);
        }
        Command::Migrate {
            database_url,
            schema,
            force,
            record,
        } => {
            let ast = supatype_engine::parser::parse(&input)?;
            // With `--record`, a writer under the engine's lock, though everything it writes is
            // rolled back; without it, a reader that waits on a lock no longer than a preview.
            let pool = if record {
                supatype_engine::db::connect(&database_url).await?
            } else {
                supatype_engine::db::connect_for_preview(&database_url).await?
            };
            let options = supatype_engine::migrate_file::Options { force, record };
            let file = supatype_engine::migrate_file::render(&pool, &ast, &schema, options).await?;
            println!("{file}");
        }
        Command::Push {
            database_url,
            schema,
            force,
            name,
            non_interactive,
            no_cache,
            strict,
            schema_sources_gz,
            schema_sources_manifest,
            overwrite_drift,
            run_hooks,
            expect_latest,
            expect_no_migrations,
            consent,
            consent_none,
            audit,
        } => {
            use supatype_engine::push;

            let ast = supatype_engine::parser::parse(&input)?;
            let pool = supatype_engine::db::connect(&database_url).await?;

            let schema_sources = schema_sources_gz
                .as_deref()
                .map(std::fs::read)
                .transpose()
                .with_context(|| "Failed to read schema_sources_gz")?;
            let schema_sources_manifest = schema_sources_manifest
                .as_deref()
                .map(std::fs::read_to_string)
                .transpose()
                .with_context(|| "Failed to read schema_sources_manifest")?
                .map(|s| serde_json::from_str(&s))
                .transpose()
                .context("Failed to parse schema_sources_manifest JSON")?;

            if no_cache {
                eprintln!(
                    "{}",
                    supatype_engine::state::migration_history::NO_CACHE_NOTICE
                );
            }

            // A reused name is refused before anything is planned (E10).
            if let Some(name) = &name {
                supatype_engine::state::migration_history::assert_name_unused(&pool, name).await?;
            }
            // A refusal goes on stdout too (`main`), where the CLI reads the push result, so it
            // can name the tables and offer to adopt them.
            let plan = push::prepare(&pool, &ast, &schema).await?;

            // Interactive confirmations (skipped in CI with --non-interactive). Nothing here edits
            // the plan: a rename is declared in the schema, never asked about (D1), so the diff and
            // the reconcile applied are the ones decided together.
            let mut overwrite_drift = overwrite_drift;
            if !non_interactive {
                confirm_risky_changes(&plan.diff)?;
                overwrite_drift = overwrite_drift || confirm_security_drift(&plan.reconcile)?;
            }

            let options = push::ApplyOptions {
                consent: push_consent(force, consent, consent_none)?,
                strict,
                name,
                schema_sources,
                schema_sources_manifest,
                overwrite_drift,
                run_hooks,
                audit: audit.into(),
                expect_latest: expected_latest(expect_latest, expect_no_migrations),
            };
            // A refusal goes on stdout too (`main`), so the CLI can show the objects and ask
            // (plan 3.5).
            let outcome = push::apply(&pool, plan, options).await?;
            println!("{}", outcome.to_json());
        }
        Command::Generate { lang, artifact } => {
            let ast = supatype_engine::parser::parse(&input)?;
            let typescript = matches!(lang.as_str(), "typescript" | "ts");
            let output = match (typescript, artifact.as_str()) {
                (true, "types") => supatype_engine::generator::typescript::types::generate(&ast)?,
                (true, "seed") => supatype_engine::generator::typescript::seed::generate(&ast)?,
                (true, "augmentation") => {
                    supatype_engine::generator::typescript::augmentation::generate(&ast)?
                }
                (false, "types") => supatype_engine::generator::sdk::generate(&ast, &lang)?,
                // Named rather than silently falling back to the type artifact: a runner
                // that asked for a builder and got a types file would fail later, at an
                // import, with nothing pointing back here.
                (false, other) => anyhow::bail!(
                    "The `{other}` artifact is generated for TypeScript only.                      The other languages are tracked separately."
                ),
                (true, other) => anyhow::bail!(
                    "Unknown artifact '{other}'. Supported: types, seed, augmentation."
                ),
            };
            println!("{output}");
        }
        Command::Seed {
            database_url,
            schema,
            ir,
            environment,
            atomic,
            run_once,
            status,
        } => {
            let code = if status {
                seed_command::status(&database_url).await?
            } else {
                if ir.is_empty() {
                    anyhow::bail!("`seed` needs at least one `--ir <document.json>`.");
                }
                let ast = supatype_engine::parser::parse(&input)?;
                seed_command::run(
                    ast,
                    seed_command::SeedArgs {
                        database_url,
                        schema,
                        ir,
                        environment,
                        atomic,
                        run_once,
                    },
                )
                .await?
            };
            // The result document is the answer, so a failed seed still exits through the
            // code rather than through an error that would print twice.
            if code != 0 {
                std::process::exit(code);
            }
        }
        Command::Triggers { schema } => {
            let ast = supatype_engine::parser::parse(&input)?;
            let sql = supatype_engine::generator::sql::triggers::generate(&ast, &schema)?;
            println!("{sql}");
        }
        Command::Rls { schema } => {
            let ast = supatype_engine::parser::parse(&input)?;
            println!(
                "{}",
                supatype_engine::generator::sql::rls::generate_auth_helpers()
            );
            println!(
                "{}",
                supatype_engine::generator::sql::rls::generate(&ast, &schema)?
            );
        }
        Command::Storage => {
            let ast = supatype_engine::parser::parse(&input)?;
            let sql = supatype_engine::generator::sql::storage::generate(&ast)?;
            println!("{sql}");
        }
        Command::Postgrest { schema } => {
            let ast = supatype_engine::parser::parse(&input)?;
            let config = supatype_engine::generator::config::postgrest::generate(&ast, &schema)?;
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
        Command::AuthFunctions {
            project_ref,
            auth_schema,
        } => {
            let config = supatype_engine::generator::sql::auth_functions::AuthFunctionConfig {
                project_ref,
                auth_schema,
            };
            let sql =
                supatype_engine::generator::sql::auth_functions::generate_auth_functions(&config);
            println!("{sql}");
        }
        Command::Sso => {
            let ast = supatype_engine::parser::parse(&input)?;
            match &ast.sso {
                Some(sso_cfg) => {
                    let sql = supatype_engine::generator::sql::sso::generate(sso_cfg)?;
                    println!("{sql}");
                }
                None => {
                    println!("-- SSO not configured in this schema.");
                }
            }
        }
        Command::Admin => {
            let ast = supatype_engine::parser::parse(&input)?;
            let config = supatype_engine::generator::typescript::admin::generate(&ast)?;
            println!("{}", serde_json::to_string_pretty(&config)?);
        }
        Command::Studio => {
            let ast = supatype_engine::parser::parse(&input)?;
            let metadata = supatype_engine::generator::studio::generate(&ast)?;
            println!("{}", serde_json::to_string_pretty(&metadata)?);
        }
        Command::Openapi => {
            let ast = supatype_engine::parser::parse(&input)?;
            let spec = supatype_engine::generator::openapi::generate(&ast)?;
            println!("{}", serde_json::to_string_pretty(&spec)?);
        }
        Command::Migrations { database_url, name } => {
            use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
            use supatype_engine::state::migration_history;
            let pool = supatype_engine::db::connect(&database_url).await?;
            migration_history::bootstrap_internal_state(&pool).await?;
            if let Some(migration_name) = name.filter(|n| !n.trim().is_empty()) {
                let sources = migration_history::load_migration_sources(&pool, &migration_name)
                    .await
                    .context("Failed to load migration sources")?;
                let payload = match sources {
                    Some((bytes, manifest)) => serde_json::json!({
                        "name": migration_name,
                        "schema_sources_base64": B64.encode(bytes),
                        "schema_sources_manifest": manifest,
                    }),
                    None => {
                        return Err(migration_history::NoSchemaSnapshot {
                            name: migration_name,
                        }
                        .into())
                    }
                };
                println!("{}", serde_json::to_string(&payload)?);
            } else {
                let migrations = migration_history::list_migrations_summary(&pool).await?;
                println!("{}", serde_json::to_string_pretty(&migrations)?);
            }
        }
        Command::Rollback {
            database_url,
            schema,
            expect_latest,
        } => {
            use supatype_engine::state::migration_history;
            let pool = supatype_engine::db::connect(&database_url).await?;
            let expect = expect_latest.map(migration_history::ExpectedLatest::Migration);
            let result =
                migration_history::apply_rollback_expecting(&pool, &schema, expect.as_ref())
                    .await?;
            println!("{}", serde_json::to_string(&result)?);
        }
        Command::Doctor {
            database_url,
            schema,
            strict,
            rebaseline,
            accept_access_drift,
            keys,
            overwrite_drift,
        } => {
            if let Some(refusal) = supatype_engine::inspect::doctor_flags_refusal(
                rebaseline,
                accept_access_drift,
                overwrite_drift,
            ) {
                anyhow::bail!(refusal);
            }
            let ast = supatype_engine::parser::parse(&input)?;
            let pool = supatype_engine::db::connect_for_preview(&database_url).await?;
            let report = if rebaseline {
                let previewed = (!keys.is_empty()).then_some(keys.as_slice());
                supatype_engine::inspect::rebaseline_previewed(
                    &pool,
                    &ast,
                    &schema,
                    accept_access_drift,
                    previewed,
                )
                .await?
            } else {
                supatype_engine::inspect::doctor(&pool, &ast, &schema, false).await?
            };
            println!("{}", serde_json::to_string_pretty(&report)?);
            if strict && supatype_engine::differ::doctor::has_strict_issues(&report) {
                std::process::exit(1);
            }
        }
        Command::Adopt {
            database_url,
            schema,
            yes,
            release,
            reclaim,
            keys,
            adopt_none,
            no_cache,
        } => {
            use supatype_engine::state::migration_history;
            let ast = supatype_engine::parser::parse(&input)?;
            let pool = supatype_engine::db::connect(&database_url).await?;
            if no_cache {
                eprintln!("{}", migration_history::NO_CACHE_NOTICE);
            }
            let request = supatype_engine::adopt::Request {
                release: &release,
                reclaim: &reclaim,
                apply: yes,
                // `--adopt-none` is an empty list, as HTTP `keys: []` is; no `--key` at all is
                // every conflict.
                keys: (adopt_none || !keys.is_empty()).then_some(keys.as_slice()),
            };
            let outcome = supatype_engine::adopt::run(&pool, &ast, &schema, request).await?;
            println!("{}", serde_json::to_string_pretty(&outcome)?);
        }
    }

    Ok(())
}

/// Prompt once before applying risky column conversions or destructive operations.
fn confirm_risky_changes(diff: &supatype_engine::differ::DiffOutput) -> Result<()> {
    use std::io::BufRead;
    use std::io::Write;

    let risky_summaries: Vec<String> = diff
        .operations
        .iter()
        .filter_map(risky_op_summary)
        .collect();

    if risky_summaries.is_empty() {
        return Ok(());
    }

    let cautious = diff.summary.cautious;
    let destructive = diff.summary.destructive;

    eprintln!(
        "\n  {} {} risky operation(s) detected in this push ({} cautious, {} destructive).",
        " INPUT REQUIRED ".on_yellow().black().bold(),
        (cautious + destructive).to_string().bold(),
        cautious,
        destructive,
    );
    eprintln!(
        "  {}  {}",
        "↳".yellow(),
        "Column type/kind changes may transform or discard existing data.".dimmed()
    );
    for item in &risky_summaries {
        eprintln!("    - {}", item);
    }
    eprint!(
        "  {} Continue and apply these changes? {} ",
        "›".yellow().bold(),
        "[y/N]:".bold(),
    );
    let _ = io::stderr().flush();

    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if !destructive_confirmed(line.trim()) {
        anyhow::bail!("Aborted: risky changes were not confirmed");
    }

    Ok(())
}

/// Plan 3.5, interactively: show every policy, grant, label or RLS attribute changed or removed
/// outside Supatype, and put them back only if the person says so. Returns whether to overwrite;
/// declining aborts the push, since a push cannot apply the rest and leave these as they are.
fn confirm_security_drift(plan: &supatype_engine::ledger::reconcile::Plan) -> Result<bool> {
    use std::io::BufRead;
    use std::io::Write;

    let drifted = supatype_engine::ledger::drift::security_drift(plan);
    if drifted.is_empty() {
        return Ok(false);
    }
    eprintln!(
        "\n  {} {} object(s) that decide who may read or write were changed outside Supatype.",
        " INPUT REQUIRED ".on_yellow().black().bold(),
        drifted.len().to_string().bold(),
    );
    for object in &drifted {
        eprintln!("\n    {}", object.key.to_string().bold());
        eprintln!("      {}", "Supatype's:".dimmed());
        for line in object.recorded.lines() {
            eprintln!("        {line}");
        }
        match &object.live {
            Some(live) => {
                eprintln!("      {}", "Now:".dimmed());
                for line in live.lines() {
                    eprintln!("        {line}");
                }
            }
            None => eprintln!("      {}", "Now: removed".dimmed()),
        }
    }
    eprint!(
        "\n  {} Put Supatype's definitions back? {} ",
        "›".yellow().bold(),
        "[y/N]:".bold(),
    );
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    if !destructive_confirmed(line.trim()) {
        anyhow::bail!("Aborted: access changed outside Supatype was kept, and nothing was applied");
    }
    Ok(true)
}

fn risky_op_summary(op: &supatype_engine::differ::Operation) -> Option<String> {
    use supatype_engine::differ::{risk_of, Operation, Risk};
    match risk_of(op) {
        Risk::Safe => None,
        Risk::Cautious | Risk::Destructive => {
            match op {
                Operation::AlterColumn {
                    table,
                    column,
                    warning,
                    ..
                } => Some(warning.clone().unwrap_or_else(|| {
                    format!("Alter column '{table}.{column}' (lossy conversion)")
                })),
                Operation::RecreateColumn {
                    table,
                    column,
                    warning,
                    ..
                } => {
                    Some(warning.clone().unwrap_or_else(|| {
                        format!("Recreate column '{table}.{column}' (data loss)")
                    }))
                }
                Operation::RelocateExtension { warning, .. } => Some(warning.clone()),
                Operation::RecreateTopic { reason, .. } => Some(reason.clone()),
                other => Some(destructive_op_summary(other)),
            }
        }
    }
}

/// Prompt once before applying any destructive operations in interactive mode.
#[allow(dead_code)]
fn confirm_destructive_changes(diff: &supatype_engine::differ::DiffOutput) -> Result<()> {
    confirm_risky_changes(diff)
}

#[allow(dead_code)]
fn has_destructive_ops(diff: &supatype_engine::differ::DiffOutput) -> bool {
    use supatype_engine::differ::{risk_of, Risk};
    diff.operations
        .iter()
        .any(|op| matches!(risk_of(op), Risk::Destructive))
}

fn destructive_confirmed(answer: &str) -> bool {
    matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

fn destructive_op_summary(op: &supatype_engine::differ::Operation) -> String {
    use supatype_engine::differ::Operation;
    match op {
        Operation::DropTable { table, .. } => format!("Drop table '{}'", table),
        Operation::DropTopic { topic, .. } => format!("Drop topic '{topic}' (its log is lost)"),
        Operation::DropQueue { queue, .. } => {
            format!("Drop queue '{queue}' (its messages and dead letters are lost)")
        }
        Operation::RecreateTopic { topic, .. } => {
            format!("Recreate topic '{topic}' (its log is lost)")
        }
        Operation::DropColumn { table, column, .. } => {
            format!("Drop column '{}.{}'", table, column)
        }
        Operation::RecreateColumn { table, column, .. } => {
            format!("Recreate column (data loss): '{table}.{column}'")
        }
        Operation::AlterColumn {
            table,
            column,
            warning,
            ..
        } => warning
            .clone()
            .unwrap_or_else(|| format!("Alter column '{table}.{column}'")),
        other => format!("Destructive change: {:?}", other),
    }
}

fn read_input(path: Option<&str>) -> Result<String> {
    match path {
        None | Some("-") => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .context("Failed to read from stdin")?;
            Ok(buf)
        }
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("Failed to read {p}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{destructive_confirmed, destructive_op_summary, has_destructive_ops};
    use supatype_engine::differ::{DiffOutput, DiffSummary, Operation, Risk};

    #[test]
    fn destructive_confirmation_accepts_only_yes() {
        assert!(destructive_confirmed("y"));
        assert!(destructive_confirmed("Y"));
        assert!(destructive_confirmed(" yes "));
        assert!(!destructive_confirmed(""));
        assert!(!destructive_confirmed("n"));
        assert!(!destructive_confirmed("no"));
    }

    #[test]
    fn has_destructive_ops_detects_drop_table() {
        let diff = DiffOutput {
            operations: vec![Operation::DropTable {
                table: "example".into(),
                risk: Risk::Destructive,
            }],
            summary: DiffSummary {
                safe: 0,
                cautious: 0,
                destructive: 1,
                is_destructive: true,
            },
            warnings: vec![],
            unmanaged_model_tables: vec![],
            field_masking: supatype_engine::differ::FieldMaskingTier::None,
            field_view_plan: Vec::new(),
            rename_candidates: Vec::new(),
            rewrites: Vec::new(),
            backfills: Vec::new(),
            access_changes: Vec::new(),
            versions_reshapes: Vec::new(),
            channels: Vec::new(),
            realtime_mode: None,
        };
        assert!(has_destructive_ops(&diff));
    }

    #[test]
    fn destructive_op_summary_is_human_readable() {
        let op = Operation::DropColumn {
            table: "comment".into(),
            column: "legacy_col".into(),
            risk: Risk::Destructive,
        };
        assert_eq!(
            destructive_op_summary(&op),
            "Drop column 'comment.legacy_col'"
        );
    }
}
