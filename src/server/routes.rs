use axum::http::StatusCode;
use axum::Json;
use sqlx::{Column, PgPool, Row, TypeInfo};
use tracing::error;

use super::types::*;

type EngineResponse<T> = Result<Json<T>, (StatusCode, Json<ErrorResponse>)>;

// ── Health ──────────────────────────────────────────────────────────────────

pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("ENGINE_VERSION"),
    })
}

// ── Capabilities ────────────────────────────────────────────────────────────

/// What this engine supports of the ownership contract (`crate::capabilities`).
pub async fn capabilities() -> Json<serde_json::Value> {
    Json(crate::capabilities::capabilities())
}

// ── Parse (no DB) ───────────────────────────────────────────────────────────

pub async fn parse(Json(req): Json<AstRequest>) -> EngineResponse<serde_json::Value> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    match crate::parser::parse(&input) {
        Ok(ast) => Ok(Json(serde_json::to_value(&ast).unwrap())),
        Err(e) => Err(engine_error(e)),
    }
}

// ── Introspect (DB) ─────────────────────────────────────────────────────────

pub async fn introspect(Json(req): Json<DbRequest>) -> EngineResponse<serde_json::Value> {
    // Unpinned on purpose (see `introspector::introspect`): an API read in the caller's terms,
    // feeding no fingerprint.
    let url = resolve_db_request_url(&req)?;
    let pool = connect_db(&url).await?;
    match crate::introspector::introspect(&pool, &req.schema).await {
        Ok(state) => Ok(Json(serde_json::to_value(&state).unwrap())),
        Err(e) => Err(engine_error(e)),
    }
}

// ── Diff (DB) ───────────────────────────────────────────────────────────────

pub async fn diff(Json(req): Json<DbRequest>) -> EngineResponse<serde_json::Value> {
    let ast_json = require_ast(&req.ast)?;
    let ast = parse_ast(&ast_json)?;
    let url = resolve_db_request_url(&req)?;
    let pool = connect_preview_db(&url).await?;
    // The plan a push would apply: the differ's operations and, under `reconcile`, what the
    // ledger would do about the kinds it owns.
    let plan = crate::push::plan(&pool, &ast, &req.schema)
        .await
        .map_err(refusal_error)?;
    Ok(Json(plan.to_json().map_err(engine_error)?))
}

// ── Migrate (DB: generate SQL only; with `record`, rehearsed and rolled back) ──

pub async fn migrate(Json(req): Json<DbRequest>) -> EngineResponse<SqlResponse> {
    let ast_json = require_ast(&req.ast)?;
    let ast = parse_ast(&ast_json)?;
    let url = resolve_db_request_url(&req)?;
    // With `record`, a writer under the engine's lock, though everything it writes is rolled back;
    // without it, a reader that takes no lock an application waits on.
    let pool = if req.record {
        connect_db(&url).await?
    } else {
        connect_preview_db(&url).await?
    };
    let options = crate::migrate_file::Options {
        force: req.force,
        record: req.record,
    };
    let sql = crate::migrate_file::render(&pool, &ast, &req.schema, options)
        .await
        .map_err(refusal_error)?;
    Ok(Json(SqlResponse { sql }))
}

// ── Push (DB: diff + apply + record in history) ────────────────────────────

pub async fn push(Json(req): Json<DbRequest>) -> EngineResponse<serde_json::Value> {
    use crate::push;

    let ast_json = require_ast(&req.ast)?;
    let ast = parse_ast(&ast_json)?;
    let expect_latest = req.expected_latest().map_err(bad_request)?;
    let url = resolve_db_request_url(&req)?;
    let pool = connect_db(&url).await?;

    if req.no_cache {
        tracing::warn!("{}", crate::state::migration_history::NO_CACHE_NOTICE);
    }

    // A reused name is refused before anything is planned (E10).
    if let Some(name) = &req.name {
        crate::state::migration_history::assert_name_unused(&pool, name)
            .await
            .map_err(engine_error)?;
    }
    // A refusal the caller can act on is a 409 naming the tables, not a 500.
    let plan = push::prepare(&pool, &ast, &req.schema)
        .await
        .map_err(refusal_error)?;

    let schema_sources = req.schema_sources_base64.as_deref().and_then(|b64| {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        B64.decode(b64).ok()
    });
    let options = push::ApplyOptions {
        force: req.force,
        strict: req.strict,
        name: req.name.clone(),
        schema_sources,
        schema_sources_manifest: req.schema_sources_manifest.clone(),
        overwrite_drift: req.overwrite_drift,
        run_hooks: req.run_hooks,
        audit: req.audit.clone(),
        expect_latest,
        consent: req
            .consent
            .as_ref()
            .map(|keys| keys.iter().cloned().collect()),
    };
    let outcome = push::apply(&pool, plan, options)
        .await
        .map_err(refusal_error)?;
    Ok(Json(outcome.to_json()))
}

// ── Generate (no DB) ────────────────────────────────────────────────────────

pub async fn generate(Json(req): Json<GenerateRequest>) -> EngineResponse<CodeResponse> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let code = match req.lang.as_str() {
        "typescript" | "ts" => {
            crate::generator::typescript::types::generate(&ast).map_err(engine_error)?
        }
        other => crate::generator::sdk::generate(&ast, other).map_err(engine_error)?,
    };
    Ok(Json(CodeResponse { code }))
}

// ── Triggers (no DB) ────────────────────────────────────────────────────────

pub async fn triggers(Json(req): Json<AstRequest>) -> EngineResponse<SqlResponse> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let sql = crate::generator::sql::triggers::generate(&ast, &req.schema).map_err(engine_error)?;
    Ok(Json(SqlResponse { sql }))
}

// ── RLS (no DB) ─────────────────────────────────────────────────────────────

pub async fn rls(Json(req): Json<AstRequest>) -> EngineResponse<SqlResponse> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let helpers = crate::generator::sql::rls::generate_auth_helpers();
    let policies = crate::generator::sql::rls::generate(&ast, &req.schema).map_err(engine_error)?;
    let sql = format!("{helpers}\n{policies}");
    Ok(Json(SqlResponse { sql }))
}

// ── Storage (no DB) ─────────────────────────────────────────────────────────

pub async fn storage(Json(req): Json<AstRequest>) -> EngineResponse<SqlResponse> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let sql = crate::generator::sql::storage::generate(&ast).map_err(engine_error)?;
    Ok(Json(SqlResponse { sql }))
}

// ── PostgREST config (no DB) ────────────────────────────────────────────────

pub async fn postgrest(Json(req): Json<AstRequest>) -> EngineResponse<serde_json::Value> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let config =
        crate::generator::config::postgrest::generate(&ast, &req.schema).map_err(engine_error)?;
    Ok(Json(config))
}

// ── Auth functions (no DB) ──────────────────────────────────────────────────

pub async fn auth_functions(Json(req): Json<AuthFunctionsRequest>) -> Json<SqlResponse> {
    let config = crate::generator::sql::auth_functions::AuthFunctionConfig {
        project_ref: req.project_ref,
        auth_schema: req.auth_schema,
    };
    let sql = crate::generator::sql::auth_functions::generate_auth_functions(&config);
    Json(SqlResponse { sql })
}

// ── SSO (no DB) ─────────────────────────────────────────────────────────────

pub async fn sso(Json(req): Json<AstRequest>) -> EngineResponse<SqlResponse> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let sql = match &ast.sso {
        Some(sso_cfg) => crate::generator::sql::sso::generate(sso_cfg).map_err(engine_error)?,
        None => "-- SSO not configured in this schema.".to_string(),
    };
    Ok(Json(SqlResponse { sql }))
}

// ── Admin (no DB) ───────────────────────────────────────────────────────────

pub async fn admin(Json(req): Json<AstRequest>) -> EngineResponse<serde_json::Value> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let config = crate::generator::typescript::admin::generate(&ast).map_err(engine_error)?;
    Ok(Json(config))
}

// ── Studio (no DB) ──────────────────────────────────────────────────────────

pub async fn studio(Json(req): Json<AstRequest>) -> EngineResponse<serde_json::Value> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let metadata = crate::generator::studio::generate(&ast).map_err(engine_error)?;
    Ok(Json(metadata))
}

// ── OpenAPI (no DB) ─────────────────────────────────────────────────────────

pub async fn openapi(Json(req): Json<AstRequest>) -> EngineResponse<serde_json::Value> {
    let input = serde_json::to_string(&req.ast).unwrap_or_default();
    let ast = parse_ast(&input)?;
    let spec = crate::generator::openapi::generate(&ast).map_err(engine_error)?;
    Ok(Json(spec))
}

// ── Migrations list (DB) ────────────────────────────────────────────────────

pub async fn migrations(Json(req): Json<DbRequest>) -> EngineResponse<serde_json::Value> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    let url = resolve_db_request_url(&req)?;
    let pool = connect_db(&url).await?;
    crate::state::migration_history::bootstrap_internal_state(&pool)
        .await
        .map_err(refusal_error)?;
    if let Some(name) = req.name.filter(|n| !n.trim().is_empty()) {
        let sources = crate::state::migration_history::load_migration_sources(&pool, &name)
            .await
            .map_err(engine_error)?;
        match sources {
            Some((bytes, manifest)) => Ok(Json(serde_json::json!({
                "name": name,
                "schema_sources_base64": B64.encode(bytes),
                "schema_sources_manifest": manifest,
            }))),
            None => {
                let missing = crate::state::migration_history::NoSchemaSnapshot { name };
                let refusal = crate::refusal::of(&missing.into()).expect("a refusal");
                Err((StatusCode::NOT_FOUND, Json(refusal_response(refusal))))
            }
        }
    } else {
        let list = crate::state::migration_history::list_migrations_summary(&pool)
            .await
            .map_err(engine_error)?;
        Ok(Json(serde_json::to_value(&list).unwrap()))
    }
}

pub async fn rollback(Json(req): Json<DbRequest>) -> EngineResponse<serde_json::Value> {
    let url = resolve_db_request_url(&req)?;
    let pool = connect_db(&url).await?;
    let expect = req.expected_latest().map_err(bad_request)?;
    // Bootstraps first, and is refused with `engine_busy` while another writer holds the engine's
    // lock.
    let result = crate::state::migration_history::apply_rollback_expecting(
        &pool,
        &req.schema,
        expect.as_ref(),
    )
    .await
    .map_err(refusal_error)?;
    Ok(Json(serde_json::to_value(&result).unwrap()))
}

// ── Studio config (DB): latest persisted AdminConfig ─────────────────────

/// Returns the AdminConfig JSON stored at last successful `push`.
/// Single-tenant: resolve `DATABASE_URL` from the engine environment (or optional body for CLI).
pub async fn studio_config(
    Json(req): Json<StudioConfigRequest>,
) -> EngineResponse<serde_json::Value> {
    let url = resolve_database_url(req.database_url)?;
    let pool = connect_db(&url).await?;

    match crate::state::migration_history::load_latest_admin_config(&pool).await {
        Some(config) => Ok(Json(config)),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "No schema pushed yet. Run: supatype push".to_string(),
                ..Default::default()
            }),
        )),
    }
}

// ── SQL execution (DB): dev / self-host Studio only ────────────────────────
//
// Multi-tenant deployments should route SQL through the cloud control plane (org-scoped proxy with
// SET LOCAL ROLE), not this endpoint. Here, `DATABASE_URL` is the single project database.

pub async fn execute_sql(Json(req): Json<SqlExecRequest>) -> EngineResponse<SqlExecResponse> {
    let url = resolve_database_url(req.database_url)?;
    let pool = connect_db(&url).await?;
    let rows = sqlx::query(&req.query)
        .fetch_all(&pool)
        .await
        .map_err(engine_error)?;
    let json_rows: Vec<serde_json::Value> = rows.iter().map(pg_row_to_json).collect();
    let row_count = json_rows.len() as i64;
    Ok(Json(SqlExecResponse {
        rows: json_rows,
        row_count,
    }))
}

// ── Doctor (DB: drift report; with `rebaseline`, ledger rows only) ──────────

pub async fn doctor(Json(req): Json<DbRequest>) -> EngineResponse<serde_json::Value> {
    if let Some(refusal) = crate::inspect::doctor_flags_refusal(
        req.rebaseline,
        req.accept_access_drift,
        req.overwrite_drift,
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: refusal.to_string(),
                ..Default::default()
            }),
        ));
    }
    let ast_json = require_ast(&req.ast)?;
    let ast = parse_ast(&ast_json)?;
    let url = resolve_db_request_url(&req)?;
    let pool = connect_preview_db(&url).await?;
    let report = if req.rebaseline {
        crate::inspect::rebaseline_previewed(
            &pool,
            &ast,
            &req.schema,
            req.accept_access_drift,
            req.keys.as_deref(),
        )
        .await
    } else {
        crate::inspect::doctor(&pool, &ast, &req.schema, false).await
    }
    // A rebaseline takes the engine's lock, so it can be refused while another writer holds it.
    .map_err(refusal_error)?;
    Ok(Json(serde_json::to_value(&report).map_err(engine_error)?))
}

// ── Adopt (DB: ledger rows only) ───────────────────────────────────────────

pub async fn adopt(Json(req): Json<DbRequest>) -> EngineResponse<serde_json::Value> {
    let ast_json = require_ast(&req.ast)?;
    let ast = parse_ast(&ast_json)?;
    let url = resolve_db_request_url(&req)?;
    let pool = connect_db(&url).await?;
    if req.no_cache {
        tracing::warn!("{}", crate::state::migration_history::NO_CACHE_NOTICE);
    }
    let request = crate::adopt::Request {
        release: &req.release,
        reclaim: &req.reclaim,
        apply: req.yes,
        keys: req.keys.as_deref(),
    };
    let outcome = crate::adopt::run(&pool, &ast, &req.schema, request)
        .await
        .map_err(refusal_error)?;
    Ok(Json(serde_json::to_value(&outcome).map_err(engine_error)?))
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// A refusal a caller can act on (`crate::refusal`), as 409 with its reason and what it names, the
/// binary's JSON line in HTTP form; anything else as [`engine_error`].
fn refusal_error(e: anyhow::Error) -> (StatusCode, Json<ErrorResponse>) {
    let Some(refusal) = crate::refusal::of(&e) else {
        return engine_error(e);
    };
    error!(reason = refusal.reason, "refused: {}", refusal.message);
    (StatusCode::CONFLICT, Json(refusal_response(refusal)))
}

fn refusal_response(refusal: crate::refusal::Refusal) -> ErrorResponse {
    ErrorResponse {
        error: refusal.message,
        reason: Some(refusal.reason),
        details: (!refusal.details.is_empty()).then_some(refusal.details),
    }
}

/// A request that contradicts itself.
fn bad_request(e: impl std::fmt::Display) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse {
            error: e.to_string(),
            ..Default::default()
        }),
    )
}

fn engine_error(e: impl std::fmt::Display) -> (StatusCode, Json<ErrorResponse>) {
    let msg = e.to_string();
    error!(%msg, "engine error");
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(ErrorResponse {
            error: msg,
            ..Default::default()
        }),
    )
}

fn require_ast(
    ast: &Option<serde_json::Value>,
) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    match ast {
        Some(v) => Ok(serde_json::to_string(v).unwrap_or_default()),
        None => Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Missing 'ast' field in request body".to_string(),
                ..Default::default()
            }),
        )),
    }
}

fn parse_ast(
    input: &str,
) -> Result<crate::parser::ast::SchemaAst, (StatusCode, Json<ErrorResponse>)> {
    crate::parser::parse(input).map_err(engine_error)
}

async fn connect_db(url: &str) -> Result<PgPool, (StatusCode, Json<ErrorResponse>)> {
    crate::db::connect(url)
        .await
        .map_err(|e| engine_error(format!("{e:#}")))
}

/// [`connect_db`] for a preview (`diff`, `doctor`), whose reads give up on a lock
/// within seconds (`crate::db::connect_for_preview`).
async fn connect_preview_db(url: &str) -> Result<PgPool, (StatusCode, Json<ErrorResponse>)> {
    crate::db::connect_for_preview(url)
        .await
        .map_err(|e| engine_error(format!("{e:#}")))
}

fn resolve_db_request_url(req: &DbRequest) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    resolve_database_url(req.database_url.clone())
}

fn resolve_database_url(
    explicit: Option<String>,
) -> Result<String, (StatusCode, Json<ErrorResponse>)> {
    let env_url = std::env::var("DATABASE_URL").ok().filter(|s| !s.is_empty());

    if let Some(env) = env_url {
        if let Some(body) = explicit {
            if !body.is_empty() && body != env {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(ErrorResponse { error: "database_url in request body is not allowed when DATABASE_URL is configured on the engine"
                            .to_string(), ..Default::default() }),
                ));
            }
        }
        return Ok(env);
    }

    explicit.filter(|s| !s.is_empty()).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: "DATABASE_URL is not set on the schema engine. Configure it for the engine service (or pass database_url from a trusted proxy)."
                    .to_string(), ..Default::default() }),
        )
    })
}

fn pg_row_to_json(row: &sqlx::postgres::PgRow) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for i in 0..row.len() {
        let col = row.column(i);
        let key = col.name().to_string();
        map.insert(key, pg_cell_to_json(row, i));
    }
    serde_json::Value::Object(map)
}

fn pg_cell_to_json(row: &sqlx::postgres::PgRow, i: usize) -> serde_json::Value {
    use serde_json::json;
    if let Ok(v) = row.try_get::<Option<serde_json::Value>, _>(i) {
        return v.unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<bool>, _>(i) {
        return v
            .map(serde_json::Value::Bool)
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<i16>, _>(i) {
        return v.map(|n| json!(n)).unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<i32>, _>(i) {
        return v.map(|n| json!(n)).unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<i64>, _>(i) {
        return v
            .map(|n| serde_json::Value::Number(n.into()))
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<f32>, _>(i) {
        return v
            .and_then(|f| serde_json::Number::from_f64(f as f64).map(serde_json::Value::Number))
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<f64>, _>(i) {
        return v
            .and_then(|f| serde_json::Number::from_f64(f).map(serde_json::Value::Number))
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<String>, _>(i) {
        return v
            .map(serde_json::Value::String)
            .unwrap_or(serde_json::Value::Null);
    }
    if let Ok(v) = row.try_get::<Option<Vec<u8>>, _>(i) {
        return v
            .map(|b| serde_json::Value::String(hex::encode(b)))
            .unwrap_or(serde_json::Value::Null);
    }
    serde_json::Value::String(format!(
        "<unserializable:{}>",
        row.column(i).type_info().name()
    ))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::Json;

    use super::DbRequest;

    /// A request's schema is checked as the binary's is (`sql_quote::plain_schema_name`): a plain
    /// identifier passes, and anything else is refused before a handler runs.
    #[test]
    fn a_request_schema_must_be_a_plain_identifier() {
        let parse = |schema: &str| {
            serde_json::from_value::<DbRequest>(serde_json::json!({ "schema": schema }))
        };
        assert_eq!(
            parse("public_schema1").expect("plain").schema,
            "public_schema1"
        );
        for refused in ["Public", "a$b", "my-app", "", "public;DROP", "1public"] {
            assert!(parse(refused).is_err(), "{refused} is refused");
        }
    }

    /// `run_hooks` arrives in the push body as the CLI and the control plane send it. A body
    /// without it skips after-hooks on the rows the push rewrites.
    #[test]
    fn a_push_body_says_whether_after_hooks_run() {
        let parse = |body: serde_json::Value| {
            serde_json::from_value::<DbRequest>(body).expect("the body parses")
        };
        assert!(parse(serde_json::json!({ "run_hooks": true })).run_hooks);
        assert!(!parse(serde_json::json!({})).run_hooks);
    }

    /// The push and rollback bodies carry the expectation and the consent keys; a body that gives
    /// both expectations contradicts itself, and one without them checks nothing.
    #[test]
    fn a_body_carries_the_expectation_and_the_consent_keys() {
        use crate::state::migration_history::ExpectedLatest;
        let parse = |body: serde_json::Value| {
            serde_json::from_value::<DbRequest>(body).expect("the body parses")
        };
        let latest = parse(serde_json::json!({ "expect_latest": "push_1" }));
        assert_eq!(
            latest.expected_latest(),
            Ok(Some(ExpectedLatest::Migration("push_1".into())))
        );
        let none = parse(serde_json::json!({ "expect_no_migrations": true }));
        assert_eq!(
            none.expected_latest(),
            Ok(Some(ExpectedLatest::NoMigrations))
        );
        assert_eq!(parse(serde_json::json!({})).expected_latest(), Ok(None));
        let both = parse(serde_json::json!({ "expect_latest": "a", "expect_no_migrations": true }));
        assert!(both.expected_latest().is_err());

        assert_eq!(parse(serde_json::json!({})).consent, None);
        let consent = parse(serde_json::json!({ "consent": ["drop_column:posts.m"] }));
        assert_eq!(
            consent.consent,
            Some(vec!["drop_column:posts.m".to_string()])
        );
        assert_eq!(
            parse(serde_json::json!({ "consent": [] })).consent,
            Some(vec![])
        );
    }

    /// Another writer holding the engine's lock is a 409 a caller can retry on, told apart by its
    /// reason, not the 422 of a push that failed; even under the context a caller adds to it.
    #[test]
    fn an_engine_busy_refusal_is_a_409_with_its_reason() {
        use anyhow::Context;
        let refused: anyhow::Result<()> = Err(crate::push::EngineBusy::Running.into());
        let (status, Json(body)) = super::refusal_error(refused.context("push").unwrap_err());
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.reason, Some("engine_busy"));
        assert!(body.error.contains("try again"), "{}", body.error);

        let (status, Json(body)) = super::refusal_error(anyhow::anyhow!("failed"));
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body.reason, None);
    }

    /// LK6: a lock another session holds and a step after commit that failed are 409 refusals with
    /// their reasons, not the error of a push that failed.
    #[test]
    fn a_lock_or_an_after_commit_failure_is_a_409_with_its_reason() {
        let lock = crate::online::LockNotAvailable {
            what: "push",
            attempts: 4,
            wait: None,
        };
        let (status, Json(body)) = super::refusal_error(lock.into());
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.reason, Some("lock_unavailable"));
        let after = crate::online::AfterCommitFailed {
            name: Some("push_1".into()),
            failures: vec!["index i could not be built".into()],
        };
        let (status, Json(body)) = super::refusal_error(after.into());
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.reason, Some("validation_failed"));
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(json["failures"][0], "index i could not be built", "{json}");
    }

    /// `overwrite_drift` is the push's consent; a doctor asked for it refuses, naming the
    /// rebaseline's own, before touching any database.
    #[tokio::test]
    async fn doctor_refuses_the_push_consent_and_names_its_own() {
        let request =
            |body: serde_json::Value| -> DbRequest { serde_json::from_value(body).unwrap() };
        let ast = serde_json::json!({ "astVersion": 2, "models": [] });
        for body in [
            serde_json::json!({ "ast": ast, "rebaseline": true, "overwrite_drift": true }),
            serde_json::json!({ "ast": ast, "overwrite_drift": true }),
        ] {
            let Err((status, Json(body))) = super::doctor(Json(request(body))).await else {
                panic!("doctor took overwrite_drift");
            };
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert!(body.error.contains("accept_access_drift"), "{}", body.error);
        }
        let Err((status, Json(body))) = super::doctor(Json(request(
            serde_json::json!({ "ast": ast, "accept_access_drift": true }),
        )))
        .await
        else {
            panic!("doctor took accept_access_drift without rebaseline");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.error.contains("rebaseline"), "{}", body.error);
    }

    #[tokio::test]
    async fn capabilities_lists_the_contracts_features() {
        let Json(body) = super::capabilities().await;
        assert_eq!(body, crate::capabilities::capabilities());
        assert!(body["features"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!("accept_access_drift")));
    }
}
