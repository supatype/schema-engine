//! A database with `pg_topics`, and callers as PostgREST makes them, for the suites of the two
//! kinds built on it (`topics_tests`, `queues_tests`).
//!
//! The image has to carry the extension (`supatype/postgres` with `pg_topics` in
//! `shared_preload_libraries` and `pg_topics.databases` naming `postgres`), so each test starts a
//! container of its own and works in that database: the stamper only numbers the rows of a
//! database it was told about, and a restart test needs a server it may stop.

use crate::common;
use serde_json::{json, Value};
use sqlx::{Connection, PgPool};
use std::time::{Duration, Instant};
use supatype_engine::parser::ast::SchemaAst;
use testcontainers::{ContainerAsync, GenericImage};

pub const ALICE: &str = "11111111-1111-1111-1111-111111111111";
pub const BOB: &str = "22222222-2222-2222-2222-222222222222";

pub struct Env {
    container: std::sync::Arc<ContainerAsync<GenericImage>>,
    pub pool: PgPool,
}

async fn connect(container: &ContainerAsync<GenericImage>, login: Option<(&str, &str)>) -> PgPool {
    use testcontainers::core::IntoContainerPort;
    let port = container
        .get_host_port_ipv4(5432.tcp())
        .await
        .expect("the mapped port");
    let admin = common::admin_connection_url("127.0.0.1", port);
    let url = match login {
        Some((user, password)) => {
            let (_, address) = admin.split_once('@').expect("a host in the URL");
            format!("postgres://{user}:{password}@{address}")
        }
        None => admin,
    };
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match PgPool::connect(&url).await {
            Ok(pool) if sqlx::query("SELECT 1").execute(&pool).await.is_ok() => return pool,
            _ if Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(500)).await,
            other => panic!("the database never came back: {:?}", other.err()),
        }
    }
}

impl Env {
    /// A pool of its own for `user`.
    #[allow(dead_code)] // Only the queues suite logs in as other than the superuser.
    pub async fn login(&self, user: &str, password: &str) -> PgPool {
        connect(&self.container, Some((user, password))).await
    }

    /// Stops the server and starts it again, as a crash and a restart would, and reconnects.
    #[allow(dead_code)] // Only the topics suite restarts a server.
    pub async fn restart(&mut self) {
        self.pool.close().await;
        self.container.stop().await.expect("stop the container");
        self.container.start().await.expect("start the container");
        self.pool = connect(&self.container, None).await;
    }
}

pub async fn with_topics_db<F, Fut>(f: F)
where
    F: FnOnce(Env) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let (container, _url) = match common::start_supatype_postgres().await {
        Ok(started) => started,
        Err(e) if !common::force_integration_tests() => {
            eprintln!("SKIP pg_topics: Docker unavailable ({e})");
            return;
        }
        Err(e) => panic!("no database: Docker is unavailable ({e})"),
    };
    let container = std::sync::Arc::new(container);
    let pool = connect(&container, None).await;
    f(Env {
        container: container.clone(),
        pool,
    })
    .await;
    drop(container);
}

pub async fn push(pool: &PgPool, ast: &SchemaAst) {
    common::push(pool, ast).await.expect("the push applies");
}

pub fn role(name: &str) -> Value {
    json!({ "type": "role", "roles": [name] })
}

#[derive(Clone)]
pub struct Caller {
    pub db_role: &'static str,
    pub claims: Value,
}

pub fn service() -> Caller {
    Caller {
        db_role: "service_role",
        claims: json!({ "role": "service_role" }),
    }
}

/// A signed-in user whose application role is `app_role`.
pub fn user(sub: &str, app_role: &str) -> Caller {
    Caller {
        db_role: "authenticated",
        claims: json!({ "sub": sub, "role": "authenticated", "app_metadata": { "role": app_role } }),
    }
}

pub fn anon() -> Caller {
    Caller {
        db_role: "anon",
        claims: json!({ "role": "anon" }),
    }
}

/// Makes the rest of `tx` the caller's, the way PostgREST sets a request up.
pub async fn act_as(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    caller: &Caller,
) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('request.jwt.claims', $1, true)")
        .bind(caller.claims.to_string())
        .execute(&mut **tx)
        .await?;
    sqlx::raw_sql(&format!("SET LOCAL ROLE {}", caller.db_role))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// `sql` as `caller`, in a transaction of its own that commits when the statement succeeds, which
/// is the shape of a request.
pub async fn call(
    pool: &PgPool,
    caller: &Caller,
    sql: &str,
) -> Result<Vec<sqlx::postgres::PgRow>, sqlx::Error> {
    let mut conn = pool.acquire().await.expect("connection");
    let mut tx = conn.begin().await?;
    act_as(&mut tx, caller).await?;
    let rows = sqlx::raw_sql(sql).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    Ok(rows)
}

pub fn sqlstate(error: &sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .map(|c| c.to_string())
        .unwrap_or_else(|| format!("not a database error: {error}"))
}
