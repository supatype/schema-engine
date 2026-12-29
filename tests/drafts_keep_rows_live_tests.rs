//! One push that both adds `published_at` and turns drafts on keeps the rows already there live.
//!
//! The documented shape for published content is `versions: { drafts: true }`, a
//! `published_at: Optional<Timestamp>` and `access.read: Lte<"published_at", Now>`. Pushed onto a
//! table that visitors already read, the new column was null on every row, so the read rule hid
//! the whole site.

mod common;

use common::{exec, with_integration_pool};
use serde_json::{json, Value};
use supatype_engine::parser::{self, ast::SchemaAst};
use supatype_engine::push::Outcome;

fn column(kind: &str, pg_type: &str, extra: Value) -> Value {
    let mut field = json!({ "kind": kind, "required": false,
        "annotations": { "db": { "pgType": pg_type, "unique": false, "index": false } } });
    for (key, value) in extra.as_object().into_iter().flatten() {
        field[key] = value.clone();
    }
    field
}

fn id() -> Value {
    column(
        "uuid",
        "UUID",
        json!({ "primaryKey": true, "required": true, "default": { "kind": "genRandomUuid" } }),
    )
}

fn published_at() -> Value {
    column("timestamp", "TIMESTAMPTZ", json!({}))
}

fn public() -> Value {
    json!({ "type": "public" })
}

fn published() -> Value {
    json!({ "type": "compare", "op": "lte",
        "left": { "kind": "column", "name": "published_at" }, "right": { "kind": "now" } })
}

/// A `posts` model: `fields` beside its title, `versions` (`None` for none) and its read rule.
struct Posts {
    table: &'static str,
    fields: Value,
    versions: Option<bool>,
    read: Value,
    renamed_from: Option<&'static str>,
}

impl Posts {
    /// As visitors read it before: no drafts, no `published_at`.
    fn open() -> Self {
        Posts {
            table: "posts",
            fields: json!({ "id": id(), "title": column("text", "TEXT", json!({})) }),
            versions: None,
            read: public(),
            renamed_from: None,
        }
    }

    fn with(mut self, name: &str, field: Value) -> Self {
        self.fields[name] = field;
        self
    }

    /// The documented published-content shape.
    fn drafted(mut self) -> Self {
        self = self.with("published_at", published_at());
        self.versions = Some(true);
        self.read = published();
        self
    }

    fn ast(&self) -> SchemaAst {
        let mut options = json!({ "timestamps": true, "softDelete": false });
        if let Some(drafts) = self.versions {
            options["versions"] = json!({ "drafts": drafts, "keep": 5 });
        }
        let mut doc = json!({
            "astVersion": 2, "locales": ["en", "fr"], "defaultLocale": "en",
            "publishing": { "draftVisibility": ["admin"], "previewDefaultTtl": 900,
                "previewMaxRecordTtl": 604800, "previewMaxProjectTtl": 86400,
                "previewAllowProjectScope": true },
            "models": [{ "name": "Post", "fields": self.fields, "options": options,
                "annotations": { "db": { "tableName": self.table, "indexes": [] },
                    "platform": { "access": { "read": self.read,
                        "update": { "type": "role", "roles": ["editor"] } } } } }]
        });
        if let Some(from) = self.renamed_from {
            doc["models"][0]["annotations"]["db"]["renamedFrom"] = json!(from);
        }
        parser::parse(&doc.to_string()).expect("the schema parses")
    }
}

async fn push(pool: &sqlx::PgPool, model: &Posts) -> Outcome {
    common::push_consenting(pool, &model.ast())
        .await
        .expect("push")
}

async fn count(pool: &sqlx::PgPool, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// What a visitor with no account reads.
async fn visible(pool: &sqlx::PgPool, table: &str) -> i64 {
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SET LOCAL ROLE anon")
        .execute(&mut *tx)
        .await
        .expect("become anon");
    sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
        .fetch_one(&mut *tx)
        .await
        .expect("read as anon")
}

async fn last_sql_up(pool: &sqlx::PgPool) -> String {
    sqlx::query_scalar("SELECT sql_up FROM _supatype.migrations ORDER BY id DESC LIMIT 1")
        .fetch_one(pool)
        .await
        .expect("read the history")
}

/// The statement that keeps rows live.
const FILL: &str = "SET \"published_at\" = now()";

const TWO_ROWS: &str = "INSERT INTO posts (title) VALUES ('one'), ('two')";

const LIVE_VERSIONS: &str = "SELECT count(*) FROM posts_versions \
     WHERE status = 'published' AND published_locales ? '*' AND data ->> 'published_at' IS NOT NULL";

#[tokio::test]
async fn rows_already_read_stay_published_and_the_push_says_so() {
    with_integration_pool(|pool| async move {
        push(&pool, &Posts::open()).await;
        exec(&pool, TWO_ROWS).await.expect("seed");
        let touched = "SELECT count(*) FROM posts WHERE updated_at <> created_at";
        let ast = Posts::open().drafted().ast();
        let plan = supatype_engine::push::prepare(&pool, &ast, "public")
            .await
            .expect("plan");
        let said =
            "2 rows already in posts stay published: published_at is set to the time of this push.";
        assert!(
            plan.diff.warnings.iter().any(|w| w == said),
            "{:?}",
            plan.diff.warnings
        );

        push(&pool, &Posts::open().drafted()).await;

        assert_eq!(visible(&pool, "posts").await, 2);
        assert_eq!(count(&pool, LIVE_VERSIONS).await, 2);
        assert_eq!(count(&pool, touched).await, 0, "updated_at moved");
        let sql = last_sql_up(&pool).await;
        let filled = sql.find(FILL).expect("the fill is recorded");
        let baseline = sql
            .find("given version 1 from the live row")
            .expect("the baseline");
        assert!(filled < baseline, "{sql}");

        let stamps = "SELECT count(*) FROM posts WHERE published_at = \
             (SELECT min(published_at) FROM posts)";
        let again = push(&pool, &Posts::open().drafted()).await;
        assert!(matches!(again, Outcome::UpToDate { .. }), "{again:?}");
        assert_eq!(count(&pool, stamps).await, 2);
    })
    .await;
}

#[tokio::test]
async fn a_composite_key_model_keeps_its_rows_live() {
    with_integration_pool(|pool| async move {
        let key = || {
            column(
                "text",
                "TEXT",
                json!({ "primaryKey": true, "naturalKey": true, "required": true }),
            )
        };
        let before = || {
            let mut m = Posts::open();
            m.fields =
                json!({ "org": key(), "seat": key(), "title": column("text", "TEXT", json!({})) });
            m
        };
        push(&pool, &before()).await;
        exec(
            &pool,
            "INSERT INTO posts (org, seat) VALUES ('a', '1'), ('a', '2')",
        )
        .await
        .expect("seed");

        push(&pool, &before().drafted()).await;

        assert_eq!(visible(&pool, "posts").await, 2);
        assert_eq!(count(&pool, LIVE_VERSIONS).await, 2);
    })
    .await;
}

#[tokio::test]
async fn a_localized_model_keeps_each_written_locale_live() {
    with_integration_pool(|pool| async move {
        let body = || column("richText", "JSONB", json!({ "localized": true }));
        push(&pool, &Posts::open().with("body", body())).await;
        exec(
            &pool,
            "INSERT INTO posts (title, body) VALUES ('one', '{\"en\": \"Hi\"}')",
        )
        .await
        .expect("seed");

        push(&pool, &Posts::open().with("body", body()).drafted()).await;

        assert_eq!(visible(&pool, "posts").await, 1);
        let en_only = "SELECT count(*) FROM posts_versions \
             WHERE published_locales ? 'en' AND NOT published_locales ? 'fr'";
        assert_eq!(count(&pool, en_only).await, 1);
    })
    .await;
}

#[tokio::test]
async fn a_table_renamed_by_the_same_push_keeps_its_rows_live() {
    with_integration_pool(|pool| async move {
        push(&pool, &Posts::open()).await;
        exec(&pool, TWO_ROWS).await.expect("seed");
        let mut after = Posts::open().drafted();
        after.table = "articles";
        after.renamed_from = Some("posts");
        push(&pool, &after).await;

        assert_eq!(visible(&pool, "articles").await, 2);
    })
    .await;
}

/// Drafts on over history: each record's newest version says what the public reads.
#[tokio::test]
async fn a_model_that_kept_history_keeps_its_rows_live_and_says_so() {
    with_integration_pool(|pool| async move {
        let mut before = Posts::open();
        before.versions = Some(false);
        push(&pool, &before).await;
        exec(&pool, TWO_ROWS).await.expect("seed");

        push(&pool, &Posts::open().drafted()).await;
        assert_eq!(visible(&pool, "posts").await, 2, "the site went blank");

        let newest = "SELECT count(*) FROM posts_versions v WHERE v.published_locales ? '*' \
             AND v.version = 2 AND v.data ->> 'published_at' IS NOT NULL";
        assert_eq!(count(&pool, newest).await, 2);
        push(&pool, &Posts::open().drafted()).await;
        assert_eq!(count(&pool, "SELECT count(*) FROM posts_versions").await, 4);
    })
    .await;
}

#[tokio::test]
async fn a_column_that_already_existed_stays_null() {
    with_integration_pool(|pool| async move {
        push(&pool, &Posts::open().with("published_at", published_at())).await;
        exec(&pool, TWO_ROWS).await.expect("seed");

        push(&pool, &Posts::open().drafted()).await;

        assert_eq!(visible(&pool, "posts").await, 0, "null there means a draft");
        assert!(!last_sql_up(&pool).await.contains(FILL));
    })
    .await;
}

#[tokio::test]
async fn a_column_with_its_own_default_is_left_to_it() {
    with_integration_pool(|pool| async move {
        push(&pool, &Posts::open()).await;
        exec(&pool, TWO_ROWS).await.expect("seed");
        let mut after = Posts::open().drafted();
        after.fields["published_at"]["default"] = json!({ "kind": "now" });

        push(&pool, &after).await;

        assert_eq!(visible(&pool, "posts").await, 2);
        assert!(!last_sql_up(&pool).await.contains(FILL));
    })
    .await;
}

#[tokio::test]
async fn a_table_this_push_makes_and_a_model_without_drafts_are_not_filled() {
    with_integration_pool(|pool| async move {
        push(&pool, &Posts::open().drafted()).await;
        assert!(!last_sql_up(&pool).await.contains(FILL), "a new table");

        let mut audit = Posts::open();
        audit.table = "notes";
        push(&pool, &audit).await;
        exec(&pool, "INSERT INTO notes (title) VALUES ('one')")
            .await
            .expect("seed");
        audit = audit.with("published_at", published_at());
        audit.versions = Some(false);
        push(&pool, &audit).await;

        let empty = "SELECT count(*) FROM notes WHERE published_at IS NULL";
        assert_eq!(count(&pool, empty).await, 1);
    })
    .await;
}

/// A push that fails after adding the column leaves nothing behind, and the next one fills.
#[tokio::test]
async fn a_failed_push_changes_nothing_and_the_retry_fills() {
    with_integration_pool(|pool| async move {
        push(&pool, &Posts::open()).await;
        exec(&pool, TWO_ROWS).await.expect("seed");
        exec(
            &pool,
            "CREATE FUNCTION public.no_updates() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'no'; END $$; \
             CREATE TRIGGER no_updates BEFORE UPDATE ON posts FOR EACH ROW \
             EXECUTE FUNCTION public.no_updates(); \
             ALTER TABLE posts ENABLE ALWAYS TRIGGER no_updates;",
        )
        .await
        .expect("block updates");

        let failed = common::push_consenting(&pool, &Posts::open().drafted().ast()).await;
        assert!(failed.is_err(), "{failed:?}");
        let columns = "SELECT count(*) FROM information_schema.columns \
             WHERE table_name = 'posts' AND column_name = 'published_at'";
        assert_eq!(count(&pool, columns).await, 0);
        assert_eq!(visible(&pool, "posts").await, 2);

        exec(&pool, "DROP TRIGGER no_updates ON posts")
            .await
            .expect("unblock");
        push(&pool, &Posts::open().drafted()).await;
        assert_eq!(visible(&pool, "posts").await, 2);
    })
    .await;
}

/// Drafts turned off and on again is turning drafts on, for the column this push adds.
#[tokio::test]
async fn drafts_turned_on_again_fill_the_column_that_push_adds() {
    with_integration_pool(|pool| async move {
        let drafts = |on| {
            let mut m = Posts::open();
            m.versions = Some(on);
            m
        };
        push(&pool, &drafts(true)).await;
        exec(&pool, TWO_ROWS).await.expect("seed");
        push(&pool, &drafts(false)).await;

        push(&pool, &Posts::open().drafted()).await;

        assert_eq!(visible(&pool, "posts").await, 2, "the site went blank");
    })
    .await;
}
