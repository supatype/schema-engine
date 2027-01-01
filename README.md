# Supatype Schema Engine

The schema engine that powers [Supatype](https://supatype.com): **define your types, we generate your backend.**

Built in Rust. The engine consumes an **AST v2** JSON document and turns it into Postgres migrations,
RLS policies, table grants and column privileges, typed client code in seven languages, an OpenAPI
spec, PostgREST and Kong config, Studio metadata and admin panel config.

The AST is not written by hand. A developer writes TypeScript types using the primitives in
`@supatype/types`, and `@supatype/cli` extracts them into the wire format this engine reads
(`type-extractor.ts` builds it, `schema-ast-v2.ts` defines and emits it). The CLI then invokes this
binary as a subprocess, writing the AST to a temp file and passing it with `--input`.

## How it works

```
AST v2 JSON ──► v2::deserialize ──► validator ──► resolver ──► normaliser ──► SchemaAst
                                                                                  │
                                                                                  ├──► generators (SQL, TS, SDKs, OpenAPI, config, Studio)
                                                                                  │
Database  ◄── push/migrate ◄── differ ◄────────────────────────────────────────────┤
                                 ▲                                                │
                    introspector ─┴── DatabaseState ◄─────────────────────────────┘
```

1. **Parse** (`src/parser`). Deserialise AST v2, validate it, resolve relations into junction tables
   and `image`/`file` fields into storage buckets, then normalise: snake-case table names, fill
   defaults.
2. **Introspect** (`src/introspector`). Read the live database: tables, columns, indexes,
   constraints, enums, RLS policies, triggers, extensions.
3. **Diff** (`src/differ`). Compare desired schema against database state to produce operations,
   each tagged `safe`, `cautious` or `destructive`. Column renames are detected with Jaro-Winkler
   similarity, and operations are topologically sorted (petgraph).
4. **Apply** (`push`) or **render** (`migrate`). `push` runs the migration inside a transaction and
   records it in migration history; `migrate` prints the SQL and applies nothing.
5. **Generate**. Emit code and config from the AST alone, with no database needed.

### Annotation namespaces

AST v2 separates what a field *is* from what each consumer does with it. `kind`, `required`,
`default` and relation facts live on the field; everything else sits under `annotations`:

* `annotations.db`: `pgType`, `tableName`, `unique`, `index`, `foreignKey`, `indexes`, and
  model-level `constraints`.
* `annotations.platform`: `access` rules, editor hints, field-level access.

The helpers in `src/parser/accessors.rs` are the sanctioned way to reach into them.

## What the engine owns

Objects the engine creates carry a `supatype:managed` Postgres comment (`src/managed.rs`). This is
load-bearing rather than decorative: it is how `doctor` distinguishes an index the engine created
from one a developer added by hand, and it is why the engine will not silently drop or reshape
objects that are not its own. Managed check constraints also carry a **fingerprint** of the
generated expression, because Postgres rewrites check expressions on read-back and comparing SQL
text would report a spurious difference on every push.

Reserved schemas:

| Schema | Contents |
|---|---|
| `_supatype` | Migration history, schema state cache, schema source snapshots. Never introspected or diffed. |
| `supatype` | Studio state (dashboard views) and stats functions. Reachable through PostgREST when listed in `db-schemas`. |
| `auth` | Auth helper functions (`auth.uid`, `auth.role`, `auth.email`, `auth.jwt`). Schema name is configurable. |
| `_sso` | SSO / OIDC provider tables and their RLS. |
| `api` | Generated masking views, when field masking runs in tier 2 (see below). |
| `draft` | `security_invoker` views reconstructing a versioned model's shape from its snapshot. |

## Commands

Two binaries ship from this crate: `supatype-engine`, which the Supatype CLI shells out to, and
`supatype-engine-server`, an HTTP wrapper over the same code.

### Database commands

| Command | Description |
|---|---|
| `introspect` | Read current database state as JSON |
| `diff` | Compute operations between the AST and the database |
| `migrate` | Render migration SQL without applying it |
| `push` | Apply the schema and record it in migration history |
| `migrations` | List recorded migrations, or fetch one migration's schema source snapshot |
| `rollback` | Roll back the last applied migration |
| `doctor` | Report drift between the AST and the live database (read only) |
| `adopt` | Stamp managed comments on existing objects that match the AST |

### Compute-only commands

These read the AST and need no database connection.

| Command | Description |
|---|---|
| `capabilities` | What this engine supports of the ownership contract, as JSON (also `GET /capabilities`) |
| `licence` | The licence this binary is distributed under, word for word (also `license`) |
| `parse` | Parse and validate an AST, printing the resolved form |
| `generate` | Typed client code. `--lang typescript` (default), `python`, `go`, `php`, `swift`, `kotlin`, `dart` |
| `rls` | RLS policy SQL plus auth helpers |
| `triggers` | Trigger SQL (`updated_at`, slug generation) |
| `storage` | Storage bucket DDL and storage RLS |
| `postgrest` | PostgREST configuration |
| `admin` | Admin panel configuration JSON |
| `auth-functions` | Auth helper SQL functions, with `--project-ref` and `--auth-schema` |
| `sso` | SSO / OIDC provider schema SQL |
| `studio` | Studio metadata JSON for the Visual Schema Designer |
| `openapi` | OpenAPI 3.0 specification |

Table grants, column privileges and check constraints have no subcommand of their own: they are
emitted as part of `push` and `migrate`. Run `supatype-engine --help` for the authoritative list.

## Usage

Input is read from a file (`-i path`) or stdin (the default). Output goes to stdout.

```bash
# Parse and validate a schema
supatype-engine parse -i schema.json

# Diff against a live database
supatype-engine diff -i schema.json --database-url "$DATABASE_URL"

# Render a migration without applying it
supatype-engine migrate -i schema.json --database-url "$DATABASE_URL"

# Apply the schema and record it
supatype-engine push -i schema.json --database-url "$DATABASE_URL" --name "add posts"

# Apply in CI: no prompts, fail on any residual drift
supatype-engine push -i schema.json --database-url "$DATABASE_URL" --non-interactive --strict

# Report drift, exit non-zero when managed objects are missing or stale
supatype-engine doctor -i schema.json --database-url "$DATABASE_URL" --strict

# Record drift as the new baseline (after a Postgres upgrade reformats definitions). Drift on
# policies, grants, labels and RLS is recorded only with --accept-access-drift (HTTP
# `accept_access_drift`); doctor refuses push's --overwrite-drift, which puts definitions back
supatype-engine doctor -i schema.json --database-url "$DATABASE_URL" --rebaseline --accept-access-drift

# Take ownership of pre-existing tables that match the schema
supatype-engine adopt -i schema.json --database-url "$DATABASE_URL" --yes

# Generate typed clients
supatype-engine generate -i schema.json
supatype-engine generate -i schema.json --lang swift
```

### Global flags

| Flag | Description |
|---|---|
| `-i, --input <path>` | Input file path, or `-` for stdin (default) |
| `-o, --output <path>` | Output file path, or `-` for stdout (default) |
| `--log <level>` | Log level filter, written to stderr (default `warn`) |

Database commands take `--database-url`, which also reads `DATABASE_URL`. All of them except
`migrations` also take `--schema` (default `public`).

### Push flags

| Flag | Description |
|---|---|
| `--force` | Allow destructive operations, filling existing rows, and rewrites of large tables |
| `--non-interactive` | Skip rename and risk confirmation prompts, for CI |
| `--name <name>` | Human-readable name for the migration record |
| `--no-cache` | Bypass the schema state cache and do a full introspection |
| `--strict` | Fail the push when post-apply drift remains |
| `--schema-sources-gz <path>` | Gzipped tar of the schema source files, stored with the migration |
| `--schema-sources-manifest <path>` | Manifest JSON describing those sources |
| `--expect-latest <name>` | Refuse, applying no migration, unless `<name>` is the newest applied migration once the engine holds its lock |
| `--expect-no-migrations` | Refuse, applying no migration, unless no migration has been applied yet. Cannot be combined with `--expect-latest` |
| `--consent <key>` | Approve one item that needs consent by its key (repeatable). Instead of `--force`, which cannot be combined with it |
| `--consent-none` | Approve no such item, and refuse if one has appeared by the time the engine holds its lock. Cannot be combined with `--force` or `--consent` |

Push reads `DatabaseState` from the `_supatype` schema state cache unless `--no-cache` is given, and
loads the previous AST snapshot from the same place. That previous snapshot is what makes kind-only
migrations possible: `json` to `richText` leaves the column JSONB, so nothing in the database itself
says the kind changed.

### Expecting the newest migration

A caller that read the history and then started the engine can say what it saw, so a push or rollback
that landed in between is not acted on. `push --expect-latest <name>`, `push --expect-no-migrations`
(an environment with no applied migration yet) and `rollback --expect-latest <name>` read the newest
applied migration once the engine's lock is held, before anything is applied or undone. When it is
not the expected one, no migration is applied or rolled back (the engine may still have set up its own `_supatype` bookkeeping, as any run does), the exit status is non-zero, and stdout carries one refusal
line (the message is on stderr too):

```json
{"status":"refused","reason":"expected_latest_mismatch","expected":"push_1","actual":"push_2","message":"expected_latest_mismatch: expected the newest applied migration to be push_1, but it is push_2. The history changed after it was read, so no migration was applied or rolled back."}
```

`expected` or `actual` is `null` when there is no applied migration. Without these flags nothing is
checked.

### Consenting to named items

`--force` approves whatever a push turns out to need. A plan read earlier can need more by the time
the push runs: rows added to a table can turn a type change into a rewrite of a large table. To
approve exactly what was reviewed, `push --consent <key>` (repeatable, or `--consent-none`) names the
items. `diff` lists them under `consent`, each with its `key`:

```json
"consent": [
  {"key": "drop_column:posts.m", "message": "destructive operation drop_column:posts.m"},
  {"key": "rewrite:posts.n", "message": "posts.n changes its type from int4 to BIGINT: locks posts while it rewrites ~150000 rows"}
]
```

A key is `<kind>:<target>`: a destructive operation by its type and target (`drop_column:posts.m`,
`drop_table:posts`, `recreate_column:posts.n`, `reshape_versions_table:posts`), an added column that
fills existing rows (`backfill:<table>.<column>`, below), a role that may do more on an existing
table (`widen_access:<table>.<role>.<verb>`, below), or a rewrite or check of a large table
(`rewrite:<table>.<column>`). Once the engine holds its lock the plan is read
again. If the items it needs consent for are not exactly the ones given, the push applies no
migration and refuses, with a non-zero exit and one line on stdout (HTTP 409 on the server):

```json
{"status":"refused","reason":"consent_changed","unconsented":["rewrite:posts.n"],"missing":[],"message":"consent_changed: the push needs consent for [rewrite:posts.n], which was not given, and consent was given for [], which it no longer needs. The database changed after the plan was made, so no migration was applied. Plan it again."}
```

`unconsented` are items the push needs that were not approved; `missing` are approved items it no
longer needs. The server takes the same on `/push` as `consent` (a list; an empty list approves
none), and `expect_latest`, `expect_no_migrations` on `/push` and `expect_latest` on `/rollback`.
The capabilities document lists `consent_keys` for it.

### Filling existing rows

A required field with no default, added to a table with rows, needs a value in each of them. The
engine writes a placeholder (`''`, `0`, `false`, `'{}'`, `'[]'` or the first enum value), and a push
that would do so is refused without `--force` or the item's key. `diff` lists each such column under
`backfills`, and warns:

```json
"backfills": [{"table": "customers", "column": "phone", "value": "''", "rows": 3, "estimated": false}]
```

An empty table asks nothing. Above 100,000 rows, or for a role that cannot read every row, `rows` is
Postgres's estimate and `estimated` is true. To choose what the rows hold, make the field optional or
give it a default.

### Widening access

A push that lets `anon` or `authenticated` do more on a table that exists is refused without `--force`
or the item's key. The engine compares the rules with those of the last push, per role and verb:

| Change | The push |
|---|---|
| A role gains a verb, or goes from rows a rule decides to all rows | Asks |
| A rule lets more through: a branch added to an `any`, a condition taken from an `all`, a role added | Asks |
| `tenanted` is removed | Asks, for each verb |
| A field's `read` or `write` rule is removed or lets more through | Asks, under `widen_access:<table>.<column>.<role>.<verb>` |
| A rule is replaced by one that cannot be ordered against it (`owner` by a role) | Warns that access changed |
| Access narrows, or the table or column is new | Neither (`access` in the plan shows it) |

`diff` lists each under `accessChanges`, with `widened` false for a rule that only changed, and says
each in a warning, so a push with `--force` still prints them:

```json
"accessChanges": [{"table": "notes", "role": "anon", "verb": "read", "widened": true, "message": "anon can now read notes: all rows"}]
```

When no schema of a last push can be read, the rules are compared with the grants and policies the
database has. That finds a verb gained and a table opened to all rows, and nothing finer.

## Column type migrations

Every column type or kind change is classified through the conversion registry
(`src/generator/sql/column_conversion.rs`):

| Strategy | Risk | Behaviour |
|---|---|---|
| `SafeCast` | safe | Widening casts (`int2` to `int8`, `varchar` to `text`) |
| `TransformCast` | cautious | A custom `USING` preserves or reshapes the data (`text` to `richText`, `integer` to `json` via `to_jsonb`) |
| `KindMigrate` | cautious | Postgres type unchanged: `UPDATE` the rows, then a no-op `ALTER` (`json` to `richText` on JSONB) |
| `RecreateColumn` | destructive | Drop FKs and indexes, drop the column, add it back empty. Data loss. |
| `Blocked` | n/a | The diff bails with the reason rather than producing an operation (`richText` to `blocks`). Reached only when the Postgres type also changes. |

An interactive `push` prompts for cautious and destructive conversions. Non-interactive callers need
`--force` for anything destructive.

The conversion matrix is covered by `tests/evolution_tests.rs`,
`tests/migration_conversion_integration.rs` and `tests/column_type_match_tests.rs`.

## Field-level access

Model access rules (`read`, `create`, `update`, `delete`) compile to RLS policies. Rules declared on
individual fields compile to masking, and which mechanism enforces it is decided from the
introspected extension list rather than from configuration:

* **Tier 1**, when `supatype_mask` is installed: the extension rewrites references to the base table
  in the planner. It needs `shared_preload_libraries` and a restart, so it is available on
  Supatype's own Postgres image and not on a managed provider.
* **Tier 2**, otherwise: the same masking expression goes into `api` schema view definitions, and
  PostgREST is pointed at `api` instead of the managed schema.

Under tier 2 the API roles hold nothing on the base tables, so the views are the only way in. They
run as `supatype_api_owner`, a `NOLOGIN NOBYPASSRLS` role the push creates, which holds the base
tables' rows; they have `security_barrier` on, and their write triggers are `SECURITY DEFINER` under
the same role with a pinned `search_path`. Row-level security still filters per caller, because the
policies apply to the owner and read the caller's JWT. `service_role` is exempt from the masks and
the write checks, as in tier 1, and one policy per table (`<table>_service_role`) admits it to every
row. A write through a view returns the row as the caller may read it, and no row when a policy
refused the write.

**A hand-written policy restricted to roles (`TO authenticated`) does not apply through the tier 2
views**, because its roles are compared with the view's owner, not the caller. A permissive one stops
granting, which fails closed; a restrictive one stops restricting. `supatype doctor` reports either
on a tier 2 table. Write such a policy `TO PUBLIC` and test the role in its expression, or declare
the rule in the schema.

The views' options, owner and privileges are on the ledger, so a change made by hand is reported as
drift and put back only with consent.

Both tiers are held to one behavioural contract, written once in
`tests/field_access_contract_tests.rs` and run per tier, and `tests/tier_two_api_tests.rs` runs
every API caller through what a tier 2 push makes. The one place they diverge is aggregates over a
masked column, documented in `src/generator/sql/field_views.rs` along with why that divergence is
unreachable through the API.

Table grants are derived from the same rules (`src/generator/sql/grants.rs`). A privilege is revoked
only when the rules prove it can never be used, and `service_role` is never touched.

`src/differ/field_access_diff.rs` refuses a diff where a required column has no default and no rule
that permits writing it, because the runtime symptom is a not-null violation pointing at the one
thing that is not the problem.

## Versions, drafts and publishing

A model that declares `versions` keeps its own table as the **published** state and stores snapshots
in a companion `<table>_versions` table, one of which may be a newer draft. Constraints, foreign
keys, indexes, access rules and realtime on the model's table are therefore untouched, which is what
lets a published version stay live while an unpublished newer one exists.

Draft visibility is not the model's `read` rule and not its `update` rule. It is the record's
creator, plus the Studio roles the project nominates, plus the bearer of a signed preview link, who
reads the newest version only and nothing of a model without drafts. See
`src/generator/sql/versions.rs`.

On a model with drafts the live row changes only by publishing. An edit is saved as a draft with
`supatype.create_draft`, or `supatype.save_drafts` for several records (optionally publishing them
in the same call), and goes live through `supatype.publish`. A direct `UPDATE` of the table by
`anon` or `authenticated`, such as a raw PostgREST `PATCH` or a GraphQL update mutation, is refused
by the table's `<table>_drafts_only` trigger with `42501`. The publishing functions, the service
role, the table's owner and a Studio editor still write it.

Turning drafts on over a table that holds rows keeps them public. When the same push adds
`published_at`, those rows get the time of the push, and the plan says how many. A column that was
there already, or one with a default of its own, is left as it is. A model that kept history without
drafts gets each live row as its newest version.

## Adding to a number in one step

Every project, versioned model or not, gets `supatype.increment(model_table, record_id, deltas,
returning)`. A read followed by a write loses an add whenever two callers meet, so this is one
`UPDATE` that sets each named column to `COALESCE(col, 0) + delta`, for the one row with that key.
`deltas` is a JSON object of column to number, `returning` (default `false`) asks for the new values
of exactly those columns back, and otherwise the answer is SQL `NULL`.

It runs as the caller (`SECURITY INVOKER`), so the table's own policies, column privileges and field
write rules decide. The table and its columns are checked against `_supatype.counted_models`, a
registry the push replaces wholesale (and a rollback writes again for the schema it returns to): the
model's number columns, whether it has drafts, and the relation to write through. That relation is
the table, or under tier 2 field masking the generated `api` view, because there the API roles hold
nothing on the base tables.

The columns that can be added to are the `smallint`, `integer`, `bigint`, `double precision` and
`numeric` columns of the model, registered with the length and scale they keep (`numeric(10,2)`).
Left out are the key, serial columns, identity columns (either kind), generated columns,
`server_generated` columns, localized numbers, and any column that is a relation's foreign key
(including the `author` + `author_id` pattern), since adding to a foreign key re-points the row. A
model whose key is not a plain `smallint`, `integer`, `bigint`, `numeric`, `double precision`,
`text`, `varchar`, `char`, `uuid`, `boolean`, `date` or timestamp is left out of the registry. The key
is compared as the plain type, without a length or scale, so a key longer than the column holds
finds no row (`02000`) instead of being cut down to one that does.

The sum is made in `numeric` and cast to the column's type, so `40000` added to a `smallint` holding
`-30000` gives `10000`. A delta with more decimal places than the column keeps is refused (`22023`)
instead of being rounded away.

| Case | SQLSTATE |
|---|---|
| No model for that table, `deltas` not a non-empty object, a delta that is not a number (or not a whole number for an integer column, or finer than a `numeric` column keeps), a column that is not a number column | `22023` |
| A model with drafts: its numbers change through a draft | `22023` |
| No such row the caller can see | `02000` |
| A row the caller can see but may not change, or a field write rule | `42501` |
| A named column a field read rule hides from the caller | `42501` |
| Overflow of any column: nothing is written | `22003` |

A column masked from the caller is refused rather than answered with success: both masking tiers
discard a write to a column the caller cannot read, so the add would have changed nothing the caller
could see. The new value of an add is never `NULL`, so a column that comes back `NULL` from the
statement's own `RETURNING` is one the caller cannot read. See `src/generator/sql/increment.rs`.

## Server binary

`supatype-engine-server` exposes the same operations over HTTP.

```bash
ENGINE_ADMIN_TOKEN=<token> supatype-engine-server
```

| Variable | Default | Purpose |
|---|---|---|
| `ENGINE_PORT` | `7500` | Listen port |
| `ENGINE_BIND` | `127.0.0.1` | Bind address |
| `ENGINE_ADMIN_TOKEN` | none | Required. Every route rejects a request without a matching `X-Engine-Admin-Token`, and returns `503` when the variable is unset. |
| `RUST_LOG` | `info` | Tracing filter |

Routes mirror the subcommands. `GET /capabilities` answers `{"features": [...]}`, what this
engine supports of the ownership contract, and `identity_columns` when it makes identity and
generated columns. Compute only: `/parse`, `/generate`, `/triggers`, `/rls`, `/storage`,
`/postgrest`, `/auth-functions`, `/sso`, `/admin`, `/studio`, `/openapi`. Database backed:
`/introspect`, `/diff`, `/migrate`, `/push`, `/migrations`, `/rollback`, `/doctor`,
`/adopt`, `/studio-config`, `/sql`. `/health` sits behind the admin token as well.

A Docker image is published as `supatype/schema-engine`, built from the `Dockerfile` in this repo
and entrypointed on the server binary.

## WASM

The library compiles to `wasm32-unknown-unknown` so the compute-only path can run in a browser.
`src/wasm.rs` exports `wasm_parse`, `wasm_generate_typescript`, `wasm_generate_openapi` and the SDK
generators, all JSON in and string out. `differ`, `introspector`, `state` and `server` are gated off
that target because they depend on sqlx and tokio, and CI checks the WASM build so the gating cannot
rot.

## Schema AST format

`astVersion` is `2`. A minimal example, matching `tests/fixtures/basic_blog.json`:

```json
{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false, "index": false } }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": { "db": { "pgType": "TEXT", "unique": false, "index": false } }
        },
        "slug": {
          "kind": "slug",
          "required": true,
          "from": "title",
          "annotations": { "db": { "pgType": "TEXT", "unique": true } }
        },
        "authorId": {
          "kind": "relation",
          "cardinality": "belongsTo",
          "target": "User",
          "onDelete": "cascade",
          "annotations": { "db": { "foreignKey": "author_id" } }
        }
      },
      "options": { "timestamps": true, "softDelete": false },
      "annotations": {
        "db": { "tableName": "posts", "indexes": [] },
        "platform": {
          "access": {
            "read": { "type": "public" },
            "create": { "type": "role", "roles": ["admin", "editor"] },
            "update": { "type": "owner", "field": "authorId" },
            "delete": { "type": "role", "roles": ["admin"] }
          }
        }
      }
    }
  ]
}
```

The top-level document also carries `junctionTables` (inferred by the resolver), `storageBuckets`
(the CLI's `Bucket<>` exports, plus one the resolver infers for each bucket only a file or image
field names), `locales` and `defaultLocale`, `plugins`, `sso`, `publishing`, `emails` and
`warnings`.

**Emails.** `emails` is a list of email names, left out when there are none. A push with any makes
the `email` schema, closed to `PUBLIC`, `anon` and `authenticated` and not served by the REST API,
for the server to keep designs and history in. The engine makes no table there and never diffs or
drops what is inside, so removing the emails leaves the schema and its rows. A push is refused when
`pg_schema` is `email`, or when a schema of that name exists that a push did not make.

**Buckets and runtime changes.** A push creates a missing bucket with everything the schema says,
and a bucket with no `accessMode` (or `public`) is created private. On a bucket that already exists,
a push rewrites only what its entry names: its visibility when it has `accessMode` or `public`, and
`allowedMimeTypes`, `fileSizeLimit` and `s3BucketPolicy` when each is present. Anything left out
keeps its live value, so a bucket opened or resized in Studio or through the storage API stays that
way. The other side of that: removing `accessMode` (or a limit) from the schema no longer resets the
bucket. A bucket made public at runtime stays public until the schema names `accessMode: "private"`.
Every push also gives a row with no `access_mode` the one its `public` flag implies, and sets
`public` to match a known mode, which changes nothing about who can read it.

**Field kinds** are a closed registry, defined as `FIELD_KINDS` in the CLI's `schema-ast-v2.ts`:

```
text email url slug color xml ip cidr macaddr tsQuery tsVector richText bytes
integer smallInt bigInt float serial bigSerial decimal money
datetime timestamp date interval
array blocks json button enum boolean uuid image file geo vector
relation custom timestamps publishable softDelete
```

Relations support `belongsTo`, `hasMany`, `hasOne` and `manyToMany`. Junction tables for
many-to-many are inferred automatically.

Fixtures under `tests/fixtures/` cover the harder shapes: `many_to_many`, `self_referential`,
`saas_multi_tenant`, `rls_access_rules`, `rls_field_rules`, `versioned_blog`, `vector_search`,
`geospatial`, `soft_delete`, `cms_content`, `ecommerce`, `kitchen_sink`.

## Project structure

```
src/
├── main.rs                CLI entry point
├── server_main.rs         HTTP server entry point (admin-token middleware, routing)
├── lib.rs                 Library root, WASM gating
├── wasm.rs                WASM exports
├── managed.rs             supatype:managed comments, naming, check fingerprints
├── parser/                AST v2 JSON to SchemaAst
│   ├── v2.rs              Wire format deserialise and serialise
│   ├── ast.rs             Core types (SchemaAst, ModelAst, FieldAst, VersionsAst, …)
│   ├── annotations.rs     db / platform annotation namespaces
│   ├── accessors.rs       Sanctioned reads into annotations
│   ├── validator.rs       Schema validation rules
│   ├── resolver.rs        Junction tables, storage buckets, plugin API compatibility
│   └── normaliser.rs      Snake-case table names, fill defaults
├── introspector/          Postgres to DatabaseState (tables, columns, indexes,
│                          constraints, enums, RLS, triggers, extensions)
├── differ/                SchemaAst x DatabaseState to DiffOutput
│   ├── table_diff.rs         Create, rename and drop tables
│   ├── column_diff.rs        Add, drop, rename, retype columns
│   ├── constraint_diff.rs    Declared single-column unique constraints
│   ├── rls_diff.rs           Warnings: deny-all tables, hand-written policies, junctions
│   ├── field_access_diff.rs  Unwritable required columns
│   ├── ordering.rs           Topological sort (petgraph)
│   ├── doctor.rs             Drift report: missing, stale managed, unmanaged
│   └── integrity.rs          Post-push drift warnings
├── desired/               The objects a schema asks for; rendered SQL attributed to them
├── ledger/                Managed-object ledger and the reconcile (indexes, checks,
│                          foreign keys, triggers, policies, grants, labels, …)
├── generator/
│   ├── sql/               Migration DDL, RLS, grants, constraints, triggers, storage,
│   │                      auth functions, SSO, field views, versions, rollback,
│   │                      column conversion registry
│   ├── typescript/        Row and Insert types, client, admin config
│   ├── sdk/               python, go, php, swift, kotlin, dart
│   ├── openapi/           OpenAPI 3.0 spec
│   ├── studio/            Studio metadata JSON
│   └── config/            PostgREST, Kong
├── state/                 DatabaseState, target state, migration history, Studio state
└── server/                Axum route handlers and request / response types
```

## Building

Requires the stable Rust toolchain, pinned by `rust-toolchain.toml`.

```bash
cargo build --release
```

The release profile uses thin LTO, four codegen units and symbol stripping.

### Cross-compilation targets

`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`,
`aarch64-apple-darwin`, `x86_64-pc-windows-msvc`.

## Testing

```bash
# Unit and library tests
cargo test --lib

# One suite
cargo test --test evolution_tests

# Integration suites (need a database)
DATABASE_URL=postgres://supatype_admin:postgres@localhost:5432/postgres \
SUPATYPE_FORCE_INTEGRATION_TESTS=1 \
  cargo test --test integration_test
```

Integration tests run against **`supatype/postgres`**, the same image as local dev and self-host,
because they need PostGIS, pgvector and `supatype_mask`. Override the tag with
`INTEGRATION_POSTGRES_IMAGE`.

* When `DATABASE_URL` is set, each test gets an ephemeral database via `CREATE DATABASE` /
  `DROP DATABASE`. The user needs `CREATEDB`.
* Otherwise the harness starts `supatype/postgres` through testcontainers, which needs Docker.
* `SUPATYPE_FORCE_INTEGRATION_TESTS=1` turns a skip into a failure. Without it, a suite that cannot
  reach a database returns early and reports green having asserted nothing. CI always sets it.

`tests/ci_coverage_tests.rs` fails the build when a file in `tests/` is not named in a CI job's
`--test` list, because `cargo test --test X` builds only the targets it names, and 15 of 24 suites
were once silently dead on main for exactly that reason. Adding a suite means adding it to a job and
choosing which: the unit job has no database, the integration job does.

## CI / CD

**CI** (`.github/workflows/ci.yml`), on every push to `main` and every pull request, whatever
its base branch:

| Job | What it runs |
|---|---|
| Check & Lint | `cargo check --all-targets`, `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo check --lib --target wasm32-unknown-unknown` |
| Unit & Evolution Tests | `cargo test --lib` plus every non-database suite |
| SDK Exec Tests | Generated SDKs compiled and executed on Linux and macOS against real Python, Go, PHP, Swift, Kotlin and Dart toolchains |
| Integration Tests | Every database suite against `supatype/postgres:17-latest` |
| Licences | `cargo deny check licenses` (no copyleft dependency), `THIRD-PARTY-NOTICES` regenerated and compared, and the release licence check proven both ways |

**Release** (`.github/workflows/release.yml`), triggered by `v*` tags:

1. Refuse to proceed unless the tag matches the `Cargo.toml` version. A release build sets
   `SUPATYPE_ENGINE_RELEASE`, and `build.rs` bakes `CARGO_PKG_VERSION` into `ENGINE_VERSION`, which
   both binaries report, so a drift between tag and manifest is a lie the CLI would believe. Any
   other build reports `<major>.<minor + 1>.0-dev+<commit>` (see `docs/release-process.md`).
   It also refuses a tag whose `LICENSE` does not name that version and a concrete Change Date
   (`scripts/licence-parameters.sh`, which `release-please.yml` runs on the release PR).
2. Run the test suite.
3. Build all five targets (Linux arm64 via `cross`) and strip them.
4. Generate `checksums.sha256` over the binaries, `LICENSE` and `THIRD-PARTY-NOTICES`, and sign it
   with minisign.
5. Upload those files, the checksums and the signature to the CDN under `engine/v<version>/`, then
   rewrite `engine/latest.json`.
6. Create the GitHub Release with the same files, marking any tag containing `-` as a prerelease.
7. Publish the multi-platform Docker image, with `/LICENSE` and `/THIRD-PARTY-NOTICES`.

See `docs/release-process.md` for the checklist and minisign key handling.

## Licence

The engine is source-available under the [Business Source License 1.1](LICENSE) (SPDX
`BUSL-1.1`), and its source is at
[github.com/supatype/schema-engine](https://github.com/supatype/schema-engine).
`supatype-engine licence` prints the exact terms for the version you have.

- **You can always** read, change and redistribute the engine, and run it in production: build and
  run your own applications on it, commercial ones included, self-host Supatype, and build and host
  applications for your clients.
- **You cannot** use it to offer Supatype or the engine as a hosted or managed service, or sell a
  product whose primary value is the engine. The Additional Use Grant in [LICENSE](LICENSE) defines
  both.
- **Each version becomes Apache 2.0** on its Change Date, four years after that version's release.
- **Commits on `main` between releases** are part of the next release and take its Change Date.

All earlier versions and commits are made available under the same terms, with the same Additional
Use Grant and the same Change Date as 0.7.0. That includes 0.1.5 to 0.6.0, which shipped as
binaries without a licence, and commits from before the repository had a `LICENSE` file.

For a commercial licence or anything the grant does not cover, contact
[licensing@supatype.com](mailto:licensing@supatype.com).

The dependencies' licences and notices are in `THIRD-PARTY-NOTICES`, which ships beside the binary
in every release and in the image. Contributions need a signed CLA: see
[CONTRIBUTING.md](CONTRIBUTING.md).
