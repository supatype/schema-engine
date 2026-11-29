use crate::generator::sql::rls::{
    compared_operand_expr, operand_to_expr, role_matches, AUTH_ROLE, AUTH_UID,
};
use crate::parser::ast::{AccessAst, AccessRule, FieldAst, ModelAst, SchemaAst, StorageBucketAst};
use crate::parser::resolver::{bucket_uses_declared_storage_rls, storage_policy_label};
use crate::sql_quote::{comment_text, quote_ident, quote_literal};
use anyhow::Result;

/// Generates SQL for the storage subsystem:
///   1. `storage` schema + `storage.buckets` + `storage.objects` DDL (idempotent).
///   2. UPSERT for every bucket inferred from image/file fields.
///   3. Row-level security and the caller roles' privileges on `storage.objects`.
///
/// The policies on `storage.objects` are ledger objects ([`bucket_policies_sql`]): the reconcile
/// creates them, and drops the ones a schema that has removed its last bucket no longer asks for.
pub fn generate(ast: &SchemaAst) -> Result<String> {
    if ast.storage_buckets.is_empty() {
        return Ok("-- No storage buckets declared in schema.\n".to_string());
    }
    refuse_colliding_policy_labels(ast)?;

    let mut out = String::new();

    out.push_str(storage_schema_ddl());
    out.push('\n');
    out.push_str(access_mode_backfill_sql());
    out.push('\n');

    out.push_str("-- Bucket registrations\n\n");
    for bucket in &ast.storage_buckets {
        out.push_str(&bucket_upsert_sql(bucket));
        out.push('\n');
    }

    out.push_str(&generate_storage_rls());

    Ok(out)
}

/// Refuse two bucket ids whose policies would share names.
///
/// A policy is named from the bucket id with every non-alphanumeric character made `_`, so
/// `user-avatars` and `user_avatars` both name `storage_user_avatars_*`, and whichever renders
/// second drops the first one's policies. The first bucket would then be refused everything while
/// its warnings said it was covered.
pub fn refuse_colliding_policy_labels(ast: &SchemaAst) -> Result<()> {
    let mut seen: std::collections::HashMap<String, &str> = std::collections::HashMap::new();
    for bucket in &ast.storage_buckets {
        let label = storage_policy_label(&bucket.id);
        if let Some(other) = seen.insert(label.clone(), &bucket.id) {
            anyhow::bail!(
                "Buckets \"{other}\" and \"{}\" would share storage policy names \
                 (storage_{label}_*), so one would remove the other's access rules. Rename one of them.",
                bucket.id
            );
        }
    }
    Ok(())
}

/// DDL that sets up the storage schema and tables.
/// Safe to run repeatedly: it uses IF NOT EXISTS throughout.
pub fn storage_schema_ddl() -> &'static str {
    r#"-- Storage schema
-- Safe to run repeatedly (IF NOT EXISTS / CREATE OR REPLACE).

CREATE SCHEMA IF NOT EXISTS storage;

CREATE TABLE IF NOT EXISTS storage.buckets (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    public             BOOLEAN NOT NULL DEFAULT false,
    allowed_mime_types TEXT[],
    file_size_limit    BIGINT,
    access_mode        TEXT,
    s3_bucket_policy   TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Each column only where it is missing: `ADD COLUMN IF NOT EXISTS` takes the table's ACCESS
-- EXCLUSIVE lock before it looks, and this runs on every push.
DO $storage_columns$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'storage.buckets'::regclass
                    AND attname = 'access_mode' AND NOT attisdropped) THEN
    ALTER TABLE storage.buckets ADD COLUMN IF NOT EXISTS access_mode TEXT;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'storage.buckets'::regclass
                    AND attname = 's3_bucket_policy' AND NOT attisdropped) THEN
    ALTER TABLE storage.buckets ADD COLUMN IF NOT EXISTS s3_bucket_policy TEXT;
  END IF;
END
$storage_columns$;

CREATE TABLE IF NOT EXISTS storage.objects (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket_id   TEXT NOT NULL REFERENCES storage.buckets (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    owner       UUID,
    metadata    JSONB,
    version     TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (bucket_id, name)
);

-- The key the live bytes are stored under is `name/<version>`, a fresh one per upload, so an
-- overwrite never replaces the bytes being served until its row commits. Null means the bytes are
-- at `name`, which is where every object written before versions lives.
DO $storage_version$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'storage.objects'::regclass
                    AND attname = 'version' AND NOT attisdropped) THEN
    ALTER TABLE storage.objects ADD COLUMN IF NOT EXISTS version TEXT;
  END IF;
END
$storage_version$;

-- `Folder<N>` in a bucket rule reads `storage.foldername(name)`. Nothing else creates it: the
-- storage service does not, so the engine is its creator. Guarded so a database that already has
-- one (a hand-made or imported project) keeps it, and a push never fails on ownership.
DO $storage_foldername$
BEGIN
  IF to_regprocedure('storage.foldername(text)') IS NULL THEN
    CREATE FUNCTION storage.foldername(name text) RETURNS text[]
      LANGUAGE sql IMMUTABLE STRICT AS
      'SELECT (string_to_array(name, ''/''))[1:cardinality(string_to_array(name, ''/'')) - 1]';
  END IF;
END
$storage_foldername$;

"#
}

/// Every bucket row brought into line with what the storage service and the CLI read: a row with
/// no mode gets the one its `public` flag implies, which is how they read it already, and `public`
/// follows a mode they know. A row already in line is not matched, so a second run writes nothing.
/// It runs over every row, a bucket made at runtime included: neither change alters who can read.
fn access_mode_backfill_sql() -> &'static str {
    "-- Every bucket has a mode, and `public` is true exactly when it is `public`.\n\
     UPDATE storage.buckets\n   \
        SET access_mode = CASE WHEN public THEN 'public' ELSE 'private' END\n \
      WHERE access_mode IS NULL;\n\
     UPDATE storage.buckets\n   \
        SET public = (access_mode = 'public')\n \
      WHERE access_mode IN ('public', 'private', 'custom')\n   \
        AND public IS DISTINCT FROM (access_mode = 'public');\n"
}

/// A bucket's allowed MIME types as a SQL array, or `NULL` for any.
fn mime_types_sql(bucket: &StorageBucketAst) -> String {
    match &bucket.allowed_mime_types {
        Some(types) if !types.is_empty() => {
            let arr = types
                .iter()
                .map(|t| quote_literal(t))
                .collect::<Vec<_>>()
                .join(", ");
            format!("ARRAY[{arr}]::TEXT[]")
        }
        _ => "NULL".to_string(),
    }
}

/// Produces an UPSERT statement that registers (or updates) a single bucket. The mode is always
/// written, and `public` is derived from it, so the row says one thing.
///
/// A new bucket gets every column. An existing one gets only what the schema names, so a change
/// made at runtime (in Studio, or through the storage API) to anything the schema leaves out
/// survives a push. The cost is that removing a setting from the schema leaves the live value as
/// it is rather than resetting it.
fn bucket_upsert_sql(bucket: &StorageBucketAst) -> String {
    let mode = bucket.effective_access_mode();
    let public = bucket.is_public();
    let mime = mime_types_sql(bucket);
    let size_limit = bucket
        .file_size_limit
        .map_or_else(|| "NULL".to_string(), |s| s.to_string());
    let id = quote_literal(&bucket.id);
    let access_mode = quote_literal(mode.as_str());
    let policy = bucket
        .s3_bucket_policy
        .as_deref()
        .map_or_else(|| "NULL".to_string(), quote_literal);

    format!(
        "INSERT INTO storage.buckets (id, name, public, allowed_mime_types, file_size_limit, access_mode, s3_bucket_policy)\n\
         VALUES ({id}, {id}, {public}, {mime}, {size_limit}, {access_mode}, {policy})\n\
         ON CONFLICT (id) {};\n",
        on_conflict_sql(bucket)
    )
}

/// What a push rewrites on a bucket that already exists: the columns the schema names, or nothing.
fn on_conflict_sql(bucket: &StorageBucketAst) -> String {
    let named: [(bool, &[&str]); 4] = [
        (bucket.names_visibility(), &["public", "access_mode"]),
        (bucket.allowed_mime_types.is_some(), &["allowed_mime_types"]),
        (bucket.file_size_limit.is_some(), &["file_size_limit"]),
        (bucket.s3_bucket_policy.is_some(), &["s3_bucket_policy"]),
    ];
    let sets: Vec<String> = named
        .into_iter()
        .filter(|(named, _)| *named)
        .flat_map(|(_, columns)| columns)
        .map(|column| format!("\n  {column} = EXCLUDED.{column}"))
        .collect();
    if sets.is_empty() {
        return "DO NOTHING".to_string();
    }
    format!("DO UPDATE SET{},\n  updated_at = NOW()", sets.join(","))
}

/// A bucket's rule as the expression of its policy.
///
/// A bucket's own rules are refused at parse time when they cannot be evaluated on
/// `storage.objects`, so one that is refused here arrived through a model the bucket inherits from.
/// It denies, as [`inherited_rule_warnings`] says, rather than naming a column the table lacks and
/// failing the whole push.
fn object_rule_expr(rule: &AccessRule) -> String {
    if crate::parser::validator::bucket_refusal(rule).is_some() {
        return "FALSE".to_string();
    }
    access_rule_to_storage_expr(rule)
}

/// Storage policies run on storage.objects, so owner checks must reference the
/// objects.owner column rather than model-specific FK columns.
fn access_rule_to_storage_expr(rule: &AccessRule) -> String {
    match rule {
        // Constraint-only, refused inside `access` by the CLI. Denies rather than grants.
        AccessRule::Matches { .. } => "false".to_string(),
        AccessRule::Owner { .. } => format!("{AUTH_UID} = owner"),
        AccessRule::Any { rules } => rules
            .iter()
            .map(|r| {
                let expr = access_rule_to_storage_expr(r);
                if matches!(r, AccessRule::Any { .. }) {
                    format!("({expr})")
                } else {
                    expr
                }
            })
            .collect::<Vec<_>>()
            .join("\n    OR\n    "),
        AccessRule::Public => "TRUE".to_string(),
        AccessRule::Private => "FALSE".to_string(),
        AccessRule::Authenticated => format!("{AUTH_UID} IS NOT NULL"),
        AccessRule::Role { roles } => role_matches(AUTH_ROLE, roles),
        // Rules about the caller and the object's folder only: the table renderer's own
        // comparison, so a claim reads the same here as on a model.
        AccessRule::All { rules } => rules
            .iter()
            .map(|r| format!("({})", access_rule_to_storage_expr(r)))
            .collect::<Vec<_>>()
            .join(" AND "),
        AccessRule::Not { rule } => format!("NOT ({})", access_rule_to_storage_expr(rule)),
        AccessRule::Compare { left, op, right } => format!(
            "{} {} {}",
            compared_operand_expr(left, right),
            op.sql(),
            compared_operand_expr(right, left)
        ),
        AccessRule::NullCheck { operand, is_null } => {
            let test = if *is_null { "IS NULL" } else { "IS NOT NULL" };
            format!("{} {test}", operand_to_expr(operand))
        }
        // Storage policies run on `storage.objects`, which has none of the model's columns, so
        // a rule reading one, or another table, cannot be evaluated here. The parser refuses
        // them in a bucket's own rules ([`crate::parser::validator`]); one that arrives through
        // a model's rules, applied to a bucket that declares none, denies rather than being
        // rendered against a table where the column means something else or nothing at all.
        AccessRule::In { .. }
        | AccessRule::Exists { .. }
        | AccessRule::MemberOf { .. }
        | AccessRule::Event { .. }
        | AccessRule::Payload { .. } => "FALSE".to_string(),
    }
}

/// The four operations on `storage.objects`, each governed by its own rule.
///
/// A rule that is left out produces no policy, and with RLS on, an operation no policy allows is
/// refused. That is the deny-by-default models already have. Buckets used to fill a missing rule
/// with "any signed-in user", which for `delete` meant anyone could remove anyone's files.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ObjectOp {
    Read,
    Create,
    Update,
    Delete,
}

/// What an operation is called: in the schema, in its policy's name, and in a warning.
struct OpNames {
    key: &'static str,
    /// `sel`, `ins` and `del` predate `update` and are kept so a push still replaces the policies
    /// earlier engines created.
    suffix: &'static str,
    refused: &'static str,
}

impl ObjectOp {
    const ALL: [ObjectOp; 4] = [Self::Read, Self::Create, Self::Update, Self::Delete];

    fn rule(self, access: &AccessAst) -> Option<&AccessRule> {
        match self {
            Self::Read => access.read.as_ref(),
            Self::Create => access.create.as_ref(),
            Self::Update => access.update.as_ref(),
            Self::Delete => access.delete.as_ref(),
        }
    }

    fn names(self) -> OpNames {
        let (key, suffix, refused) = match self {
            Self::Read => ("read", "sel", "reads through the API are refused"),
            Self::Create => ("create", "ins", "uploads are refused"),
            Self::Update => ("update", "upd", "overwrites are refused"),
            Self::Delete => ("delete", "del", "deletes are refused"),
        };
        OpNames {
            key,
            suffix,
            refused,
        }
    }

    fn clause(self, expr: &str) -> String {
        match self {
            Self::Read => format!("FOR SELECT USING (\n    {expr}\n  )"),
            Self::Create => format!("FOR INSERT WITH CHECK (\n    {expr}\n  )"),
            // An overwrite may only replace an object the rule allows, and only with one the rule
            // still allows, so the same rule is both the row selection and the result check.
            Self::Update => {
                format!("FOR UPDATE USING (\n    {expr}\n  ) WITH CHECK (\n    {expr}\n  )")
            }
            Self::Delete => format!("FOR DELETE USING (\n    {expr}\n  )"),
        }
    }
}

/// One named set of policies on `storage.objects`: a bucket's own, or a model's for a bucket one
/// of its file fields uses. `rules` is indexed like [`ObjectOp::ALL`]; a set with none declared
/// renders as drops only, which is what retires it.
struct ObjectPolicies<'a> {
    /// What the set's policy names are made of: `storage` and the bucket's label, or the model's
    /// table and the bucket id. The operation's suffix is the label.
    name: (String, String),
    /// Each declared rule's policy name, indexed like `rules`, once [`assign_policy_names`] has
    /// chosen them.
    policy_names: [String; 4],
    bucket_id: &'a str,
    comment: String,
    rules: [Option<&'a AccessRule>; 4],
    /// The model the rules come from, `None` for a bucket's own.
    model: Option<&'a str>,
}

impl<'a> ObjectPolicies<'a> {
    fn new(
        name: (String, String),
        comment: String,
        bucket_id: &'a str,
        access: Option<&'a AccessAst>,
    ) -> Self {
        let rules = ObjectOp::ALL.map(|op| access.and_then(|a| op.rule(a)));
        Self {
            name,
            policy_names: Default::default(),
            bucket_id,
            comment,
            rules,
            model: None,
        }
    }

    /// The `CREATE POLICY` of every declared rule. A rule removed from the schema takes its policy
    /// with it because nothing desires that policy any more and the reconcile drops it.
    fn render(&self) -> String {
        let bucket = quote_literal(self.bucket_id);
        let mut out = format!("-- {}\n", comment_text(&self.comment));
        for ((op, rule), name) in ObjectOp::ALL
            .into_iter()
            .zip(&self.rules)
            .zip(&self.policy_names)
        {
            let Some(rule) = rule else { continue };
            let expr = format!("bucket_id = {bucket} AND ({})", object_rule_expr(rule));
            out.push_str(&format!(
                "CREATE POLICY {} ON \"storage\".\"objects\"\n  {};\n",
                quote_ident(name),
                op.clause(&expr),
            ));
        }
        out.push('\n');
        out
    }
}

/// Each `(model, bucket)` pair where a model's file or image field stores into the bucket.
fn model_bucket_uses(ast: &SchemaAst) -> Vec<(&ModelAst, &str)> {
    let mut seen = std::collections::HashSet::new();
    let mut uses = Vec::new();
    for model in &ast.models {
        for field in model.fields.values() {
            let bucket_id = match field {
                FieldAst::Image(s) | FieldAst::File(s) => s.bucket.as_str(),
                _ => continue,
            };
            if seen.insert((model.table_name(), bucket_id)) {
                uses.push((model, bucket_id));
            }
        }
    }
    uses
}

/// Every policy set on `storage.objects`, in emission order.
///
/// A bucket that declares its own `access` uses that and nothing else, so any set a model would
/// otherwise contribute for it is retired: left in place, it would be ORed with the bucket's rules
/// and grant what the bucket no longer does. A bucket that declares nothing still gets its own
/// set, retired, so the policies it had while it did declare rules are removed.
fn object_policy_sets(ast: &SchemaAst) -> Vec<ObjectPolicies<'_>> {
    let mut sets = Vec::new();
    let mut declared = std::collections::HashSet::new();
    for bucket in &ast.storage_buckets {
        let label = storage_policy_label(&bucket.id);
        let own = bucket
            .access
            .as_ref()
            .filter(|_| bucket_uses_declared_storage_rls(bucket));
        if own.is_some() {
            declared.insert(bucket.id.as_str());
        }
        sets.push(ObjectPolicies::new(
            ("storage".to_string(), label.clone()),
            format!("Declarative storage policies for bucket id (sanitized label: {label})"),
            &bucket.id,
            own,
        ));
    }

    for (model, bucket_id) in model_bucket_uses(ast) {
        let table = model.table_name();
        let access = (!declared.contains(bucket_id)).then(|| model.access());
        let mut set = ObjectPolicies::new(
            (table.to_string(), bucket_id.to_string()),
            format!("Storage policies for model '{table}', bucket '{bucket_id}'"),
            bucket_id,
            access,
        );
        set.model = Some(&model.name);
        sets.push(set);
    }
    assign_policy_names(&mut sets);
    sets
}

/// Names every declared policy of `sets` the way Postgres names what it names itself
/// (`makeObjectName`, then a digit on a clash): `{table}_{bucket}_{op}` can pass 63 bytes, and a
/// name Postgres cut short is one the ledger never finds. They all sit on `storage.objects`, so
/// two sets whose names shorten alike would otherwise collide; the first in emission order keeps
/// the name.
fn assign_policy_names(sets: &mut [ObjectPolicies<'_>]) {
    let mut chooser = crate::managed::NameChooser::default();
    for set in sets {
        for (i, op) in ObjectOp::ALL.into_iter().enumerate() {
            if set.rules[i].is_some() {
                set.policy_names[i] =
                    chooser.choose(&set.name.0, Some(&set.name.1), op.names().suffix);
            }
        }
    }
}

/// The policies on `storage.objects` the bucket rules and the models that store into buckets ask
/// for, one `CREATE POLICY` each: what the desired set reads them from (Phase 4.7b). Buckets with
/// declarative `access` get a single policy set per bucket; others inherit model `access`. The
/// reconcile creates them after the storage layer, which makes `storage.objects` and turns its
/// row-level security on, and drops one when nothing asks for it any more: a bucket removed, a
/// model renamed, a file field pointed elsewhere.
pub fn bucket_policies_sql(ast: &SchemaAst) -> String {
    object_policy_sets(ast)
        .iter()
        .map(ObjectPolicies::render)
        .collect()
}

/// Whether a policy has the shape engines before the managed marker gave a bucket's policies:
/// `storage_<label>_sel|ins|del` on `storage.objects`. Only the engine named policies so, so one
/// with no row is ours, and dropped when the schema no longer asks for it, as the sweep dropped
/// it: the caller roles hold INSERT, UPDATE and DELETE, so an old "any signed-in user" delete
/// policy would take effect. A model's policies from before the marker (`<table>_<bucket>_*`)
/// cannot be told from a hand-written one, so those are left alone.
pub fn is_unmarked_bucket_policy(schema: &str, table: &str, name: &str) -> bool {
    let label = name
        .strip_prefix("storage_")
        .and_then(|rest| {
            ["_sel", "_ins", "_del"]
                .iter()
                .find_map(|suffix| rest.strip_suffix(suffix))
        })
        .unwrap_or("");
    schema == "storage"
        && table == "objects"
        && !label.is_empty()
        && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Row-level security and the caller roles' privileges on `storage.objects`. The policies that
/// decide are the reconcile's ([`bucket_policies_sql`]).
fn generate_storage_rls() -> String {
    let mut out = String::new();
    out.push_str("-- Storage RLS\n\n");
    // Only where it is off: the statement takes the table's ACCESS EXCLUSIVE lock, and the storage
    // service reads and writes `storage.objects` all the time, on every push.
    out.push_str(
        "DO $storage_rls$\nBEGIN\n  IF NOT (SELECT relrowsecurity FROM pg_class\n          \
         WHERE oid = 'storage.objects'::regclass) THEN\n    \
         ALTER TABLE storage.objects ENABLE ROW LEVEL SECURITY;\n  END IF;\nEND\n$storage_rls$;\n\n",
    );

    // Immediately after the ENABLE, never before it, and never without it.
    //
    // The storage service runs every read, write and delete as the caller, so the reconcile's policies
    // decide. A role is refused before RLS is consulted unless it holds the grant for the command,
    // so each caller role needs all four. That is safe only because RLS is on: an operation no
    // policy allows is refused, so this exposes exactly what the schema declared. The ordering is
    // asserted by a test, because a grant that preceded the ENABLE would let any caller read,
    // replace or delete every object in the project.
    out.push_str("GRANT USAGE ON SCHEMA storage TO anon, authenticated;\n");
    out.push_str(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON storage.objects TO anon, authenticated;\n\n",
    );

    out
}

/// One warning per bucket operation that no rule allows, so a refusal is never a surprise.
///
/// Rules left out are refused, the same as for models. The read warning is skipped for a bucket
/// whose `accessMode` is `public`, because its public URL serves files without asking the policy.
pub fn rule_warnings(ast: &SchemaAst) -> Vec<String> {
    let sets = object_policy_sets(ast);
    let mut warnings = Vec::new();
    for bucket in &ast.storage_buckets {
        let public = bucket.is_public();
        for (i, op) in ObjectOp::ALL.into_iter().enumerate() {
            let allowed = sets
                .iter()
                .any(|s| s.bucket_id == bucket.id && s.rules[i].is_some());
            if allowed || (op == ObjectOp::Read && public) {
                continue;
            }
            let names = op.names();
            warnings.push(format!(
                "Bucket \"{}\" declares no {} rule: {}. Add `{}: BucketOwner` (or another rule) \
                 to its access to allow them.",
                bucket.id, names.key, names.refused, names.key,
            ));
        }
        warnings.extend(unreadable_change_warnings(&sets, &bucket.id));
    }
    warnings.extend(inherited_rule_warnings(&sets));
    warnings
}

/// A rule a bucket inherits from a model that storage objects cannot evaluate, such as one naming
/// a column of the model. It is not refused, since the model's rule is right for its table, but on
/// `storage.objects` it renders as `FALSE`, so the operation is refused for everyone.
fn inherited_rule_warnings(sets: &[ObjectPolicies<'_>]) -> Vec<String> {
    let mut warnings = Vec::new();
    for set in sets {
        let Some(model) = set.model else { continue };
        for (op, rule) in ObjectOp::ALL.into_iter().zip(&set.rules) {
            let Some(reason) = rule.and_then(crate::parser::validator::bucket_refusal) else {
                continue;
            };
            warnings.push(format!(
                "Bucket \"{}\" inherits the {} rule of model \"{model}\", which cannot be evaluated \n                 on storage objects ({reason}), so {} are refused for everyone. Declare a \n                 bucket-level `{}` rule in the bucket's access.",
                set.bucket_id,
                op.names().key,
                op.names().refused.split(" are refused").next().unwrap_or("requests"),
                op.names().key,
            ));
        }
    }
    warnings
}

/// An update or delete rule with no read rule beside it does nothing, and says nothing.
///
/// Postgres applies a table's SELECT policies to the rows an UPDATE or DELETE reads in its `WHERE`,
/// so with no read policy those commands match no rows. Warned even on a public bucket, whose public
/// URL serves files without asking the read policy: that is the case it is easiest to miss.
fn unreadable_change_warnings(sets: &[ObjectPolicies<'_>], bucket_id: &str) -> Vec<String> {
    let allows = |op: ObjectOp| {
        let i = ObjectOp::ALL.iter().position(|o| *o == op).unwrap_or(0);
        sets.iter()
            .any(|s| s.bucket_id == bucket_id && s.rules[i].is_some())
    };
    if allows(ObjectOp::Read) {
        return Vec::new();
    }
    [ObjectOp::Update, ObjectOp::Delete]
        .into_iter()
        .filter(|op| allows(*op))
        .map(|op| {
            format!(
                "Bucket \"{bucket_id}\" declares {} but no read rule: Postgres only lets a caller change \
                 objects it can read, so {} match nothing. Add a `read` rule.",
                op.names().key,
                if op == ObjectOp::Update { "overwrites" } else { "deletes" },
            )
        })
        .collect()
}
