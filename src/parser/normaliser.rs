use super::accessors::db_table_name_mut;
use super::annotations::FieldAnnotations;
use super::ast::{DefaultValueAst, FieldAst, ScalarFieldAst, SchemaAst};
use super::resolver::to_snake_case;
#[allow(unused_imports)]
use indexmap::IndexMap;

/// Apply naming conventions and fill in defaults.
pub fn normalise(ast: SchemaAst) -> SchemaAst {
    keep_names_and_defaults(give_every_model_a_key(ast))
}

/// Give every model its table name and, when it declares no key, an `id` key. Relation columns are
/// resolved from the keys this leaves, so it comes before them.
pub fn give_every_model_a_key(mut ast: SchemaAst) -> SchemaAst {
    for model in &mut ast.models {
        let model_name = model.name.clone();
        let table_name = db_table_name_mut(model);
        if table_name.is_empty() {
            *table_name = to_snake_case(&model_name);
        }

        let has_explicit_pk = model.fields.values().any(|f| match f {
            FieldAst::Text(s)
            | FieldAst::Uuid(s)
            | FieldAst::Integer(s)
            | FieldAst::BigInt(s)
            | FieldAst::Serial(s)
            | FieldAst::BigSerial(s) => s.primary_key,
            // `PrimaryKey<RelatedTo<T>>`: a detail row keyed by its parent's key.
            FieldAst::Relation(r) => r.is_key(),
            _ => false,
        });

        if !has_explicit_pk && !model.fields.contains_key("id") {
            model.fields.insert(
                "id".to_string(),
                FieldAst::Uuid(ScalarFieldAst {
                    pg_type: "UUID".to_string(),
                    required: true,
                    unique: false,
                    primary_key: true,
                    natural_key: false,
                    index: false,
                    default: Some(DefaultValueAst::GenRandomUuid),
                    check: None,
                    validation: None,
                    localized: false,
                    read_only: false,
                    sources: vec![],
                    template: None,
                    identity: None,
                    auto_increment: false,
                    generated: None,
                    blocks: vec![],
                    annotations: FieldAnnotations {
                        db: super::annotations::DbFieldAnnotations {
                            pg_type: "UUID".to_string(),
                            ..Default::default()
                        },
                        ..Default::default()
                    },
                }),
            );
        }
    }
    ast
}

/// Fit every column name to Postgres's limit and give a create-rule owner its caller default.
pub fn keep_names_and_defaults(mut ast: SchemaAst) -> SchemaAst {
    for model in &mut ast.models {
        super::column_names::keep_as_postgres_does(model);
        default_owner_to_caller(model);
    }
    ast
}

/// What a caller's own id defaults to: the engine's claim reader, which `auth.uid()` aliases and
/// every owner rule compares against, so the default and the rule cannot disagree about who the
/// caller is.
pub const CALLER_ID_DEFAULT: &str = "_supatype.jwt_uid()";

/// An auth user id the create rule says must be the caller's defaults to the caller's id (C7).
///
/// `Owner<"user_id">` on `create` refuses any row whose `user_id` is not the caller's, so the one
/// value a client may send is one the database already knows. Without a default every insert had
/// to send it, and the generated `Insert` type required it. A forged id is still refused by the
/// rule; a declared default is left as it is.
fn default_owner_to_caller(model: &mut super::ast::ModelAst) {
    let owners: Vec<String> = model
        .access()
        .create
        .as_ref()
        .map(owners_in_rule)
        .unwrap_or_default();
    for owner in owners {
        if let Some(FieldAst::Uuid(field)) = model.fields.get_mut(&owner) {
            if field.annotations.db.auth_user_id && field.default.is_none() {
                field.default = Some(DefaultValueAst::Expression {
                    expr: CALLER_ID_DEFAULT.to_string(),
                });
            }
        }
    }
}

/// The required auth user id fields a model's create rule pins to the caller: the ones whose
/// default is the caller's id, and so the ones a request with no caller leaves empty.
///
/// The trigger layer (which gives an insert that leaves them empty a plain error) and the name
/// chooser both read this, so they cannot disagree about which columns they mean. An optional
/// field is left out: NULL is a value it may hold.
pub fn caller_owned_fields(model: &super::ast::ModelAst) -> Vec<String> {
    let mut owners = owner_fields(model);
    owners.retain(|owner| matches!(model.fields.get(owner), Some(FieldAst::Uuid(f)) if f.required));
    owners
}

/// The auth user id fields a model's create rule names with an owner rule, required or not, sorted.
///
/// These record who a row belongs to, so a Studio editor may not choose or change them (the
/// trigger in `generator::sql::studio_guard`). A plain auth user id field no rule names (an
/// assignee) is left out and stays editable. The gateway's `ownerColumns` mirrors this set.
pub fn owner_fields(model: &super::ast::ModelAst) -> Vec<String> {
    let Some(rule) = model.access().create.as_ref() else {
        return Vec::new();
    };
    let mut owners = owners_in_rule(rule);
    owners.sort();
    owners.dedup();
    owners.retain(|owner| {
        matches!(
            model.fields.get(owner),
            Some(FieldAst::Uuid(field)) if field.annotations.db.auth_user_id
        )
    });
    owners
}

/// Every field an `Owner` names in `rule`, looking inside `any` and `all`.
fn owners_in_rule(rule: &super::ast::AccessRule) -> Vec<String> {
    use super::ast::AccessRule;
    match rule {
        AccessRule::Owner { field } => vec![field.clone()],
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().flat_map(owners_in_rule).collect()
        }
        _ => Vec::new(),
    }
}
