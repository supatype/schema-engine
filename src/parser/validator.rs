use super::ast::{
    AccessRule, BlockDefinitionAst, FieldAst, LiteralValue, MembershipSource, Operand, SchemaAst,
};
use anyhow::{bail, Result};
use std::collections::HashSet;

pub fn validate(mut ast: SchemaAst) -> Result<SchemaAst> {
    let model_names: std::collections::HashSet<String> =
        ast.models.iter().map(|m| m.name.clone()).collect();

    for model in &ast.models {
        if model.name.is_empty() {
            bail!("Model name cannot be empty");
        }
        if model.annotations.db.table_name.is_empty() {
            bail!("Model '{}' has an empty table name", model.name);
        }

        for (field_name, field) in &model.fields {
            if let FieldAst::Relation(rel) = field {
                if rel.is_owning()
                    && !model_names.contains(&rel.target)
                    && super::resolver::resolve_system_ref(&rel.target).is_none()
                {
                    bail!(
                        "Model '{}': field '{}' references unknown model '{}'. \
                         Did you rename the model and forget to update this relation?",
                        model.name,
                        field_name,
                        rel.target,
                    );
                }
            }
        }

        validate_operands(model)?;
        validate_inherits(&ast, model)?;
        validate_vector_indexes(model)?;
        validate_auth_user_links(model)?;
        validate_block_previews(model)?;
        super::column_names::refuse_clashes(model)?;
    }

    validate_bucket_rules(&ast)?;
    super::membership::validate(&ast)?;

    // Over the whole schema at once: an `Owner` inside a membership filter is checked against
    // the model that filter reads, not the one the rule is attached to.
    super::owner_rules::validate(&mut ast)?;

    // Channels carry their own rule grammar (parameters, content nodes), and a pattern two of
    // them can both match is refused here rather than ranked.
    super::channels::validate(&ast)?;

    // Topics: names, event types, rules limited to what a token can answer.
    super::topics::validate(&ast)?;

    // SQL tools become functions whose bodies are the author's SQL: one query, or refused.
    super::mcp_tools::validate(&ast)?;

    Ok(ast)
}

/// A block's `preview` names fields of that block: `title` and `subtitle` read text-like ones (a
/// string, text, slug, enum or number, localized or not) and `media` reads an image. A name Studio
/// cannot resolve would leave the card blank, so it is refused here with the block and the key.
fn validate_block_previews(model: &super::ast::ModelAst) -> Result<()> {
    for (field_name, field) in &model.fields {
        let FieldAst::Blocks(blocks) = field else {
            continue;
        };
        for block in &blocks.blocks {
            validate_block_preview(&model.name, field_name, block)?;
        }
    }
    Ok(())
}

fn validate_block_preview(model: &str, field: &str, block: &BlockDefinitionAst) -> Result<()> {
    let Some(preview) = &block.preview else {
        return Ok(());
    };
    let keys = [
        ("title", &preview.title, false),
        ("subtitle", &preview.subtitle, false),
        ("media", &preview.media, true),
    ];
    for (key, named, wants_image) in keys {
        let Some(named) = named else {
            continue;
        };
        let context = format!(
            "Model '{model}': block '{}' of '{field}' has preview.{key} '{named}'",
            block.name
        );
        let Some(target) = block.fields.get(named) else {
            bail!("{context}, but the block declares no field of that name.");
        };
        if wants_image && !matches!(target, FieldAst::Image(_)) {
            bail!("{context}, which is not an image field. Name an image field.");
        }
        if !wants_image && !is_text_like(target) {
            bail!(
                "{context}, which is not a text-like field (string, text, slug, enum or number). \
                 Name one of those."
            );
        }
    }
    Ok(())
}

/// Fields whose value reads as a short line of text on a card.
fn is_text_like(field: &FieldAst) -> bool {
    matches!(
        field,
        FieldAst::Text(_)
            | FieldAst::Slug(_)
            | FieldAst::Enum(_)
            | FieldAst::Email(_)
            | FieldAst::Url(_)
            | FieldAst::Integer(_)
            | FieldAst::SmallInt(_)
            | FieldAst::BigInt(_)
            | FieldAst::Float(_)
            | FieldAst::Decimal(_)
    )
}

/// A relation filled by `inheritFrom` holds its parent's value only while the parent keeps it: a
/// parent moved after its rows copied the value would leave them behind, in another tenant. So the
/// parent's field of that name must be immutable. A link the CLI refused for want of its source or
/// parent field is left to that refusal.
fn validate_inherits(ast: &SchemaAst, model: &super::ast::ModelAst) -> Result<()> {
    use super::accessors::field_annotations;
    for (name, field) in &model.fields {
        let FieldAst::Relation(rel) = field else {
            continue;
        };
        let Some(source) = rel.annotations.db.inherit_from.as_deref() else {
            continue;
        };
        let Some(FieldAst::Relation(via)) = model.fields.get(source) else {
            continue;
        };
        let Some(parent) = ast.models.iter().find(|m| m.name == via.target) else {
            continue;
        };
        let Some(copied) = parent.fields.get(name) else {
            continue;
        };
        if !field_annotations(copied).db.is_immutable() {
            bail!(
                "Model '{}': field '{name}' inherits from '{source}', but '{parent}.{name}' is not \
                 immutable: a '{parent}' moved after its rows copied it would leave them behind. \
                 Mark '{name}' on '{parent}' `Immutable`.",
                model.name,
                parent = parent.name,
            );
        }
    }
    Ok(())
}

/// `onDelete` links a `SupatypeAuthUserId` field to `auth.users`, so no other field takes it, and
/// `setNull` empties the field when its user goes, so a required field cannot take that one.
fn validate_auth_user_links(model: &super::ast::ModelAst) -> Result<()> {
    use super::accessors::field_annotations;
    use super::annotations::AuthUserOnDelete;
    for (field_name, field) in &model.fields {
        let db = &field_annotations(field).db;
        let Some(on_delete) = db.auth_user_on_delete else {
            continue;
        };
        let required = match field {
            FieldAst::Uuid(scalar) if db.auth_user_id => scalar.required,
            _ => bail!(
                "Model '{}': field '{field_name}' sets onDelete, which only a SupatypeAuthUserId \
                 field takes: it links the field to the user in auth.users.",
                model.name
            ),
        };
        if on_delete == AuthUserOnDelete::SetNull && required {
            bail!(
                "Model '{}': field '{field_name}' is required, so deleting its user cannot set it \
                 to NULL (onDelete: \"setNull\"). Declare it \
                 Optional<SupatypeAuthUserId<{{ onDelete: \"setNull\" }}>>, or choose \"cascade\" \
                 or \"restrict\".",
                model.name
            );
        }
    }
    Ok(())
}

/// A `distance` belongs to an `hnsw` index, and an `hnsw` index to vector fields: pgvector's
/// operator classes are for its own type, and Postgres would otherwise refuse the index at push
/// time with a message that names no field.
fn validate_vector_indexes(model: &super::ast::ModelAst) -> Result<()> {
    use super::ast::IndexMethod;
    for index in model.indexes() {
        let hnsw = matches!(index.using, IndexMethod::Hnsw);
        if index.distance.is_some() && !hnsw {
            bail!(
                "Model '{}': the index on ({}) sets `distance`, which only an `hnsw` index uses.",
                model.name,
                index.fields.join(", ")
            );
        }
        // A key that names no field is left to the push, as for every other index: index keys
        // are not checked against the model anywhere yet (golden_tests.rs, `kitchen_sink`).
        let not_vector = index.fields.iter().find(|f| {
            model
                .fields
                .get(*f)
                .is_some_and(|field| !matches!(field, FieldAst::Vector(_)))
        });
        if let (true, Some(field)) = (hnsw, not_vector) {
            bail!(
                "Model '{}': the `hnsw` index on ({}) includes '{field}', which is not a Vector field.",
                model.name,
                index.fields.join(", ")
            );
        }
    }
    Ok(())
}

/// Collect relation FK column names for a model (db layer).
pub fn relation_fk_columns(model: &super::ast::ModelAst) -> HashSet<String> {
    let mut cols = HashSet::new();
    for (field_name, field) in &model.fields {
        if let FieldAst::Relation(rel) = field {
            if rel.is_owning() {
                cols.extend(
                    super::accessors::relation_columns(field_name, rel)
                        .into_iter()
                        .map(|(column, _)| column),
                );
            }
        }
    }
    cols
}

/// V9 and V10, over a schema whose composite relations are resolved.
pub fn validate_relation_columns(ast: &SchemaAst) -> Result<()> {
    for model in &ast.models {
        for (name, field) in &model.fields {
            let FieldAst::Relation(rel) = field else {
                continue;
            };
            if !rel.is_composite() {
                continue;
            }
            refuse_name_that_is_a_column(model, name)?;
            refuse_owner_through(model, name, &rel.target)?;
        }
    }
    Ok(())
}

/// V10: a relation that links through several columns has no column of its own, so its name must
/// not be one.
fn refuse_name_that_is_a_column(model: &super::ast::ModelAst, name: &str) -> Result<()> {
    let taken = model.fields.iter().any(|(other, field)| {
        super::accessors::column_names_for(other, field)
            .iter()
            .any(|column| column == name)
    });
    if taken {
        bail!(
            "Model '{}': relation '{name}' links through several columns, so its name cannot also \
             be a column of the model. Rename the field or the column.",
            model.name
        );
    }
    Ok(())
}

/// V9: `Owner<"relation">` reads ownership through one column of the target.
fn refuse_owner_through(model: &super::ast::ModelAst, name: &str, target: &str) -> Result<()> {
    let mut owners = Vec::new();
    for (_, rule) in model_access_rules(model) {
        owners_in(rule, &mut owners);
    }
    if owners.iter().any(|owner| owner == name) {
        bail!(
            "Model '{}': Owner<\"{name}\"> reads ownership through a relation to {target}, which \
             has a composite key. That is not supported yet: name the owner column directly.",
            model.name
        );
    }
    Ok(())
}

/// Every field an `Owner` in `rule` names, looking inside `any`, `all` and `not`.
fn owners_in(rule: &AccessRule, out: &mut Vec<String>) {
    match rule {
        AccessRule::Owner { field } => out.push(field.clone()),
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().for_each(|inner| owners_in(inner, out))
        }
        AccessRule::Not { rule } => owners_in(rule, out),
        _ => {}
    }
}

/// Every rule attached to a model, so a check runs once against all of them rather than
/// being repeated per clause and quietly missing one.
///
/// `update_check` and the per-field rules are included deliberately: they are the two
/// that a walker written from memory forgets, and a rule that skips validation still
/// reaches Postgres.
pub(super) fn model_access_rules(model: &super::ast::ModelAst) -> Vec<(&'static str, &AccessRule)> {
    let access = &model.annotations.platform.access;
    let mut rules: Vec<(&'static str, &AccessRule)> = Vec::new();
    for (clause, rule) in [
        ("read", &access.read),
        ("create", &access.create),
        ("update", &access.update),
        ("update check", &access.update_check),
        ("delete", &access.delete),
    ] {
        if let Some(rule) = rule {
            rules.push((clause, rule));
        }
    }
    for field in access.fields.values() {
        if let Some(rule) = &field.read {
            rules.push(("field read", rule));
        }
        if let Some(rule) = &field.write {
            rules.push(("field write", rule));
        }
    }
    rules
}

/// Apply `check` to every operand reachable from a rule, including inside a membership
/// source's filter, which is a rule in its own right and was where an earlier traversal
/// stopped short.
fn for_each_operand(
    rule: &AccessRule,
    check: &mut dyn FnMut(&Operand) -> Result<()>,
) -> Result<()> {
    match rule {
        AccessRule::Compare { left, right, .. } => {
            check(left)?;
            check(right)?;
        }
        AccessRule::NullCheck { operand, .. } => check(operand)?,
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            for inner in rules {
                for_each_operand(inner, check)?;
            }
        }
        AccessRule::Not { rule } => for_each_operand(rule, check)?,
        AccessRule::In { source, .. } | AccessRule::Exists { source } => {
            if let MembershipSource::Rows {
                filter: Some(filter),
                ..
            } = source
            {
                for_each_operand(filter, check)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Why `rule` cannot be a bucket rule, or `None` when it can.
///
/// A bucket's rules become policies on `storage.objects`, which has none of a model's columns and
/// no way to read another table from a rule. A rule that needs either used to render as `FALSE`
/// there, with nothing said, so an author who believed they had written "registered users only"
/// had written "nobody". Refused here instead; `Private` is how a bucket says "nobody" on purpose.
pub(crate) fn bucket_refusal(rule: &AccessRule) -> Option<String> {
    match rule {
        AccessRule::Public
        | AccessRule::Private
        | AccessRule::Authenticated
        | AccessRule::Owner { .. }
        | AccessRule::Role { .. } => None,
        AccessRule::Matches { column, .. } => Some(format!(
            "`Matches<\"{column}\">` is a constraint on a column, not an access rule"
        )),
        AccessRule::In { column, .. } => Some(format!(
            "`In<\"{column}\", ...>` tests a column, and objects have none of a model's columns"
        )),
        AccessRule::Exists { .. } => {
            Some("`Exists<...>` reads a set, which a bucket rule cannot".to_string())
        }
        AccessRule::MemberOf { column, .. } => Some(format!(
            "`MemberOf<\"{column}\">` tests a column and reads a members table, and objects have \
             neither"
        )),
        AccessRule::Compare { left, right, .. } => bucket_operand_refusal(left)
            .or_else(|| bucket_operand_refusal(right))
            .or_else(|| folder_pairing_refusal(left, right)),
        AccessRule::NullCheck { operand, .. } => bucket_operand_refusal(operand),
        AccessRule::Any { rules } | AccessRule::All { rules } => {
            rules.iter().find_map(bucket_refusal)
        }
        AccessRule::Not { rule } => bucket_refusal(rule),
        AccessRule::Event { .. } | AccessRule::Payload { .. } => Some(
            "`Event<...>` and `Payload<...>` belong in a channel's `send` rule, not a bucket's"
                .to_string(),
        ),
    }
}

/// Why `operand` cannot be read where a bucket's rule is evaluated, or `None` when it can.
fn bucket_operand_refusal(operand: &Operand) -> Option<String> {
    match operand {
        Operand::Column { name } => Some(format!(
            "it names the column \"{name}\", and objects have none of a model's columns"
        )),
        Operand::Length { column, .. } | Operand::ItemCount { column, .. } => Some(format!(
            "it measures the column \"{column}\", and objects have none of a model's columns"
        )),
        Operand::Folder { index: 0 } => {
            Some("folders count from 1: `Folder<1>` is the first folder".to_string())
        }
        Operand::After { base, .. } | Operand::Before { base, .. } => bucket_operand_refusal(base),
        _ => None,
    }
}

/// A folder is text, so a number or boolean beside it is a type error Postgres reports at push.
fn folder_pairing_refusal(left: &Operand, right: &Operand) -> Option<String> {
    let typed = |o: &Operand| {
        matches!(
            o,
            Operand::Literal {
                value: LiteralValue::Number(_) | LiteralValue::Bool(_)
            }
        )
    };
    let folder = |o: &Operand| matches!(o, Operand::Folder { .. });
    ((folder(left) && typed(right)) || (folder(right) && typed(left)))
        .then(|| "a folder is text and cannot be compared with a number or boolean".to_string())
}

/// Refuse a bucket rule that would render as `FALSE`, naming the bucket and the operation.
fn validate_bucket_rules(ast: &SchemaAst) -> Result<()> {
    for bucket in &ast.storage_buckets {
        let Some(access) = &bucket.access else {
            continue;
        };
        for (operation, rule) in [
            ("read", &access.read),
            ("create", &access.create),
            ("update", &access.update),
            ("delete", &access.delete),
        ] {
            let Some(reason) = rule.as_ref().and_then(bucket_refusal) else {
                continue;
            };
            bail!(
                "Bucket \"{}\": the {operation} rule cannot be applied to storage objects: \
                 {reason}. A bucket rule may use Public, Private, Authenticated, Owner, Role, \
                 AuthUid, AuthRole, Claim, Literal and Folder<N>, joined with Any, All and Not. \
                 Use Private to refuse the operation on purpose.",
                bucket.id
            );
        }
    }
    Ok(())
}

/// `After` / `Before` are the only operands that carry another operand, so they are the
/// only ones whose shape can be wrong rather than merely unsuitable.
///
/// Two things are refused here, and both would otherwise reach Postgres as SQL that is
/// valid and means something the author did not write.
///
/// A base that is not a time is the first. `now()` and `date_trunc(unit, now())` are the
/// only bases the renderer knows how to place, and a column or a claim would render as a
/// nested subquery whose meaning depends on the row. Refusing it here keeps the renderer's
/// fallback branch unreachable rather than load-bearing.
///
/// An all-zero interval is the second. It arrives as an empty object or as a misspelled
/// unit that deserialised to nothing, since the AST is read forward-compatibly and cannot
/// reject an unknown field without also rejecting every future one. `After<Now, {}>` and
/// `After<Now, { dayz: 30 }>` both mean `now()`, silently, and a policy that silently
/// means something else is the failure this catches.
fn validate_operand(model: &str, clause: &str, operand: &Operand) -> Result<()> {
    if matches!(operand, Operand::Folder { .. }) {
        bail!(
            "Model '{model}': the {clause} rule uses `Folder<N>`, which names an object's path and \n             exists only in a bucket's rules. A table's rule reads its own columns."
        );
    }
    let (name, base, interval) = match operand {
        Operand::After { base, interval } => ("After", base, interval),
        Operand::Before { base, interval } => ("Before", base, interval),
        _ => return Ok(()),
    };

    if !matches!(**base, Operand::Now | Operand::StartOf { .. }) {
        bail!(
            "Model '{model}': the {clause} rule uses `{name}` with a base that is not a time. \
             Its base must be `Now` or `StartOf<unit>`; `{:?}` depends on the row or the caller \
             and cannot be offset.",
            base
        );
    }

    if interval.is_zero() {
        bail!(
            "Model '{model}': the {clause} rule uses `{name}` with an empty interval, which \
             means the base unchanged. Give at least one of years, months, weeks, days, hours, \
             minutes or seconds, and check the spelling: an unrecognised unit is read as absent \
             rather than refused, so `{{ dayz: 30 }}` arrives here as nothing at all."
        );
    }

    // Nested: `After<After<Now, ...>, ...>` is refused by the base check above, so this is
    // only reached for a base that is already `Now` or `StartOf`, which carry no operand.
    Ok(())
}

/// Check every operand in every rule on a model.
fn validate_operands(model: &super::ast::ModelAst) -> Result<()> {
    for (clause, rule) in model_access_rules(model) {
        for_each_operand(rule, &mut |operand| {
            validate_operand(&model.name, clause, operand)
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod operand_validation_tests {
    use super::*;
    use crate::parser::ast::{CompareOp, IntervalSpec, ModelAst, TruncUnit};

    fn model_with_read(rule: AccessRule) -> ModelAst {
        let mut model = ModelAst {
            name: "Event".to_string(),
            fields: indexmap::IndexMap::new(),
            options: Default::default(),
            annotations: Default::default(),
        };
        model.annotations.db.table_name = "event".to_string();
        model.annotations.platform.access.read = Some(rule);
        model
    }

    fn compare_against(right: Operand) -> AccessRule {
        AccessRule::Compare {
            left: Operand::Column {
                name: "starts_at".to_string(),
            },
            op: CompareOp::Lte,
            right,
        }
    }

    fn after(base: Operand, interval: IntervalSpec) -> Operand {
        Operand::After {
            base: Box::new(base),
            interval,
        }
    }

    #[test]
    fn accepts_a_now_base() {
        let rule = compare_against(after(
            Operand::Now,
            IntervalSpec {
                days: 30,
                ..IntervalSpec::default()
            },
        ));
        assert!(validate_operands(&model_with_read(rule)).is_ok());
    }

    #[test]
    fn accepts_a_truncation_base() {
        let rule = compare_against(after(
            Operand::StartOf {
                unit: TruncUnit::Day,
            },
            IntervalSpec {
                days: 30,
                hours: 9,
                ..IntervalSpec::default()
            },
        ));
        assert!(validate_operands(&model_with_read(rule)).is_ok());
    }

    // A column base would render as a nested subquery whose meaning depends on the row.
    #[test]
    fn refuses_a_column_base() {
        let rule = compare_against(after(
            Operand::Column {
                name: "created_at".to_string(),
            },
            IntervalSpec {
                days: 1,
                ..IntervalSpec::default()
            },
        ));
        let error = validate_operands(&model_with_read(rule))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Event"),
            "error must name the model: {error}"
        );
        assert!(
            error.contains("read"),
            "error must name the clause: {error}"
        );
        assert!(
            error.contains("Now") && error.contains("StartOf"),
            "error must say what a valid base is: {error}"
        );
    }

    #[test]
    fn refuses_a_caller_base() {
        let rule = compare_against(after(
            Operand::AuthUid,
            IntervalSpec {
                days: 1,
                ..IntervalSpec::default()
            },
        ));
        assert!(validate_operands(&model_with_read(rule)).is_err());
    }

    // An empty spec means the base unchanged, which is never what an author wrote.
    #[test]
    fn refuses_an_empty_interval() {
        let rule = compare_against(after(Operand::Now, IntervalSpec::default()));
        let error = validate_operands(&model_with_read(rule))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("empty interval"),
            "error must say the interval is empty: {error}"
        );
        assert!(
            error.contains("spelling"),
            "error must mention the misspelled-unit case, which is how this usually arrives: {error}"
        );
    }

    // A misspelled unit deserialises to all zeroes, because the AST is read
    // forward-compatibly. This is the case the empty check exists for, reached through
    // serde rather than constructed.
    #[test]
    fn a_misspelled_unit_is_caught_as_an_empty_interval() {
        let spec: IntervalSpec =
            serde_json::from_str(r#"{"dayz": 30}"#).expect("unknown fields are ignored");
        assert!(spec.is_zero());
        let rule = compare_against(after(Operand::Now, spec));
        assert!(validate_operands(&model_with_read(rule)).is_err());
    }

    // Negative components are refused by the type, not by a check: `IntervalSpec` holds
    // `u32`, so serde stops a negative before validation is reached. Pinned because the
    // guarantee is load-bearing and invisible: direction lives in the operand name, and
    // a signed component would quietly reintroduce the double negative `Ago`/`FromNow`
    // were designed to avoid. The CLI is where an author sees the helpful message.
    #[test]
    fn a_negative_component_is_refused_by_deserialisation() {
        let error = serde_json::from_str::<IntervalSpec>(r#"{"days": -5}"#)
            .expect_err("a negative component must not deserialise");
        assert!(
            error.to_string().contains("invalid value") || error.to_string().contains("-5"),
            "unexpected error: {error}"
        );
    }

    // Round trip: what the CLI emits is what the engine reads.
    #[test]
    fn an_interval_round_trips_through_serde() {
        let spec = IntervalSpec {
            days: 30,
            hours: 9,
            ..IntervalSpec::default()
        };
        let json = serde_json::to_string(&spec).expect("serialises");
        let back: IntervalSpec = serde_json::from_str(&json).expect("deserialises");
        assert_eq!(spec, back);

        // And the partial form the CLI actually writes, with absent units omitted.
        let partial: IntervalSpec =
            serde_json::from_str(r#"{"days": 30, "hours": 9}"#).expect("partial deserialises");
        assert_eq!(partial, spec);
    }

    #[test]
    fn refuses_a_before_with_a_bad_base() {
        let rule = compare_against(Operand::Before {
            base: Box::new(Operand::Column {
                name: "x".to_string(),
            }),
            interval: IntervalSpec {
                days: 1,
                ..IntervalSpec::default()
            },
        });
        assert!(validate_operands(&model_with_read(rule)).is_err());
    }

    // The traversal has to reach operands nested in compositions and in a membership
    // source's filter. A walker that stops at the top level lets a bad rule through.
    #[test]
    fn reaches_an_operand_nested_in_a_composition() {
        let bad = compare_against(after(Operand::AuthUid, IntervalSpec::default()));
        let rule = AccessRule::Any {
            rules: vec![
                AccessRule::Public,
                AccessRule::All {
                    rules: vec![AccessRule::Not {
                        rule: Box::new(bad),
                    }],
                },
            ],
        };
        assert!(validate_operands(&model_with_read(rule)).is_err());
    }

    #[test]
    fn reaches_an_operand_inside_a_membership_filter() {
        let bad = compare_against(after(Operand::AuthUid, IntervalSpec::default()));
        let rule = AccessRule::In {
            column: "organiser_id".to_string(),
            source: MembershipSource::Rows {
                table: "organiser".to_string(),
                column: "id".to_string(),
                filter: Some(Box::new(bad)),
            },
        };
        assert!(validate_operands(&model_with_read(rule)).is_err());
    }

    // Every clause is walked, not just `read`. `update_check` and the per-field rules
    // are the two a walker written from memory forgets.
    #[test]
    fn walks_update_check_and_field_rules() {
        let bad = compare_against(after(Operand::AuthUid, IntervalSpec::default()));

        let mut update_check_model = model_with_read(AccessRule::Public);
        update_check_model.annotations.platform.access.update_check = Some(bad.clone());
        assert!(
            validate_operands(&update_check_model).is_err(),
            "update_check was not walked"
        );

        let mut field_model = model_with_read(AccessRule::Public);
        field_model.annotations.platform.access.fields.insert(
            "starts_at".to_string(),
            crate::parser::ast::FieldAccessAst {
                read: None,
                write: Some(bad),
            },
        );
        assert!(
            validate_operands(&field_model).is_err(),
            "per-field rules were not walked"
        );
    }
}
