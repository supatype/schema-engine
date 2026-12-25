//! Rules for blocks, at every depth: a `Blocks` field, and a rich text field that allows blocks.
//!
//! Both hold the same entry (`{ type, data }`), and a block's `data` may hold more of either, so
//! the checks recurse. The rules:
//!
//! * **Depth.** Every `Blocks` field and every rich text field with blocks is one level, and a
//!   fourth is refused with the path to it. The generated validator is one expression per level,
//!   and Studio's canvas path stops at three too.
//! * **A locale inside a locale.** In a document or a blocks array stored per locale, a localized
//!   field inside a block is a second locale map under the first. It is refused, naming the path.
//!   (A localized field directly inside a localized `Blocks` field is tolerated: the extractor has
//!   always written it there. Anything deeper is refused.)
//!   In a rich text field that is one document for every language, a localized block field is
//!   stored `{ "en": ..., "de": ... }` and is fine.
//! * **An empty union** on a nested `Blocks` field accepts no block at all.
//! * **Two blocks of one name** in one union cannot be told apart by `type`.
//! * **Previews**, at every depth, as at the top.

use super::accessors::is_localized;
use super::ast::{BlockDefinitionAst, FieldAst, ModelAst};
use anyhow::{bail, Result};
use std::collections::HashSet;

/// The deepest a `Blocks` field and a rich text field with blocks may nest.
pub const MAX_BLOCK_DEPTH: usize = 3;

/// Where the walk is: the dotted path of fields down to here, how many block levels it has passed
/// and the path of the stored-per-locale container it is inside, if any.
struct Position<'a> {
    model: &'a str,
    path: String,
    depth: usize,
    locale_root: Option<String>,
    /// The field at this position sits directly in a localized `Blocks` field, where a localized
    /// field is what the extractor's `autoLocalize` has always written, so it is allowed. Set by
    /// the parent, for the fields of its blocks, and by nothing else.
    tolerate_localized: bool,
}

impl<'a> Position<'a> {
    /// The position of field `field` of a block held at this one.
    fn child(&self, field: &str) -> Position<'a> {
        Position {
            path: format!("{}.{field}", self.path),
            locale_root: self.locale_root.clone(),
            ..*self
        }
    }

    /// The position of the blocks of `field`, a union at this position: one level deeper, inside
    /// the nearest stored-per-locale container (this field, when it is the first), and one that
    /// tolerates a localized field only directly in a localized `Blocks`.
    fn union_of_field(&self, field: &FieldAst) -> Position<'a> {
        let localized = is_localized(field);
        let starts_locale = self.locale_root.is_none() && localized;
        Position {
            path: self.path.clone(),
            depth: self.depth + 1,
            locale_root: self
                .locale_root
                .clone()
                .or_else(|| localized.then(|| self.path.clone())),
            tolerate_localized: starts_locale && matches!(field, FieldAst::Blocks(_)),
            ..*self
        }
    }
}

/// Check every `Blocks` field and rich text field with blocks of `model`, and what they hold.
pub fn validate_blocks(model: &ModelAst) -> Result<()> {
    for (name, field) in &model.fields {
        let at = Position {
            model: &model.name,
            path: format!("{}.{name}", model.name),
            depth: 0,
            locale_root: None,
            tolerate_localized: false,
        };
        walk_field(&at, field)?;
    }
    Ok(())
}

/// The union a field holds, when it holds one: a `Blocks` field (even with no blocks declared), or
/// rich text that allows blocks.
pub fn union_of(field: &FieldAst) -> Option<&[BlockDefinitionAst]> {
    match field {
        FieldAst::Blocks(f) => Some(&f.blocks),
        FieldAst::RichText(f) if !f.blocks.is_empty() => Some(&f.blocks),
        _ => None,
    }
}

fn walk_field(at: &Position<'_>, field: &FieldAst) -> Result<()> {
    if let Some(root) = &at.locale_root {
        if is_localized(field) && !at.tolerate_localized {
            bail!(
                "Model '{}': '{}' is localized inside '{root}', which is already stored per \
                 locale. That is a locale inside a locale. Drop Localized<> from '{}', or let \
                 '{root}' hold one document for every language.",
                at.model,
                at.path,
                at.path
            );
        }
    }
    let Some(blocks) = union_of(field) else {
        return Ok(());
    };
    let depth = at.depth + 1;
    if depth > MAX_BLOCK_DEPTH {
        bail!(
            "Model '{}': '{}' nests blocks {depth} levels deep, and the limit is {MAX_BLOCK_DEPTH}. \
             Every Blocks<> field and every rich text field with blocks is one level. Flatten it \
             or move the inner blocks into a model of their own.",
            at.model,
            at.path
        );
    }
    let is_blocks = matches!(field, FieldAst::Blocks(_));
    if is_blocks && blocks.is_empty() && depth > 1 {
        bail!(
            "Model '{}': '{}' is a nested Blocks<> with no blocks, so it could hold nothing. \
             Name the blocks it allows.",
            at.model,
            at.path
        );
    }
    walk_union(&at.union_of_field(field), blocks)
}

fn walk_union(at: &Position<'_>, blocks: &[BlockDefinitionAst]) -> Result<()> {
    let mut seen = HashSet::new();
    for block in blocks {
        if !seen.insert(block.name.as_str()) {
            bail!(
                "Model '{}': '{}' declares the block '{}' twice. A block's name is its `type`, so \
                 each name may appear once in a union.",
                at.model,
                at.path,
                block.name
            );
        }
        super::validator::validate_block_preview(at.model, &at.path, block)?;
        for (name, field) in &block.fields {
            walk_field(&at.child(name), field)?;
        }
    }
    Ok(())
}
