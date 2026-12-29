//! Postgres type strings that reach generated DDL.
//!
//! The schema carries raw Postgres type strings (`pgType`, `elementType`, `geoType`) and the
//! generator pastes them into column definitions, casts and snapshot tables. A string that is not
//! a single type name can add constraints, columns or a second statement to the DDL, so this
//! module accepts only the Postgres type syntax the schema supports and reports the field and the
//! value it refuses.

use anyhow::{bail, Result};

use super::accessors::field_annotations;
use super::ast::{scalar_of, FieldAst};

/// The longest type string accepted. Real declarations are tens of bytes; anything longer is a
/// mistake or an attempt to smuggle SQL past a check.
const MAX_TYPE_LEN: usize = 128;

/// The Postgres multi-word type names the schema supports, lower case and separated by one space.
const MULTI_WORD_TYPES: &[&str] = &[
    "double precision",
    "character varying",
    "char varying",
    "bit varying",
    "timestamp with time zone",
    "timestamp without time zone",
    "time with time zone",
    "time without time zone",
    "interval year",
    "interval month",
    "interval day",
    "interval hour",
    "interval minute",
    "interval second",
    "interval year to month",
    "interval day to hour",
    "interval day to minute",
    "interval day to second",
    "interval hour to minute",
    "interval hour to second",
    "interval minute to second",
];

/// Refuses a `pgType` / `elementType` bearer that is not a single Postgres type name.
///
/// Accepts built-ins (`TEXT`, `TIMESTAMP WITH TIME ZONE`), modifiers (`NUMERIC(19,4)`,
/// `GEOGRAPHY(POINT,4326)`), arrays (`TEXT[]`, `VARCHAR(20)[]`), schema-qualified names
/// (`myschema.my_type`) and plain plugin types (`CITEXT`). Refuses anything carrying a statement
/// separator, quote, comment marker, control character or extra SQL keyword.
pub fn validate_pg_type(raw: &str) -> Result<()> {
    let text = raw.trim();
    if text.is_empty() {
        bail!("is empty");
    }
    if text.len() > MAX_TYPE_LEN {
        bail!("is longer than {MAX_TYPE_LEN} bytes");
    }
    if text.chars().any(char::is_control) {
        bail!("contains a control character");
    }
    if let Some(bad) = text.chars().find(|c| !is_type_char(*c)) {
        bail!("contains {bad:?}, which is not allowed in a Postgres type name");
    }

    let tokens = tokenize(text)?;
    let tokens = strip_array_suffix(&tokens);
    if tokens.is_empty() {
        bail!("is not a type name");
    }

    if tokens.iter().any(|t| *t == Tok::Punct('.')) {
        validate_qualified(&tokens)
    } else {
        validate_unqualified(&tokens)
    }
}

/// Refuses a geography subtype that is not one plain identifier: the generator writes it inside
/// `GEOGRAPHY(<subtype>, <srid>)`.
pub fn validate_geo_type(raw: &str) -> Result<()> {
    let text = raw.trim();
    if text.is_empty() {
        bail!("is empty");
    }
    if text.len() > 32 {
        bail!("is longer than 32 bytes");
    }
    let mut chars = text.chars();
    let starts = chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !starts || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!("must be one identifier of letters, digits and underscores");
    }
    Ok(())
}

/// Refuses every type string on `field`, naming what each one is, and its `geoType`.
pub fn validate_field(field: &FieldAst, context: &str) -> Result<()> {
    let annotations = &field_annotations(field).db;
    let mut types: Vec<(&str, &str)> = Vec::new();
    if !annotations.pg_type.is_empty() {
        types.push(("pgType", annotations.pg_type.as_str()));
    }
    if let Some(element) = annotations
        .element_type
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        types.push(("elementType", element));
    }
    if let Some(scalar) = scalar_of(field) {
        if !scalar.pg_type.is_empty() {
            types.push(("pgType", scalar.pg_type.as_str()));
        }
    }
    match field {
        FieldAst::Slug(f) => push_type(&mut types, "pgType", &f.pg_type),
        FieldAst::Enum(f) => push_type(&mut types, "pgType", &f.pg_type),
        FieldAst::Json(f) | FieldAst::Button(f) => push_type(&mut types, "pgType", &f.pg_type),
        FieldAst::Decimal(f) => push_type(&mut types, "pgType", &f.pg_type),
        FieldAst::Image(f) | FieldAst::File(f) => push_type(&mut types, "pgType", &f.pg_type),
        FieldAst::Geo(f) => {
            push_type(&mut types, "pgType", &f.pg_type);
            if let Err(why) = validate_geo_type(&f.geo_type) {
                bail!("{context}: geoType {:?} {why}", f.geo_type);
            }
        }
        FieldAst::Vector(f) => push_type(&mut types, "pgType", &f.pg_type),
        FieldAst::Array(f) => {
            if f.element_type.trim().is_empty() {
                bail!("{context}: elementType is empty");
            }
            push_type(&mut types, "elementType", &f.element_type);
        }
        FieldAst::Custom(f) => push_type(&mut types, "pgType", &f.pg_type),
        _ => {}
    }
    for (label, raw) in types {
        if let Err(why) = validate_pg_type(raw) {
            bail!("{context}: {label} {raw:?} {why}");
        }
    }
    Ok(())
}

fn push_type<'a>(types: &mut Vec<(&'a str, &'a str)>, label: &'a str, raw: &'a str) {
    if !raw.is_empty() && !types.iter().any(|(l, r)| *l == label && *r == raw) {
        types.push((label, raw));
    }
}

fn is_type_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ',' | '(' | ')' | '[' | ']' | ' ')
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Num(String),
    Punct(char),
}

fn tokenize(text: &str) -> Result<Vec<Tok>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b' ' => i += 1,
            b'(' | b')' | b',' | b'.' | b'[' | b']' => {
                tokens.push(Tok::Punct(c as char));
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                tokens.push(Tok::Num(text[start..i].to_string()));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push(Tok::Word(text[start..i].to_ascii_lowercase()));
            }
            _ => bail!("contains an unexpected character"),
        }
    }
    Ok(tokens)
}

/// Drops a trailing `[]`, `[10]` or repeated array suffix.
fn strip_array_suffix(tokens: &[Tok]) -> Vec<Tok> {
    let mut end = tokens.len();
    loop {
        if end < 2 || tokens[end - 1] != Tok::Punct(']') {
            break;
        }
        if end >= 3 && matches!(tokens[end - 2], Tok::Num(_)) && tokens[end - 3] == Tok::Punct('[')
        {
            end -= 3;
        } else if tokens[end - 2] == Tok::Punct('[') {
            end -= 2;
        } else {
            break;
        }
    }
    tokens[..end].to_vec()
}

fn validate_qualified(tokens: &[Tok]) -> Result<()> {
    let mut i = 0;
    if !matches!(tokens.get(i), Some(Tok::Word(_))) {
        bail!("must start with a type name");
    }
    i += 1;
    let mut parts = 1;
    while tokens.get(i) == Some(&Tok::Punct('.')) {
        i += 1;
        parts += 1;
        if parts > 3 {
            bail!("has more than three qualified parts");
        }
        if !matches!(tokens.get(i), Some(Tok::Word(_))) {
            bail!("has an empty qualified part");
        }
        i += 1;
    }
    if parts < 2 {
        bail!("has a misplaced dot");
    }
    if i < tokens.len() {
        if tokens[i] != Tok::Punct('(') {
            bail!("has trailing text after a qualified type name");
        }
        i = parse_modifier(tokens, i)?;
        if i != tokens.len() {
            bail!("has trailing text after a type modifier");
        }
    }
    Ok(())
}

fn validate_unqualified(tokens: &[Tok]) -> Result<()> {
    let mut words = Vec::new();
    let mut seen_modifier = false;
    let mut i = 0;
    while i < tokens.len() {
        match &tokens[i] {
            Tok::Word(word) => {
                words.push(word.clone());
                i += 1;
            }
            Tok::Punct('(') => {
                if seen_modifier {
                    bail!("has more than one type modifier");
                }
                seen_modifier = true;
                i = parse_modifier(tokens, i)?;
            }
            _ => bail!("has a misplaced symbol"),
        }
    }
    if words.is_empty() {
        bail!("is not a type name");
    }
    if words.len() == 1 {
        return Ok(());
    }
    let phrase = words.join(" ");
    if !MULTI_WORD_TYPES.contains(&phrase.as_str()) {
        bail!(
            "is not one of the supported multi-word types (DOUBLE PRECISION, TIMESTAMP WITH TIME ZONE, and the like)"
        );
    }
    Ok(())
}

/// The index just after the `)` closing the modifier opened at `open`. Its items are numbers or
/// words such as `POINT` in `GEOGRAPHY(POINT,4326)`, comma-separated.
fn parse_modifier(tokens: &[Tok], open: usize) -> Result<usize> {
    let mut i = open + 1;
    let mut item = false;
    while i < tokens.len() {
        match &tokens[i] {
            Tok::Punct(')') => {
                if !item {
                    bail!("has an empty or trailing comma in a type modifier");
                }
                return Ok(i + 1);
            }
            Tok::Punct(',') => {
                if !item {
                    bail!("has an empty item in a type modifier");
                }
                item = false;
                i += 1;
            }
            Tok::Word(_) | Tok::Num(_) => {
                if item {
                    bail!("has two items without a comma in a type modifier");
                }
                item = true;
                i += 1;
            }
            _ => bail!("has an unexpected symbol in a type modifier"),
        }
    }
    bail!("has an unclosed type modifier")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_types_are_accepted() {
        for valid in [
            "TEXT",
            "VARCHAR(20)",
            "NUMERIC(19,4)",
            "NUMERIC(10, 2)",
            "TEXT[]",
            "TEXT[][]",
            "VARCHAR(20)[]",
            "DOUBLE PRECISION",
            "TIMESTAMP WITH TIME ZONE",
            "TIMESTAMP(3) WITH TIME ZONE",
            "TIMESTAMPTZ",
            "vector(1536)",
            "GEOGRAPHY(POINT,4326)",
            "myschema.my_type",
            "public.my_type(10)",
            "CITEXT",
            "INTERVAL DAY TO SECOND(3)",
        ] {
            assert!(validate_pg_type(valid).is_ok(), "{valid}");
        }
    }

    #[test]
    fn sql_in_a_type_is_refused() {
        for invalid in [
            "",
            "TEXT; DROP TABLE platform_secret.secret; --",
            "TEXT\nDROP TABLE x",
            "TEXT /* comment */",
            "TEXT'",
            "TEXT\"",
            "TEXT DEFAULT 'x'",
            "TEXT, hack TEXT",
            "TEXT CHECK (true)",
            "TEXT NOT NULL",
            "TEXT) ; DROP TABLE x; --",
            "TEXT REFERENCES public.users(id)",
            "myschema.my_type; DROP TABLE x",
            "TEXT($fn$)",
        ] {
            assert!(validate_pg_type(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn a_geography_subtype_is_one_identifier() {
        assert!(validate_geo_type("point").is_ok());
        assert!(validate_geo_type("LINESTRING").is_ok());
        assert!(validate_geo_type("point); DROP TABLE x; --").is_err());
        assert!(validate_geo_type("POINT Z").is_err());
        assert!(validate_geo_type("").is_err());
    }
}
