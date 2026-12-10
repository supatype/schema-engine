//! What `database.ts` and the client augmentation say about JSON shapes and about the keys
//! between tables.
//!
//! Typing Cloud's content project with these files found both gaps: a `JSON<T>` column came out as
//! untyped `Json` although the schema declared `T`, and every table said `Relationships: []`, with
//! no junction tables at all, so `@supatype/client` could not type an embedded select and the
//! project declared every joined shape by hand.

use supatype_engine::generator::typescript::{augmentation, types};
use supatype_engine::parser;

fn schema() -> &'static str {
    r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Author",
      "annotations": { "db": { "tableName": "authors" } },
      "fields": {
        "id": { "kind": "uuid", "required": true, "primaryKey": true },
        "posts": { "kind": "relation", "cardinality": "hasMany", "target": "BlogPost" }
      }
    },
    {
      "name": "Tag",
      "annotations": { "db": { "tableName": "tags" } },
      "fields": {
        "id": { "kind": "serial", "required": true, "primaryKey": true },
        "posts": {
          "kind": "relation", "cardinality": "manyToMany", "target": "BlogPost",
          "through": "post_tags"
        }
      }
    },
    {
      "name": "BlogPost",
      "annotations": { "db": { "tableName": "blog_posts" } },
      "fields": {
        "id": { "kind": "uuid", "required": true, "primaryKey": true },
        "author": {
          "kind": "relation", "cardinality": "belongsTo", "target": "Author", "required": true
        },
        "features": {
          "kind": "json", "required": false, "localized": true,
          "tsType": "{ title: string; icon: string }[]"
        },
        "untyped": { "kind": "json", "required": false },
        "tags": {
          "kind": "relation", "cardinality": "manyToMany", "target": "Tag", "through": "post_tags"
        }
      }
    }
  ]
}"#
}

fn both() -> [String; 2] {
    let ast = parser::parse(schema()).expect("schema parses");
    [
        types::generate(&ast).expect("types generate"),
        augmentation::generate(&ast).expect("augmentation generates"),
    ]
}

/// The body of `table`'s entry, up to the next table, so an assertion cannot match a neighbour.
fn table<'a>(src: &'a str, name: &str) -> &'a str {
    let start = src
        .find(&format!(" {name}: {{\n"))
        .unwrap_or_else(|| panic!("no {name} table in:\n{src}"));
    let rest = &src[start..];
    let end = rest[1..]
        .find("\n    }\n")
        .or_else(|| rest[1..].find("\n      }\n"))
        .unwrap_or(rest.len() - 1);
    &rest[..end + 1]
}

#[test]
fn a_json_column_keeps_the_shape_the_schema_declared() {
    let [db, aug] = both();
    assert!(
        db.contains("features: LocalizedValue<{ title: string; icon: string }[]> | null"),
        "{db}"
    );
    assert!(
        aug.contains("features: LocalizedValue<{ title: string; icon: string }[]> | null"),
        "{aug}"
    );
    assert!(
        db.contains("untyped: Json | null"),
        "no tsType is any JSON:\n{db}"
    );
}

#[test]
fn a_belongs_to_is_a_relationship_on_the_table_holding_the_key() {
    for src in both() {
        let posts = table(&src, "blog_posts");
        assert!(posts.contains("columns: [\"author_id\"]"), "{posts}");
        assert!(posts.contains("referencedRelation: \"authors\""), "{posts}");
        assert!(posts.contains("referencedColumns: [\"id\"]"), "{posts}");
        assert!(posts.contains("isOneToOne: false"), "{posts}");
        assert!(
            table(&src, "authors").contains("Relationships: []"),
            "a hasMany holds no key:\n{src}"
        );
    }
}

/// The junction is a table PostgREST serves, and the one `tags:post_tags(tag:tags(*))` reads.
/// Its keys are typed like the primary keys they reference: `Tag` is keyed by a serial.
#[test]
fn a_many_to_many_emits_its_junction_table_once() {
    for src in both() {
        assert_eq!(src.matches(" post_tags: {").count(), 1, "{src}");
        let junction = table(&src, "post_tags");
        assert!(junction.contains("tag_id: number"), "{junction}");
        assert!(junction.contains("blog_post_id: string"), "{junction}");
        assert!(
            junction.contains("tag_id?: number"),
            "Update is optional:\n{junction}"
        );
        assert!(
            junction.contains("referencedRelation: \"tags\""),
            "{junction}"
        );
        assert!(
            junction.contains("referencedRelation: \"blog_posts\""),
            "{junction}"
        );
    }
}

/// A JSON column's declared shape survives the AST's own round trip, as `localized` does.
#[test]
fn json_shape_and_localization_survive_serialisation() {
    let ast = parser::parse(schema()).expect("schema parses");
    let json = serde_json::to_string(&ast).expect("serialises");
    let again = parser::parse(&json).expect("reparses");
    let out = types::generate(&again).expect("types generate");
    assert!(
        out.contains("features: LocalizedValue<{ title: string; icon: string }[]> | null"),
        "{out}"
    );
}

/// A JSON column's nullability is the column's, whatever shape `T` has. The conformance suite
/// declares `Optional<JSON<{ a: number }>>`; an object shape carries braces and `;`, and the
/// `| null` has to follow the whole of it in every mode, while a required one gets none.
#[test]
fn an_optional_json_object_shape_is_nullable_and_a_required_one_is_not() {
    let ast = parser::parse(
        r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Probe",
      "annotations": { "db": { "tableName": "probes" } },
      "fields": {
        "id": { "kind": "uuid", "required": true, "primaryKey": true },
        "loose": {
          "kind": "json", "required": false,
          "tsType": "{ a: number; inner: { b: string } }"
        },
        "strict": { "kind": "json", "required": true, "tsType": "{ a: number }" }
      }
    }
  ]
}"#,
    )
    .expect("schema parses");
    for src in [
        types::generate(&ast).expect("types generate"),
        augmentation::generate(&ast).expect("augmentation generates"),
    ] {
        let probes = table(&src, "probes");
        for line in [
            "loose: { a: number; inner: { b: string } } | null\n",
            "loose?: { a: number; inner: { b: string } } | null\n",
            "strict: { a: number }\n",
            "strict?: { a: number }\n",
        ] {
            assert!(
                probes.contains(line),
                "missing `{}` in:\n{probes}",
                line.trim()
            );
        }
        assert!(
            !probes.contains("strict: { a: number } | null"),
            "a required column is never null:\n{probes}"
        );
    }
}

/// `Membership` is keyed by (`org`, `seat`); `Assignment` declares `org` itself and links to it, so
/// the relation owns only `membership_seat`. `Tag` is many-to-many with `Membership`.
fn composite_schema() -> &'static str {
    r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Membership",
      "annotations": { "db": { "tableName": "membership" } },
      "fields": {
        "org": { "kind": "text", "required": true, "primaryKey": true, "naturalKey": true },
        "seat": { "kind": "text", "required": true, "primaryKey": true, "naturalKey": true },
        "tags": { "kind": "relation", "cardinality": "manyToMany", "target": "Tag" }
      }
    },
    {
      "name": "Tag",
      "annotations": { "db": { "tableName": "tag" } },
      "fields": { "id": { "kind": "uuid", "required": true, "primaryKey": true } }
    },
    {
      "name": "Assignment",
      "annotations": { "db": { "tableName": "assignment" } },
      "fields": {
        "id": { "kind": "uuid", "required": true, "primaryKey": true },
        "org": { "kind": "text", "required": true },
        "membership": {
          "kind": "relation", "cardinality": "belongsTo", "target": "Membership",
          "required": true,
          "annotations": { "db": { "foreignKeys": ["org", "membership_seat"] } }
        }
      }
    }
  ]
}"#
}

fn composite_both() -> [String; 2] {
    let ast = parser::parse(composite_schema()).expect("schema parses");
    [
        types::generate(&ast).expect("types generate"),
        augmentation::generate(&ast).expect("augmentation generates"),
    ]
}

#[test]
fn a_belongs_to_a_two_field_key_is_one_relationship_over_both_columns() {
    for src in composite_both() {
        let assignment = table(&src, "assignment");
        assert!(
            assignment.contains("columns: [\"org\", \"membership_seat\"]"),
            "{assignment}"
        );
        assert!(
            assignment.contains("referencedColumns: [\"org\", \"seat\"]"),
            "{assignment}"
        );
        assert!(
            assignment.contains("referencedRelation: \"membership\""),
            "{assignment}"
        );
        assert!(assignment.contains("isOneToOne: false"), "{assignment}");
    }
}

/// The link column the relation creates is typed from the target's key field and is required
/// because the relation is; `org` is the model's own field and appears once.
#[test]
fn the_link_column_is_typed_from_its_key_field_and_a_shared_one_appears_once() {
    for src in composite_both() {
        let assignment = table(&src, "assignment");
        assert!(
            assignment.contains("membership_seat: string"),
            "{assignment}"
        );
        assert!(
            assignment.contains("membership_seat?: string"),
            "{assignment}"
        );
        let org_lines = assignment
            .lines()
            .filter(|l| l.trim_start().starts_with("org"))
            .count();
        assert_eq!(
            org_lines, 3,
            "once in Row, Insert and Update:
{assignment}"
        );
    }
}

#[test]
fn a_composite_side_of_a_junction_has_one_column_per_key_field() {
    for src in composite_both() {
        let junction = table(&src, "membership_tag");
        assert!(junction.contains("membership_org: string"), "{junction}");
        assert!(junction.contains("membership_seat: string"), "{junction}");
        assert!(junction.contains("tag_id: string"), "{junction}");
        assert!(
            junction.contains("columns: [\"membership_org\", \"membership_seat\"]"),
            "{junction}"
        );
        assert!(
            junction.contains("referencedColumns: [\"org\", \"seat\"]"),
            "{junction}"
        );
        assert!(junction.contains("columns: [\"tag_id\"]"), "{junction}");
    }
}

/// What the CLI writes for the same schema. `relationships.txt` is copied from
/// `packages/cli/tests/fixtures/composite-relations/relationships.txt` in the monorepo, whose
/// `schema.ts` is the TypeScript source of `composite_relations_cli.json`. The two must agree.
#[test]
fn the_engine_writes_the_relationships_the_cli_writes() {
    let ast = parser::parse(include_str!("fixtures/composite_relations_cli.json"))
        .expect("schema parses");
    let expected =
        include_str!("fixtures/composite_relations_relationships.txt").replace("\r\n", "\n");
    // The CLI writes the client augmentation, so that is the text compared.
    for src in [augmentation::generate(&ast).expect("augmentation generates")] {
        let mut sections = Vec::new();
        for name in ["assignment", "badge_membership"] {
            let body = table(&src, name);
            let from = body
                .find("      Relationships: [")
                .expect("a Relationships block");
            let block = &body[from..];
            let to = block.find("\n      ]").expect("its end") + "\n      ]".len();
            sections.push(format!("{name}\n{}", &block[..to]));
        }
        let actual = sections.join("\n\n");
        assert_eq!(actual.trim_end(), expected.trim_end(), "{src}");
    }
}
