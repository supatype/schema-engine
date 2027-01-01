//! Evolution scenario tests, a Phase 1 requirement.
//!
//! Each test follows the pattern:
//!   1. Base DB state (simulates already-applied schema)
//!   2. New schema AST (simulates the desired change)
//!   3. Compute the diff
//!   4. Assert expected operations
//!
//! These are pure unit tests; no DB required.

use supatype_engine::{
    differ::{self, doctor, Operation},
    generator::{sql::migration, typescript::admin},
    introspector::{
        constraints::{DbConstraint, DbConstraintType},
        rls::DbRlsPolicy,
        tables::{DbColumn, DbTable},
    },
    parser,
    state::database_state::DatabaseState,
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn col(name: &str, data_type: &str) -> DbColumn {
    DbColumn {
        name: name.into(),
        data_type: data_type.into(),
        udt_name: data_type.into(),
        nullable: true,
        default: None,
        ordinal_position: 0,
        ..Default::default()
    }
}

fn fk(table: &str, col_name: &str, ftable: &str) -> DbConstraint {
    DbConstraint {
        table: table.into(),
        name: format!("{table}_{col_name}_fkey"),
        constraint_type: DbConstraintType::ForeignKey,
        columns: vec![col_name.into()],
        foreign_table: Some(ftable.into()),
        foreign_schema: None,
        foreign_columns: Some(vec!["id".into()]),
        check_expression: None,
        on_delete: Some("RESTRICT".into()),
        definition: None,
        comment: None,
        foreign_key_options: Some(Default::default()),
    }
}

// ─── Scenario 1: add_column_nullable ─────────────────────────────────────────

#[test]
fn test_add_column_nullable() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        },
        "excerpt": {
          "kind": "text",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("title", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let add_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::AddColumn { column, .. } if column == "excerpt"))
        .collect();
    assert_eq!(add_ops.len(), 1, "should add excerpt column");
    assert!(
        !diff.summary.is_destructive,
        "adding nullable column is safe"
    );
}

// ─── Scenario 2: drop_column ─────────────────────────────────────────────────

#[test]
fn test_drop_column() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![
                col("id", "uuid"),
                col("title", "text"),
                col("legacy_field", "text"),
            ],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let drop_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::DropColumn { column, .. } if column == "legacy_field"))
        .collect();
    assert_eq!(drop_ops.len(), 1, "should detect dropped column");
    assert!(
        diff.summary.is_destructive,
        "dropping a column is destructive"
    );
}

// ─── Scenario 3: rename_column ───────────────────────────────────────────────

/// A rename is declared (`renamedFrom`), never guessed from similar names (D1).
#[test]
fn test_declared_rename_column() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "body_content": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false,
              "renamedFrom": "body_text"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("body_text", "text")],
        }],
        // The ledger records `body_text` as ours: only a column that is ours is renamed.
        column_ownership: [(("posts".to_string(), "body_text".to_string()), true)].into(),
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let rename_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| {
            matches!(op, Operation::RenameColumn { from, to, .. }
            if from == "body_text" && to == "body_content")
        })
        .collect();
    assert_eq!(rename_ops.len(), 1, "should apply the declared rename");

    let drop_of_old: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::DropColumn { column, .. } if column == "body_text"))
        .collect();
    let add_of_new: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::AddColumn { column, .. } if column == "body_content"))
        .collect();
    assert!(
        drop_of_old.is_empty(),
        "must not emit DropColumn for the renamed column"
    );
    assert!(
        add_of_new.is_empty(),
        "must not emit AddColumn for the renamed column"
    );
}

/// A column the ledger does not record is someone else's (D4), so it is never the source of a
/// rename: a declaration naming `subtitel`, added by hand, is refused, and without one the similar
/// name is never taken for a rename (D1). With no ledger row at all (an upgraded database), the
/// last push's schema declaring the column is what makes it ours.
#[test]
fn test_rename_column_needs_a_column_that_is_ours() {
    let parse = |field: &str, renamed_from: &str| {
        parser::parse(&format!(
            r#"{{ "astVersion": 2, "models": [{{ "name": "Post",
                 "fields": {{
                   "id": {{ "kind": "uuid", "primaryKey": true, "required": true,
                            "annotations": {{ "db": {{ "pgType": "UUID", "unique": false }} }} }},
                   "{field}": {{ "kind": "text",
                            "annotations": {{ "db": {{ "pgType": "TEXT", "unique": false
                                                      {renamed_from} }} }} }} }},
                 "options": {{ "timestamps": false, "softDelete": false }},
                 "annotations": {{ "db": {{ "tableName": "posts", "indexes": [] }},
                                   "platform": {{ "access": {{}} }} }} }}] }}"#
        ))
        .unwrap()
    };
    let ast = |field: &str| parse(field, r#", "renamedFrom": "subtitel""#);
    let refused = |result: anyhow::Result<differ::DiffOutput>| {
        let message = format!("{:#}", result.expect_err("not ours to rename"));
        assert!(message.contains("is not Supatype's"), "{message}");
    };
    let mut db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("subtitel", "text")],
        }],
        ..DatabaseState::default()
    };
    let renames = |diff: &differ::DiffOutput| {
        diff.operations
            .iter()
            .filter(|op| matches!(op, Operation::RenameColumn { .. }))
            .count()
    };
    let adds_subtitle = |diff: &differ::DiffOutput| {
        diff.operations
            .iter()
            .any(|op| matches!(op, Operation::AddColumn { column, .. } if column == "subtitle"))
    };

    refused(differ::diff(&ast("subtitle"), &db));
    // Undeclared, the similar name is not a rename: `subtitle` is added beside it.
    let undeclared = differ::diff(&parse("subtitle", ""), &db).unwrap();
    assert_eq!(renames(&undeclared), 0, "{:?}", undeclared.operations);
    assert!(adds_subtitle(&undeclared), "{:?}", undeclared.operations);

    // An upgraded database: no row, but the last push declared it.
    let previous = parse("subtitel", "");
    let upgraded = differ::diff_with_previous(&ast("subtitle"), &db, Some(&previous)).unwrap();
    assert_eq!(renames(&upgraded), 1, "{:?}", upgraded.operations);
    assert!(!adds_subtitle(&upgraded), "{:?}", upgraded.operations);

    // A row decides over the previous schema: released means not ours.
    db.column_ownership = [(("posts".to_string(), "subtitel".to_string()), false)].into();
    refused(differ::diff_with_previous(
        &ast("subtitle"),
        &db,
        Some(&previous),
    ));

    // Adopted while undeclared (`adopt --key column:posts.subtitel`): recorded, but someone
    // else's column Supatype was told about, never the source of a rename.
    db.column_ownership = [(("posts".to_string(), "subtitel".to_string()), true)].into();
    let managed = differ::diff(&ast("subtitle"), &db).unwrap();
    assert_eq!(renames(&managed), 1, "{:?}", managed.operations);
    db.adopted_columns = [("posts".to_string(), "subtitel".to_string())].into();
    refused(differ::diff_with_previous(
        &ast("subtitle"),
        &db,
        Some(&previous),
    ));
}

// ─── Scenario 5: FK already exists, a no-op ───────────────────────────────────

#[test]
fn test_fk_already_exists_no_op() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "User",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "users",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "authorId": {
          "kind": "relation",
          "cardinality": "belongsTo",
          "target": "User",
          "onDelete": "cascade",
          "annotations": {
            "db": {
              "foreignKey": "author_id"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![
            // Use col_nn for PK: a real DB would never have a nullable PK
            DbTable {
                schema: "public".into(),
                name: "users".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![uuid_key(col_nn("id", "uuid"))],
            },
            DbTable {
                schema: "public".into(),
                name: "posts".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![uuid_key(col_nn("id", "uuid")), col("author_id", "uuid")],
            },
        ],
        constraints: vec![fk("posts", "author_id", "users")], // already applied
        // These models declare no access rules, so a fully-applied schema now
        // also has RLS enabled on them (deny-all default).
        rls_enabled_tables: vec!["users".into(), "posts".into()],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let fk_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::AddForeignKey { .. }))
        .collect();
    assert!(
        fk_ops.is_empty(),
        "FK already exists: must not emit AddForeignKey (idempotency)"
    );
    assert_eq!(
        diff.operations.len(),
        0,
        "fully-applied schema must produce empty diff"
    );
}

// ─── Scenario 7: new table with FK ───────────────────────────────────────────

#[test]
fn test_new_table_added() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "User",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "users",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "Profile",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "userId": {
          "kind": "relation",
          "cardinality": "belongsTo",
          "target": "User",
          "onDelete": "cascade",
          "annotations": {
            "db": {
              "foreignKey": "user_id"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "profiles",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "users".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let create_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::CreateTable { table, .. } if table == "profiles"))
        .collect();
    assert_eq!(create_ops.len(), 1, "should create profiles table");
}

// ─── Scenario 8: drop table ───────────────────────────────────────────────────

#[test]
fn test_drop_table_when_model_removed() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "User",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "users",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![
            DbTable {
                schema: "public".into(),
                name: "users".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("id", "uuid")],
            },
            DbTable {
                schema: "public".into(),
                name: "legacy_sessions".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("id", "uuid")],
            },
        ],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let drop_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::DropTable { table, .. } if table == "legacy_sessions"))
        .collect();
    assert_eq!(drop_ops.len(), 1, "should emit DropTable for removed model");
    assert!(
        diff.summary.is_destructive,
        "dropping a table is destructive"
    );
}

// ─── Scenario 9: junction table idempotency ──────────────────────────────────

#[test]
fn test_junction_table_not_recreated() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Student",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "courses": {
          "kind": "relation",
          "cardinality": "manyToMany",
          "target": "Course",
          "through": "enrollments"
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "students",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "Course",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "courses",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![
            DbTable {
                schema: "public".into(),
                name: "students".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("id", "uuid")],
            },
            DbTable {
                schema: "public".into(),
                name: "courses".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("id", "uuid")],
            },
            DbTable {
                schema: "public".into(),
                name: "enrollments".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("student_id", "uuid"), col("course_id", "uuid")],
            },
        ],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let jt_ops: Vec<_> = diff.operations.iter()
        .filter(|op| matches!(op, Operation::CreateJunctionTable { table, .. } if table == "enrollments"))
        .collect();
    assert!(
        jt_ops.is_empty(),
        "junction table already exists: must not recreate"
    );
}

#[test]
fn test_junction_table_not_dropped_as_orphan() {
    // Junction tables are not models; the removed-table pass must not treat them
    // as orphans when they are present in ast.junction_tables.
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Student",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "courses": {
          "kind": "relation",
          "cardinality": "manyToMany",
          "target": "Course",
          "through": "enrollments"
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "students", "indexes": [] },
        "platform": { "access": {} }
      }
    },
    {
      "name": "Course",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "courses", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![
            DbTable {
                schema: "public".into(),
                name: "students".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("id", "uuid")],
            },
            DbTable {
                schema: "public".into(),
                name: "courses".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("id", "uuid")],
            },
            DbTable {
                schema: "public".into(),
                name: "enrollments".into(),
                comment: Some("supatype:managed;kind=table".into()),
                columns: vec![col("student_id", "uuid"), col("course_id", "uuid")],
            },
        ],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let drops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::DropTable { table, .. } if table == "enrollments"))
        .collect();
    assert!(
        drops.is_empty(),
        "existing junction must not be dropped as an orphan table: {:?}",
        diff.operations
    );
}

// ─── Scenario 10: timestamps option idempotency ───────────────────────────────

#[test]
fn test_timestamps_option_idempotency() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": true,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![
                col("id", "uuid"),
                col("title", "text"),
                col("created_at", "timestamp with time zone"),
                col("updated_at", "timestamp with time zone"),
            ],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let ts_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| {
            matches!(op, Operation::AddColumn { column, .. }
            if column == "created_at" || column == "updated_at")
        })
        .collect();
    assert!(
        ts_ops.is_empty(),
        "timestamps already exist: must not add them again"
    );
}

// ─── Scenario 11: softDelete option idempotency ───────────────────────────────

#[test]
fn test_soft_delete_option_idempotency() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": true
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![
                col("id", "uuid"),
                col("deleted_at", "timestamp with time zone"),
            ],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::AddColumn { column, .. } if column == "deleted_at"))
        .collect();
    assert!(
        ops.is_empty(),
        "deleted_at already exists: must not add again"
    );
}

// ─── Scenario 13: rollback reverses CreateTable ───────────────────────────────

#[test]
fn test_rollback_reverses_create_table() {
    use supatype_engine::generator::sql::rollback;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let diff = differ::diff(&ast, &DatabaseState::default()).unwrap();
    let rollback_sql = rollback::generate(&diff, "public", &ast).unwrap();

    assert!(
        rollback_sql.contains("DROP TABLE IF EXISTS"),
        "rollback must drop the created table"
    );
    assert!(
        rollback_sql.contains("BEGIN;"),
        "rollback must be wrapped in transaction"
    );
    assert!(rollback_sql.contains("COMMIT;"), "rollback must commit");
}

// ─── Helpers (extended) ───────────────────────────────────────────────────────

fn col_nn(name: &str, udt: &str) -> DbColumn {
    DbColumn {
        name: name.into(),
        data_type: udt.into(),
        udt_name: udt.into(),
        nullable: false,
        default: None,
        ordinal_position: 0,
        ..Default::default()
    }
}

/// `column` holding the default a database gives a `UUID` key the schema generates, so a fixture of an
/// applied schema matches what the push would have left.
fn uuid_key(column: DbColumn) -> DbColumn {
    DbColumn {
        default: Some("gen_random_uuid()".into()),
        ..column
    }
}

// ─── Scenario 15: add_column_not_null_with_default ───────────────────────────

#[test]
fn test_add_column_not_null_with_default() {
    // Adding a NOT NULL column with a DEFAULT is safe: Postgres fills existing rows.
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "published": {
          "kind": "boolean",
          "required": true,
          "default": {
            "kind": "value",
            "value": false
          },
          "annotations": {
            "db": {
              "pgType": "BOOLEAN",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let add_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::AddColumn { column, .. } if column == "published"))
        .collect();
    assert_eq!(add_ops.len(), 1, "should add NOT NULL column with default");
    assert!(
        !diff.summary.is_destructive,
        "adding column with default is safe"
    );
}

#[test]
fn test_add_required_richtext_column_backfills_empty_lexical() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "someField": {
          "kind": "richText",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            },
            "platform": {
              "editor": "rich"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": true
      },
      "annotations": {
        "db": {
          "tableName": "_global_homepage",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "_global_homepage".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("ADD COLUMN \"someField\" JSONB NOT NULL DEFAULT"),
        "must backfill existing rows when adding required JSONB column"
    );
    assert!(
        sql.contains("'type', 'root'"),
        "richText backfill must use empty Lexical document"
    );
    assert!(
        sql.contains("ALTER COLUMN \"someField\" DROP DEFAULT"),
        "must drop transient DEFAULT after backfill"
    );
}

#[test]
fn test_alter_nullable_richtext_to_required_has_preflight_guard() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "someField": {
          "kind": "richText",
          "required": true,
          "annotations": {
            "db": { "pgType": "JSONB", "unique": false },
            "platform": { "editor": "rich" }
          }
        }
      },
      "options": { "timestamps": false, "softDelete": false, "singleton": true },
      "annotations": {
        "db": { "tableName": "_global_homepage", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "_global_homepage".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("someField", "jsonb")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("RAISE EXCEPTION"),
        "must guard against NULL rows before SET NOT NULL"
    );
    assert!(
        sql.contains("ALTER COLUMN \"someField\" SET NOT NULL"),
        "must tighten nullability after preflight guard"
    );
}

#[test]
fn test_add_required_richtext_column_with_string_default() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "someField": {
          "kind": "richText",
          "required": true,
          "default": {
            "kind": "value",
            "value": "Welcome to Elmside."
          },
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            },
            "platform": {
              "editor": "rich"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": true
      },
      "annotations": {
        "db": {
          "tableName": "_global_homepage",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "_global_homepage".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![uuid_key(col("id", "uuid"))],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("ADD COLUMN \"someField\" JSONB NOT NULL DEFAULT"),
        "required RichText with schema default must emit DEFAULT on ADD COLUMN"
    );
    assert!(
        sql.contains("'text', 'Welcome to Elmside.'"),
        "plain string default must become Lexical paragraph text, not raw TEXT default"
    );
    assert!(
        !sql.contains("DROP DEFAULT"),
        "persistent schema default must not be dropped after backfill"
    );
}

#[test]
fn test_richtext_lexical_object_default_sql() {
    use supatype_engine::generator::sql::column_conversion::rich_text_default_sql;
    use supatype_engine::parser::ast::DefaultValueAst;

    let lexical = serde_json::json!({
        "root": {
            "type": "root",
            "version": 1,
            "children": []
        }
    });
    let sql = rich_text_default_sql(&DefaultValueAst::Value { value: lexical }).unwrap();
    assert!(sql.ends_with("::jsonb"));
    assert!(sql.contains("\"root\""));
}

// ─── Scenario 16: change_column_type_safe ────────────────────────────────────

#[test]
fn test_change_column_type_safe_widening() {
    // Widening int2 → BIGINT is a safe AlterColumn.
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Counter",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "value": {
          "kind": "bigInt",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "BIGINT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "counters",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "counters".into(),
            comment: Some("supatype:managed;kind=table".into()),
            // DB has value as SMALLINT (int2); id is PK so NOT NULL
            columns: vec![col_nn("id", "uuid"), col("value", "int2")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let alter_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::AlterColumn { column, .. } if column == "value"))
        .collect();
    assert_eq!(
        alter_ops.len(),
        1,
        "should emit AlterColumn for type widening"
    );

    // Safe widening must not be destructive
    assert!(
        !diff.summary.is_destructive,
        "safe type widening must not be destructive"
    );
}

// ─── Scenario 17: change_column_type_lossy ───────────────────────────────────

#[test]
fn test_change_column_type_lossy() {
    // Narrowing bigint → integer is a cautious type change (may lose data).
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Counter",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "value": {
          "kind": "integer",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "INTEGER",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "counters",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "counters".into(),
            comment: Some("supatype:managed;kind=table".into()),
            // DB has value as BIGINT (int8), narrowing to int4; id is PK so NOT NULL
            columns: vec![col_nn("id", "uuid"), col("value", "int8")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let alter_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| matches!(op, Operation::AlterColumn { column, .. } if column == "value"))
        .collect();
    assert_eq!(
        alter_ops.len(),
        1,
        "should emit AlterColumn for lossy type change"
    );
    assert_eq!(
        diff.summary.cautious, 1,
        "lossy type change must be classified cautious"
    );
}

// ─── Scenario 18: add_not_null to existing column ────────────────────────────

#[test]
fn test_add_not_null_to_existing_nullable_column() {
    // Making an existing nullable column NOT NULL is cautious (pre-flight guard needed).
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            // id is PK (NOT NULL); title is currently nullable
            columns: vec![col_nn("id", "uuid"), col("title", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let alter_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| {
            matches!(op, Operation::AlterColumn { column, changes, .. }
            if column == "title" && changes.get("nullability").is_some())
        })
        .collect();
    assert_eq!(
        alter_ops.len(),
        1,
        "should emit AlterColumn for NULL → NOT NULL change"
    );
    assert_eq!(diff.summary.cautious, 1, "NULL → NOT NULL must be cautious");
}

// ─── Scenario 19: drop_not_null from existing column ─────────────────────────

#[test]
fn test_drop_not_null_from_existing_column() {
    // Making an existing NOT NULL column nullable is safe.
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            // id is PK (NOT NULL); title is NOT NULL in DB, schema wants nullable
            columns: vec![col_nn("id", "uuid"), col_nn("title", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let alter_ops: Vec<_> = diff
        .operations
        .iter()
        .filter(|op| {
            matches!(op, Operation::AlterColumn { column, changes, .. }
            if column == "title" && changes.get("nullability").is_some())
        })
        .collect();
    assert_eq!(
        alter_ops.len(),
        1,
        "should emit AlterColumn to drop NOT NULL"
    );
    // Dropping NOT NULL is safe
    assert!(!diff.summary.is_destructive, "dropping NOT NULL is safe");
    assert_eq!(
        diff.summary.cautious, 0,
        "dropping NOT NULL must not be cautious"
    );
}

// ─── Scenario 20: alter_column SQL includes pre-flight NULL guard ─────────────

#[test]
fn test_alter_column_not_null_sql_has_preflight_guard() {
    use supatype_engine::generator::sql::migration;

    // Schema wants title to be NOT NULL
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            // id is PK (NOT NULL); title is nullable → schema wants NOT NULL
            columns: vec![col_nn("id", "uuid"), col("title", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    // Use force=true so the cautious op passes the guard in migration::generate
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("RAISE EXCEPTION"),
        "SQL must include pre-flight NULL check guard"
    );
    assert!(
        sql.contains("SET NOT NULL"),
        "SQL must contain SET NOT NULL"
    );
}

// ─── Scenario 21: alter_column rollback reverses nullability ──────────────────

#[test]
fn test_alter_column_rollback_reverses_nullability() {
    use supatype_engine::generator::sql::rollback;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            // id is PK (NOT NULL); title is nullable → schema wants NOT NULL → rollback drops NOT NULL
            columns: vec![col_nn("id", "uuid"), col("title", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let rollback_sql = rollback::generate(&diff, "public", &ast).unwrap();

    // Rollback of NOT NULL should emit DROP NOT NULL
    assert!(
        rollback_sql.contains("DROP NOT NULL"),
        "rollback must restore nullable state"
    );
}

// ─── Scenario 22: fresh model with access.authenticated ──────────────────────

#[test]
fn test_rls_fresh_model_authenticated() {
    // A brand-new model with read access.authenticated → EnableRls + CreateRlsPolicy
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {
            "read": {
              "type": "authenticated"
            }
          }
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();

    // RLS (Phase 4.8) and the policy (Phase 4.7b) are desired objects the reconcile creates.
    let desired = supatype_engine::desired::desired_objects(&ast, "public").unwrap();
    assert!(
        desired.iter().any(|o| {
            o.key.kind == supatype_engine::introspector::fingerprint::ObjectKind::RlsAttributes
                && o.key.parent == "posts"
        }),
        "RLS must be desired on posts"
    );
    let select = desired.iter().find(|o| {
        o.key.kind == supatype_engine::introspector::fingerprint::ObjectKind::Policy
            && o.key.parent == "posts"
            && o.key.name == "posts_select"
    });
    assert!(
        select.is_some_and(|o| o.create_sql.contains("_supatype.jwt_uid()")),
        "posts_select must be desired with the authenticated rule"
    );

    assert!(!diff.summary.is_destructive, "RLS enable is safe");
}

// ─── Scenario 23: access.any([owner, role]) OR expression ────────────────────

#[test]
fn test_rls_any_rule_generates_or_expression() {
    use supatype_engine::generator::sql::rls::access_rule_to_expr;
    use supatype_engine::parser::ast::AccessRule;

    // access.any([owner("user_id"), role(["admin"])]) should produce an OR-joined expression.
    let rule = AccessRule::Any {
        rules: vec![
            AccessRule::Owner {
                field: "user_id".to_string(),
            },
            AccessRule::Role {
                roles: vec!["admin".to_string()],
            },
        ],
    };

    let model = supatype_engine::parser::ast::ModelAst {
        name: "Test".to_string(),
        fields: indexmap::IndexMap::new(),
        options: Default::default(),
        annotations: Default::default(),
    };
    let ast = supatype_engine::parser::ast::SchemaAst {
        ast_version: 2,
        models: vec![model.clone()],
        junction_tables: vec![],
        storage_buckets: vec![],
        locales: vec![],
        default_locale: None,
        plugins: vec![],
        sso: None,
        channels: vec![],
        topics: vec![],
        queues: vec![],
        emails: vec![],
        realtime: None,
        publishing: None,
        warnings: vec![],
        rename_journal: Vec::new(),
        recorded_names: Default::default(),
        mcp_tools: Vec::new(),
        studio: Default::default(),
    };
    let expr = access_rule_to_expr(&ast, &model, &rule, "public");
    assert!(expr.contains("OR"), "any() rule must produce OR expression");
    assert!(
        expr.contains("_supatype.jwt_uid()"),
        "owner clause must reference the uid reader"
    );
    assert!(
        expr.contains("_supatype.jwt_role()"),
        "role clause must reference the role reader"
    );
    assert!(expr.contains("admin"), "role clause must include role name");
}

// ─── Scenario 25: model loses access rules → warning ─────────────────────────

#[test]
fn test_rls_removed_access_rules_warns() {
    // Schema no longer has access rules; DB has an existing policy. The differ warns that the
    // table is deny-all; dropping the policy is the reconcile's (`policy_ledger_tests`).
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid")],
        }],
        rls_policies: vec![DbRlsPolicy {
            table: "posts".into(),
            name: "posts_select".into(),
            command: "r".into(),
            permissive: true,
            using_expr: Some("auth.uid() IS NOT NULL".into()),
            check_expr: None,
            managed: true,
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();

    assert!(
        !diff.warnings.is_empty(),
        "should emit warning when RLS policies removed"
    );
    assert!(
        diff.warnings.iter().any(|w| w.contains("posts")),
        "warning must mention the affected table"
    );
}

// ─── Scenario 26: RLS generator output, FORCE RLS + correct naming ───────────

#[test]
fn test_rls_generator_output_force_rls_and_policy_naming() {
    use supatype_engine::generator::sql::rls;

    // `User` is keyed by a `SupatypeAuthUserId`, which the CLI marks: a post's owner relation has to
    // reach a user model or an owned one (O1).
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "User",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false,
              "authUserId": true
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "users",
          "indexes": []
        },
        "platform": {
          "access": {
            "read": {
              "type": "authenticated"
            },
            "create": {
              "type": "authenticated"
            },
            "update": {
              "type": "authenticated"
            },
            "delete": {
              "type": "authenticated"
            }
          }
        }
      }
    },
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "userId": {
          "kind": "relation",
          "cardinality": "belongsTo",
          "target": "User",
          "onDelete": "cascade",
          "annotations": {
            "db": {
              "foreignKey": "user_id"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {
            "read": {
              "type": "authenticated"
            },
            "create": {
              "type": "authenticated"
            },
            "update": {
              "type": "owner",
              "field": "userId"
            },
            "delete": {
              "type": "owner",
              "field": "userId"
            }
          }
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let sql = rls::generate(&ast, "public").unwrap();

    assert!(sql.contains("ENABLE ROW LEVEL SECURITY"), "must enable RLS");
    assert!(sql.contains("FORCE ROW LEVEL SECURITY"), "must force RLS");

    // Policy naming: {table}_{operation}, no _policy suffix
    assert!(
        sql.contains("\"posts_select\""),
        "select policy must be named posts_select"
    );
    assert!(
        sql.contains("\"posts_insert\""),
        "insert policy must be named posts_insert"
    );
    assert!(
        sql.contains("\"posts_update\""),
        "update policy must be named posts_update"
    );
    assert!(
        sql.contains("\"posts_delete\""),
        "delete policy must be named posts_delete"
    );

    // INSERT uses WITH CHECK, not USING
    assert!(sql.contains("FOR INSERT"), "must have INSERT policy");
    assert!(
        sql.contains("WITH CHECK"),
        "INSERT policy must use WITH CHECK"
    );

    // UPDATE uses both USING and WITH CHECK
    assert!(sql.contains("FOR UPDATE"), "must have UPDATE policy");
}

// ─── Scenario 27: image field → resolver infers storage bucket ────────────────

#[test]
fn test_storage_resolver_infers_bucket_from_image_field() {
    // An image field with bucket "posts_avatar" should produce one StorageBucketAst.
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "avatar": {
          "kind": "image",
          "required": false,
          "bucket": "posts_avatar",
          "annotations": {
            "db": {
              "pgType": "JSONB"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    assert_eq!(
        ast.storage_buckets.len(),
        1,
        "should infer one storage bucket"
    );
    assert_eq!(
        ast.storage_buckets[0].id, "posts_avatar",
        "bucket id must match field declaration"
    );
}

// ─── Scenario 28: storage generator emits schema DDL + bucket upsert ─────────

#[test]
fn test_storage_generator_emits_ddl_and_bucket_upsert() {
    use supatype_engine::generator::sql::storage;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "avatar": {
          "kind": "image",
          "required": false,
          "bucket": "posts_avatar",
          "annotations": {
            "db": {
              "pgType": "JSONB"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let sql = storage::generate(&ast).unwrap();

    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS storage.buckets"),
        "must create storage.buckets"
    );
    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS storage.objects"),
        "must create storage.objects"
    );
    assert!(sql.contains("posts_avatar"), "must upsert the bucket by id");
    // The field names no mode, so an existing bucket keeps whatever it was given at runtime.
    assert!(
        sql.contains("ON CONFLICT (id) DO NOTHING"),
        "an existing bucket the schema names nothing about is left alone"
    );
}

// ─── Scenario 29: storage RLS inherits model read access rule ────────────────

#[test]
fn test_storage_rls_inherits_model_read_access_rule() {
    use supatype_engine::generator::sql::storage;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "avatar": {
          "kind": "image",
          "required": false,
          "bucket": "posts_avatar",
          "annotations": {
            "db": {
              "pgType": "JSONB"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {
            "read": {
              "type": "authenticated"
            }
          }
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    // Row-level security from the storage layer, the policies from the reconcile (Phase 4.7b).
    let sql = storage::generate(&ast).unwrap() + &storage::bucket_policies_sql(&ast);

    assert!(
        sql.contains("ENABLE ROW LEVEL SECURITY"),
        "must enable RLS on storage.objects"
    );
    assert!(
        sql.contains("(SELECT _supatype.jwt_uid()) IS NOT NULL"),
        "select policy must inherit authenticated rule"
    );
    assert!(
        sql.contains("CREATE POLICY \"posts_posts_avatar_sel\""),
        "select policy must be named <table>_<bucket>_sel"
    );
    // The model declares only a read rule, so uploads and deletes are refused, as a model's own
    // table refuses what it does not declare. These names used to appear only in the drops.
    for name in [
        "posts_posts_avatar_ins",
        "posts_posts_avatar_upd",
        "posts_posts_avatar_del",
    ] {
        assert!(!sql.contains(name), "{name} granted without a rule:\n{sql}");
    }
}

// ─── Scenario 30: two fields with same bucket name → deduplicated ─────────────

#[test]
fn test_storage_resolver_deduplicates_same_bucket() {
    // Two image fields pointing to the same bucket should produce only one StorageBucketAst.
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "cover": {
          "kind": "image",
          "required": false,
          "bucket": "posts_images",
          "annotations": {
            "db": {
              "pgType": "JSONB"
            }
          }
        },
        "thumb": {
          "kind": "image",
          "required": false,
          "bucket": "posts_images",
          "annotations": {
            "db": {
              "pgType": "JSONB"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    assert_eq!(
        ast.storage_buckets.len(),
        1,
        "duplicate bucket name must be deduplicated to one entry"
    );
    assert_eq!(ast.storage_buckets[0].id, "posts_images");
}

// ─── Scenario 31: singleton model appears in globals, not models ──────────────

#[test]
fn test_admin_singleton_in_globals() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "SiteSettings",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "siteName": {
          "kind": "text",
          "required": true,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": true
      },
      "annotations": {
        "db": {
          "tableName": "site_settings",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    let models = config["models"].as_array().unwrap();
    let globals = config["globals"].as_array().unwrap();

    assert_eq!(models.len(), 1, "only non-singleton models in models array");
    assert_eq!(models[0]["name"], "Post");

    assert_eq!(globals.len(), 1, "singleton model appears in globals array");
    assert_eq!(globals[0]["name"], "SiteSettings");
    assert_eq!(globals[0]["singleton"], true);
}

// ─── Scenario 32: enum field has widget "select" and enumValues ───────────────

#[test]
fn test_admin_enum_field_widget() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "status": {
          "kind": "enum",
          "required": true,
          "values": [
            "draft",
            "published",
            "archived"
          ],
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "ENUM",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    let fields = config["models"][0]["fields"].as_array().unwrap();
    let status_field = fields.iter().find(|f| f["name"] == "status").unwrap();

    assert_eq!(
        status_field["widget"], "select",
        "enum fields must use select widget"
    );
    let enum_values = status_field["options"]["values"].as_array().unwrap();
    assert_eq!(enum_values.len(), 3);
    assert!(enum_values.iter().any(|v| v == "draft"));
    assert!(enum_values.iter().any(|v| v == "published"));
}

// ─── Scenario 33: belongsTo relation has widget "relationPicker" with target ──

#[test]
fn test_admin_belongs_to_relation_picker() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "User",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "users",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "author": {
          "kind": "relation",
          "cardinality": "belongsTo",
          "target": "User",
          "onDelete": "RESTRICT",
          "annotations": {
            "db": {
              "foreignKey": "author_id"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    let post_model = config["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "Post")
        .unwrap();
    let fields = post_model["fields"].as_array().unwrap();
    let author_field = fields.iter().find(|f| f["name"] == "author_id").unwrap();

    assert_eq!(author_field["widget"], "relation");
    assert_eq!(author_field["options"]["target"], "users");
    assert_eq!(author_field["options"]["cardinality"], "belongsTo");
    assert_eq!(author_field["options"]["foreignKey"], "author_id");
    assert_eq!(
        author_field["showInList"], true,
        "belongsTo should show in list"
    );
}

// ─── Scenario 34: navigation has Content group with non-singleton models ──────

#[test]
fn test_admin_navigation_content_group() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "Category",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "categories",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "Config",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": true
      },
      "annotations": {
        "db": {
          "tableName": "config",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    let nav = config["navigation"].as_array().unwrap();
    let content_group = nav.iter().find(|g| g["group"] == "Content").unwrap();
    let settings_group = nav.iter().find(|g| g["group"] == "Settings").unwrap();

    let content_items = content_group["items"].as_array().unwrap();
    assert_eq!(
        content_items.len(),
        2,
        "Content group has both non-singleton models"
    );
    assert!(content_items.iter().any(|i| i["model"] == "posts"));
    assert!(content_items.iter().any(|i| i["model"] == "categories"));

    let settings_items = settings_group["items"].as_array().unwrap();
    assert_eq!(settings_items.len(), 1);
    assert_eq!(settings_items[0]["global"], "config");
}

// ─── Scenario 35: localized field appears with localized:true in admin config ─

#[test]
fn test_admin_localized_field_in_config() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "localized": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ],
  "locales": [
    "en",
    "fr"
  ],
  "defaultLocale": "en"
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    // Localization config should reflect schema locales
    assert_eq!(config["localization"]["defaultLocale"], "en");
    let locales = config["localization"]["locales"].as_array().unwrap();
    assert!(locales.iter().any(|l| l == "en"));
    assert!(locales.iter().any(|l| l == "fr"));

    let fields = config["models"][0]["fields"].as_array().unwrap();
    let title_field = fields.iter().find(|f| f["name"] == "title").unwrap();
    assert_eq!(
        title_field["localized"], true,
        "localized field must have localized:true in config"
    );
    assert_eq!(title_field["defaultLocale"], "en");
}

// ─── Scenario 36: blocks field has widget "blocks" with definitions ──────

#[test]
fn test_admin_blocks_field_widget() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Page",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "content": {
          "kind": "blocks",
          "required": false,
          "blocks": [
            {
              "name": "hero",
              "label": "Hero Banner",
              "icon": null,
              "fields": {
                "heading": {
                  "kind": "text",
                  "pgType": "TEXT",
                  "required": true,
                  "unique": false,
                  "localized": false
                },
                "subheading": {
                  "kind": "text",
                  "pgType": "TEXT",
                  "required": false,
                  "unique": false,
                  "localized": false
                }
              }
            },
            {
              "name": "richtext",
              "label": null,
              "icon": null,
              "fields": {
                "body": {
                  "kind": "richText",
                  "pgType": "JSONB",
                  "required": true,
                  "unique": false,
                  "localized": false
                }
              }
            }
          ],
          "annotations": {
            "db": {
              "index": true
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "pages",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    let fields = config["models"][0]["fields"].as_array().unwrap();
    let content_field = fields.iter().find(|f| f["name"] == "content").unwrap();

    assert_eq!(content_field["widget"], "blocks");
    assert_eq!(content_field["showInList"], false);

    let blocks = content_field["options"]["blockTypes"].as_array().unwrap();
    assert_eq!(blocks.len(), 2, "two block definitions");

    let hero = blocks.iter().find(|b| b["name"] == "hero").unwrap();
    assert_eq!(hero["label"], "Hero Banner");
    let hero_fields = hero["fields"].as_array().unwrap();
    assert!(hero_fields.iter().any(|f| f["name"] == "heading"));

    let richtext = blocks.iter().find(|b| b["name"] == "richtext").unwrap();
    let rt_fields = richtext["fields"].as_array().unwrap();
    assert!(rt_fields.iter().any(|f| f["widget"] == "richtext"));
}

// ─── Scenario 37: studio metadata basic model ────────────────────────────────

#[test]
fn test_studio_metadata_basic_model() {
    use supatype_engine::generator::studio;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let meta = studio::generate(&ast).unwrap();

    assert_eq!(meta["version"], 1);

    let models = meta["models"].as_array().unwrap();
    assert_eq!(models.len(), 1);
    assert_eq!(models[0]["name"], "Post");
    assert_eq!(models[0]["tableName"], "posts");
    assert_eq!(models[0]["singleton"], false);

    let fields = models[0]["fields"].as_array().unwrap();
    let id_field = fields.iter().find(|f| f["name"] == "id").unwrap();
    assert_eq!(id_field["kind"], "uuid");
    assert_eq!(id_field["primaryKey"], true);
    assert_eq!(id_field["required"], true);
}

// ─── Scenario 38: studio metadata stats ──────────────────────────────────────

#[test]
fn test_studio_metadata_stats() {
    use supatype_engine::generator::studio;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        },
        "author": {
          "kind": "relation",
          "cardinality": "belongsTo",
          "target": "User",
          "uniqueFk": false
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "User",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "email": {
          "kind": "email",
          "required": true,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": true
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "users",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let meta = studio::generate(&ast).unwrap();

    let stats = &meta["stats"];
    assert_eq!(stats["modelCount"], 2, "two models");
    assert_eq!(
        stats["fieldCount"], 5,
        "total field count across all models"
    );
    assert_eq!(stats["relationCount"], 1, "one relation field");
    assert_eq!(stats["junctionTableCount"], 0);
    assert_eq!(stats["bucketCount"], 0);
}

// ─── Scenario 39: studio metadata relation field ──────────────────────────────

#[test]
fn test_studio_metadata_relation_field() {
    use supatype_engine::generator::studio;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "User",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "users",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    },
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "author": {
          "kind": "relation",
          "cardinality": "belongsTo",
          "target": "User",
          "onDelete": "cascade",
          "onUpdate": "restrict",
          "uniqueFk": false
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let meta = studio::generate(&ast).unwrap();

    let post_model = meta["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == "Post")
        .unwrap();
    let fields = post_model["fields"].as_array().unwrap();
    let author = fields.iter().find(|f| f["name"] == "author").unwrap();

    assert_eq!(author["kind"], "relation");
    assert_eq!(author["cardinality"], "belongsTo");
    assert_eq!(author["target"], "User");
    // Both of the key's actions, as the schema spelled them.
    assert_eq!(author["onDelete"], "cascade");
    assert_eq!(author["onUpdate"], "restrict", "{author}");
}

// ─── Scenario 40: OpenAPI paths for basic model ───────────────────────────────

#[test]
fn test_openapi_paths_for_model() {
    use supatype_engine::generator::openapi;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let spec = openapi::generate(&ast).unwrap();

    assert_eq!(spec["openapi"], "3.0.0");

    let paths = spec["paths"].as_object().unwrap();
    assert!(
        paths.contains_key("/posts"),
        "collection path /posts must exist"
    );
    assert!(
        paths.contains_key("/posts/{id}"),
        "item path /posts/{{id}} must exist"
    );

    let collection = &spec["paths"]["/posts"];
    assert!(collection["get"].is_object(), "GET /posts must exist");
    assert!(collection["post"].is_object(), "POST /posts must exist");

    let item = &spec["paths"]["/posts/{id}"];
    assert!(item["get"].is_object(), "GET /posts/{{id}} must exist");
    assert!(item["patch"].is_object(), "PATCH /posts/{{id}} must exist");
    assert!(
        item["delete"].is_object(),
        "DELETE /posts/{{id}} must exist"
    );
}

// ─── Scenario 41: OpenAPI schema field type mapping ──────────────────────────

#[test]
fn test_openapi_schema_field_types() {
    use supatype_engine::generator::openapi;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        },
        "views": {
          "kind": "integer",
          "required": false,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "INTEGER",
              "unique": false
            }
          }
        },
        "active": {
          "kind": "boolean",
          "required": false,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "BOOLEAN",
              "unique": false
            }
          }
        },
        "createdAt": {
          "kind": "datetime",
          "required": false,
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "TIMESTAMPTZ",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let spec = openapi::generate(&ast).unwrap();

    let schema_props = &spec["components"]["schemas"]["Post"]["properties"];

    assert_eq!(schema_props["id"]["type"], "string");
    assert_eq!(schema_props["id"]["format"], "uuid");

    assert_eq!(schema_props["title"]["type"], "string");

    assert_eq!(schema_props["views"]["type"], "integer");
    assert_eq!(schema_props["views"]["format"], "int32");

    assert_eq!(schema_props["active"]["type"], "boolean");

    assert_eq!(schema_props["createdAt"]["type"], "string");
    assert_eq!(schema_props["createdAt"]["format"], "date-time");
}

// ─── Scenario 42: OpenAPI schema enum field ───────────────────────────────────

#[test]
fn test_openapi_schema_enum_field() {
    use supatype_engine::generator::openapi;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "status": {
          "kind": "enum",
          "required": true,
          "values": [
            "draft",
            "published",
            "archived"
          ],
          "localized": false,
          "annotations": {
            "db": {
              "pgType": "ENUM",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let spec = openapi::generate(&ast).unwrap();

    let schema_props = &spec["components"]["schemas"]["Post"]["properties"];

    assert_eq!(
        schema_props["status"]["type"], "string",
        "enum field must be type string"
    );

    let enum_values = schema_props["status"]["enum"].as_array().unwrap();
    assert_eq!(enum_values.len(), 3);
    assert!(enum_values.iter().any(|v| v == "draft"));
    assert!(enum_values.iter().any(|v| v == "published"));
    assert!(enum_values.iter().any(|v| v == "archived"));

    // status is required → must appear in required array
    let required = spec["components"]["schemas"]["Post"]["required"]
        .as_array()
        .unwrap();
    assert!(
        required.iter().any(|r| r == "status"),
        "required enum field must be in required array"
    );
}

// ─── Scenario 43: custom field type uses declared pgType in SQL migration ─────

#[test]
fn test_plugin_custom_field_sql() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Contact",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "phone": {
          "kind": "custom",
          "plugin": "@supatype/plugin-phone-field",
          "fieldType": "phone",
          "tsType": "string",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false,
              "index": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "contacts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ],
  "plugins": [
    {
      "name": "@supatype/plugin-phone-field",
      "version": "1.0.0",
      "pluginApi": 1,
      "pluginType": "fieldType"
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        ..DatabaseState::default()
    };
    let diff = differ::diff(&ast, &db).unwrap();

    let create_op = diff
        .operations
        .iter()
        .find(|op| matches!(op, Operation::CreateTable { table, .. } if table == "contacts"));
    assert!(
        create_op.is_some(),
        "CreateTable for contacts must be emitted"
    );

    let sql = migration::generate(&diff, false, "public", &ast).unwrap();
    // Custom field uses declared pgType (TEXT), not a built-in name
    assert!(
        sql.contains("\"phone\" TEXT NOT NULL"),
        "custom field must render with declared pgType"
    );
}

// ─── Scenario 44: custom field type uses declared tsType in TypeScript gen ────

#[test]
fn test_plugin_custom_field_typescript() {
    use supatype_engine::generator::typescript::types;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Contact",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "phone": {
          "kind": "custom",
          "plugin": "@supatype/plugin-phone-field",
          "fieldType": "phone",
          "tsType": "PhoneNumber",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false,
              "index": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "contacts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ],
  "plugins": [
    {
      "name": "@supatype/plugin-phone-field",
      "version": "1.0.0",
      "pluginApi": 1,
      "pluginType": "fieldType"
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let ts = types::generate(&ast).unwrap();

    assert!(
        ts.contains("phone: PhoneNumber"),
        "custom field must use declared tsType in generated TypeScript"
    );
}

// ─── Scenario 45: plugin with incompatible pluginApi emits warning ────────────

#[test]
fn test_plugin_version_mismatch_warning() {
    use supatype_engine::parser::resolver::SUPPORTED_PLUGIN_API;

    let api_version = SUPPORTED_PLUGIN_API + 1; // intentionally wrong
    let ast_json = format!(
        r#"{{
        "astVersion": 2,
        "models": [],
        "plugins": [
            {{ "name": "@community/supatype-paddle", "version": "2.0.0", "pluginApi": {api_version}, "pluginType": "provider" }}
        ]
    }}"#
    );

    let ast = parser::parse(&ast_json).unwrap();

    assert!(
        !ast.warnings.is_empty(),
        "incompatible pluginApi must produce a warning"
    );
    assert!(
        ast.warnings
            .iter()
            .any(|w| w.contains("@community/supatype-paddle")),
        "warning must reference the plugin name"
    );
    assert!(
        ast.warnings
            .iter()
            .any(|w| w.contains(&api_version.to_string())),
        "warning must include the declared incompatible version"
    );
}

// ─── Scenario 46: compatible plugin produces no version warning ───────────────

#[test]
fn test_plugin_compatible_version_no_warning() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [],
  "plugins": [
    {
      "name": "@supatype/plugin-phone-field",
      "version": "1.0.0",
      "pluginApi": 1,
      "pluginType": "fieldType"
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();

    let version_warnings: Vec<_> = ast
        .warnings
        .iter()
        .filter(|w| w.contains("pluginApi"))
        .collect();
    assert!(
        version_warnings.is_empty(),
        "compatible plugin must not produce version warnings"
    );
}

// ─── Scenario 47: custom field diff emits AddColumn with correct pgType ───────

#[test]
fn test_plugin_custom_field_diff() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Contact",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "phone": {
          "kind": "custom",
          "plugin": "@supatype/plugin-phone-field",
          "fieldType": "phone",
          "tsType": "string",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false,
              "index": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "contacts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ],
  "plugins": [
    {
      "name": "@supatype/plugin-phone-field",
      "version": "1.0.0",
      "pluginApi": 1,
      "pluginType": "fieldType"
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "contacts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();

    let add_phone = diff
        .operations
        .iter()
        .find(|op| matches!(op, Operation::AddColumn { column, .. } if column == "phone"));
    assert!(
        add_phone.is_some(),
        "should emit AddColumn for custom phone field"
    );
    assert!(!diff.summary.is_destructive, "adding custom field is safe");
}

// ─── Scenario 48: custom field in studio metadata has kind=custom ─────────────

#[test]
fn test_plugin_custom_field_studio_metadata() {
    use supatype_engine::generator::studio;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Contact",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "phone": {
          "kind": "custom",
          "plugin": "@supatype/plugin-phone-field",
          "fieldType": "phone",
          "tsType": "PhoneNumber",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false,
              "index": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "contacts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ],
  "plugins": [
    {
      "name": "@supatype/plugin-phone-field",
      "version": "1.0.0",
      "pluginApi": 1,
      "pluginType": "fieldType"
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let meta = studio::generate(&ast).unwrap();

    let fields = meta["models"][0]["fields"].as_array().unwrap();
    let phone_field = fields.iter().find(|f| f["name"] == "phone").unwrap();

    assert_eq!(phone_field["kind"], "custom");
    assert_eq!(phone_field["fieldType"], "phone");
    assert_eq!(phone_field["plugin"], "@supatype/plugin-phone-field");
    assert_eq!(phone_field["pgType"], "TEXT");
    assert_eq!(phone_field["tsType"], "PhoneNumber");
}

// ─── Phase 10: Multi-Language SDK & WASM ─────────────────────────────────────

fn simple_post_ast() -> &'static str {
    r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        },
        "score": {
          "kind": "integer",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "INTEGER",
              "unique": false
            }
          }
        },
        "active": {
          "kind": "boolean",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "BOOLEAN",
              "unique": false
            }
          }
        },
        "_timestamps": {
          "kind": "timestamps"
        }
      },
      "options": {
        "timestamps": true,
        "softDelete": false,
        "singleton": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#
}

// ─── Scenario 49: Python @dataclass with correct type annotations ─────────────

#[test]
fn test_sdk_python_dataclass() {
    use supatype_engine::generator::sdk;

    let ast = parser::parse(simple_post_ast()).unwrap();
    let out = sdk::generate(&ast, "python").unwrap();

    assert!(
        out.contains("@dataclass"),
        "Python output must use @dataclass decorator"
    );
    assert!(
        out.contains("class Post:"),
        "Python output must define class Post"
    );
    assert!(
        out.contains("from dataclasses import dataclass"),
        "Python output must import dataclass"
    );
    assert!(
        out.contains(": str"),
        "required text field must use str type"
    );
    assert!(
        out.contains(": bool"),
        "required boolean field must use bool type"
    );
    assert!(
        out.contains("Optional[int]"),
        "optional integer field must use Optional[int]"
    );
    assert!(
        out.contains("Optional[datetime]"),
        "timestamp composite must emit Optional[datetime] fields"
    );
}

// ─── Scenario 50: Go struct with json tags ────────────────────────────────────

#[test]
fn test_sdk_go_struct_json_tags() {
    use supatype_engine::generator::sdk;

    let ast = parser::parse(simple_post_ast()).unwrap();
    let out = sdk::generate(&ast, "go").unwrap();

    assert!(
        out.contains("type Post struct {"),
        "Go output must define Post struct"
    );
    assert!(
        out.contains("package supatype"),
        "Go output must declare package"
    );
    assert!(
        out.contains("`json:\"title\"`"),
        "required field must have json tag without omitempty"
    );
    assert!(
        out.contains("`json:\"score,omitempty\"`"),
        "optional field must have omitempty json tag"
    );
    assert!(
        out.contains("Active bool"),
        "required boolean field must be bool"
    );
    assert!(
        out.contains("CreatedAt *time.Time"),
        "timestamps composite must add CreatedAt *time.Time"
    );
}

// ─── Scenario 51: PHP class with typed constructor properties ─────────────────

#[test]
fn test_sdk_php_typed_class() {
    use supatype_engine::generator::sdk;

    let ast = parser::parse(simple_post_ast()).unwrap();
    let out = sdk::generate(&ast, "php").unwrap();

    assert!(out.contains("<?php"), "PHP output must start with <?php");
    assert!(
        out.contains("class Post {"),
        "PHP output must define class Post"
    );
    assert!(
        out.contains("declare(strict_types=1)"),
        "PHP output must declare strict types"
    );
    assert!(
        out.contains("public readonly string $title"),
        "required string field must be typed string"
    );
    assert!(
        out.contains("public readonly ?int $score = null"),
        "optional int field must be ?int with null default"
    );
    assert!(
        out.contains("public readonly bool $active"),
        "required bool field must be typed bool"
    );
}

// ─── Scenario 52: Swift struct with Codable conformance ───────────────────────

#[test]
fn test_sdk_swift_codable_struct() {
    use supatype_engine::generator::sdk;

    let ast = parser::parse(simple_post_ast()).unwrap();
    let out = sdk::generate(&ast, "swift").unwrap();

    assert!(
        out.contains("import Foundation"),
        "Swift output must import Foundation"
    );
    assert!(
        out.contains("struct Post: Codable {"),
        "Swift output must define Post as Codable struct"
    );
    assert!(
        out.contains("var title: String"),
        "required String field must not be optional"
    );
    assert!(
        out.contains("var score: Int?"),
        "optional Int field must use optional type suffix"
    );
    assert!(
        out.contains("var active: Bool"),
        "required Bool field must not be optional"
    );
    assert!(
        out.contains("enum CodingKeys: String, CodingKey"),
        "Swift output must include CodingKeys enum"
    );
    assert!(
        out.contains("var createdAt: Date?"),
        "timestamps composite must add createdAt Date? field"
    );
}

// ─── Scenario 53: Kotlin data class with @Serializable ────────────────────────

#[test]
fn test_sdk_kotlin_data_class() {
    use supatype_engine::generator::sdk;

    let ast = parser::parse(simple_post_ast()).unwrap();
    let out = sdk::generate(&ast, "kotlin").unwrap();

    assert!(
        out.contains("package supatype.generated"),
        "Kotlin output must declare package"
    );
    assert!(
        out.contains("data class Post("),
        "Kotlin output must define Post as data class"
    );
    assert!(
        out.contains("val title: String"),
        "required String field must not be nullable"
    );
    assert!(
        out.contains("val score: Int? = null"),
        "optional Int field must be Int? with null default"
    );
    assert!(
        out.contains("val active: Boolean"),
        "required Boolean field must not be nullable"
    );
    assert!(
        out.contains("val createdAt: String? = null"),
        "timestamps composite must emit createdAt String?"
    );
}

// ─── Scenario 54: Dart class with fromJson/toJson ────────────────────────────

#[test]
fn test_sdk_dart_class_from_to_json() {
    use supatype_engine::generator::sdk;

    let ast = parser::parse(simple_post_ast()).unwrap();
    let out = sdk::generate(&ast, "dart").unwrap();

    assert!(
        out.contains("class Post {"),
        "Dart output must define class Post"
    );
    assert!(
        out.contains("factory Post.fromJson(Map<String, dynamic> json)"),
        "Dart output must have fromJson factory"
    );
    assert!(
        out.contains("Map<String, dynamic> toJson()"),
        "Dart output must have toJson method"
    );
    assert!(
        out.contains("final String title;"),
        "required String field must be final String"
    );
    assert!(
        out.contains("final int? score;"),
        "optional int field must be final int?"
    );
    assert!(
        out.contains("final bool active;"),
        "required bool field must be final bool"
    );
    assert!(
        out.contains("final DateTime? createdAt;"),
        "timestamps composite must add createdAt DateTime?"
    );
}

// ─── Scenario 55: Unknown language returns an error ──────────────────────────

#[test]
fn test_sdk_unknown_language_error() {
    use supatype_engine::generator::sdk;

    let ast = parser::parse(simple_post_ast()).unwrap();
    let result = sdk::generate(&ast, "brainfuck");

    assert!(result.is_err(), "unsupported language must return an Err");
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("brainfuck"),
        "error message must include the unknown language name"
    );
}

// ─── Scenario 56: wasm_parse returns valid resolved AST JSON ─────────────────

#[test]
fn test_wasm_parse_returns_ast_json() {
    use supatype_engine::wasm;

    let result = wasm::wasm_parse(simple_post_ast());

    let parsed: serde_json::Value =
        serde_json::from_str(&result).expect("wasm_parse must return valid JSON");
    assert!(
        parsed.get("error").is_none(),
        "wasm_parse must not return an error for valid input"
    );
    assert!(
        parsed["models"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "Post"),
        "wasm_parse AST must contain the Post model"
    );
}

// ─── Scenario 57: wasm_generate_typescript returns TypeScript interface ───────

#[test]
fn test_wasm_generate_typescript_interface() {
    use supatype_engine::wasm;

    let result = wasm::wasm_generate_typescript(simple_post_ast());

    assert!(
        !result.contains("\"error\""),
        "wasm_generate_typescript must not return an error JSON"
    );
    assert!(
        result.contains("export type Database"),
        "wasm_generate_typescript must emit Database root type"
    );
    assert!(
        result.contains("title: string"),
        "must include the title field typed as string"
    );
}

// ─── Scenario 58: SSO disabled → empty output ────────────────────────────────

#[test]
fn test_sso_disabled_produces_empty_output() {
    use supatype_engine::generator::sql::sso;
    use supatype_engine::parser::ast::SsoConfigAst;

    let cfg = SsoConfigAst {
        enabled: false,
        access_token_expiry_secs: 3600,
        refresh_token_expiry_days: 30,
        key_rotation_days: 90,
    };
    let sql = sso::generate(&cfg).unwrap();
    assert!(sql.is_empty(), "disabled SSO must produce no SQL");
}

// ─── Scenario 59: SSO enabled → creates _sso schema ─────────────────────────

#[test]
fn test_sso_enabled_creates_schema() {
    use supatype_engine::generator::sql::sso;
    use supatype_engine::parser::ast::SsoConfigAst;

    let cfg = SsoConfigAst {
        enabled: true,
        access_token_expiry_secs: 3600,
        refresh_token_expiry_days: 30,
        key_rotation_days: 90,
    };
    let sql = sso::generate(&cfg).unwrap();
    assert!(
        sql.contains("CREATE SCHEMA IF NOT EXISTS _sso"),
        "must create the _sso schema"
    );
}

// ─── Scenario 60: SSO enabled → creates oauth_clients table ──────────────────

#[test]
fn test_sso_enabled_creates_oauth_clients() {
    use supatype_engine::generator::sql::sso;
    use supatype_engine::parser::ast::SsoConfigAst;

    let cfg = SsoConfigAst {
        enabled: true,
        access_token_expiry_secs: 3600,
        refresh_token_expiry_days: 30,
        key_rotation_days: 90,
    };
    let sql = sso::generate(&cfg).unwrap();
    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS _sso.oauth_clients"),
        "must create oauth_clients table"
    );
    assert!(
        sql.contains("client_secret"),
        "oauth_clients must have client_secret column"
    );
    assert!(
        sql.contains("redirect_uris"),
        "oauth_clients must have redirect_uris column"
    );
    assert!(
        sql.contains("eligible_rules"),
        "oauth_clients must have eligible_rules JSONB column"
    );
}

// ─── Scenario 61: SSO enabled → creates oauth_consents table ─────────────────

#[test]
fn test_sso_enabled_creates_oauth_consents() {
    use supatype_engine::generator::sql::sso;
    use supatype_engine::parser::ast::SsoConfigAst;

    let cfg = SsoConfigAst {
        enabled: true,
        access_token_expiry_secs: 3600,
        refresh_token_expiry_days: 30,
        key_rotation_days: 90,
    };
    let sql = sso::generate(&cfg).unwrap();
    assert!(
        sql.contains("CREATE TABLE IF NOT EXISTS _sso.oauth_consents"),
        "must create oauth_consents table"
    );
    assert!(
        sql.contains("granted_at"),
        "oauth_consents must have granted_at column"
    );
    assert!(
        sql.contains("oauth_consents_user_client_unique"),
        "oauth_consents must have (user_id, client_id) unique constraint"
    );
}

// ─── Scenario 62: SSO enabled → RLS policies for user token ownership ────────

#[test]
fn test_sso_enabled_rls_policies() {
    use supatype_engine::generator::sql::sso;
    use supatype_engine::parser::ast::SsoConfigAst;

    let cfg = SsoConfigAst {
        enabled: true,
        access_token_expiry_secs: 3600,
        refresh_token_expiry_days: 30,
        key_rotation_days: 90,
    };
    let sql = sso::generate(&cfg).unwrap();
    assert!(
        sql.contains("ENABLE ROW LEVEL SECURITY"),
        "must enable RLS on user-facing tables"
    );
    assert!(
        sql.contains("oauth_access_tokens_select"),
        "must create select policy for access tokens"
    );
    assert!(
        sql.contains("oauth_consents_delete"),
        "must create delete policy for consents (revocation)"
    );
    assert!(
        sql.contains("user_id = (SELECT _supatype.jwt_uid())"),
        "RLS policies must scope to the authenticated user"
    );
}

// ─── Scenario 63: SSO config round-trips through JSON parse ──────────────────

#[test]
fn test_sso_config_parses_from_schema_json() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [],
  "sso": {
    "enabled": true,
    "accessTokenExpirySecs": 1800,
    "refreshTokenExpiryDays": 14,
    "keyRotationDays": 60
  }
}"#;

    let ast = parser::parse(ast_json).expect("schema with sso block must parse");
    let sso = ast.sso.expect("sso field must be present");
    assert!(sso.enabled, "sso.enabled must be true");
    assert_eq!(sso.access_token_expiry_secs, 1800);
    assert_eq!(sso.refresh_token_expiry_days, 14);
    assert_eq!(sso.key_rotation_days, 60);
}

// ─── Scenario: text → richText (plain TEXT to Lexical JSONB) ─────────────────

#[test]
fn test_alter_column_text_to_richtext_uses_lexical_wrap() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "story1_para1": {
          "kind": "richText",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            },
            "platform": {
              "editor": "rich"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "homepage",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "homepage".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("story1_para1", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("TYPE JSONB USING"),
        "must alter column type to JSONB with USING"
    );
    assert!(
        sql.contains("'type', 'root'"),
        "must wrap plain text as Lexical root document"
    );
    assert!(
        sql.contains("'text', \"story1_para1\"::text"),
        "must preserve existing plain text in Lexical text node"
    );
    assert!(
        !sql.contains("story1_para1\"::jsonb"),
        "must not use raw ::jsonb cast on plain text"
    );
}

// ─── Scenario: richText → text (Lexical JSONB back to plain TEXT) ─────────────

#[test]
fn test_alter_column_richtext_to_text_extracts_lexical_plain_text() {
    use supatype_engine::generator::sql::migration;

    let previous_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "story1_para1": {
          "kind": "richText",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            },
            "platform": {
              "editor": "rich"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "_global_homepage",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "story1_para1": {
          "kind": "text",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "TEXT",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "_global_homepage",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let previous = parser::parse(previous_json).unwrap();
    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "_global_homepage".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![
                col("id", "uuid"),
                DbColumn {
                    name: "story1_para1".into(),
                    data_type: "jsonb".into(),
                    udt_name: "jsonb".into(),
                    nullable: false,
                    default: None,
                    ordinal_position: 1,
                    ..Default::default()
                },
            ],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff_with_previous(&ast, &db, Some(&previous)).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("TYPE TEXT USING"),
        "must alter JSONB column to TEXT with USING"
    );
    assert!(
        sql.contains("jsonb_path_query"),
        "must extract Lexical text nodes in a pre-update, got:\n{sql}"
    );
    assert!(
        sql.contains("to_jsonb("),
        "pre-update must materialise plain text before ALTER TYPE"
    );
    assert!(
        !sql.contains("TYPE TEXT USING COALESCE((SELECT"),
        "subqueries are not allowed in ALTER COLUMN USING"
    );
    assert!(
        !sql.contains("->>'en'"),
        "must not treat Lexical JSONB as localized map"
    );
}

// ─── Scenario: json → richText (JSONB kind change, same PG type) ─────────────

#[test]
fn test_alter_column_json_to_richtext_migrates_jsonb_data() {
    use supatype_engine::generator::sql::migration;

    let previous_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "story1_para1": {
          "kind": "json",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "homepage",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Homepage",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "story1_para1": {
          "kind": "richText",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            },
            "platform": {
              "editor": "rich"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "homepage",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let previous = parser::parse(previous_json).unwrap();
    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "homepage".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("story1_para1", "jsonb")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff_with_previous(&ast, &db, Some(&previous)).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("UPDATE \"public\".\"homepage\""),
        "must UPDATE rows when PG type unchanged but kind changed"
    );
    assert!(
        sql.contains("'type', 'root'"),
        "must convert JSONB values to Lexical documents"
    );
    assert!(
        !sql.contains("TYPE JSONB"),
        "must not ALTER TYPE when column is already JSONB"
    );
}

// ─── Scenario: integer → richText (scalar to Lexical JSONB) ────────────────

#[test]
fn test_alter_column_integer_to_richtext_uses_lexical_wrap() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Counter",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "value": {
          "kind": "richText",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            },
            "platform": {
              "editor": "rich"
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "counter",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "counter".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("value", "int4")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(sql.contains("TYPE JSONB USING"));
    assert!(sql.contains("'type', 'root'"));
    assert!(sql.contains("\"value\"::text"));
    assert!(!sql.contains("\"value\"::jsonb"));
}

// ─── Column conversion: integer → json (typed to_jsonb) ─────────────────────

#[test]
fn test_alter_column_integer_to_json_uses_to_jsonb() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Counter",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "value": {
          "kind": "json",
          "required": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "counter",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "counter".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("value", "int4")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(sql.contains("TYPE JSONB USING to_jsonb(\"value\")"));
}

// ─── Column conversion: localization add ─────────────────────────────────────

#[test]
fn test_alter_column_localization_add_wraps_default_locale() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "title": {
          "kind": "text",
          "required": true,
          "localized": true,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "posts",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("title", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(sql.contains("jsonb_build_object('en'"));
}

// ─── Column conversion: unc castable → recreate column ───────────────────────

#[test]
fn test_geo_to_json_emits_recreate_column() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Place",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "loc": {
          "kind": "geo",
          "required": false,
          "geoType": "point",
          "srid": 4326,
          "annotations": {
            "db": {
              "pgType": "GEOGRAPHY",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "places",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let previous_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Place",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "loc": {
          "kind": "json",
          "required": false,
          "annotations": {
            "db": {
              "pgType": "JSONB",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "places",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let previous = parser::parse(previous_json).unwrap();
    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "places".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![
                col("id", "uuid"),
                DbColumn {
                    name: "loc".into(),
                    data_type: "jsonb".into(),
                    udt_name: "jsonb".into(),
                    nullable: true,
                    default: None,
                    ordinal_position: 2,
                    ..Default::default()
                },
            ],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff_with_previous(&ast, &db, Some(&previous)).unwrap();
    let recreate = diff
        .operations
        .iter()
        .any(|op| matches!(op, Operation::RecreateColumn { column, .. } if column == "loc"));
    assert!(
        recreate,
        "geo from jsonb should recreate column; got {:?}",
        diff.operations
    );
}

// ─── Array element type change detected ──────────────────────────────────────

#[test]
fn test_array_element_type_change_detected() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Tag",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {
            "kind": "genRandomUuid"
          },
          "annotations": {
            "db": {
              "pgType": "UUID",
              "unique": false
            }
          }
        },
        "names": {
          "kind": "array",
          "required": false,
          "annotations": {
            "db": {
              "elementType": "INTEGER",
              "unique": false
            }
          }
        }
      },
      "options": {
        "timestamps": false,
        "softDelete": false
      },
      "annotations": {
        "db": {
          "tableName": "tags",
          "indexes": []
        },
        "platform": {
          "access": {}
        }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "tags".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("names", "_text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let alter = diff
        .operations
        .iter()
        .any(|op| matches!(op, Operation::AlterColumn { column, .. } if column == "names"));
    assert!(alter, "text[] → integer[] should emit AlterColumn");
}

// ─── Managed objects: Keepsake slug unique regression ───────────────────────

fn managed_unique_constraint(table: &str, column: &str) -> DbConstraint {
    DbConstraint {
        table: table.into(),
        name: format!("{table}_{column}_key"),
        constraint_type: DbConstraintType::Unique,
        columns: vec![column.into()],
        foreign_table: None,
        foreign_schema: None,
        foreign_columns: None,
        check_expression: None,
        on_delete: None,
        definition: None,
        comment: Some(format!(
            "supatype:managed;kind=unique_constraint;table={table};fields={column};v=1"
        )),
        foreign_key_options: None,
    }
}

#[test]
fn test_drop_managed_slug_unique_when_removed_from_ast() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [{
    "name": "Album",
    "fields": {
      "id": { "kind": "uuid", "primaryKey": true, "required": true,
        "annotations": { "db": { "pgType": "UUID" } } },
      "owner_id": { "kind": "uuid", "required": true,
        "annotations": { "db": { "pgType": "UUID" } } },
      "slug": { "kind": "slug", "required": true, "from": "title",
        "annotations": { "db": { "pgType": "TEXT", "unique": false } } },
      "title": { "kind": "text", "required": true,
        "annotations": { "db": { "pgType": "TEXT" } } }
    },
    "options": {},
    "annotations": {
      "db": {
        "tableName": "album",
        "indexes": [{ "fields": ["owner_id", "slug"], "unique": true, "using": "btree" }]
      },
      "platform": { "access": {} }
    }
  }]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "album".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![
                col("id", "uuid"),
                col("owner_id", "uuid"),
                col("slug", "text"),
                col("title", "text"),
            ],
        }],
        constraints: vec![managed_unique_constraint("album", "slug")],
        indexes: vec![supatype_engine::introspector::indexes::DbIndex {
            table: "album".into(),
            name: "album_owner_id_slug_idx".into(),
            columns: vec!["owner_id".into(), "slug".into()],
            unique: true,
            method: "btree".into(),
            is_primary: false,
            expressions: None,
            predicate: None,
            definition: None,
            comment: Some(
                "supatype:managed;kind=unique_index;table=album;fields=owner_id,slug;v=1".into(),
            ),
            ..Default::default()
        }],
        ..DatabaseState::default()
    };

    // An older engine's stamp makes it ours (plan section 7), so the reconcile drops it (Phase 4.11).
    assert!(
        unique_drops(&ast, &db).contains(&"album_slug_key".to_string()),
        "expected the reconcile to drop the stamped album_slug_key"
    );
}

/// The unique constraints the reconcile drops for `ast` on `db`, with no ledger.
fn unique_drops(ast: &supatype_engine::parser::ast::SchemaAst, db: &DatabaseState) -> Vec<String> {
    use supatype_engine::introspector::fingerprint::ObjectKind;
    use supatype_engine::ledger::reconcile::Action;
    let catalog = supatype_engine::introspector::catalog::CatalogState::default();
    let state = supatype_engine::push::State::of(db.clone(), catalog, Vec::new());
    supatype_engine::push::decide(ast, &state, None)
        .unwrap()
        .reconcile
        .actions
        .iter()
        .filter_map(|a| match a {
            Action::Drop { key, .. } if key.kind == ObjectKind::Unique => Some(key.name.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn test_unmanaged_slug_unique_never_auto_dropped() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [{
    "name": "Album",
    "fields": {
      "id": { "kind": "uuid", "primaryKey": true, "required": true,
        "annotations": { "db": { "pgType": "UUID" } } },
      "title": { "kind": "text", "required": true,
        "annotations": { "db": { "pgType": "TEXT" } } },
      "slug": { "kind": "slug", "required": true, "from": "title",
        "annotations": { "db": { "pgType": "TEXT", "unique": false } } }
    },
    "options": {},
    "annotations": {
      "db": { "tableName": "album", "indexes": [] },
      "platform": { "access": {} }
    }
  }]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let mut constraint = managed_unique_constraint("album", "slug");
    constraint.comment = None;
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "album".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("title", "text"), col("slug", "text")],
        }],
        constraints: vec![constraint],
        ..DatabaseState::default()
    };

    assert!(
        unique_drops(&ast, &db).is_empty(),
        "unmanaged constraint must not be auto-dropped"
    );

    let report = supatype_engine::differ::doctor::report(
        &ast,
        &db,
        &supatype_engine::introspector::catalog::CatalogState::default(),
        &[],
    )
    .unwrap();
    assert!(
        report
            .unmanaged_drift
            .iter()
            .any(|i| i.name == "album_slug_key"),
        "doctor should flag unmanaged album_slug_key"
    );
}

/// `Code<"sql">` and `Currency<"USD">` reach the engine as `kind: "json"` carrying an extra
/// `tsType`, a fact only the TypeScript generator needs. The engine must ignore it and still emit
/// `JSONB`; if serde ever rejected the unknown field instead, every schema using either type would
/// fail to parse rather than to compile, which is a much worse error to debug.
#[test]
fn test_json_field_with_ts_type_annotation_is_parsed_as_jsonb() {
    use supatype_engine::generator::sql::migration;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Snippet",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "body": {
          "kind": "json",
          "required": true,
          "tsType": "{ lang: \"sql\"; source: string }",
          "annotations": { "db": { "pgType": "JSONB", "unique": false } }
        },
        "price": {
          "kind": "json",
          "required": false,
          "tsType": "{ amount: string; code: \"USD\" }",
          "annotations": { "db": { "pgType": "JSONB", "unique": false } }
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "snippets", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).expect("tsType must not break parsing");
    let diff = differ::diff(&ast, &DatabaseState::default()).unwrap();
    let sql = migration::generate(&diff, true, "public", &ast).unwrap();

    assert!(
        sql.contains("\"body\" JSONB NOT NULL"),
        "Code<> must become a required JSONB column, got:\n{sql}"
    );
    assert!(
        sql.contains("\"price\" JSONB"),
        "Currency<> must become a JSONB column, got:\n{sql}"
    );
}

/// The OpenAPI document must agree with the migration generator about who owns a foreign key.
///
/// `HasOne` is the *inverse* side: the column (and its UNIQUE) belongs to whichever model declares
/// the `RelatedTo`, and `generator/sql/migration.rs` emits nothing for `hasOne`. The spec generator
/// used to emit an `<name>_id` property for it anyway, so a client generated from the document sent
/// a column PostgREST rejects, and the document described a table that does not exist.
#[test]
fn test_openapi_omits_column_for_inverse_relations() {
    use supatype_engine::generator::openapi;

    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "settings": { "kind": "relation", "cardinality": "hasOne", "target": "Settings" },
        "comments": { "kind": "relation", "cardinality": "hasMany", "target": "Comment" }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "posts", "indexes": [] },
        "platform": { "access": {} }
      }
    },
    {
      "name": "Settings",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "post": { "kind": "relation", "cardinality": "belongsTo", "target": "Post" }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "settings", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let spec = openapi::generate(&ast).unwrap();

    let post_props = spec["components"]["schemas"]["Post"]["properties"]
        .as_object()
        .expect("Post schema must have properties");
    assert!(
        !post_props.contains_key("settings_id"),
        "hasOne owns no column, so the spec must not advertise settings_id: {post_props:?}"
    );
    assert!(
        !post_props.contains_key("comments_id"),
        "hasMany owns no column: {post_props:?}"
    );

    // The owning side still carries its foreign key, or the fix would have removed real columns.
    let settings_props = spec["components"]["schemas"]["Settings"]["properties"]
        .as_object()
        .expect("Settings schema must have properties");
    assert!(
        settings_props.contains_key("post_id"),
        "belongsTo owns the column and must still appear: {settings_props:?}"
    );
}

/// A field can name its Studio widget, and an unknown name is ignored rather than trusted.
///
/// `Code<"sql">`, `Currency<"USD">` and `Duration` are all stored as JSONB, so a widget chosen from
/// the column kind alone gives all three the raw JSON editor. `annotations.platform.editor` was
/// parsed by this engine and read by nothing; this is what makes it mean something.
#[test]
fn test_admin_config_honours_declared_editor_widget() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Snippet",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "body": {
          "kind": "json",
          "required": true,
          "annotations": { "db": { "pgType": "JSONB" }, "platform": { "editor": "code" } }
        },
        "price": {
          "kind": "json",
          "required": false,
          "annotations": { "db": { "pgType": "JSONB" }, "platform": { "editor": "currency" } }
        },
        "payload": {
          "kind": "json",
          "required": false,
          "annotations": { "db": { "pgType": "JSONB" } }
        },
        "unknown_widget": {
          "kind": "json",
          "required": false,
          "annotations": { "db": { "pgType": "JSONB" }, "platform": { "editor": "hologram" } }
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "snippets", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    let fields = config["models"][0]["fields"].as_array().unwrap();
    let widget_of = |name: &str| -> String {
        fields
            .iter()
            .find(|f| f["name"] == name)
            .unwrap_or_else(|| panic!("field {name} missing from admin config"))["widget"]
            .as_str()
            .unwrap()
            .to_string()
    };

    assert_eq!(widget_of("body"), "code");
    assert_eq!(widget_of("price"), "currency");
    // No declaration: the kind still decides.
    assert_eq!(widget_of("payload"), "json");
    // A widget Studio cannot render would leave the field with no editor, so it falls back.
    assert_eq!(widget_of("unknown_widget"), "json");
}

/// A schema that says which columns are searchable is obeyed.
///
/// Studio's list view filters on the **first** entry of `searchFields`, and that list used to be
/// every text-like column in field order, so a model whose first text column was a slug searched
/// slugs, and `Searchable<string>` on the column the author meant did nothing at all. The CLI
/// merges both spellings into `annotations.platform.searchFields`; this asserts the engine stops
/// guessing when it finds one.
#[test]
fn test_admin_config_honours_declared_search_fields() {
    let model = |search_fields: &str| {
        format!(
            r#"{{
  "astVersion": 2,
  "models": [
    {{
      "name": "Talk",
      "fields": {{
        "id": {{
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {{ "kind": "genRandomUuid" }},
          "annotations": {{ "db": {{ "pgType": "UUID", "unique": false }} }}
        }},
        "slug": {{
          "kind": "slug",
          "required": true,
          "from": "title",
          "annotations": {{ "db": {{ "pgType": "TEXT", "unique": true }} }}
        }},
        "title": {{
          "kind": "text",
          "required": true,
          "annotations": {{ "db": {{ "pgType": "TEXT" }}, "platform": {{ "searchable": true }} }}
        }},
        "views": {{
          "kind": "integer",
          "required": false,
          "annotations": {{ "db": {{ "pgType": "INTEGER" }} }}
        }}
      }},
      "options": {{ "timestamps": false, "softDelete": false }},
      "annotations": {{
        "db": {{ "tableName": "talk", "indexes": [] }},
        "platform": {{ "access": {{}}{search_fields} }}
      }}
    }}
  ]
}}"#
        )
    };

    let search_fields_of = |ast_json: String| -> Vec<String> {
        let ast = parser::parse(&ast_json).unwrap();
        let config = admin::generate(&ast).unwrap();
        config["models"][0]["searchFields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };

    // Declared: exactly those columns, in that order: `title` first, though `slug` comes first in
    // the field list.
    assert_eq!(
        search_fields_of(model(r#", "searchFields": ["title", "slug"]"#)),
        vec!["title".to_string(), "slug".to_string()],
    );

    // Nothing declared: every text-like column, as before. An existing schema keeps its search box.
    assert_eq!(
        search_fields_of(model("")),
        vec!["slug".to_string(), "title".to_string()],
    );

    // A name matching no column is dropped rather than searched. The CLI refuses these, so one here
    // means a hand-written AST; searching a column that does not exist errors on every keystroke.
    assert_eq!(
        search_fields_of(model(r#", "searchFields": ["nope"]"#)),
        vec!["slug".to_string(), "title".to_string()],
    );
}

/// A model that declares hooks tells Studio so.
///
/// Studio's record editor shows "This post has custom logic that runs on save." when the model's
/// `hasHooks` is true, and nothing ever sent it: the CLI writes declared hooks to
/// `annotations.platform.hooks`, the engine's annotation struct did not know the key and dropped it
/// on parse, so the notice was dead on every host. This asserts the declaration survives into the
/// admin config, and that a model with none still reports false rather than omitting the key.
#[test]
fn test_admin_config_reports_has_hooks() {
    let model = |hooks: &str| {
        format!(
            r#"{{
  "astVersion": 2,
  "models": [
    {{
      "name": "Post",
      "fields": {{
        "id": {{
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": {{ "kind": "genRandomUuid" }},
          "annotations": {{ "db": {{ "pgType": "UUID", "unique": false }} }}
        }},
        "title": {{
          "kind": "text",
          "required": true,
          "annotations": {{ "db": {{ "pgType": "TEXT" }} }}
        }}
      }},
      "options": {{ "timestamps": false, "softDelete": false }},
      "annotations": {{
        "db": {{ "tableName": "post", "indexes": [] }},
        "platform": {{ "access": {{}}{hooks} }}
      }}
    }}
  ]
}}"#
        )
    };

    let has_hooks = |ast_json: String| -> serde_json::Value {
        let ast = parser::parse(&ast_json).unwrap();
        let config = admin::generate(&ast).unwrap();
        config["models"][0]["hasHooks"].clone()
    };

    assert_eq!(
        has_hooks(model(
            r#", "hooks": { "beforeChange": "post-hooks", "afterChange": "post-hooks" }"#
        )),
        serde_json::json!(true),
    );
    assert_eq!(has_hooks(model("")), serde_json::json!(false));
    assert_eq!(
        has_hooks(model(r#", "hooks": {}"#)),
        serde_json::json!(false)
    );
}

/// Declared bounds reach Studio, not just Postgres.
///
/// `FieldConfig.validation` has been read by four Studio widgets since the admin panel was built and
/// written by nothing, so `MaxLength<string, 120>` rendered as an unbounded input and failed on save
/// with a database error. The CLI compiles the modifier to both a `check` and structured bounds; this
/// asserts the second half survives into the config Studio actually loads.
#[test]
fn test_admin_config_carries_declared_validation_bounds() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Review",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "headline": {
          "kind": "text",
          "required": true,
          "check": "char_length(\"{name}\") <= 120",
          "validation": { "maxLength": 120 },
          "annotations": { "db": { "pgType": "TEXT" } }
        },
        "body": {
          "kind": "text",
          "required": true,
          "validation": { "maxLength": 4000, "minLength": 20 },
          "annotations": { "db": { "pgType": "TEXT" } }
        },
        "rating": {
          "kind": "integer",
          "required": true,
          "validation": { "min": 1, "max": 5 },
          "annotations": { "db": { "pgType": "INTEGER" } }
        },
        "note": {
          "kind": "text",
          "required": false,
          "annotations": { "db": { "pgType": "TEXT" } }
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "reviews", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let config = admin::generate(&ast).unwrap();

    let fields = config["models"][0]["fields"].as_array().unwrap();
    let field = |name: &str| -> &serde_json::Value {
        fields
            .iter()
            .find(|f| f["name"] == name)
            .unwrap_or_else(|| panic!("field {name} missing from admin config"))
    };

    assert_eq!(field("headline")["validation"]["maxLength"], 120);
    assert_eq!(field("body")["validation"]["maxLength"], 4000);
    assert_eq!(field("body")["validation"]["minLength"], 20);
    assert_eq!(field("rating")["validation"]["min"], 1.0);
    assert_eq!(field("rating")["validation"]["max"], 5.0);

    // A field with no declared bound carries no key, so a widget reads `undefined` and renders plain.
    assert!(
        field("note").get("validation").is_none(),
        "unconstrained field must not carry a validation key: {:?}",
        field("note")
    );
}

/// `MaxLength` on a slug and `Between` on a decimal used to vanish.
///
/// Both modifiers compile to a `check` in the CLI, but `SlugFieldAst` and `DecimalFieldAst` had no
/// `check` field, so serde dropped it silently and the column was created unconstrained. Nothing
/// reported it: the schema said one thing and the database did another.
#[test]
fn test_slug_and_decimal_honour_declared_check_constraints() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Listing",
      "fields": {
        "id": {
          "kind": "uuid",
          "primaryKey": true,
          "required": true,
          "default": { "kind": "genRandomUuid" },
          "annotations": { "db": { "pgType": "UUID", "unique": false } }
        },
        "title": {
          "kind": "text",
          "required": true,
          "annotations": { "db": { "pgType": "TEXT" } }
        },
        "handle": {
          "kind": "slug",
          "required": true,
          "from": "title",
          "check": "char_length(\"{name}\") <= 80",
          "validation": { "maxLength": 80 },
          "annotations": { "db": { "pgType": "TEXT", "unique": true } }
        },
        "price": {
          "kind": "decimal",
          "required": true,
          "precision": 10,
          "scale": 2,
          "check": "\"{name}\"::numeric >= 0",
          "validation": { "min": 0 },
          "annotations": { "db": { "pgType": "NUMERIC" } }
        }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": { "tableName": "listings", "indexes": [] },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let diff = differ::diff(&ast, &DatabaseState::default()).unwrap();
    let forward = migration::forward_sql(&diff, false, "public", &ast).unwrap();

    assert!(
        forward.contains(r#"CHECK (char_length("handle") <= 80)"#),
        "slug check constraint must reach the DDL; got:\n{forward}"
    );
    assert!(
        forward.contains(r#"CHECK ("price"::numeric >= 0)"#),
        "decimal check constraint must reach the DDL; got:\n{forward}"
    );

    let config = admin::generate(&ast).unwrap();
    let fields = config["models"][0]["fields"].as_array().unwrap();
    let validation_of = |name: &str| -> serde_json::Value {
        fields
            .iter()
            .find(|f| f["name"] == name)
            .unwrap_or_else(|| panic!("field {name} missing from admin config"))["validation"]
            .clone()
    };
    assert_eq!(validation_of("handle")["maxLength"], 80);
    assert_eq!(validation_of("price")["min"], 0.0);
}

/// Every field kind that accepts a bound renders the right expression, and none is dropped.
///
/// The bug this replaces: the CLI emitted a `check` for every kind and the engine kept it for three,
/// so `enum`, `json`, `array`, `blocks` and six others accepted a declared bound and enforced
/// nothing. Nine kinds were silently unconstrained and no test noticed, because no test enumerated
/// the kinds. This one does, and asserting the expression rather than merely "a CHECK exists" is
/// what catches the second half of that bug: `char_length` was applied to arrays and JSONB, where it
/// either does not exist or raises at insert time.
#[test]
fn test_every_bounded_kind_renders_its_own_expression() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Audit",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } },
        "title": { "kind": "text", "required": true,
                   "check": "char_length(\"{name}\") <= 120",
                   "validation": { "maxLength": 120 },
                   "annotations": { "db": { "pgType": "TEXT" } } },
        "tags": { "kind": "array", "required": true,
                  "check": "cardinality(\"{name}\") <= 3",
                  "validation": { "maxItems": 3 },
                  "annotations": { "db": { "pgType": "ARRAY", "elementType": "TEXT" } } },
        "setup_items": { "kind": "json", "required": true,
                  "check": "jsonb_typeof(\"{name}\") = 'array' AND jsonb_array_length(\"{name}\") >= 1",
                  "validation": { "minItems": 1 },
                  "annotations": { "db": { "pgType": "JSONB" } } },
        "sections": { "kind": "blocks", "required": true, "blocks": [],
                  "check": "jsonb_typeof(\"{name}\") = 'array' AND jsonb_array_length(\"{name}\") >= 1",
                  "validation": { "minItems": 1 },
                  "annotations": { "db": { "pgType": "JSONB" } } },
        "body": { "kind": "richText", "required": true,
                  "check": "char_length(_supatype.richtext_text(\"{name}\")) <= 320",
                  "validation": { "maxLength": 320 },
                  "annotations": { "db": { "pgType": "JSONB" } } },
        "score": { "kind": "integer", "required": true,
                   "check": "(\"{name}\" >= 1) AND (\"{name}\" <= 5)",
                   "validation": { "min": 1, "max": 5 },
                   "annotations": { "db": { "pgType": "INTEGER" } } },
        "event_day": { "kind": "date", "required": true,
                   "check": "(\"{name}\" >= '2026-01-01'::date) AND (\"{name}\" <= '2026-12-31'::date)",
                   "validation": { "min": "2026-01-01", "max": "2026-12-31" },
                   "annotations": { "db": { "pgType": "DATE" } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": { "db": { "tableName": "audit", "indexes": [] }, "platform": { "access": {} } }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let diff = differ::diff(&ast, &DatabaseState::default()).unwrap();
    let forward = migration::forward_sql(&diff, false, "public", &ast).unwrap();

    // Each kind, and the expression that is correct for its storage. A kind whose bound is dropped
    // fails here, and so does one measured with the wrong function.
    let expected = [
        ("text", r#"CHECK (char_length("title") <= 120)"#),
        ("array", r#"CHECK (cardinality("tags") <= 3)"#),
        (
            "json array",
            r#"CHECK (jsonb_typeof("setup_items") = 'array' AND jsonb_array_length("setup_items") >= 1)"#,
        ),
        (
            "blocks",
            r#"CHECK (jsonb_typeof("sections") = 'array' AND jsonb_array_length("sections") >= 1)"#,
        ),
        (
            "richText",
            r#"CHECK (char_length(_supatype.richtext_text("body")) <= 320)"#,
        ),
        ("integer", r#"CHECK (("score" >= 1) AND ("score" <= 5))"#),
        (
            "date",
            r#"CHECK (("event_day" >= '2026-01-01'::date) AND ("event_day" <= '2026-12-31'::date))"#,
        ),
    ];
    for (kind, clause) in expected {
        assert!(
            forward.contains(clause),
            "{kind} bound missing from the DDL, expected {clause}\n{forward}"
        );
    }

    // The rich-text helper is referenced by a CHECK, which Postgres validates at CREATE TABLE time,
    // so it must be defined before the table rather than beside the triggers that follow it.
    let helper = forward
        .find("FUNCTION _supatype.richtext_text")
        .expect("rich-text helper must be emitted");
    let table = forward.find("CREATE TABLE").expect("table must be created");
    assert!(
        helper < table,
        "helper functions must precede the tables whose constraints call them"
    );

    // Studio must be told exactly what Postgres enforces, or the form and the database disagree.
    let config = admin::generate(&ast).unwrap();
    let fields = config["models"][0]["fields"].as_array().unwrap();
    let validation = |name: &str| -> serde_json::Value {
        fields
            .iter()
            .find(|f| f["name"] == name)
            .unwrap_or_else(|| panic!("field {name} missing from admin config"))["validation"]
            .clone()
    };
    assert_eq!(validation("title")["maxLength"], 120);
    assert_eq!(validation("tags")["maxItems"], 3);
    assert_eq!(validation("setup_items")["minItems"], 1);
    assert_eq!(validation("sections")["minItems"], 1);
    assert_eq!(validation("body")["maxLength"], 320);
    assert_eq!(validation("score")["max"], 5);
    assert_eq!(validation("event_day")["min"], "2026-01-01");
}

/// A kind with nowhere to store a check must fail the parse, not drop it.
#[test]
fn test_a_check_a_kind_cannot_store_is_refused_not_dropped() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Thing",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } },
        "embedding": { "kind": "vector", "required": true, "dimensions": 3,
                       "check": "(\"{name}\" >= 0)",
                       "annotations": { "db": { "pgType": "VECTOR" } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": { "db": { "tableName": "things", "indexes": [] }, "platform": { "access": {} } }
    }
  ]
}"#;

    let err = parser::parse(ast_json).expect_err("a check with no home must fail the parse");
    let message = format!("{err:#}");
    assert!(
        message.contains("nowhere to store"),
        "the error must say the constraint cannot be stored, not something incidental: {message}"
    );
}

/// A localized column is bounded per locale, instead of not at all.
///
/// Localized columns are JSONB keyed by locale, so the scalar expression the CLI compiles
/// (`char_length("headline") <= 120`) would compare against a JSON object. The generator used to
/// respond by **dropping** the constraint, which left the field most likely to overrun, a
/// translation, as the one field nothing enforced. Each bound now becomes a call to the matching
/// `_supatype.localized_*` helper.
#[test]
fn test_localized_columns_are_bounded_per_locale() {
    let ast_json = r#"{
  "astVersion": 2,
  "locales": ["en", "fr"],
  "defaultLocale": "en",
  "models": [
    {
      "name": "Page",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } },
        "headline": { "kind": "text", "required": true, "localized": true,
                      "check": "char_length(\"{name}\") <= 120",
                      "validation": { "maxLength": 120, "minLength": 3 },
                      "annotations": { "db": { "pgType": "TEXT" } } },
        "body": { "kind": "richText", "required": true, "localized": true,
                  "check": "char_length(_supatype.richtext_text(\"{name}\")) <= 320",
                  "validation": { "maxLength": 320 },
                  "annotations": { "db": { "pgType": "JSONB" } } },
        "keywords": { "kind": "json", "required": true, "localized": true,
                  "check": "jsonb_typeof(\"{name}\") = 'array' AND jsonb_array_length(\"{name}\") >= 1",
                  "validation": { "minItems": 1 },
                  "annotations": { "db": { "pgType": "JSONB" } } },
        "readMinutes": { "kind": "integer", "required": true, "localized": true,
                  "check": "(\"{name}\" >= 1) AND (\"{name}\" <= 60)",
                  "validation": { "min": 1, "max": 60 },
                  "annotations": { "db": { "pgType": "INTEGER" } } },
        "releaseDay": { "kind": "date", "required": true, "localized": true,
                  "check": "(\"{name}\" >= '2026-01-01'::date)",
                  "validation": { "min": "2026-01-01" },
                  "annotations": { "db": { "pgType": "DATE" } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": { "db": { "tableName": "pages", "indexes": [] }, "platform": { "access": {} } }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let diff = differ::diff(&ast, &DatabaseState::default()).unwrap();
    let forward = migration::forward_sql(&diff, false, "public", &ast).unwrap();

    // Each measure reaches its own helper, and every call is schema-qualified so it survives a
    // restore that runs with an empty search_path.
    for expected in [
        r#"_supatype.localized_length_max("headline", 120)"#,
        r#"_supatype.localized_length_min("headline", 3)"#,
        r#"_supatype.localized_richtext_length_max("body", 320)"#,
        r#"_supatype.localized_items_min("keywords", 1)"#,
        r#"_supatype.localized_number_max("readMinutes", 60)"#,
        r#"_supatype.localized_number_min("readMinutes", 1)"#,
        r#"_supatype.localized_temporal_min("releaseDay", '2026-01-01')"#,
    ] {
        assert!(
            forward.contains(expected),
            "localized bound missing, expected {expected}\n{forward}"
        );
    }

    // The scalar form must not survive onto a JSONB column: it is what used to be dropped, and
    // emitting it instead of dropping it would fail CREATE TABLE rather than fix anything.
    assert!(
        !forward.contains(r#"CHECK (char_length("headline") <= 120)"#),
        "a localized column must not carry the scalar expression:\n{forward}"
    );
}

/// A bound on a column added to an existing table must reach the database.
///
/// Column checks were only ever emitted inline by `CREATE TABLE`, so everything Phases A to D fixed
/// applied to new tables alone: add a bounded column to a table that already exists and the
/// constraint was silently absent, which is the same failure in a different place.
#[test]
fn test_a_bound_on_an_added_column_is_not_dropped() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } },
        "title": { "kind": "text", "required": true,
                   "annotations": { "db": { "pgType": "TEXT", "unique": false } } },
        "excerpt": { "kind": "text", "required": false,
                     "check": "char_length(\"{name}\") <= 320",
                     "validation": { "maxLength": 320 },
                     "annotations": { "db": { "pgType": "TEXT", "unique": false } } },
        "headline": { "kind": "text", "required": false, "localized": true,
                     "check": "char_length(\"{name}\") <= 120",
                     "validation": { "maxLength": 120 },
                     "annotations": { "db": { "pgType": "TEXT", "unique": false } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": { "db": { "tableName": "posts", "indexes": [] }, "platform": { "access": {} } }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("title", "text")],
        }],
        ..DatabaseState::default()
    };

    let diff = differ::diff(&ast, &db).unwrap();
    let forward = migration::forward_sql(&diff, false, "public", &ast).unwrap();

    assert!(
        forward.contains(r#"CHECK (char_length("excerpt") <= 320)"#),
        "a scalar bound on an added column must reach the DDL:\n{forward}"
    );
    assert!(
        forward.contains(r#"CHECK (_supatype.localized_length_max("headline", 120))"#),
        "a localized bound on an added column must reach the DDL:\n{forward}"
    );
}

/// Model-level constraints reach the database as table `CHECK`s.
///
/// The measure operands arrive already resolved by the CLI, so this asserts the engine renders what
/// it was handed rather than re-deciding: `ItemCount` over a JSON array must become a guarded
/// `jsonb_array_length`, and over a real array a `cardinality`, from `form` alone.
#[test]
fn test_model_constraints_render_as_table_checks() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Event",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } },
        "starts_at": { "kind": "datetime", "required": true,
                "annotations": { "db": { "pgType": "TIMESTAMPTZ" } } },
        "ends_at": { "kind": "datetime", "required": true,
                "annotations": { "db": { "pgType": "TIMESTAMPTZ" } } },
        "sku": { "kind": "text", "required": true,
                "annotations": { "db": { "pgType": "TEXT" } } },
        "tags": { "kind": "array", "required": true,
                "annotations": { "db": { "pgType": "ARRAY", "elementType": "TEXT" } } },
        "refs": { "kind": "json", "required": true, "jsonArray": true,
                "annotations": { "db": { "pgType": "JSONB" } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": {
          "tableName": "events",
          "indexes": [],
          "constraints": [
            { "type": "compare", "op": "lte",
              "left": { "kind": "column", "name": "starts_at" },
              "right": { "kind": "column", "name": "ends_at" } },
            { "type": "matches", "column": "sku", "pattern": "^[A-Z]{3}$" },
            { "type": "compare", "op": "lte",
              "left": { "kind": "itemCount", "column": "tags", "form": "array" },
              "right": { "kind": "literal", "value": 3 } },
            { "type": "compare", "op": "gte",
              "left": { "kind": "itemCount", "column": "refs", "form": "jsonbArray" },
              "right": { "kind": "literal", "value": 1 } },
            { "type": "any", "rules": [
              { "type": "compare", "op": "eq",
                "left": { "kind": "column", "name": "sku" },
                "right": { "kind": "literal", "value": "AAA" } },
              { "type": "nullCheck", "operand": { "kind": "column", "name": "sku" }, "isNull": false }
            ] }
          ]
        },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let diff = differ::diff(&ast, &DatabaseState::default()).unwrap();
    let forward = migration::forward_sql(&diff, false, "public", &ast).unwrap();

    for expected in [
        r#"ADD CONSTRAINT "events_starts_at_lte_ends_at" CHECK ("starts_at" <= "ends_at")"#,
        r#"ADD CONSTRAINT "events_sku_format" CHECK ("sku" ~ '^[A-Z]{3}$')"#,
        r#"ADD CONSTRAINT "events_tags_max_items" CHECK (cardinality("tags") <= 3)"#,
        // The JSONB measure carries its type guard, or an object value raises at insert instead of
        // failing the check.
        r#"ADD CONSTRAINT "events_refs_min_items" CHECK (jsonb_typeof("refs") = 'array' AND jsonb_array_length("refs") >= 1)"#,
    ] {
        assert!(
            forward.contains(expected),
            "missing constraint DDL, expected {expected}\n{forward}"
        );
    }

    // Combinators nest.
    assert!(
        forward.contains(
            r#""events_sku_eq_or_sku_not_null" CHECK ((("sku" = 'AAA') OR ("sku" IS NOT NULL)))"#
        ),
        "{forward}"
    );
}

/// A rule a `CHECK` cannot evaluate fails the render, rather than becoming a constraint that lies.
#[test]
fn test_a_caller_dependent_constraint_fails_the_render() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Doc",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } },
        "owner_id": { "kind": "uuid", "required": true,
                "annotations": { "db": { "pgType": "UUID" } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": {
        "db": {
          "tableName": "docs",
          "indexes": [],
          "constraints": [
            { "type": "compare", "op": "eq",
              "left": { "kind": "column", "name": "owner_id" },
              "right": { "kind": "authUid" } }
          ]
        },
        "platform": { "access": {} }
      }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let diff = differ::diff(&ast, &DatabaseState::default()).unwrap();
    let err = migration::forward_sql(&diff, false, "public", &ast)
        .expect_err("a constraint reading the caller cannot be rendered");
    let message = format!("{err:#}");
    assert!(
        message.contains("depends on the caller"),
        "the failure must say why, not merely fail: {message}"
    );
}

/// `doctor` reports a check constraint Supatype did not write, rather than adopting it.
///
/// Adoption stamps tables, unique constraints and indexes. It deliberately does not stamp checks:
/// recognising someone else's `CHECK` as equivalent to one we would write means comparing
/// expressions, and `pg_get_constraintdef` rewrites them on read-back. The fingerprint in our own
/// comments exists because that comparison is unreliable, and for a constraint we did not write
/// there is no fingerprint to compare against.
///
/// So push adds its own alongside, and the operator is told, because they are the only one who can
/// say whether the two rules mean the same thing.
#[test]
fn test_doctor_reports_an_unmanaged_check_it_will_not_adopt() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } },
        "excerpt": { "kind": "text", "required": false,
                     "check": "char_length(\"{name}\") <= 80",
                     "validation": { "maxLength": 80 },
                     "annotations": { "db": { "pgType": "TEXT", "unique": false } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": { "db": { "tableName": "posts", "indexes": [] }, "platform": { "access": {} } }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid"), col("excerpt", "text")],
        }],
        constraints: vec![
            // Theirs: same intent, different name, no managed comment.
            DbConstraint {
                table: "posts".into(),
                name: "posts_excerpt_len".into(),
                constraint_type: DbConstraintType::Check,
                columns: vec!["excerpt".into()],
                foreign_table: None,
                foreign_schema: None,
                foreign_columns: None,
                check_expression: Some("CHECK ((length(excerpt) <= 80))".into()),
                on_delete: None,
                definition: None,
                comment: None,
                foreign_key_options: None,
            },
            // A NOT NULL is a column property, not a rule anyone declared. Reporting it would bury
            // the finding that matters under one per nullable column.
            DbConstraint {
                table: "posts".into(),
                name: "posts_id_not_null".into(),
                constraint_type: DbConstraintType::Check,
                columns: vec!["id".into()],
                foreign_table: None,
                foreign_schema: None,
                foreign_columns: None,
                check_expression: Some("CHECK ((id IS NOT NULL))".into()),
                on_delete: None,
                definition: None,
                comment: None,
                foreign_key_options: None,
            },
        ],
        ..DatabaseState::default()
    };

    let report = doctor::report(
        &ast,
        &db,
        &supatype_engine::introspector::catalog::CatalogState::default(),
        &[],
    )
    .unwrap();
    let checks: Vec<_> = report
        .unmanaged_drift
        .iter()
        .filter(|item| item.kind == "check")
        .collect();

    assert_eq!(
        checks.len(),
        1,
        "exactly the operator's own check should be reported, not the NOT NULL: {:?}",
        report.unmanaged_drift
    );
    let item = checks[0];
    assert_eq!(item.name, "posts_excerpt_len");
    assert!(
        item.message.contains("leaves it in place"),
        "the message must say a push does not take it over: {}",
        item.message
    );
    assert!(
        item.live
            .as_deref()
            .is_some_and(|live| live.contains("length(excerpt) <= 80")),
        "and show the expression, since the names will not match: {item:?}"
    );
    // The schema's own bound is reported missing beside it, so the operator sees both rules and
    // can tell whether they enforce the same thing.
    assert!(
        report
            .missing
            .iter()
            .any(|m| m.kind == "check" && m.table == "posts"),
        "{:?}",
        report.missing
    );
}

/// Our own constraints are not reported as drift.
#[test]
fn test_doctor_leaves_supatype_owned_checks_alone() {
    let ast_json = r#"{
  "astVersion": 2,
  "models": [
    {
      "name": "Post",
      "fields": {
        "id": { "kind": "uuid", "primaryKey": true, "required": true,
                "default": { "kind": "genRandomUuid" },
                "annotations": { "db": { "pgType": "UUID", "unique": false } } }
      },
      "options": { "timestamps": false, "softDelete": false },
      "annotations": { "db": { "tableName": "posts", "indexes": [] }, "platform": { "access": {} } }
    }
  ]
}"#;

    let ast = parser::parse(ast_json).unwrap();
    let db = DatabaseState {
        tables: vec![DbTable {
            schema: "public".into(),
            name: "posts".into(),
            comment: Some("supatype:managed;kind=table".into()),
            columns: vec![col("id", "uuid")],
        }],
        constraints: vec![DbConstraint {
            table: "posts".into(),
            name: "posts_excerpt_bounds".into(),
            constraint_type: DbConstraintType::Check,
            columns: vec!["excerpt".into()],
            foreign_table: None,
            foreign_schema: None,
            foreign_columns: None,
            check_expression: Some("CHECK ((char_length(excerpt) <= 80))".into()),
            on_delete: None,
            definition: None,
            comment: Some(
                "supatype:managed;kind=check;table=posts;fields=excerpt;v=1;bounds=abc".into(),
            ),
            foreign_key_options: None,
        }],
        ..DatabaseState::default()
    };

    let report = doctor::report(
        &ast,
        &db,
        &supatype_engine::introspector::catalog::CatalogState::default(),
        &[],
    )
    .unwrap();
    assert!(
        !report
            .unmanaged_drift
            .iter()
            .any(|item| item.kind == "check_constraint"),
        "a stamped constraint is ours, not drift: {:?}",
        report.unmanaged_drift
    );
}
