//! The PostgreSQL and SQLite schema files must describe the same tables.
//!
//! Only one of `src/schema/postgres.rs` and `src/schema/sqlite.rs` is
//! compiled into a build, so nothing else notices when a column is added to
//! one and not the other. This test reads both as text and compares every
//! `table!` (name, primary key, columns in order with their types and
//! nullability), every `joinable!` and the `allow_tables_to_appear_in_same_query!`
//! list. It needs no database and runs under either feature.
//!
//! Types are compared after the spellings that differ by design are mapped
//! together: SQLite's `TimestamptzSqlite` is PostgreSQL's `Timestamptz` (see
//! `db::sql_types`).
//!
//! One table exists on PostgreSQL only, see [`POSTGRES_ONLY_TABLE`].

use std::collections::BTreeSet;
use std::path::Path;

/// The rate-limit counters. PostgreSQL keeps them in this table so that
/// several engines share them; SQLite keeps them in memory, per engine (see
/// `counter`), and its migrations drop the table.
const POSTGRES_ONLY_TABLE: &str = "rate_limit_window";

#[derive(Debug, PartialEq)]
struct Table {
    name: String,
    primary_key: String,
    /// `(column, type)`, in declaration order.
    columns: Vec<(String, String)>,
}

#[derive(Debug, PartialEq)]
struct Schema {
    tables: Vec<Table>,
    joins: BTreeSet<String>,
    together: BTreeSet<String>,
}

fn read(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/schema")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The same type on either backend.
fn normalize_type(ty: &str) -> String {
    ty.replace("TimestamptzSqlite", "Timestamptz")
}

/// Drops the PostgreSQL schema qualifier.
fn unqualified(name: &str) -> &str {
    name.strip_prefix("pyratite.").unwrap_or(name)
}

/// The body of each `macro!{ ... }` invocation in `source`, in order.
fn invocations<'a>(source: &'a str, macro_name: &str) -> Vec<&'a str> {
    let opener = format!("{macro_name}! {{");
    let mut bodies = Vec::new();
    let mut rest = source;
    while let Some(start) = rest.find(&opener) {
        let body_start = start + opener.len();
        let mut depth = 1;
        let mut end = body_start;
        for (offset, ch) in rest[body_start..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                end = body_start + offset;
                break;
            }
        }
        assert!(depth == 0, "unterminated {macro_name}!");
        bodies.push(&rest[body_start..end]);
        rest = &rest[end + 1..];
    }
    bodies
}

fn parse_table(body: &str) -> Table {
    let mut header = None;
    let mut columns = Vec::new();
    for line in body.lines().map(str::trim) {
        if line.is_empty() || line.starts_with("use ") || line.starts_with("//") || line == "}" {
            continue;
        }
        if let Some((name, ty)) = line.split_once(" -> ") {
            let ty = ty.trim_end_matches(',');
            columns.push((name.trim().to_owned(), normalize_type(ty)));
        } else if let Some(open) = line.find('(') {
            // `pyratite.directory (id) {`
            let close = line.find(')').expect("primary key list");
            header = Some((
                unqualified(line[..open].trim()).to_owned(),
                line[open + 1..close].replace(' ', ""),
            ));
        } else if !line.starts_with("#[") {
            panic!("unexpected line in table!: {line}");
        }
    }
    let (name, primary_key) = header.expect("table! without a table");
    Table {
        name,
        primary_key,
        columns,
    }
}

fn parse(file: &str) -> Schema {
    let source = read(file);
    let tables = invocations(&source, "diesel::table")
        .into_iter()
        .map(parse_table)
        .collect();
    let joins = source
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("diesel::joinable!"))
        .map(|line| line.replace("pyratite.", ""))
        .collect();
    let together = invocations(&source, "diesel::allow_tables_to_appear_in_same_query")
        .into_iter()
        .chain(
            // The usual spelling takes parentheses rather than braces.
            source
                .split("diesel::allow_tables_to_appear_in_same_query!(")
                .skip(1)
                .map(|rest| rest.split(')').next().unwrap()),
        )
        .flat_map(|list| list.split(','))
        .map(|name| unqualified(name.trim()).to_owned())
        .filter(|name| !name.is_empty())
        .collect();
    Schema {
        tables,
        joins,
        together,
    }
}

/// Takes [`POSTGRES_ONLY_TABLE`] out of the comparison. Panics unless it is
/// in PostgreSQL's schema and absent from SQLite's, so that the exception
/// cannot outlive its reason.
fn remove_postgres_only_table(postgres: &mut Schema, sqlite: &Schema) {
    let is_exception = |table: &Table| table.name == POSTGRES_ONLY_TABLE;
    assert!(
        !sqlite.tables.iter().any(is_exception),
        "{POSTGRES_ONLY_TABLE} is in the SQLite schema: remove the exception"
    );
    let position = postgres
        .tables
        .iter()
        .position(is_exception)
        .unwrap_or_else(|| {
            panic!("{POSTGRES_ONLY_TABLE} is not in the PostgreSQL schema: remove the exception")
        });
    postgres.tables.remove(position);
}

#[test]
fn postgres_and_sqlite_schemas_define_the_same_tables_and_columns() {
    let mut postgres = parse("postgres.rs");
    let sqlite = parse("sqlite.rs");

    // The parser found the schema at all.
    assert!(
        postgres.tables.len() >= 20,
        "{} tables",
        postgres.tables.len()
    );
    assert!(postgres.tables.iter().all(|t| !t.columns.is_empty()));

    remove_postgres_only_table(&mut postgres, &sqlite);

    let names =
        |schema: &Schema| -> Vec<String> { schema.tables.iter().map(|t| t.name.clone()).collect() };
    assert_eq!(names(&postgres), names(&sqlite), "table lists differ");
    for (pg, lite) in postgres.tables.iter().zip(&sqlite.tables) {
        assert_eq!(
            pg.primary_key, lite.primary_key,
            "primary key of {}",
            pg.name
        );
        assert_eq!(pg.columns, lite.columns, "columns of {}", pg.name);
    }
    assert_eq!(postgres.joins, sqlite.joins, "joinable! lists differ");
    assert_eq!(
        postgres.together, sqlite.together,
        "allow_tables_to_appear_in_same_query! lists differ"
    );
}

#[test]
fn a_mismatch_is_reported() {
    let table = |columns: &[(&str, &str)]| {
        parse_table(&format!(
            "use crate::db::sql_types::*;\npyratite.t (id) {{\n{}\n}}",
            columns
                .iter()
                .map(|(c, t)| format!("    {c} -> {t},"))
                .collect::<Vec<_>>()
                .join("\n")
        ))
    };
    let pg = table(&[("id", "Uuid"), ("at", "Nullable<Timestamptz>")]);
    assert_eq!(
        pg,
        table(&[("id", "Uuid"), ("at", "Nullable<TimestamptzSqlite>")])
    );
    assert_ne!(pg, table(&[("id", "Uuid")]));
    assert_ne!(pg, table(&[("id", "Uuid"), ("at", "Timestamptz")]));
}
