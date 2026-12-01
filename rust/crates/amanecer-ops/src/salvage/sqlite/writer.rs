// SPDX-License-Identifier: GPL-3.0-or-later
//! Rebuild a new database from verified records, restricting evidence SQL to schema creation.

use super::records::{Gathered, Row, Schema};
use crate::{case, salvage::failed};
use amanecer_model::Error;
use regex::Regex;
use rusqlite::{
    config::DbConfig,
    hooks::{AuthAction, AuthContext, Authorization},
    params, params_from_iter,
    types::{ToSqlOutput, Value, ValueRef},
    Connection, ToSql,
};
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::{fs, sync::LazyLock};

static TABLE_DDL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\A\s*CREATE\s+TABLE\b").expect("table DDL pattern"));
static INDEX_DDL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\A\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b").expect("index DDL pattern")
});

#[derive(Default)]
pub struct TableCounts(Vec<(String, usize)>);

impl TableCounts {
    fn insert(&mut self, name: String, count: usize) {
        if let Some((_, prior)) = self.0.iter_mut().find(|(existing, _)| *existing == name) {
            *prior = count;
        } else {
            self.0.push((name, count));
        }
    }
}

impl Serialize for TableCounts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, count) in &self.0 {
            map.serialize_entry(name, count)?;
        }
        map.end()
    }
}

fn schema_table(name: &str) -> bool {
    matches!(name, "sqlite_master" | "sqlite_schema")
}

fn authorize(
    context: AuthContext<'_>,
    table: bool,
    name: &str,
    destination: &str,
) -> Authorization {
    if context
        .database_name
        .is_some_and(|database| database != "main")
        || context.accessor.is_some()
    {
        return Authorization::Deny;
    }
    let permitted = match context.action {
        AuthAction::CreateTable { table_name } => {
            table && (table_name == name || table_name == "sqlite_sequence")
        }
        AuthAction::CreateIndex {
            index_name,
            table_name,
        } => {
            if table {
                table_name == name && index_name.starts_with("sqlite_autoindex_")
            } else {
                index_name == name && table_name == destination
            }
        }
        AuthAction::Reindex { index_name } => !table && index_name == name,
        AuthAction::Read { table_name, .. } => {
            schema_table(table_name) || table_name == destination
        }
        AuthAction::Insert { table_name } | AuthAction::Update { table_name, .. } => {
            schema_table(table_name)
        }
        AuthAction::Function { function_name } => !matches!(
            function_name.to_ascii_lowercase().as_str(),
            "load_extension" | "readfile" | "writefile" | "edit" | "fts3_tokenizer"
        ),
        _ => false,
    };
    if permitted {
        Authorization::Allow
    } else {
        Authorization::Deny
    }
}

fn sqlite_error(error: rusqlite::Error) -> String {
    match error {
        rusqlite::Error::SqliteFailure(_, Some(message))
        | rusqlite::Error::SqlInputError { msg: message, .. } => message,
        other => other.to_string(),
    }
}

fn create(db: &Connection, entry: &Schema) -> Result<Result<(), String>, Error> {
    let check = if entry.table {
        &*TABLE_DDL
    } else {
        &*INDEX_DDL
    };
    if !check.is_match(&entry.sql) {
        return Ok(Err("evidence SQL is not permitted schema DDL".into()));
    }
    let name = entry.name.clone();
    let destination = entry.destination.clone();
    let table = entry.table;
    db.authorizer(Some(move |context: AuthContext<'_>| {
        authorize(context, table, &name, &destination)
    }))
    .map_err(failed)?;
    let result = db.execute(&entry.sql, []).map(|_| ()).map_err(sqlite_error);
    db.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
        .map_err(failed)?;
    Ok(result)
}

fn identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn begin(db: &Connection) -> Result<(), Error> {
    if db.is_autocommit() {
        db.execute_batch("BEGIN DEFERRED").map_err(failed)?;
    }
    Ok(())
}

struct Argument<'a>(ValueRef<'a>);

impl ToSql for Argument<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(self.0))
    }
}

fn copy_table(db: &Connection, name: &str, rows: &[Row]) -> Result<usize, Error> {
    if rows.is_empty() {
        return Ok(0);
    }
    let mut schema = db
        .prepare("SELECT name, type, pk FROM pragma_table_info(?1)")
        .map_err(failed)?;
    let columns = schema
        .query_map([name], |row| {
            let name: String = row.get(0)?;
            let kind: String = row.get(1)?;
            let primary: u32 = row.get(2)?;
            Ok((name, kind.eq_ignore_ascii_case("INTEGER") && primary == 1))
        })
        .map_err(failed)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(failed)?;
    if columns.is_empty() {
        return Ok(0);
    }
    let primary = columns.iter().position(|(_, primary)| *primary);
    let names = columns
        .iter()
        .map(|(name, _)| identifier(name))
        .collect::<Vec<_>>()
        .join(", ");
    let parameters = std::iter::repeat_n("?", columns.len())
        .collect::<Vec<_>>()
        .join(", ");
    let query = format!(
        "INSERT INTO {}(rowid, {names}) VALUES (?, {parameters})",
        identifier(name)
    );
    let Ok(mut insert) = db.prepare(&query) else {
        return Ok(0);
    };
    begin(db)?;
    let mut copied = 0;
    let mut arguments = Vec::with_capacity(columns.len() + 1);
    for (rowid, values) in rows {
        arguments.clear();
        arguments.push(Argument(ValueRef::Integer(*rowid)));
        for index in 0..columns.len() {
            arguments.push(Argument(if primary == Some(index) {
                ValueRef::Integer(*rowid)
            } else {
                values.get(index).map_or(ValueRef::Null, ValueRef::from)
            }));
        }
        if insert.execute(params_from_iter(arguments.iter())).is_ok() {
            copied += 1;
        }
    }
    Ok(copied)
}

fn json_real(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value.is_sign_negative() {
            "-Infinity"
        } else {
            "Infinity"
        }
        .into();
    }
    let digits = format!("{value:?}");
    if let Some((mantissa, exponent)) = digits.split_once('e') {
        let exponent: i32 = exponent.parse().expect("formatted float exponent");
        format!("{mantissa}e{exponent:+03}")
    } else {
        digits
    }
}

fn json_record(values: &[Value]) -> String {
    let fields = values
        .iter()
        .map(|value| match value {
            Value::Null => "null".into(),
            Value::Integer(value) => value.to_string(),
            Value::Real(value) => json_real(*value),
            Value::Text(text) => {
                case::ascii_json(&serde_json::to_string(text).expect("serialize SQLite text"))
            }
            Value::Blob(bytes) => {
                let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
                format!("\"{hex}\"")
            }
        })
        .collect::<Vec<_>>();
    format!("[{}]", fields.join(", "))
}

pub fn rebuild(
    schema: &[Schema],
    mut material: Gathered,
) -> Result<(Vec<u8>, TableCounts, Vec<String>), Error> {
    let temp = tempfile::tempdir().map_err(failed)?;
    let path = temp.path().join("recovered.sqlite");
    let db = Connection::open(&path).map_err(failed)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(failed)?;
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(failed)?;
    // recovered rows keep their values even when a referenced row or table did not survive;
    // the bundled library enforces foreign keys by default, Python's sqlite3 does not
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, false)
        .map_err(failed)?;
    let mut created = Vec::new();
    let mut errors = Vec::new();
    for entry in schema
        .iter()
        .filter(|entry| entry.table && !entry.name.starts_with("sqlite_"))
    {
        match create(&db, entry)? {
            Ok(()) => created.push(entry.name.clone()),
            Err(error) => errors.push(format!("{}: {error}", entry.name)),
        }
    }
    let mut counts = TableCounts::default();
    for name in created {
        let rows = material.tables.get(&name).map_or(&[][..], Vec::as_slice);
        let count = copy_table(&db, &name, rows)?;
        counts.insert(name, count);
    }
    if !material.lost.is_empty() {
        db.execute_batch("CREATE TABLE amanecer_lost_and_found(page INTEGER, rowid_orig INTEGER, ncols INTEGER, data_json TEXT)")
            .map_err(failed)?;
        begin(&db)?;
        let mut insert = db
            .prepare("INSERT INTO amanecer_lost_and_found VALUES (?,?,?,?)")
            .map_err(failed)?;
        for (page, (rowid, values)) in material.lost.drain(..) {
            insert
                .execute(params![
                    page as i64,
                    rowid,
                    values.len() as i64,
                    json_record(&values)
                ])
                .map_err(failed)?;
        }
    }
    for entry in schema.iter().filter(|entry| !entry.table) {
        let _ = create(&db, entry)?;
    }
    if !db.is_autocommit() {
        db.execute_batch("COMMIT").map_err(failed)?;
    }
    db.close().map_err(|(_, error)| failed(error))?;
    Ok((fs::read(path).map_err(failed)?, counts, errors))
}
