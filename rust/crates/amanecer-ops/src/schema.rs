// SPDX-License-Identifier: GPL-3.0-or-later
//! The on-disk operation registry and the JSON Schema subset shared with Python.

use amanecer_model::Error;
use regex::Regex;
use serde_json::{Map, Value};
use std::{fmt::Write as _, sync::LazyLock};

static OPERATIONS: LazyLock<Map<String, Value>> = LazyLock::new(|| {
    serde_json::from_str(include_str!(concat!(env!("OUT_DIR"), "/operations.json")))
        .expect("build embeds valid operation definitions")
});

pub fn operation(id: &str) -> Result<&'static Value, Error> {
    OPERATIONS
        .get(id)
        .ok_or_else(|| Error::usage(format!("unknown operation {}", repr_string(id))))
}

pub fn operations() -> impl Iterator<Item = &'static Value> {
    OPERATIONS.values()
}

pub fn validate(value: &Value, schema: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    check(value, schema, "$", 0, &mut errors);
    errors
}

fn check(value: &Value, schema: &Value, path: &str, depth: usize, errors: &mut Vec<String>) {
    if depth > 32 {
        errors.push(format!("{path}: schema too deep"));
        return;
    }
    if let Some(types) = schema.get("type") {
        let valid = if let Some(types) = types.as_array() {
            types.iter().any(|kind| has_type(value, kind))
        } else {
            has_type(value, types)
        };
        if !valid {
            let expected = types.as_str().map_or_else(|| repr(types), str::to_owned);
            errors.push(format!(
                "{path}: expected {expected}, got {}",
                type_name(value)
            ));
            return;
        }
    }
    if let Some(expected) = schema.get("const").filter(|expected| *expected != value) {
        errors.push(format!("{path}: {} != {}", repr(value), repr(expected)));
    }
    if let Some(values) = schema.get("enum").and_then(Value::as_array) {
        if !values.contains(value) {
            errors.push(format!(
                "{path}: {} not in {}",
                repr(value),
                repr(&schema["enum"])
            ));
        }
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(variants) = schema.get(key).and_then(Value::as_array) {
            let matches = variants
                .iter()
                .filter(|variant| {
                    let mut local = Vec::new();
                    check(value, variant, path, depth + 1, &mut local);
                    local.is_empty()
                })
                .count();
            if matches == 0 || (key == "oneOf" && matches > 1) {
                errors.push(format!("{path}: does not match {key}"));
            }
        }
    }
    match value {
        Value::String(text) => {
            if let Some(pattern) = schema.get("pattern").and_then(Value::as_str) {
                if !Regex::new(pattern).is_ok_and(|regex| {
                    regex.is_match(text)
                        || (pattern.ends_with('$')
                            && text
                                .strip_suffix('\n')
                                .is_some_and(|short| regex.is_match(short)))
                }) {
                    errors.push(format!(
                        "{path}: {} does not match {pattern}",
                        repr_string(text)
                    ));
                }
            }
            let length = text.chars().count() as u64;
            if length < schema["minLength"].as_u64().unwrap_or(0)
                || length > schema["maxLength"].as_u64().unwrap_or(u64::MAX)
            {
                errors.push(format!("{path}: length out of range"));
            }
        }
        Value::Number(_) => {
            for (key, sign) in [("minimum", '<'), ("maximum", '>')] {
                if let (Some(number), Some(bound)) = (value.as_f64(), schema[key].as_f64()) {
                    if (sign == '<' && number < bound) || (sign == '>' && number > bound) {
                        errors.push(format!("{path}: {value} {sign} {}", schema[key]));
                    }
                }
            }
        }
        Value::Object(values) => {
            for key in schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !values.contains_key(key) {
                    errors.push(format!("{path}: missing {key}"));
                }
            }
            for (key, item) in values {
                if let Some(rule) = schema["properties"].get(key) {
                    check(item, rule, &format!("{path}.{key}"), depth + 1, errors);
                } else if schema["additionalProperties"] == false {
                    errors.push(format!("{path}: unexpected {key}"));
                } else if schema["additionalProperties"].is_object() {
                    check(
                        item,
                        &schema["additionalProperties"],
                        &format!("{path}.{key}"),
                        depth + 1,
                        errors,
                    );
                }
            }
        }
        Value::Array(items) => {
            if let Some(max) = schema["maxItems"]
                .as_u64()
                .filter(|&max| items.len() as u64 > max)
            {
                errors.push(format!("{path}: more than {max} items"));
            }
            if let Some(rule) = schema.get("items") {
                for (i, item) in items.iter().enumerate() {
                    check(item, rule, &format!("{path}[{i}]"), depth + 1, errors);
                }
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

fn has_type(value: &Value, kind: &Value) -> bool {
    match kind.as_str() {
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("number") => value.is_number(),
        Some("integer") => value
            .as_number()
            .is_some_and(|n| !n.to_string().contains(['.', 'e', 'E'])),
        Some("boolean") => value.is_boolean(),
        Some("null") => value.is_null(),
        _ => false,
    }
}

fn type_name(value: &Value) -> &str {
    match value {
        Value::Object(_) => "dict",
        Value::Array(_) => "list",
        Value::String(_) => "str",
        Value::Number(n) if n.to_string().contains(['.', 'e', 'E']) => "float",
        Value::Number(_) => "int",
        Value::Bool(_) => "bool",
        Value::Null => "NoneType",
    }
}

fn repr(value: &Value) -> String {
    match value {
        Value::String(text) => repr_string(text),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Null => "None".into(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(repr).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(items) => {
            let fields = items
                .iter()
                .map(|(key, val)| format!("{}: {}", repr_string(key), repr(val)));
            format!("{{{}}}", fields.collect::<Vec<_>>().join(", "))
        }
    }
}

pub(crate) fn repr_string(text: &str) -> String {
    static NON_PRINTABLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\p{C}\p{Z}]").expect("non-printable characters"));
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut escaped = String::from(quote);
    for ch in text.chars() {
        match ch {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            ch if ch == '\\' || ch == quote => {
                escaped.push('\\');
                escaped.push(ch);
            }
            ch if ch != ' ' && NON_PRINTABLE.is_match(ch.encode_utf8(&mut [0; 4])) => {
                let code = ch as u32;
                match code {
                    0..=0xff => write!(escaped, "\\x{code:02x}"),
                    0x100..=0xffff => write!(escaped, "\\u{code:04x}"),
                    _ => write!(escaped, "\\U{code:08x}"),
                }
                .expect("write to String");
            }
            _ => escaped.push(ch),
        }
    }
    escaped.push(quote);
    escaped
}
