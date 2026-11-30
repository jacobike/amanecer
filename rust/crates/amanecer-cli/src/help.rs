// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_ops::schema;
use serde_json::Value;
use std::{collections::BTreeMap, fmt::Write, process::ExitCode};

pub const USAGE: &str = "usage: amanecer [--help] [--version] COMMAND";

pub fn maybe_show(args: &[String]) -> Option<ExitCode> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print!("{}", group_help(None));
        return Some(ExitCode::SUCCESS);
    }
    let help_at = args
        .iter()
        .take_while(|arg| *arg != "--")
        .position(|arg| matches!(arg.as_str(), "-h" | "--help"))?;
    let prefix = &args[..help_at];
    if let Some(command) = schema::operations().find(|command| {
        let path = path(command);
        path.len() <= prefix.len()
            && path
                .iter()
                .copied()
                .eq(prefix.iter().map(String::as_str).take(path.len()))
    }) {
        print!("{}", command_help(command));
        return Some(ExitCode::SUCCESS);
    }
    let group = prefix[0].as_str();
    let child = schema::operations().any(|command| path(command).first() == Some(&group));
    if child && prefix.len() == 1 {
        print!("{}", group_help(Some(group)));
        Some(ExitCode::SUCCESS)
    } else {
        eprintln!(
            "amanecer: unknown command {}",
            prefix
                .iter()
                .take(if child { 2 } else { 1 })
                .cloned()
                .collect::<Vec<_>>()
                .join(" ")
        );
        eprint!("{}", group_help(child.then_some(group)));
        Some(ExitCode::from(2))
    }
}

fn path(command: &Value) -> Vec<&str> {
    words(&command["cli"]["path"]).collect()
}

fn words(value: &Value) -> impl Iterator<Item = &str> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn group_help(group: Option<&str>) -> String {
    let mut commands = BTreeMap::new();
    for command in schema::operations() {
        let path = path(command);
        let summary = command["summary"].as_str().unwrap_or_default();
        match (group, path.as_slice()) {
            (None, [name]) => {
                commands.insert(*name, summary);
            }
            (None, [name, ..]) => {
                commands.entry(*name).or_insert("Command group");
            }
            (Some(group), [name, subcommand]) if group == *name => {
                commands.insert(*subcommand, summary);
            }
            _ => {}
        }
    }
    let mut text = match group {
        Some(group) => format!("usage: amanecer {group} COMMAND\n"),
        None => format!("{USAGE}\n"),
    };
    text.push_str("\nCommands:\n");
    for (name, summary) in commands {
        writeln!(text, "  {name:20} {summary}").expect("write to String");
    }
    let path = group.map_or_else(|| "amanecer".into(), |group| format!("amanecer {group}"));
    writeln!(text, "\nRun {path} COMMAND --help for options.").expect("write to String");
    text
}

fn command_help(command: &Value) -> String {
    let id = command["id"].as_str().expect("command ID");
    let path = path(command).join(" ");
    let props = &command["input"]["properties"];
    let required = |name: &str| words(&command["input"]["required"]).any(|key| key == name);
    let positionals: Vec<_> = words(&command["cli"]["positional"])
        .map(|name| {
            let mut value = name.to_ascii_uppercase();
            if props[name]["type"] == "array" {
                let item = value.strip_suffix('S').unwrap_or(&value);
                value = format!("{item} [{item} ...]");
            }
            let usage = if required(name) {
                value.clone()
            } else {
                format!("[{value}]")
            };
            (
                usage,
                value,
                props[name]["description"].as_str().unwrap_or_default(),
            )
        })
        .collect();
    let mut usage = format!("usage: amanecer {path} [OPTIONS]");
    let mut options = Vec::new();
    let declared = command["cli"]["options"]
        .as_object()
        .expect("command options");
    for (name, option) in declared {
        let flag = option["flag"].as_str().expect("option flag");
        let kind = option["kind"].as_str().expect("option kind");
        let value = if kind == "bool" {
            String::new()
        } else {
            format!(" {}", metavar(name, &props[name]))
        };
        let heading = match (id, flag) {
            (_, "--output") => format!("-o, {flag}{value}"),
            ("recover", "--verbose") => format!("-v, {flag}"),
            _ => format!("{flag}{value}"),
        };
        if required(name) {
            write!(usage, " {flag}{value}").expect("write to String");
        }
        options.push((
            heading,
            description(id, name, &props[name]),
            kind == "append",
        ));
    }
    for (arg, _, _) in &positionals {
        write!(usage, " {arg}").expect("write to String");
    }
    let summary = command["summary"].as_str().unwrap_or_default();
    let mut text = format!("{usage}\n\n{summary}\n");
    if !positionals.is_empty() {
        text.push_str("\nPositional arguments:\n");
        for (_, name, description) in positionals {
            write_option(&mut text, &name, description, false);
        }
    }
    text.push_str("\nOptions:\n");
    write_option(&mut text, "-h, --help", "Show this help", false);
    if id == "mcp" {
        write_option(
            &mut text,
            "--json",
            "Return JSON-RPC reply lines in one JSON result at EOF",
            false,
        );
    } else if id != "approve" {
        write_option(&mut text, "--json", "Print a JSON result", false);
    }
    for (label, description, repeatable) in options {
        write_option(&mut text, &label, description, repeatable);
    }
    text
}

fn write_option(text: &mut String, label: &str, description: &str, repeatable: bool) {
    writeln!(text, "  {label}").expect("write to String");
    let indent = "      ";
    let mut column = 0;
    for word in description.split_whitespace() {
        let width = word.chars().count();
        if column != 0 && column + 1 + width > 80 {
            text.push('\n');
            column = 0;
        }
        if column == 0 {
            text.push_str(indent);
            column = indent.len();
        } else {
            text.push(' ');
            column += 1;
        }
        text.push_str(word);
        column += width;
    }
    if column != 0 {
        text.push('\n');
    }
    if repeatable {
        text.push_str("      May be repeated.\n");
    }
}

fn metavar(name: &str, property: &Value) -> String {
    if let Some(choices) = property["enum"].as_array() {
        let choices = choices
            .iter()
            .map(|choice| {
                choice
                    .as_str()
                    .map_or_else(|| choice.to_string(), str::to_owned)
            })
            .collect::<Vec<_>>();
        return format!("{{{}}}", choices.join(","));
    }
    name.to_ascii_uppercase()
}

fn description<'a>(id: &str, name: &str, property: &'a Value) -> &'a str {
    match (id, name) {
        ("recover", "passphrase_file") => {
            "Read the legacy AES or LUKS passphrase for an encrypted qcow2 image"
        }
        ("recover", "headerless") => {
            "Also assemble guest volumes from free space without a container header"
        }
        ("salvage", "format") => "Select a file format or detect it from the input",
        ("image.info" | "image.verify" | "probe" | "scan" | "capacity" | "shadows.list", "log") => {
            "Write the run manifest to a new file"
        }
        _ => property["description"].as_str().unwrap_or_default(),
    }
}
