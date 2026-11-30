// SPDX-License-Identifier: GPL-3.0-or-later
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_amanecer"))
        .args(args)
        .output()
        .expect("run the native CLI")
}

fn help(args: &[&str]) -> String {
    let output = run(args);
    assert!(output.status.success(), "{args:?}: {output:?}");
    assert!(output.stderr.is_empty(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).expect("UTF-8 help")
}

#[test]
fn every_schema_operation_has_its_own_help() {
    for command in amanecer_ops::schema::operations() {
        let mut args: Vec<_> = command["cli"]["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|part| part.as_str().unwrap())
            .collect();
        let path = args.join(" ");
        args.push("--help");
        assert!(help(&args).starts_with(&format!("usage: amanecer {path} [OPTIONS]")));
    }
}

#[test]
fn help_lists_options_at_the_right_scope() {
    let root = help(&["--help"]);
    assert!(!root.contains("--format"));
    assert!(root.contains("salvage") && root.contains("image"));

    let image = help(&["image", "--help"]);
    assert!(image.starts_with("usage: amanecer image COMMAND"));
    assert!(image.contains("verify") && image.contains("convert") && !image.contains("salvage"));

    let recover = help(&["recover", "--help"]);
    for option in [
        "--parent",
        "--snapshot",
        "--passphrase-file",
        "--headerless",
        "--no-log-replay",
    ] {
        assert!(recover.contains(option), "{recover}");
    }
    assert!(!recover.contains("cryptography"));

    let salvage = help(&["salvage", "-h"]);
    assert!(salvage.contains("--format {auto,zip,pdf,png,jpeg,sqlite,pst,text}"));
    assert!(salvage.contains("--fill {marker,zero,drop}") && salvage.contains("--identify"));

    let verify = help(&["image", "verify", "--help"]);
    for option in [
        "--log",
        "--verify-stored-hash",
        "--key-file",
        "--image-format",
    ] {
        assert!(verify.contains(option), "{verify}");
    }
    assert!(!verify.contains("--output") && !verify.contains("--parent"));
    assert!(!help(&["approve", "--help"]).contains("--json"));
    assert!(help(&["mcp", "--help"]).contains("--json"));
    assert!(help(&["run", "--help"]).contains("--job-id JOB_ID"));
}

#[test]
fn help_does_not_accept_unknown_commands_or_override_literal_paths() {
    let invalid = run(&["image", "invalid", "--help"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown command image invalid"));

    let literal = run(&["image", "info", "--json", "--", "--help"]);
    let result: serde_json::Value = serde_json::from_slice(&literal.stdout).unwrap();
    assert_eq!(result["op"], "image.info");
}
