// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_ops::call_json;
use serde_json::{json, Value};
use std::{fs, path::Path};

fn call(request: Value) -> Value {
    let (code, encoded) = call_json(&request.to_string());
    let reply: Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(reply["exit_code"], code);
    reply
}

#[test]
fn output_binding_reserves_a_case_manifest_and_records_its_bytes() {
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("in.raw");
    let output = root.path().join("out.raw");
    let case = root.path().join("case");
    fs::write(&image, b"binding proof").unwrap();
    let result =
        call(json!({"op":"image.convert","case":case,"params":{"image":image,"output":output}}));
    assert_eq!(result["ok"], true, "{result}");
    assert_eq!(fs::read(&output).unwrap(), b"binding proof");
    let log = result["manifest"]["path"].as_str().unwrap();
    assert!(Path::new(log)
        .canonicalize()
        .unwrap()
        .starts_with(case.canonicalize().unwrap().join("manifests")));
    assert_eq!(
        amanecer_manifest::verify(Path::new(log)).unwrap()["manifest_self_consistent"],
        true
    );
    let step: Value =
        serde_json::from_str(&fs::read_to_string(case.join("amanecer-steps.jsonl")).unwrap())
            .unwrap();
    assert_eq!(step["exit_code"], 0);
    assert_eq!(
        step["manifest_deterministic_sha256"],
        result["manifest"]["deterministic_sha256"]
    );
    assert_eq!(
        step["outputs"][0]["sha256"],
        amanecer_manifest::digest(b"binding proof")
    );

    let step_output = root.path().join("via-run.raw");
    let step = json!({"op":"image.convert","params":{"image":image,"output":step_output}});
    let response = call(json!({"op":"run","params":{"case":case,"step":step.to_string()}}));
    assert_eq!(response["result"]["status"], "done", "{response}");
    assert_eq!(response["result"]["seq"], 1);
    assert_eq!(fs::read(step_output).unwrap(), b"binding proof");
}

#[test]
fn binding_cannot_approve_a_write_or_read_embedders_stdin() {
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("in.raw");
    let output = root.path().join("out.raw");
    let case = root.path().join("case");
    fs::write(&image, b"binding proof").unwrap();
    let params = json!({"image":image,"output":output,"unlock":"luks","key_type":"master-key","key_file":"missing.key"});
    let pending = call(json!({"op":"image.convert","case":case,"params":params}));
    assert_eq!(
        pending["result"]["status"], "approval_required",
        "{pending}"
    );
    assert_eq!(
        pending["result"]["approvals_needed"],
        json!(["needs-secret"])
    );
    assert!(!output.exists());
    assert!(!case.join("amanecer-steps.jsonl").exists());
    let forged = call(json!({"op":"image.convert","case":case,"params":params,"approval":true}));
    assert_eq!(forged["exit_code"], 2);
    let mut interactive = params.clone();
    interactive["key_file"] = json!("-");
    let denied = call(json!({"op":"image.convert","case":case,"params":interactive}));
    assert!(denied["error"]["message"]
        .as_str()
        .unwrap()
        .contains("stdin"));
    assert!(!output.exists());
    let control = call(
        json!({"op":"image.convert","case":case,"params":{"image":image,"output":case.join("approvals/injected")}}),
    );
    assert_eq!(control["exit_code"], 2);
    assert!(!case.join("approvals/injected").exists());
}
