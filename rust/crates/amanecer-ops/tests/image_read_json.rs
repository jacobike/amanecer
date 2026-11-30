// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_ops::call_json;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn call(op: &str, params: Value) -> Value {
    let (code, response) = call_json(&json!({"op":op,"params":params}).to_string());
    let reply: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(reply["exit_code"], code);
    reply
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures/fx.E01")
}

fn manifest(reply: &Value, target: &Path, command: &str) -> Value {
    assert_eq!(reply["manifest"]["path"], json!(target));
    let output = amanecer_manifest::verify(target).unwrap();
    assert_eq!(output["manifest_self_consistent"], true);
    let document: Value = serde_json::from_slice(&fs::read(target).unwrap()).unwrap();
    assert_eq!(
        reply["manifest"]["deterministic_sha256"],
        document["deterministic_sha256"]
    );
    assert_eq!(document["deterministic"]["command"], command);
    document["deterministic"].clone()
}

#[test]
fn image_info_reports_hash_options_and_reserves_manifest_paths() {
    let directory = tempfile::tempdir().unwrap();
    let log = directory.path().join("info.json");
    let image = fixture().canonicalize().unwrap();
    let contents = fs::read(&image).unwrap();
    let params = json!({"image":image,"image_format":"ewf","log":log,"extra_hashes":true,"verify_stored_hash":true});
    let reply = call("image.info", params.clone());
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["result"]["size"], 199680);
    let deterministic = manifest(&reply, &log, "image info");
    assert_eq!(
        deterministic["hash_algorithms"],
        json!(["sha256", "md5", "sha1"])
    );
    let input = &deterministic["inputs"][0];
    assert_eq!(input["stored_hashes_verified"], true);
    assert_eq!(input["stored_hash_check"]["verified"], true);
    assert_eq!(input["sha256"], amanecer_manifest::digest(&contents));
    assert!(input["md5"].is_string() && input["sha1"].is_string());
    assert!(log.with_extension("txt").is_file());

    let original_log = fs::read(&log).unwrap();
    assert_eq!(call("image.info", params)["exit_code"], 2);
    assert_eq!(fs::read(&log).unwrap(), original_log);
    let overlap = call("image.info", json!({"image":image,"log":image}));
    assert_eq!(overlap["exit_code"], 2);
    assert_eq!(fs::read(&image).unwrap(), contents);

    let minimal = call("image.info", json!({"image":image,"image_format":null}));
    assert_eq!(minimal["result"], reply["result"]);
    assert!(minimal["manifest"].is_null());
}

#[test]
fn image_verify_keeps_failed_results_and_manifests() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("damaged.E01");
    let log = directory.path().join("verify.json");
    let mut bytes = fs::read(fixture()).unwrap();
    // This offset is inside a stored media chunk in the fixed E01 fixture.
    bytes[2001] ^= 0xff;
    fs::write(&image, &bytes).unwrap();
    let reply = call(
        "image.verify",
        json!({
            "image":image,"log":log,"no_hash_inputs":true,"no_run_summary":true,
        }),
    );
    assert_eq!(reply["exit_code"], 1, "{reply}");
    assert_eq!(reply["error"]["class"], "check_failed");
    assert_eq!(reply["result"]["verified"], false);
    let deterministic = manifest(&reply, &log, "image verify");
    assert_eq!(deterministic["exit_code"], 1);
    assert_eq!(
        deterministic["facts"]["stored_hash_verification"],
        reply["result"]
    );
    assert!(deterministic["inputs"][0]["sha256"].is_null());
    assert_eq!(
        deterministic["inputs"][0]["hash"],
        "skipped (--no-hash-inputs)"
    );
    assert!(!log.with_extension("txt").exists());
    assert_eq!(fs::read(&image).unwrap(), bytes);
}

#[test]
fn image_info_accepts_a_key_file_and_refuses_interactive_keys() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("encrypted.raw");
    let key = directory.path().join("volume.key");
    fs::write(&key, (0..32).collect::<Vec<u8>>()).unwrap();
    let mut bytes = vec![0; 2560];
    // A synthetic LUKS1 header with the PBKDF2-SHA256 digest of the fixture key,
    // 1,000 iterations and an all-zero salt. The payload is never read by image info.
    let header = &mut bytes[1024..];
    header[..8].copy_from_slice(b"LUKS\xba\xbe\x00\x01");
    header[8..11].copy_from_slice(b"aes");
    header[40..51].copy_from_slice(b"xts-plain64");
    header[72..78].copy_from_slice(b"sha256");
    header[104..108].copy_from_slice(&2u32.to_be_bytes());
    header[108..112].copy_from_slice(&32u32.to_be_bytes());
    header[112..132].copy_from_slice(
        b"\xf1\x5a\xa4\x7b\x1a\x6e\x11\x8b\xe0\x01\x6e\x78\x5e\x56\x4d\xcc\x87\xbd\x3c\x72",
    );
    header[164..168].copy_from_slice(&1000u32.to_be_bytes());
    fs::write(&image, bytes).unwrap();

    let log = directory.path().join("private").join("unlock.json");
    for invalid in [
        json!({"key_stdin":true}),
        json!({"key_prompt":true}),
        json!({"key_file":"-"}),
        json!({"extra_hashes":"true"}),
        json!({"unlock_offset":-1}),
        json!({"unknown_option":true}),
    ] {
        let mut params = json!({
            "image":image,"log":log,"unlock":"luks","unlock_offset":"0x400","key_type":"master-key","key_file":key,
        });
        params
            .as_object_mut()
            .unwrap()
            .extend(invalid.as_object().unwrap().clone());
        let reply = call("image.info", params);
        assert_eq!(reply["exit_code"], 2, "{reply}");
        assert!(reply["manifest"].is_null());
        assert!(!log.parent().unwrap().exists());
    }

    let reply = call(
        "image.info",
        json!({
            "image":image,"log":log,"unlock":"luks","unlock_offset":"0x400","key_type":"master-key",
            "key_file":key,"key_stdin":false,"key_prompt":false,
        }),
    );
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["result"]["encrypted_volume_offset"], 1024);
    assert_eq!(reply["result"]["encryption"]["unlocked_with"], "volume key");
    assert_eq!(reply["result"]["size"], 512);
    let deterministic = manifest(&reply, &log, "image info");
    assert_eq!(
        deterministic["inputs"][0]["sha256"],
        amanecer_manifest::digest(&fs::read(&image).unwrap())
    );
    assert_eq!(deterministic["facts"]["unlock"]["key_source"], "file");
}

#[test]
fn probe_records_hashes_and_preserves_empty_image_failure() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("input.raw");
    let log = directory.path().join("probe.json");
    fs::write(&image, b"raw probe fixture").unwrap();
    let reply = call(
        "probe",
        json!({"image":image,"quick":true,"extra_hashes":true,
        "log":log,"no_run_summary":true}),
    );
    assert_eq!(reply["ok"], true, "{reply}");
    let deterministic = manifest(&reply, &log, "probe");
    assert_eq!(deterministic["options"]["quick"], true);
    assert_eq!(
        deterministic["inputs"][0]["sha256"],
        amanecer_manifest::digest(b"raw probe fixture")
    );
    assert!(deterministic["inputs"][0]["md5"].is_string());

    fs::write(&image, b"").unwrap();
    let empty = directory.path().join("empty.json");
    let reply = call(
        "probe",
        json!({"image":image,"log":empty,"no_run_summary":true}),
    );
    assert_eq!(reply["exit_code"], 3, "{reply}");
    assert!(reply["result"].is_null());
    assert_eq!(manifest(&reply, &empty, "probe")["exit_code"], 3);
}

#[test]
fn shadow_list_records_the_no_stores_verdict() {
    let directory = tempfile::tempdir().unwrap();
    let image = directory.path().join("no-vss.raw");
    let log = directory.path().join("shadows.json");
    fs::write(&image, [0u8; 4096]).unwrap();
    let reply = call(
        "shadows.list",
        json!({"image":image,"log":log,"extra_hashes":true,"no_run_summary":true}),
    );
    assert_eq!(reply["exit_code"], 3, "{reply}");
    assert_eq!(reply["result"]["lines"], json!(["[]"]));
    let recorded = manifest(&reply, &log, "shadows list");
    assert_eq!(recorded["exit_code"], 3);
    assert_eq!(
        recorded["inputs"][0]["sha256"],
        amanecer_manifest::digest(&[0u8; 4096])
    );
    assert!(recorded["inputs"][0]["sha1"].is_string());
}

#[test]
fn capacity_and_scan_binding_options_are_recorded_on_success_and_failure() {
    let directory = tempfile::tempdir().unwrap();
    let image = fixture().canonicalize().unwrap();
    let caplog = directory.path().join("capacity.json");
    let info = call(
        "capacity",
        json!({"image":image,"host_offset":0,"log":caplog,"extra_hashes":true,"verify_stored_hash":true}),
    );
    assert_eq!(info["exit_code"], 0, "{info}");
    let cap = manifest(&info, &caplog, "capacity");
    assert_eq!(cap["options"]["host_offset"], 0);
    assert_eq!(cap["inputs"][0]["stored_hashes_verified"], true);
    assert!(cap["inputs"][0]["md5"].is_string());

    let scanlog = directory.path().join("scan.json");
    let reply = call(
        "scan",
        json!({"image":image,"format":"vhdx","log":scanlog,"no_hash_inputs":true,"no_run_summary":true}),
    );
    assert_eq!(reply["exit_code"], 3, "{reply}");
    assert_eq!(reply["result"], json!({"lines":[]}));
    let data = manifest(&reply, &scanlog, "scan");
    assert_eq!(data["options"]["format"], "vhdx");
    assert_eq!(data["inputs"][0]["hash"], "skipped (--no-hash-inputs)");
    assert_eq!(data["exit_code"], 3);
    assert!(!scanlog.with_extension("txt").exists());
}
