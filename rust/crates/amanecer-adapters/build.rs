// SPDX-License-Identifier: GPL-3.0-or-later
use serde_json::Value;
use std::{collections::BTreeMap, env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = PathBuf::from("../../../adapters");
    println!("cargo:rerun-if-changed={}", input.display());
    let mut manifests = BTreeMap::new();
    for entry in fs::read_dir(input)? {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let manifest: Value = serde_json::from_slice(&fs::read(&path)?)?;
        let id = manifest["id"]
            .as_str()
            .filter(|_| manifest["manifest_version"] == 1)
            .ok_or_else(|| format!("invalid adapter manifest {}", path.display()))?;
        if manifests.insert(id.to_owned(), manifest).is_some() {
            return Err(format!("duplicate adapter manifest {}", path.display()).into());
        }
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
    fs::write(
        output.join("adapters.json"),
        serde_json::to_vec(&manifests)?,
    )?;
    Ok(())
}
