// SPDX-License-Identifier: GPL-3.0-or-later
use serde_json::{json, Value};
use std::{env, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let catalogue = PathBuf::from("../../../catalogue");
    let source = catalogue.join("tools");
    let metadata = catalogue.join("generated/enrichment.json");
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed={}", metadata.display());
    let enrichment: Value = serde_json::from_slice(&fs::read(metadata)?)?;
    let mut entries = fs::read_dir(source)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_unstable_by_key(|entry| entry.file_name());
    let mut tools = Vec::new();
    let mut upkeep = Vec::new();
    for entry in entries {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
            continue;
        }
        let id = path
            .file_stem()
            .and_then(|name| name.to_str())
            .ok_or("invalid catalogue filename")?;
        let source = fs::read_to_string(&path)?;
        let content = source
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        let entry: Value = serde_json::from_str(&content)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        let maintenance = &enrichment["tools"][id]["maintenance"];
        let maintenance = if maintenance
            .as_object()
            .is_some_and(|record| !record.is_empty())
        {
            maintenance
        } else {
            &entry["maintenance"]
        };
        let status = &maintenance["status"];
        upkeep.push(json!({
            "id": id,
            "tier": entry["tier"],
            "install": entry["adapter"]["install"],
            "source_url": entry["source"]["url"],
            "status": status,
            "last_commit": maintenance["last_commit"],
            "archived": maintenance["archived"].as_bool().unwrap_or_default(),
        }));
        tools.push(json!({
            "id": id,
            "name": entry["name"],
            "tier": entry["tier"],
            "closed": entry["closed"].as_bool().unwrap_or_default(),
            "licence": entry["licence"]["spdx"],
            "maintenance": status,
            "capabilities": entry["capabilities"],
        }));
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR is missing")?);
    fs::write(output.join("catalogue.json"), serde_json::to_vec(&tools)?)?;
    fs::write(
        output.join("catalogue-upkeep.json"),
        serde_json::to_vec(&upkeep)?,
    )?;
    let schemas = PathBuf::from("../../../schemas/ops");
    println!("cargo:rerun-if-changed={}", schemas.display());
    let mut definitions = fs::read_dir(schemas)?.collect::<Result<Vec<_>, _>>()?;
    definitions.sort_unstable_by_key(|definition| definition.file_name());
    let mut native = Vec::new();
    let mut operations = serde_json::Map::new();
    for definition in definitions {
        let path = definition.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let schema: Value = serde_json::from_slice(&fs::read(&path)?)?;
        let id = schema["id"].as_str().ok_or("missing operation id")?;
        if path.file_stem().and_then(|name| name.to_str()) != Some(id) {
            return Err(format!(
                "{}: file name differs from operation id {id}",
                path.display()
            )
            .into());
        }
        for cap in schema["capabilities"].as_array().into_iter().flatten() {
            let mut item = cap.clone();
            item["op"] = schema["id"].clone();
            item["tool"] = json!("amanecer");
            item["tier"] = json!("absorbed");
            native.push(item);
        }
        operations.insert(id.to_owned(), schema);
    }
    fs::write(
        output.join("capabilities.json"),
        serde_json::to_vec(&native)?,
    )?;
    fs::write(
        output.join("operations.json"),
        serde_json::to_vec(&operations)?,
    )?;
    Ok(())
}
