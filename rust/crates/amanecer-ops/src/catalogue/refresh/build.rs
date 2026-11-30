// SPDX-License-Identifier: GPL-3.0-or-later
use super::{file_name, load, output_directory, pretty, string, write_generated, Url, HEADER};
use crate::schema::repr_string;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

const NIST: &str = "https://toolcatalog.nist.gov/";

#[derive(Deserialize)]
pub(super) struct Curation {
    adapters: BTreeMap<String, Adapter>,
    closed: Closed,
}

impl Curation {
    pub(super) fn pip(&self, id: &str) -> Option<&str> {
        self.adapters
            .get(id)
            .and_then(|entry| entry.install["pip"].as_str())
            .filter(|pip| !pip.is_empty())
    }
}

#[derive(Deserialize)]
struct Adapter {
    name: String,
    repo: String,
    spdx: String,
    install: Value,
    caps: Vec<(String, String, String)>,
    #[serde(default)]
    licence_checked: Value,
    manifest: Option<String>,
    #[serde(rename = "match", default)]
    aliases: Vec<String>,
    #[serde(default)]
    turbinia: Vec<String>,
}

#[derive(Deserialize)]
struct Closed {
    names: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Nist {
    fetched_at: String,
    content: NistContent,
}

#[derive(Deserialize)]
struct NistContent {
    functions: Vec<NistFunction>,
}

#[derive(Deserialize)]
struct NistFunction {
    ff_id: u64,
    tools: Vec<NistTool>,
}

#[derive(Deserialize)]
struct NistTool {
    name: String,
    fields: Value,
}

#[derive(Deserialize)]
struct Awesome {
    #[serde(flatten)]
    source: Source,
    entries: Vec<AwesomeEntry>,
}

#[derive(Deserialize)]
struct AwesomeEntry {
    name: String,
    section: String,
    url: String,
}

#[derive(Deserialize)]
struct Source {
    upstream: String,
    commit: String,
    licence: String,
}

impl Source {
    fn cited(&self, fact: impl Into<String>, licence: Option<&str>) -> Value {
        json!({"fact":fact.into(),"source":self.upstream,"commit":self.commit,"licence":licence.unwrap_or(&self.licence)})
    }
}

#[derive(Deserialize)]
struct Kape {
    #[serde(flatten)]
    source: Source,
    modules: Vec<KapeModule>,
}

#[derive(Deserialize)]
struct KapeModule {
    path: String,
    binary_url: Option<String>,
    processors: Vec<Value>,
}

#[derive(Deserialize)]
struct Turbinia {
    #[serde(flatten)]
    source: Source,
    jobs: Vec<TurbiniaJob>,
}

#[derive(Deserialize)]
struct TurbiniaJob {
    name: String,
    binaries: Vec<String>,
}

#[derive(Deserialize)]
struct Wiki {
    #[serde(flatten)]
    source: Source,
    site: String,
    pages: Vec<String>,
}

#[derive(Deserialize)]
struct Manifest {
    binaries: BTreeMap<String, Value>,
}

struct Entries {
    records: BTreeMap<String, Value>,
    names: BTreeMap<String, String>,
    repos: BTreeMap<(String, String), String>,
    time: String,
}

impl Entries {
    fn new(time: String) -> Self {
        Self {
            records: BTreeMap::new(),
            names: BTreeMap::new(),
            repos: BTreeMap::new(),
            time,
        }
    }

    fn add(&mut self, id: &str, name: &str, url: &str, tier: &str) -> &mut Value {
        let mut key = id.to_owned();
        let mut sequence = 2;
        while self.records.contains_key(&key) {
            key = format!("{id}-{sequence}");
            sequence += 1;
        }
        self.names
            .entry(name.to_lowercase())
            .or_insert_with(|| key.clone());
        if let Some(repo) = repo_key(url) {
            self.repos.entry(repo).or_insert_with(|| key.clone());
        }
        self.records.entry(key.clone()).or_insert_with(|| {
            json!({
                "id":key,"name":name,"tier":tier,"licence":{"spdx":"NOASSERTION","verified":"none"},
                "source":{"forge":forge(url),"url":if url.is_empty() { NIST } else { url }},
                "maintenance":{"refreshed_at":self.time,"status":"unknown"},
                "capabilities":[],"provenance":[],"links":[],"sources":[]
            })
        })
    }

    fn find(&self, name: &str, url: &str) -> Option<&String> {
        repo_key(url)
            .and_then(|repo| self.repos.get(&repo))
            .or_else(|| self.names.get(&name.to_lowercase()))
    }

    fn find_or_add(&mut self, name: &str, url: &str) -> &mut Value {
        if let Some(key) = self.find(name, url).cloned() {
            return self.records.get_mut(&key).expect("known catalogue record");
        }
        self.add(&slug(name), name, url, "reference")
    }
}

pub(in super::super) fn build(root: &Path) -> io::Result<String> {
    let catalog = root.join("catalogue");
    let source = catalog.join("sources");
    let cur: Curation = load(&catalog.join("curation.json"))?;
    let nist: Nist = load(&source.join("nist/snapshot.json"))?;
    let _: Value = load(&source.join("upstream.json"))?;
    let mut entries = Entries::new(format!("{}T00:00:00Z", nist.fetched_at));

    for (id, adapter) in &cur.adapters {
        file_name(id)?;
        let entry = entries.add(id, &adapter.name, &adapter.repo, "adapter");
        entry["licence"] = json!({"spdx":adapter.spdx,
            "verified":adapter.licence_checked.get("verified").cloned().unwrap_or(json!("none"))});
        entry["adapter"] = adapter_record(root, adapter)?;
        entry["capabilities"] = Value::Array(adapter.caps.iter().map(|(format, operation, damage)| {
            json!({"format":format,"operation":operation,"damage":damage,"validation":{"status":"unverified-claim"}})
        }).collect());
        push(
            entry,
            "provenance",
            json!({"fact":"tier, licence spdx, install, capabilities",
            "source":"catalogue/curation.json","licence":"GPL-3.0-or-later"}),
        );
        if !adapter.turbinia.is_empty() {
            let mut jobs = adapter.turbinia.clone();
            jobs.sort_unstable();
            entry["turbinia_jobs"] = json!(jobs);
        }
        for alias in &adapter.aliases {
            entries.names.insert(alias.to_lowercase(), id.clone());
        }
    }

    for collection in [
        "awesome-forensics",
        "awesome-incident-response",
        "awesome-memory-forensics",
    ] {
        let list: Awesome = load(&source.join(format!("awesome/{collection}.json")))?;
        for item in list.entries.into_iter().filter(|item| valid_uri(&item.url)) {
            let entry = entries.find_or_add(&item.name, &item.url);
            push(
                entry,
                "provenance",
                list.source.cited(
                    format!(
                        "listed (name, link, section {})",
                        repr_string(&item.section)
                    ),
                    None,
                ),
            );
            unique(entry, "links", json!(item.url));
        }
    }

    for function in nist.content.functions {
        for tool in function.tools {
            let url = string(&tool.fields["developer_website"]);
            let url = if valid_uri(url) { url } else { "" };
            let entry = entries.find_or_add(&tool.name, url);
            unique(entry, "nist_functions", json!(function.ff_id));
            if !url.is_empty() {
                unique(entry, "links", json!(url));
            }
            if cur.closed.names.contains(&tool.name) {
                entry["closed"] = json!(true);
                entry["closed_basis"] = json!("curated: vendor product (catalogue/curation.json)");
            }
        }
    }
    for entry in entries.records.values_mut() {
        if let Some(functions) = entry
            .get_mut("nist_functions")
            .and_then(Value::as_array_mut)
        {
            functions.sort_unstable_by_key(Value::as_u64);
            let functions = functions
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            push(
                entry,
                "provenance",
                json!({"fact":format!("listed under NIST functions [{functions}]"),
                "source":NIST,"licence":"LicenseRef-US-Government-Work"}),
            );
        }
    }

    let kape: Kape = load(&source.join("kape/modules.json"))?;
    for module in kape.modules {
        for processor in module.processors {
            let exe = string(&processor["Executable"])
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or_default();
            let name = strip_exe(exe);
            if name.is_empty() || name.contains('%') {
                continue;
            }
            let entry = if let Some(key) = entries.find(name, "").cloned() {
                entries
                    .records
                    .get_mut(&key)
                    .expect("known catalogue record")
            } else {
                let url = module
                    .binary_url
                    .as_deref()
                    .filter(|url| valid_uri(url))
                    .unwrap_or_default();
                entries.add(&slug(name), name, url, "reference")
            };
            unique(entry, "kape_modules", json!(module.path));
        }
    }
    for entry in entries.records.values_mut() {
        if let Some(modules) = entry.get_mut("kape_modules").and_then(Value::as_array_mut) {
            sort_strings(modules);
            let count = modules.len();
            push(
                entry,
                "provenance",
                kape.source.cited(
                    format!("KAPE module command templates ({count})"),
                    Some("MIT"),
                ),
            );
        }
    }

    let turbinia: Turbinia = load(&source.join("turbinia/jobs.json"))?;
    for job in turbinia.jobs {
        for binary in job.binaries {
            if let Some(key) = entries.find(&binary, "").cloned() {
                unique(
                    entries
                        .records
                        .get_mut(&key)
                        .expect("known catalogue record"),
                    "turbinia_jobs",
                    json!(job.name),
                );
            }
        }
    }
    for entry in entries.records.values_mut() {
        if let Some(jobs) = entry
            .get_mut("turbinia_jobs")
            .and_then(Value::as_array_mut)
            .filter(|jobs| !jobs.is_empty())
        {
            sort_strings(jobs);
            push(
                entry,
                "provenance",
                turbinia
                    .source
                    .cited("Turbinia jobs (evidence in/out types)", Some("Apache-2.0")),
            );
        }
    }

    let wiki: Wiki = load(&source.join("forensicswiki/pages.json"))?;
    let pages: BTreeMap<_, _> = wiki
        .pages
        .iter()
        .map(|page| (page.to_lowercase().replace('_', " "), page))
        .collect();
    let enrichment = catalog.join("generated/enrichment.json");
    let enrichment: Value = if enrichment.exists() {
        load(&enrichment)?
    } else {
        Value::Null
    };
    for entry in entries.records.values_mut() {
        if let Some(page) = pages.get(&string(&entry["name"]).to_lowercase()) {
            push(entry, "links", json!(format!("{}{page}/", wiki.site)));
            push(
                entry,
                "provenance",
                wiki.source
                    .cited("ForensicsWiki page link (no text copied)", None),
            );
        }
        let observed = string(&enrichment["tools"][string(&entry["id"])]["licence_spdx_observed"]);
        let licence = string(&entry["licence"]["spdx"]);
        if !observed.is_empty()
            && licence != "NOASSERTION"
            && licence.to_lowercase().starts_with(&observed.to_lowercase())
        {
            entry["licence"]["verified"] = json!("repo-licence-file");
            push(
                entry,
                "provenance",
                json!({"fact":format!("licence {observed} confirmed by forge licence file"),
                "source":"catalogue/generated/enrichment.json (deps.dev / ecosyste.ms)","licence":"derived facts"}),
            );
        }
    }
    write_tools(root, &catalog.join("tools"), entries.records)
}

fn adapter_record(root: &Path, adapter: &Adapter) -> io::Result<Value> {
    let mut output = json!({"pinned_version":"unpinned (no adapter manifest)","install":adapter.install,"invocation":"subprocess"});
    if let Some(name) = &adapter.manifest {
        let path = format!("adapters/{}.json", file_name(name)?);
        let manifest: Manifest = load(&root.join(&path))?;
        let mut versions = Vec::new();
        let mut hashes = Map::new();
        for (name, binary) in manifest.binaries {
            let pinned = &binary["pinned"];
            for (platform, version) in pinned["version"].as_object().into_iter().flatten() {
                versions.push(format!("{name} {} ({platform})", string(version)));
            }
            for (platform, hash) in pinned["sha256"].as_object().into_iter().flatten() {
                hashes.insert(format!("{name}@{platform}"), hash.clone());
            }
        }
        output["manifest"] = json!(path);
        output["pinned_version"] = json!(if versions.is_empty() {
            "unpinned (no installed binary to take a version from)".into()
        } else {
            versions.join("; ")
        });
        if !hashes.is_empty() {
            output["pinned_sha256"] = Value::Object(hashes);
        }
    }
    Ok(output)
}

fn write_tools(root: &Path, output: &Path, records: BTreeMap<String, Value>) -> io::Result<String> {
    let mut names = BTreeSet::new();
    let mut tiers = BTreeMap::new();
    let mut closed = 0;
    for (id, mut entry) in records {
        let links = entry["links"].as_array_mut().expect("catalogue links");
        sort_strings(links);
        links.dedup();
        let sources: BTreeSet<_> = entry["provenance"]
            .as_array()
            .expect("provenance array")
            .iter()
            .map(|source| string(&source["source"]))
            .collect();
        entry["sources"] = json!(sources);
        let object = entry.as_object_mut().expect("catalogue entry");
        for key in ["links", "provenance"] {
            if object[key].as_array().is_some_and(Vec::is_empty) {
                object.remove(key);
            }
        }
        *tiers.entry(string(&entry["tier"]).to_owned()).or_insert(0) += 1;
        closed += usize::from(entry["closed"] == true);
        let name = format!("{}.yaml", file_name(&id)?);
        let mut body = HEADER.as_bytes().to_vec();
        body.extend(pretty(&entry, false, b"  ")?);
        write_generated(root, &output.join(&name), &body, false)?;
        names.insert(name);
    }
    output_directory(root, output)?;
    fs::create_dir_all(output)?;
    for file in fs::read_dir(output)? {
        let file = file?;
        if let Some(name) = file.file_name().to_str() {
            if name.ends_with(".yaml") && !names.contains(name) {
                fs::remove_file(file.path())?;
            }
        }
    }
    let tiers = tiers
        .into_iter()
        .map(|(tier, count)| format!("'{}': {count}", tier))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "{} entries {{{tiers}}}, closed {closed}",
        names.len()
    ))
}

fn sort_strings(items: &mut [Value]) {
    items.sort_unstable_by(|a, b| string(a).cmp(string(b)));
}

fn rows<'a>(entry: &'a mut Value, field: &str) -> &'a mut Vec<Value> {
    entry
        .as_object_mut()
        .expect("catalogue entry")
        .entry(field)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .expect("catalogue array")
}

fn push(entry: &mut Value, field: &str, value: Value) {
    rows(entry, field).push(value);
}

fn unique(entry: &mut Value, field: &str, value: Value) {
    let rows = rows(entry, field);
    if !rows.contains(&value) {
        rows.push(value);
    }
}

fn strip_exe(name: &str) -> &str {
    name.rsplit_once('.')
        .filter(|(_, extension)| {
            ["exe", "cmd", "bat", "ps1", "py"]
                .iter()
                .any(|ext| extension.eq_ignore_ascii_case(ext))
        })
        .map_or(name, |(name, _)| name)
}

fn slug(name: &str) -> String {
    let mut output = String::new();
    let mut separator = false;
    for ch in name.to_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            if separator {
                output.push('-');
                separator = false;
            }
            output.push(ch);
        } else {
            separator = !output.is_empty();
        }
    }
    if output.is_empty() {
        "x".into()
    } else {
        output
    }
}

fn forge(url: &str) -> &'static str {
    let host = Url::parse(url).host;
    ["github", "gitlab", "sourceforge", "codeberg", "savannah"]
        .into_iter()
        .find(|forge| host.contains(forge))
        .unwrap_or(if host.is_empty() { "none" } else { "other" })
}

fn repo_key(url: &str) -> Option<(String, String)> {
    let url = Url::parse(url);
    if !url.host.contains("github.com") {
        return None;
    }
    let (owner, repo) = url.repository()?;
    let repo = repo.to_lowercase();
    Some((
        owner.to_lowercase(),
        repo.strip_suffix(".git").unwrap_or(&repo).into(),
    ))
}

fn valid_uri(text: &str) -> bool {
    let url = Url::parse(text);
    matches!(url.scheme.as_str(), "http" | "https") && !url.host.is_empty() && !text.contains(' ')
}
