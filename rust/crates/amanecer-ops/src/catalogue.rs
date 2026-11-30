// SPDX-License-Identifier: GPL-3.0-or-later
mod refresh;

use super::CATALOGUE;
use amanecer_io::{Format, Image};
use amanecer_model::Error;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};
use time::{Date, Month, OffsetDateTime};

const CAPABILITIES: &str = include_str!(concat!(env!("OUT_DIR"), "/capabilities.json"));
const UPKEEP: &str = include_str!(concat!(env!("OUT_DIR"), "/catalogue-upkeep.json"));

#[derive(Deserialize)]
struct Upkeep {
    id: String,
    tier: String,
    install: Option<InstallRecipes>,
    source_url: Option<String>,
    status: Option<String>,
    last_commit: Option<String>,
    archived: bool,
}

#[derive(Default, Deserialize, PartialEq, Eq)]
struct InstallRecipes {
    apt: Option<String>,
    dnf: Option<String>,
    brew: Option<String>,
    pip: Option<String>,
    source: Option<String>,
}

fn upkeep() -> Vec<Upkeep> {
    serde_json::from_str(UPKEEP).expect("embedded catalogue maintenance")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallOptions {
    pub id: String,
}

impl InstallOptions {
    pub fn run(&self) -> Result<Value, Error> {
        let id = &self.id;
        let tool = upkeep().into_iter().find(|tool| &tool.id == id);
        if tool.is_none() {
            let inventory = amanecer_adapters::list();
            let known = inventory["adapters"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|adapter| adapter["catalogue"] == *id || adapter["id"] == *id);
            if !known {
                return Err(Error::usage(format!(
                    "unknown tool {}",
                    super::adapter::quoted(Path::new(id))
                )));
            }
        }
        let (recipe, source_url) = tool
            .map(|tool| (tool.install, tool.source_url))
            .unwrap_or_default();
        let fallback = || match id.as_str() {
            "qemu-img" => InstallRecipes {
                apt: Some("qemu-utils".into()),
                brew: Some("qemu".into()),
                ..Default::default()
            },
            "libvshadow" => InstallRecipes {
                apt: Some("libvshadow-utils".into()),
                brew: Some("libvshadow".into()),
                ..Default::default()
            },
            _ => InstallRecipes::default(),
        };
        let InstallRecipes {
            apt,
            dnf,
            brew,
            pip,
            source,
        } = recipe
            .filter(|recipe| *recipe != InstallRecipes::default())
            .unwrap_or_else(fallback);
        let mut commands = Vec::new();
        for (package, prefix) in [
            (apt, "sudo apt-get install"),
            (dnf, "sudo dnf install"),
            (brew, "brew install"),
            (pip, "python3 -m pip install"),
        ] {
            if let Some(package) = package.filter(|s| !s.is_empty()) {
                commands.push(format!("{prefix} {package}"));
            }
        }
        if let Some(source) = source.filter(|s| !s.is_empty()) {
            let source_url = source_url.as_deref().unwrap_or_default();
            commands.push(
                format!("build from source ({source}): {source_url}")
                    .trim()
                    .to_owned(),
            );
        }
        let manager = if cfg!(target_os = "macos") {
            Some(("brew", 0))
        } else if which("apt-get", false).is_some() {
            Some(("apt", 1))
        } else if which("dnf", false).is_some() {
            Some(("dnf", 1))
        } else {
            None
        };
        let suggested = manager
            .and_then(|(manager, index)| {
                commands.iter().find(|command| {
                    command
                        .split_whitespace()
                        .nth(index)
                        .is_some_and(|word| word.starts_with(manager))
                })
            })
            .or_else(|| commands.first());
        Ok(
            json!({"id":id, "commands":commands, "suggested":suggested, "executed":false,
                  "note":"printed only: amanecer never installs software itself"}),
        )
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StaleOptions {
    pub days: i64,
}

impl Default for StaleOptions {
    fn default() -> Self {
        Self { days: 365 }
    }
}

impl StaleOptions {
    pub fn run(&self) -> Value {
        let today = OffsetDateTime::now_local()
            .unwrap_or_else(|_| OffsetDateTime::now_utc())
            .date();
        let mut tools = Vec::new();
        for tool in upkeep() {
            if !matches!(
                tool.tier.as_str(),
                "adapter" | "absorbed" | "absorb-candidate"
            ) {
                continue;
            }
            let age = tool
                .last_commit
                .as_deref()
                .and_then(maintenance_date)
                .map(|commit| (today - commit).whole_days());
            let status = tool
                .status
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            if tool.archived
                || matches!(status, "stale" | "archived" | "dead")
                || age.is_some_and(|age| age > self.days)
                || tool.last_commit.is_none()
            {
                tools.push(
                    json!({"id": tool.id, "tier": tool.tier, "last_commit": tool.last_commit,
                    "age_days": age, "archived": tool.archived, "status": status}),
                );
            }
        }
        json!({"days": self.days, "tools": tools})
    }
}

fn maintenance_date(value: &str) -> Option<Date> {
    let (year, month, day) = (value.get(..4)?, value.get(5..7)?, value.get(8..10)?);
    if value.as_bytes()[4] != b'-' || value.as_bytes()[7] != b'-' {
        return None;
    }
    Date::from_calendar_date(
        year.parse().ok()?,
        Month::try_from(month.parse::<u8>().ok()?).ok()?,
        day.parse().ok()?,
    )
    .ok()
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RefreshOptions {
    pub online: bool,
    pub run: bool,
}

impl RefreshOptions {
    pub fn run(&self) -> Result<Value, Error> {
        let exe = env::current_exe().map_err(|error| Error::failed(error.to_string()))?;
        let Some(root) = exe.ancestors().find(|ancestor| {
            ancestor.join("pyproject.toml").is_file()
                && ancestor.join("schemas/ops/tools.refresh.json").is_file()
                && ancestor.join("tools/catalogue").is_dir()
        }) else {
            return Ok(json!({"commands":[], "executed":false, "exit_codes":[],
                "note":"the enrichment scripts are in the source tree (tools/catalogue/), not in the installed package"}));
        };
        if self.run {
            let cwd = env::current_dir().map_err(|error| Error::failed(error.to_string()))?;
            if cwd
                .ancestors()
                .any(|path| path.join(super::case::STEP_LOG).is_file())
            {
                return Err(Error::usage(
                    "tools refresh --run is unavailable inside a case output directory",
                ));
            }
        }
        let python = python_interpreter()
            .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into());
        // Joined one component at a time so the printed path uses the platform's separator.
        let scripts = root.join("tools").join("catalogue");
        let build = scripts.join("build_tools.py");
        let enrich = scripts.join("enrich.py");
        let flags = if self.online {
            &[][..]
        } else {
            &["--offline"][..]
        };
        let commands = [&build, &enrich].into_iter().zip([&[][..], flags]);
        let mut descriptions = Vec::new();
        let mut exit_codes = Vec::new();
        for (index, (script, args)) in commands.enumerate() {
            let mut description = format!("{} {}", python.display(), script.display());
            for flag in args {
                description.push(' ');
                description.push_str(flag);
            }
            descriptions.push(description);
            if self.run {
                let result = if index == 0 {
                    refresh::build(root)
                } else {
                    refresh::enrich(root, !self.online)
                };
                match result {
                    Ok(summary) => {
                        eprintln!("{summary}");
                        exit_codes.push(0);
                    }
                    Err(error) => {
                        eprintln!("amanecer: {}: {error}", script.display());
                        exit_codes.push(1);
                    }
                }
            }
        }
        Ok(json!({"commands": descriptions, "executed": self.run, "exit_codes": exit_codes}))
    }
}

fn python_interpreter() -> Option<PathBuf> {
    let venv = env::var_os("VIRTUAL_ENV")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let executable = if cfg!(windows) {
        "Scripts/python.exe"
    } else {
        "bin/python"
    };
    let preferred = if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    };
    venv.map(|path| path.join(executable))
        .filter(|path| executable_file(path))
        .or_else(|| preferred.into_iter().find_map(|name| which(name, true)))
}

pub(crate) fn which(name: &str, native_only: bool) -> Option<PathBuf> {
    let search = env::var_os("PATH").unwrap_or_else(|| "/bin:/usr/bin".into());
    if search.is_empty() {
        return None;
    }
    let extensions = command_extensions(native_only);
    env::split_paths(&search)
        .find_map(|directory| {
            extensions
                .iter()
                .map(|extension| directory.join(format!("{name}{extension}")))
                .find(|path| executable_file(path))
        })
        .and_then(|path| std::path::absolute(path).ok())
}

#[cfg(windows)]
fn command_extensions(native_only: bool) -> Vec<String> {
    env::var("PATHEXT")
        .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC".into())
        .split(';')
        .filter(|ext| !native_only || matches!(ext.to_ascii_uppercase().as_str(), ".COM" | ".EXE"))
        .map(str::to_owned)
        .collect()
}

#[cfg(not(windows))]
fn command_extensions(_: bool) -> Vec<String> {
    vec![String::new()]
}

fn executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    metadata.is_file()
}

pub fn check(ids: &[String]) -> Result<Value, Error> {
    let catalogue: Vec<Value> = serde_json::from_str(CATALOGUE).expect("embedded tool catalogue");
    let tiers: BTreeMap<_, _> = catalogue
        .iter()
        .filter_map(|tool| Some((tool["id"].as_str()?, &tool["tier"])))
        .collect();
    let inventory = amanecer_adapters::list();
    let adapters = inventory["adapters"].as_array().expect("adapter inventory");
    let names: Vec<_> = if ids.is_empty() {
        adapters
            .iter()
            .filter_map(|adapter| adapter["id"].as_str())
            .collect()
    } else {
        ids.iter().map(String::as_str).collect()
    };
    let mut tools = Vec::new();
    for name in names {
        let mut matched = false;
        for adapter in adapters
            .iter()
            .filter(|adapter| adapter["catalogue"] == name || adapter["id"] == name)
        {
            let id = adapter["id"].as_str().expect("adapter ID");
            let check = amanecer_adapters::check(&[id.to_owned()])?;
            let report = &check["adapters"][0];
            let tier = adapter["catalogue"]
                .as_str()
                .and_then(|id| tiers.get(id))
                .and_then(|tier| tier.as_str())
                .unwrap_or("adapter");
            tools.push(
                json!({"id":name,"tier":tier,"adapter":id,"installed":report["installed"],
                              "binaries":report["binaries"],"sandbox":report["sandbox"]}),
            );
            matched = true;
        }
        if !matched {
            let tier = tiers.get(name).ok_or_else(|| {
                Error::usage(format!(
                    "unknown tool {}",
                    super::adapter::quoted(std::path::Path::new(name))
                ))
            })?;
            tools.push(
                json!({"id":name,"tier":tier,"adapter":null,"installed":null,
                              "note":"no adapter manifest: catalogued only"}),
            );
        }
    }
    Ok(json!({"tools":tools}))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CapabilityOptions {
    pub image: Option<String>,
    pub image_format: Option<String>,
    pub include_reference: bool,
}

impl CapabilityOptions {
    pub fn run(&self) -> Result<Value, Error> {
        let catalogue: Vec<Value> =
            serde_json::from_str(CATALOGUE).expect("embedded tool catalogue");
        let native: Vec<Value> = serde_json::from_str(CAPABILITIES).expect("embedded capabilities");
        let inventory = amanecer_adapters::list();
        let checked = amanecer_adapters::check(&[])?;
        let adapters = inventory["adapters"].as_array().expect("adapter inventory");
        let installed = checked["adapters"].as_array().expect("adapter status");
        let mut external = Vec::new();
        let formats = self.formats()?;
        for tool in &catalogue {
            if tool["tier"] == "reference" && !self.include_reference {
                continue;
            }
            let installed = installed
                .iter()
                .find(|adapter| adapter["catalogue"] == tool["id"])
                .map_or(Value::Null, |adapter| adapter["installed"].clone());
            for cap in tool["capabilities"].as_array().into_iter().flatten() {
                if relevant(cap, formats.as_ref()) {
                    external.push(json!({"tool":tool["id"], "tier":tool["tier"],
                        "format":cap["format"], "operation":cap["operation"], "damage":cap["damage"],
                        "validation":cap["validation"]["status"], "adapter_installed":installed}));
                }
            }
        }
        let native = native
            .into_iter()
            .filter(|cap| relevant(cap, formats.as_ref()))
            .collect::<Vec<_>>();
        let adapters = adapters.iter().zip(installed).map(|(adapter, report)|
            json!({"id":adapter["id"],"operations":adapter["operations"],"installed":report["installed"]}))
            .collect::<Vec<_>>();
        let input = self.image.as_deref().filter(|image| !image.is_empty());
        Ok(json!({"input":input, "formats":formats, "native":native,
                  "external":external, "adapters":adapters}))
    }

    fn formats(&self) -> Result<Option<BTreeSet<String>>, Error> {
        let Some(name) = self.image.as_deref().filter(|image| !image.is_empty()) else {
            return Ok(None);
        };
        let format = self.image_format.as_deref().unwrap_or("auto");
        let format = Format::parse(format)
            .ok_or_else(|| Error::usage(format!("unknown image format {format}")))?;
        let mut image = Image::open(Path::new(name), format)
            .map_err(|error| Error::usage(error.to_string()))?;
        let probe = super::probe::quick(&mut image, format)
            .map_err(|error| Error::failed(error.to_string()))?;
        let storage = match probe["image"]["format"].as_str() {
            Some("ewf") => "image/ewf",
            Some("aff4") => "image/aff4",
            Some("split") => "image/split-raw",
            Some("vdisk") => "container",
            _ => "image/raw",
        };
        let mut formats = BTreeSet::from([storage.to_owned()]);
        for (group, property, prefix) in [
            ("filesystems", "kind", "fs"),
            ("encryption", "scheme", "crypto"),
        ] {
            for value in probe[group]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|item| item[property].as_str())
            {
                formats.insert(format!("{prefix}/{value}"));
            }
        }
        if let Some(scheme) = probe["partition_scheme"]
            .as_str()
            .filter(|scheme| *scheme != "none")
        {
            formats.insert(format!("volume/{scheme}"));
        }
        Ok(Some(formats))
    }
}

fn relevant(capability: &Value, formats: Option<&BTreeSet<String>>) -> bool {
    let format = capability["format"].as_str().unwrap_or_default();
    formats.is_none_or(|formats| {
        matches!(format, "any" | "image/any")
            || formats.iter().any(|layer| {
                layer == format
                    || layer
                        .strip_prefix(format)
                        .is_some_and(|rest| rest.starts_with('/'))
                    || format
                        .strip_prefix(layer)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
    })
}
