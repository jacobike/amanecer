// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    build::Curation, invalid, load, load_tool, output_directory, pretty, string, write_generated,
    Url,
};
use crate::catalogue::{maintenance_date, which};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::Path,
    process::{Command, Stdio},
    sync::LazyLock,
    thread,
    time::Duration,
};
use time::{Date, OffsetDateTime};

static CACHE_SEPARATORS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^A-Za-z0-9._-]+").expect("cache key pattern"));
const AGENT: &str = "catalogue-enrich/0.1 (open-source forensic tool catalogue; python-urllib)";
const MAX_RESPONSE_BYTES: u64 = 8 << 20;

pub(in super::super) fn enrich(root: &Path, offline: bool) -> io::Result<String> {
    let catalog = root.join("catalogue");
    let cur: Curation = load(&catalog.join("curation.json"))?;
    let input = catalog.join("tools");
    output_directory(root, &input)?;
    let mut paths = match fs::read_dir(&input) {
        Ok(entries) => entries
            .map(|entry| entry.map(|file| file.path()))
            .collect::<io::Result<Vec<_>>>()?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    paths.sort_unstable();
    let mut cache = Cache {
        root,
        offline,
        dates: BTreeSet::new(),
    };
    let mut tools = Map::new();
    for path in paths
        .iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
    {
        let tool = load_tool(path)?;
        let url = Url::parse(string(&tool["source"]["url"]));
        let host = match url.host.as_str() {
            "github.com" => "GitHub",
            "gitlab.com" => "gitlab.com",
            "codeberg.org" => "codeberg.org",
            _ => continue,
        };
        let Some((owner, repo)) = url.repository() else {
            continue;
        };
        let repo = format!("{owner}/{}", repo.strip_suffix(".git").unwrap_or(repo));
        let id = string(&tool["id"]);
        let mut record = json!({"repo":format!("{host}/{repo}")});
        let ecosystems = cache.load(Endpoint::Ecosystems {
            host,
            repository: &repo,
        })?;
        if let Some(ce) = ecosystems {
            record["ecosystems_http"] = ce["http_status"].clone();
            let derived = &ce["derived"];
            if present(derived) {
                let fetched_at = string(&ce["fetched_at"]);
                let reference =
                    maintenance_date(fetched_at).ok_or_else(|| invalid("invalid cache date"))?;
                record["maintenance"] = json!({
                    "last_commit":date_only(&derived["pushed_at"]),
                    "last_release":date_only(&derived["latest_tag_at"]),
                    "last_release_version":derived["latest_tag"],
                    "open_issues":derived["open_issues"],
                    "archived":present(&derived["archived"]),
                    "status":status(&derived["pushed_at"], &derived["archived"], reference)?,
                    "refreshed_at":format!("{fetched_at}T00:00:00Z"),
                    "source":"repos.ecosyste.ms (derived facts)"
                });
                if present(&derived["licence"]) {
                    record["licence_ecosystems"] = derived["licence"].clone();
                }
            }
        }
        if host == "GitHub" && tool["tier"] == "adapter" {
            if let Some(recorded) = cache.load(Endpoint::Dependencies(&repo))? {
                let licence = &recorded["derived"]["licence"];
                if present(licence) {
                    record["licence_depsdev"] = licence.clone();
                }
            }
        }
        if let Some(pip) = cur.pip(id) {
            if let Some(recorded) = cache.load(Endpoint::ClearlyDefined(pip))? {
                let derived = &recorded["derived"];
                if present(derived) {
                    record["licence_clearlydefined"] = derived.clone();
                }
            }
        }
        let observed = ["licence_depsdev", "licence_ecosystems"]
            .iter()
            .find_map(|key| {
                record[*key].as_str().filter(|value| {
                    !value.is_empty()
                        && !value.eq_ignore_ascii_case("other")
                        && !value.eq_ignore_ascii_case("noassertion")
                })
            });
        if let Some(observed) = observed.map(str::to_owned) {
            let matches =
                observed.to_lowercase() == string(&tool["licence"]["spdx"]).to_lowercase();
            record["licence_spdx_observed"] = json!(observed);
            record["licence_matches_entry"] = json!(matches);
        }
        tools.insert(id.into(), record);
    }
    let count = tools.len();
    let doc = json!({
        "generated_by":"tools/catalogue/enrich.py",
        "note":"Derived facts only. Maintenance from repos.ecosyste.ms; licence from deps.dev, ecosyste.ms and ClearlyDefined. Cache: catalogue/cache/.",
        "cache_dates":cache.dates,
        "tools":tools
    });
    write_generated(
        root,
        &catalog.join("generated/enrichment.json"),
        &pretty(&doc, true, b" ")?,
        true,
    )?;
    Ok(format!("{count} tools enriched"))
}

struct Cache<'a> {
    root: &'a Path,
    offline: bool,
    dates: BTreeSet<String>,
}

impl Cache<'_> {
    fn load(&mut self, endpoint: Endpoint<'_>) -> io::Result<Option<Value>> {
        let (api, key) = endpoint.cache_key();
        let name = CACHE_SEPARATORS.replace_all(&key, "_");
        let path = self
            .root
            .join("catalogue/cache")
            .join(api)
            .join(format!("{name}.json"));
        let cached: Value = if path.exists() {
            load(&path)?
        } else if self.offline {
            return Ok(None);
        } else {
            let (code, derived) = endpoint.fetch()?;
            let today = OffsetDateTime::now_local()
                .unwrap_or_else(|_| OffsetDateTime::now_utc())
                .date()
                .to_string();
            let record = json!({"api":api,"key":key,"fetched_at":today,"http_status":code,"derived":derived});
            write_generated(self.root, &path, &pretty(&record, true, b" ")?, false)?;
            record
        };
        let date = string(&cached["fetched_at"]);
        if maintenance_date(date).is_none() {
            return Err(invalid(format!("invalid fetch date in {}", path.display())));
        }
        self.dates.insert(date.to_owned());
        Ok(Some(cached))
    }
}

enum Endpoint<'a> {
    Ecosystems { host: &'a str, repository: &'a str },
    Dependencies(&'a str),
    ClearlyDefined(&'a str),
}

impl Endpoint<'_> {
    fn cache_key(&self) -> (&'static str, String) {
        match self {
            Self::Ecosystems { host, repository } => ("ecosystems", format!("{host}/{repository}")),
            Self::Dependencies(repository) => ("depsdev", format!("github.com/{repository}")),
            Self::ClearlyDefined(package) => ("clearlydefined", format!("pypi/{package}")),
        }
    }

    fn fetch(&self) -> io::Result<(Value, Value)> {
        let url = match self {
            Self::Ecosystems { host, repository } => format!(
                "https://repos.ecosyste.ms/api/v1/hosts/{host}/repositories/{}",
                quote(repository)
            ),
            Self::Dependencies(repository) => format!(
                "https://api.deps.dev/v3/projects/{}",
                quote(&format!("github.com/{repository}"))
            ),
            Self::ClearlyDefined(package) => format!(
                "https://api.clearlydefined.io/definitions/pypi/pypi/-/{}",
                quote(package)
            ),
        };
        let (status, raw) = http_json(&url)?;
        if !raw.is_object() {
            return Ok((status, Value::Null));
        }
        let derived = match self {
            Self::Ecosystems { .. } => json!({
                "pushed_at":raw["pushed_at"], "archived":raw["archived"], "open_issues":raw["open_issues_count"],
                "licence":raw["license"], "latest_tag":raw["latest_tag_name"], "latest_tag_at":raw["latest_tag_published_at"]
            }),
            Self::Dependencies(_) => json!({"licence":raw["license"]}),
            Self::ClearlyDefined(_) => {
                json!({"declared":raw["licensed"]["declared"],"revision":raw["coordinates"]["revision"]})
            }
        };
        Ok((status, derived))
    }
}

fn http_json(url: &str) -> io::Result<(Value, Value)> {
    let curl = which("curl", true).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "curl is required for uncached requests with tools refresh --online --run",
        )
    })?;
    let max_filesize = MAX_RESPONSE_BYTES.to_string();
    let mut response = Command::new(curl)
        .args([
            "-q",
            "--silent",
            "--location",
            "--max-redirs",
            "10",
            "--max-time",
            "60",
            "--max-filesize",
            &max_filesize,
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--user-agent",
            AGENT,
            "--header",
            "Accept: application/json",
            "--write-out",
            "\n%{http_code}",
            "--",
            url,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut output = Vec::new();
    let stdout = response.stdout.take().expect("piped curl stdout");
    // Older curl releases check --max-filesize only if the server declares a size.
    let limit = MAX_RESPONSE_BYTES + 4;
    let read = stdout.take(limit + 1).read_to_end(&mut output);
    if read.is_err() || output.len() as u64 > limit {
        let _ = response.kill();
    }
    let status = response.wait()?;
    thread::sleep(Duration::from_millis(500));
    read?;
    if !status.success() || output.len() as u64 > limit {
        return Ok((
            json!(if status.code() == Some(28) {
                "error: TimeoutError"
            } else {
                "error: URLError"
            }),
            Value::Null,
        ));
    }
    let Some(split) = output.iter().rposition(|&byte| byte == b'\n') else {
        return Ok((json!("error: URLError"), Value::Null));
    };
    let code = std::str::from_utf8(&output[split + 1..])
        .ok()
        .and_then(|code| code.parse::<u16>().ok());
    match code {
        Some(200..=299) => match serde_json::from_slice::<Value>(&output[..split]) {
            Ok(body) => Ok((json!(200), body)),
            Err(_) => Ok((json!("error: JSONDecodeError"), Value::Null)),
        },
        Some(100..) => Ok((json!(code), Value::Null)),
        _ => Ok((json!("error: URLError"), Value::Null)),
    }
}

fn status(pushed: &Value, archived: &Value, today: Date) -> io::Result<&'static str> {
    if present(archived) {
        return Ok("archived");
    }
    if !present(pushed) {
        return Ok("unknown");
    }
    let pushed = maintenance_date(string(pushed))
        .ok_or_else(|| invalid("invalid repository commit date"))?;
    let days = (today - pushed).whole_days();
    Ok(if days <= 365 {
        "active"
    } else if days <= 3 * 365 {
        "quiet"
    } else {
        "stale"
    })
}

fn date_only(value: &Value) -> Option<String> {
    let text = value.as_str()?.chars().take(10).collect::<String>();
    (!text.is_empty()).then_some(text)
}

fn present(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

fn quote(text: &str) -> String {
    let mut output = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            output.push(char::from(byte));
        } else {
            write!(output, "%{byte:02X}").expect("write to String");
        }
    }
    output
}
