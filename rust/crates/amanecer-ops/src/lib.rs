// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

mod adapter;
pub mod approval;
mod attachments;
mod binding_write;
mod capacity;
mod carve;
pub mod case;
mod catalogue;
mod convert;
mod evidence;
pub mod guest_report;
pub mod jobs;
pub mod plan;
mod probe;
mod pst;
mod pst_export;
mod read_only;
pub use read_only::ImageReadOptions;
mod recover;
mod recover_chain;
mod recover_headerless;
mod recover_qcow2;
mod recover_vhd;
mod recover_vhdx;
mod recover_vmdk;
pub mod recovery_output;
mod repair;
mod salvage;
mod scan;
pub mod schema;
mod shadow_recovery;
mod shadows;
mod undelete;
mod unlock;

pub use adapter::{AdapterOptions, AdapterRun};
use amanecer_io::{ByteSource, Format, Image};
pub use amanecer_manifest::register_executable;
use amanecer_model::{CommandResult, Error, ErrorClass};
pub use attachments::MatchAttachmentsOptions;
pub use capacity::{capacity_stdout, CapacityOptions};
pub use carve::CarveOptions;
pub use catalogue::{CapabilityOptions, InstallOptions, RefreshOptions, StaleOptions};
pub use convert::ConvertOptions;
pub use probe::{probe_stdout, ProbeOptions};
pub use pst::PstOptions;
pub use recover::RecoverOptions;
pub use repair::RepairOptions;
pub use salvage::SalvageOptions;
pub use scan::{scan_json, scan_stdout, ScanOptions};
use serde::Deserialize;
use serde_json::{json, Value};
pub use shadows::ShadowsOptions;
use std::path::Path;
pub use undelete::UndeleteOptions;
pub use unlock::{KeySource, UnlockOptions};

/// These definitions are shared with the Python generator and both client protocols.
pub const IMAGE_INFO_SCHEMA: &str = include_str!("../../../../schemas/ops/image.info.json");
pub const VERIFY_OUTPUT_SCHEMA: &str = include_str!("../../../../schemas/ops/verify-output.json");
pub const IMAGE_VERIFY_SCHEMA: &str = include_str!("../../../../schemas/ops/image.verify.json");
pub const TOOLS_LIST_SCHEMA: &str = include_str!("../../../../schemas/ops/tools.list.json");
const TOOLS_CHECK_SCHEMA: &str = include_str!("../../../../schemas/ops/tools.check.json");
const TOOLS_INSTALL_SCHEMA: &str = include_str!("../../../../schemas/ops/tools.install.json");
const TOOLS_STALE_SCHEMA: &str = include_str!("../../../../schemas/ops/tools.stale.json");
const TOOLS_REFRESH_SCHEMA: &str = include_str!("../../../../schemas/ops/tools.refresh.json");
pub const PROBE_SCHEMA: &str = include_str!("../../../../schemas/ops/probe.json");
pub const CONVERT_SCHEMA: &str = include_str!("../../../../schemas/ops/image.convert.json");
pub const EVIDENCE_REGISTER_SCHEMA: &str =
    include_str!("../../../../schemas/ops/evidence.register.json");
const ADAPTER_LIST_SCHEMA: &str = include_str!("../../../../schemas/ops/adapter.list.json");
const ADAPTER_CHECK_SCHEMA: &str = include_str!("../../../../schemas/ops/adapter.check.json");
const ADAPTER_RUN_SCHEMA: &str = include_str!("../../../../schemas/ops/adapter.run.json");
const UNDELETE_SCHEMA: &str = include_str!("../../../../schemas/ops/undelete.json");
const SHADOWS_LIST_SCHEMA: &str = include_str!("../../../../schemas/ops/shadows.list.json");
const SHADOWS_EXTRACT_SCHEMA: &str = include_str!("../../../../schemas/ops/shadows.extract.json");
const SALVAGE_SCHEMA: &str = include_str!("../../../../schemas/ops/salvage.json");
const CAPACITY_SCHEMA: &str = include_str!("../../../../schemas/ops/capacity.json");
const CARVE_SCHEMA: &str = include_str!("../../../../schemas/ops/carve.json");
const REPAIR_SCHEMA: &str = include_str!("../../../../schemas/ops/repair.json");
const SCAN_SCHEMA: &str = include_str!("../../../../schemas/ops/scan.json");
const PST_REBUILD_SCHEMA: &str = include_str!("../../../../schemas/ops/pst.rebuild.json");
const PST_EXPORT_SCHEMA: &str = include_str!("../../../../schemas/ops/pst.export.json");
const MATCH_ATTACHMENTS_SCHEMA: &str =
    include_str!("../../../../schemas/ops/match-attachments.json");
const CAPABILITIES_SCHEMA: &str = include_str!("../../../../schemas/ops/capabilities.json");
const PLAN_SCHEMA: &str = include_str!("../../../../schemas/ops/plan.json");
const CATALOGUE: &str = include_str!(concat!(env!("OUT_DIR"), "/catalogue.json"));

#[derive(Clone, Copy, Debug)]
pub enum Operation {
    ImageInfo,
    ImageVerify,
    VerifyOutput,
    ToolsList,
    ToolsCheck,
    ToolsInstall,
    ToolsStale,
    ToolsRefresh,
    Capabilities,
    Plan,
    ProbeQuick,
    ImageConvert,
    EvidenceRegister,
    AdapterList,
    AdapterCheck,
    AdapterRun,
    Undelete,
    ShadowsList,
    ShadowsExtract,
    Capacity,
    Scan,
    PstRebuild,
    PstExport,
    MatchAttachments,
    Salvage,
    Carve,
    Repair,
    Recover,
}

impl Operation {
    pub fn from_id(id: &str) -> Option<Self> {
        Some(match id {
            "image.info" => Self::ImageInfo,
            "image.verify" => Self::ImageVerify,
            "verify-output" => Self::VerifyOutput,
            "tools.list" => Self::ToolsList,
            "tools.check" => Self::ToolsCheck,
            "tools.install" => Self::ToolsInstall,
            "tools.stale" => Self::ToolsStale,
            "tools.refresh" => Self::ToolsRefresh,
            "capabilities" => Self::Capabilities,
            "plan" => Self::Plan,
            "probe" => Self::ProbeQuick,
            "image.convert" => Self::ImageConvert,
            "evidence.register" => Self::EvidenceRegister,
            "adapter.list" => Self::AdapterList,
            "adapter.check" => Self::AdapterCheck,
            "adapter.run" => Self::AdapterRun,
            "undelete" => Self::Undelete,
            "shadows.list" => Self::ShadowsList,
            "shadows.extract" => Self::ShadowsExtract,
            "capacity" => Self::Capacity,
            "scan" => Self::Scan,
            "pst.rebuild" => Self::PstRebuild,
            "pst.export" => Self::PstExport,
            "match-attachments" => Self::MatchAttachments,
            "salvage" => Self::Salvage,
            "carve" => Self::Carve,
            "repair" => Self::Repair,
            "recover" => Self::Recover,
            _ => return None,
        })
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::ImageInfo => "image.info",
            Self::ImageVerify => "image.verify",
            Self::VerifyOutput => "verify-output",
            Self::ToolsList => "tools.list",
            Self::ToolsCheck => "tools.check",
            Self::ToolsInstall => "tools.install",
            Self::ToolsStale => "tools.stale",
            Self::ToolsRefresh => "tools.refresh",
            Self::Capabilities => "capabilities",
            Self::Plan => "plan",
            Self::ProbeQuick => "probe",
            Self::ImageConvert => "image.convert",
            Self::EvidenceRegister => "evidence.register",
            Self::AdapterList => "adapter.list",
            Self::AdapterCheck => "adapter.check",
            Self::AdapterRun => "adapter.run",
            Self::Undelete => "undelete",
            Self::ShadowsList => "shadows.list",
            Self::ShadowsExtract => "shadows.extract",
            Self::Capacity => "capacity",
            Self::Scan => "scan",
            Self::PstRebuild => "pst.rebuild",
            Self::PstExport => "pst.export",
            Self::MatchAttachments => "match-attachments",
            Self::Salvage => "salvage",
            Self::Carve => "carve",
            Self::Repair => "repair",
            Self::Recover => "recover",
        }
    }

    pub fn definition(self) -> Value {
        let schema = match self {
            Self::ImageInfo => IMAGE_INFO_SCHEMA,
            Self::ImageVerify => IMAGE_VERIFY_SCHEMA,
            Self::VerifyOutput => VERIFY_OUTPUT_SCHEMA,
            Self::ToolsList => TOOLS_LIST_SCHEMA,
            Self::ToolsCheck => TOOLS_CHECK_SCHEMA,
            Self::ToolsInstall => TOOLS_INSTALL_SCHEMA,
            Self::ToolsStale => TOOLS_STALE_SCHEMA,
            Self::ToolsRefresh => TOOLS_REFRESH_SCHEMA,
            Self::Capabilities => CAPABILITIES_SCHEMA,
            Self::Plan => PLAN_SCHEMA,
            Self::ProbeQuick => PROBE_SCHEMA,
            Self::ImageConvert => CONVERT_SCHEMA,
            Self::EvidenceRegister => EVIDENCE_REGISTER_SCHEMA,
            Self::AdapterList => ADAPTER_LIST_SCHEMA,
            Self::AdapterCheck => ADAPTER_CHECK_SCHEMA,
            Self::AdapterRun => ADAPTER_RUN_SCHEMA,
            Self::Undelete => UNDELETE_SCHEMA,
            Self::ShadowsList => SHADOWS_LIST_SCHEMA,
            Self::ShadowsExtract => SHADOWS_EXTRACT_SCHEMA,
            Self::Salvage => SALVAGE_SCHEMA,
            Self::Carve => CARVE_SCHEMA,
            Self::Repair => REPAIR_SCHEMA,
            Self::Recover => include_str!("../../../../schemas/ops/recover.json"),
            Self::Capacity => CAPACITY_SCHEMA,
            Self::Scan => SCAN_SCHEMA,
            Self::PstRebuild => PST_REBUILD_SCHEMA,
            Self::PstExport => PST_EXPORT_SCHEMA,
            Self::MatchAttachments => MATCH_ATTACHMENTS_SCHEMA,
        };
        serde_json::from_str(schema).expect("the source-controlled operation schema is valid JSON")
    }

    pub fn run(self, path: &Path, format: Format) -> Result<Value, Error> {
        self.run_with_unlock(path, format, &UnlockOptions::default(), |_| {})
    }

    pub fn run_with_unlock(
        self,
        path: &Path,
        format: Format,
        unlock: &UnlockOptions,
        mut log: impl FnMut(&str),
    ) -> Result<Value, Error> {
        if matches!(
            self,
            Self::AdapterList | Self::AdapterCheck | Self::ToolsCheck
        ) {
            return self.adapter(&[]);
        }
        if matches!(
            self,
            Self::EvidenceRegister
                | Self::AdapterRun
                | Self::Undelete
                | Self::ShadowsExtract
                | Self::PstRebuild
                | Self::PstExport
                | Self::MatchAttachments
                | Self::Salvage
                | Self::Carve
                | Self::Repair
                | Self::Recover
                | Self::Plan
                | Self::ToolsInstall
                | Self::ToolsStale
                | Self::ToolsRefresh
        ) {
            return Err(Error::usage("operation requires additional parameters"));
        }
        if matches!(self, Self::VerifyOutput) {
            return amanecer_manifest::verify(path)
                .map_err(|error| Error::failed(error.to_string()));
        }
        let unlock = unlock.load()?;
        let image = Image::open(path, format)
            .map_err(|error| Error::failed(format!("{}: {error}", path.display())))?;
        let image = if let Some(unlock) = unlock {
            let (view, note) = unlock
                .open_with_note(image)
                .map_err(|error| Error::usage(error.to_string()))?;
            log(&note);
            // The reference opens the image for quick probe's empty-input check, then for probing.
            if matches!(self, Self::ProbeQuick) && !view.is_empty() {
                log(&note);
            }
            view
        } else {
            image
        };
        self.inspect_open_image(image, format)
    }

    fn inspect_open_image(self, mut image: Image, format: Format) -> Result<Value, Error> {
        match self {
            Self::ImageInfo => {
                let mut value = json!({"kind":image.kind, "path":image.path, "size":image.len()});
                if let Some(segments) = &image.segments {
                    value["segments"] = json!(segments);
                }
                if let Some(size) = image.block_size {
                    value["block_size"] = json!(size);
                    value["stored_blocks"] = json!(image.stored_blocks);
                    value["notes"] = json!(image.notes);
                }
                if let Some(object) = value.as_object_mut() {
                    object.extend(image.extra_info);
                }
                Ok(value)
            }
            Self::VerifyOutput => unreachable!("verified before opening an image"),
            Self::ToolsList => Err(Error::usage("tools.list takes catalogue filters")),
            Self::ToolsInstall | Self::ToolsStale | Self::ToolsRefresh => {
                unreachable!("catalogue maintenance does not take an image")
            }
            Self::Capabilities => Err(Error::usage("capabilities takes catalogue options")),
            Self::Plan => unreachable!("plan generation does not take an image"),
            Self::ImageConvert => Err(Error::usage("image.convert takes an output path")),
            Self::EvidenceRegister => {
                unreachable!("case operation handled before opening an image")
            }
            Self::AdapterList | Self::AdapterCheck | Self::ToolsCheck => {
                unreachable!("adapter operation does not take an image")
            }
            Self::AdapterRun => unreachable!("adapter execution has its own runner"),
            Self::Undelete => unreachable!("undelete has its own runner"),
            Self::ShadowsExtract => unreachable!("shadows.extract has its own runner"),
            Self::Salvage => unreachable!("salvage has its own runner"),
            Self::Carve => unreachable!("carve has its own runner"),
            Self::Repair => unreachable!("repair has its own runner"),
            Self::Recover => unreachable!("recover has its own runner"),
            Self::PstRebuild => unreachable!("pst.rebuild has its own runner"),
            Self::PstExport => unreachable!("pst.export has its own runner"),
            Self::MatchAttachments => unreachable!("match-attachments has its own runner"),
            Self::ShadowsList => shadows::list(&mut image),
            Self::Capacity => capacity::report(&mut image, None),
            Self::Scan => scan::scan_image(&mut image, None).map(scan_json),
            Self::ProbeQuick => probe::report(&mut image, format, false),
            Self::ImageVerify => match image.verify_stored_hashes() {
                Ok(Some(mut report)) => {
                    report["kind"] = json!(image.stored_kind());
                    Ok(report)
                }
                Ok(None) => Ok(json!({"kind":image.stored_kind(), "verified":null,
                    "reason":"this format carries no stored hash"})),
                Err(error) => Err(Error::failed(error.to_string())),
            },
        }
    }

    pub fn adapter(self, ids: &[String]) -> Result<Value, Error> {
        match self {
            Self::AdapterList if ids.is_empty() => Ok(amanecer_adapters::list()),
            Self::AdapterCheck => amanecer_adapters::check(ids),
            Self::ToolsCheck => catalogue::check(ids),
            _ => Err(Error::usage("adapter list takes no adapter IDs")),
        }
    }
}

/// Version of the standalone Rust engine and its bindings.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    case: Option<std::path::PathBuf>,
    op: String,
    params: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyParams {
    target: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct AdapterCheckParams {
    ids: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsFilter {
    pub tier: Option<String>,
    pub format: Option<String>,
    pub operation: Option<String>,
}

impl ToolsFilter {
    pub fn list(&self) -> Result<Value, Error> {
        let mut entries: Vec<Value> =
            serde_json::from_str(CATALOGUE).expect("build script serialized the catalogue");
        if let Some(tier) = self.tier.as_deref().filter(|s| !s.is_empty()) {
            entries.retain(|entry| entry["tier"] == tier);
        }
        entries.retain_mut(|entry| {
            let capabilities = entry["capabilities"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            if self
                .format
                .as_deref()
                .filter(|s| !s.is_empty())
                .is_some_and(|format| {
                    !capabilities.iter().any(|capability| {
                        capability["format"]
                            .as_str()
                            .is_some_and(|value| value.starts_with(format))
                    })
                })
                || self
                    .operation
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .is_some_and(|operation| {
                        !capabilities
                            .iter()
                            .any(|capability| capability["operation"] == operation)
                    })
            {
                return false;
            }
            entry["capabilities"] = json!(capabilities.len());
            true
        });
        Ok(json!({"tools": entries}))
    }
}

fn envelope(
    op: &'static str,
    result: Option<Value>,
    error: Option<Error>,
    exit_code: u8,
) -> String {
    with_manifest(op, result, error, exit_code, None)
}

fn with_manifest(
    op: &'static str,
    result: Option<Value>,
    error: Option<Error>,
    exit_code: u8,
    manifest: Option<Value>,
) -> String {
    let reply = CommandResult::<Value, Value> {
        amanecer_version: VERSION,
        error,
        exit_code,
        manifest,
        ok: exit_code == 0,
        op,
        result,
    };
    serde_json::to_string(&reply).expect("JSON values are serializable")
}

pub fn invalid_request(message: impl Into<String>) -> String {
    envelope("unknown", None, Some(Error::usage(message)), 2)
}

fn image_read_json(op: Operation, params: Value, argv: &[String]) -> (u8, String) {
    let quick = params["quick"] == true;
    let format = params["format"].as_str().map(str::to_owned);
    let host_offset = params
        .get("host_offset")
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_i64()
                .ok_or_else(|| Error::usage("invalid host offset"))
        })
        .transpose();
    let options = match ImageReadOptions::from_json(op, params) {
        Ok(options) => options,
        Err(error) => {
            let code = error.exit_code();
            return (code, envelope(op.id(), None, Some(error), code));
        }
    };
    let emit = |_: &str| {};
    if matches!(op, Operation::ShadowsList) {
        return match ShadowsOptions::for_list(options).run(argv, true, emit) {
            Ok(outcome) => {
                let reply = outcome.into_reply(op);
                (
                    reply.exit_code,
                    serde_json::to_string(&reply).expect("JSON command result"),
                )
            }
            Err(error) => {
                let code = error.exit_code();
                (code, envelope(op.id(), None, Some(error), code))
            }
        };
    }
    let response = match op {
        Operation::ProbeQuick => ProbeOptions::new(options, quick).run(argv, true, emit),
        Operation::Capacity => host_offset.and_then(|host_offset| {
            CapacityOptions::new(options, host_offset).run(argv, true, emit)
        }),
        Operation::Scan => ScanOptions::new(options, format).run(argv, true, emit),
        _ => options.run(op, argv, true, emit).map(|(result, _)| result),
    };
    let (report, manifest) = match response {
        Ok(result) => (result.report, result.manifest),
        Err(error) => (Err(error), None),
    };
    if matches!(op, Operation::Scan) {
        let mut reply = scan::client_reply(report);
        reply.manifest = manifest;
        return (
            reply.exit_code,
            serde_json::to_string(&reply).expect("JSON command result"),
        );
    }
    let (result, error) =
        match report {
            Ok(value) => {
                let error = (matches!(op, Operation::ImageVerify) && value["verified"] == false)
                    .then(|| Error {
                        class: ErrorClass::CheckFailed,
                        message: "exit code 1".into(),
                    });
                (Some(value), error)
            }
            Err(error) => (None, Some(error)),
        };
    let code = error.as_ref().map_or(0, Error::exit_code);
    (code, with_manifest(op.id(), result, error, code, manifest))
}

pub fn call_json(request: &str) -> (u8, String) {
    let request: Request = match serde_json::from_str(request) {
        Ok(request) => request,
        Err(error) => return (2, invalid_request(error.to_string())),
    };
    match request.op.as_str() {
        "run" => return binding_write::job_request("run", request.params, request.case),
        "job.status" => {
            return binding_write::job_request("job.status", request.params, request.case)
        }
        _ => {}
    }
    let operation = match Operation::from_id(&request.op) {
        Some(operation) => operation,
        None => {
            return (
                2,
                invalid_request("operation is not available in the Rust engine"),
            )
        }
    };
    let result = match operation {
        Operation::ImageInfo
        | Operation::ImageVerify
        | Operation::ProbeQuick
        | Operation::Capacity
        | Operation::Scan
        | Operation::ShadowsList => {
            let argv = ["call".to_owned(), operation.id().to_owned()];
            return image_read_json(operation, request.params, &argv);
        }
        Operation::Undelete
        | Operation::ShadowsExtract
        | Operation::Salvage
        | Operation::Carve
        | Operation::Repair
        | Operation::Recover
        | Operation::PstRebuild
        | Operation::PstExport
        | Operation::MatchAttachments
        | Operation::AdapterRun
        | Operation::ImageConvert => {
            return binding_write::execute(operation, request.params, request.case);
        }
        Operation::AdapterList
            if request
                .params
                .as_object()
                .is_some_and(|params| params.is_empty()) =>
        {
            operation.adapter(&[])
        }
        Operation::AdapterList => Err(Error::usage("adapter.list takes no parameters")),
        Operation::AdapterCheck | Operation::ToolsCheck => {
            serde_json::from_value::<AdapterCheckParams>(request.params)
                .map_err(|error| Error::usage(error.to_string()))
                .and_then(|params| operation.adapter(&params.ids))
        }
        Operation::EvidenceRegister => {
            let mut args = request.params;
            let case_dir = args.as_object_mut().and_then(|args| args.remove("case"));
            case_dir
                .as_ref()
                .and_then(Value::as_str)
                .filter(|dir| !dir.is_empty())
                .ok_or_else(|| Error::usage("evidence.register requires a case folder"))
                .and_then(|dir| case::execute(Path::new(dir), operation, args))
                .map(|(result, _)| result["result"].clone())
        }
        Operation::ToolsList => serde_json::from_value::<ToolsFilter>(request.params)
            .map_err(|error| Error::usage(error.to_string()))
            .and_then(|filter| filter.list()),
        Operation::ToolsInstall => serde_json::from_value::<InstallOptions>(request.params)
            .map_err(|error| Error::usage(error.to_string()))
            .and_then(|options| options.run()),
        Operation::ToolsStale => serde_json::from_value::<StaleOptions>(request.params)
            .map_err(|error| Error::usage(error.to_string()))
            .map(|options| options.run()),
        Operation::ToolsRefresh => serde_json::from_value::<RefreshOptions>(request.params)
            .map_err(|error| Error::usage(error.to_string()))
            .and_then(|options| options.run()),
        Operation::Capabilities => serde_json::from_value::<CapabilityOptions>(request.params)
            .map_err(|error| Error::usage(error.to_string()))
            .and_then(|options| options.run()),
        Operation::Plan => serde_json::from_value::<plan::PlanOptions>(request.params)
            .map_err(|error| Error::usage(error.to_string()))
            .and_then(|options| options.run()),
        Operation::VerifyOutput => serde_json::from_value::<VerifyParams>(request.params)
            .map_err(|error| Error::usage(error.to_string()))
            .and_then(|params| operation.run(Path::new(&params.target), Format::Auto)),
    };
    match result {
        Err(error) => {
            let code = error.exit_code();
            (code, envelope(operation.id(), None, Some(error), code))
        }
        Ok(result)
            if matches!(operation, Operation::VerifyOutput) && result["verified"] == false =>
        {
            let error = Error {
                class: ErrorClass::CheckFailed,
                message: "exit code 1".into(),
            };
            (1, envelope(operation.id(), Some(result), Some(error), 1))
        }
        Ok(result) => (0, envelope(operation.id(), Some(result), None, 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_api_previews_catalogue_refresh_without_writing() {
        let (code, response) = call_json(r#"{"op":"tools.refresh","params":{}}"#);
        assert_eq!(code, 0);
        let reply: Value = serde_json::from_str(&response).unwrap();
        assert_eq!(reply["result"]["executed"], false);
        assert!(reply["result"]["commands"].is_array());
    }

    #[test]
    fn operation_ids_match_schemas() {
        for op in [
            Operation::ImageInfo,
            Operation::ImageVerify,
            Operation::VerifyOutput,
            Operation::ToolsList,
            Operation::ToolsCheck,
            Operation::ToolsInstall,
            Operation::ToolsStale,
            Operation::ToolsRefresh,
            Operation::Capabilities,
            Operation::Plan,
            Operation::ProbeQuick,
            Operation::ImageConvert,
            Operation::EvidenceRegister,
            Operation::AdapterList,
            Operation::AdapterCheck,
            Operation::AdapterRun,
            Operation::Undelete,
            Operation::ShadowsList,
            Operation::ShadowsExtract,
            Operation::Salvage,
            Operation::Carve,
            Operation::Repair,
            Operation::Recover,
            Operation::Capacity,
            Operation::Scan,
            Operation::MatchAttachments,
        ] {
            assert_eq!(op.definition()["id"], op.id());
        }
    }
}
