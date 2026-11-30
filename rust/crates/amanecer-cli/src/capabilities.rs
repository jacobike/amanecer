// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::Error;
use amanecer_ops::{CapabilityOptions, Operation};
use serde_json::Value;
use std::process::ExitCode;

pub fn run(args: &[String]) -> ExitCode {
    let report = parse(args)
        .and_then(|options| options.run())
        .map(|result| (result, 0));
    super::call::render(Operation::Capabilities.id(), args, report, human)
}

fn parse(args: &[String]) -> Result<CapabilityOptions, Error> {
    let mut options = CapabilityOptions::default();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        let mut value = || {
            inline
                .or_else(|| args.next())
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--json" => {}
            "--image" => options.image = Some(value()?.into()),
            "--image-format" => options.image_format = Some(value()?.into()),
            "--include-reference" => options.include_reference = true,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    Ok(options)
}

fn human(result: &Value) -> String {
    let mut lines = Vec::new();
    if let Some(formats) = result["formats"].as_array() {
        let formats = formats
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("layers: {formats}"));
    }
    for (kind, field) in [("native", "op"), ("external", "tool")] {
        for cap in result[kind].as_array().into_iter().flatten() {
            let tool = cap[field].as_str().unwrap_or_default();
            let operation = cap["operation"].as_str().unwrap_or_default();
            let format = cap["format"].as_str().unwrap_or_default();
            let damage = cap["damage"].as_str().unwrap_or_default();
            let (tier, status) = if kind == "native" {
                (kind, "")
            } else {
                let tier = cap["tier"].as_str().unwrap_or_default();
                let installed = match cap["adapter_installed"].as_bool() {
                    Some(true) => "  installed",
                    Some(false) => "  not installed",
                    None => "",
                };
                (tier, installed)
            };
            lines.push(format!(
                "{tier}: {tool}  {operation} {format} ({damage}){status}"
            ));
        }
    }
    lines.join("\n")
}
