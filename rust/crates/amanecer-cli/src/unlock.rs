// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_io::luks::{KeyKind, Scheme};
use amanecer_model::Error;
use amanecer_ops::{KeySource, UnlockOptions};

pub(crate) fn requested(args: &[String]) -> bool {
    args.iter().take_while(|arg| *arg != "--").any(|arg| {
        matches!(
            arg.split('=').next(),
            Some("--unlock" | "--key-file" | "--key-stdin" | "--key-prompt")
        )
    })
}

pub(crate) fn extract(args: &[String]) -> Result<(UnlockOptions, Vec<String>), Error> {
    let mut options = UnlockOptions::default();
    let mut remaining = Vec::with_capacity(args.len());
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            remaining.push(arg.clone());
            remaining.extend(args.cloned());
            break;
        }
        let (flag, embedded) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(name, value)| (name, Some(value)));
        let mut value = || {
            embedded
                .or_else(|| args.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        let source = match flag {
            "--unlock" => {
                let scheme = value()?;
                options.scheme =
                    Some(Scheme::parse(scheme).ok_or_else(|| {
                        Error::usage(format!("unknown unlock scheme '{scheme}'"))
                    })?);
                continue;
            }
            "--unlock-offset" => {
                options.offset = Some(crate::undelete::offset(value()?)?);
                continue;
            }
            "--key-type" => {
                let name = value()?;
                options.key_kind = Some(
                    KeyKind::parse(name)
                        .ok_or_else(|| Error::usage(format!("unknown key type '{name}'")))?,
                );
                continue;
            }
            "--key-file" => KeySource::File(value()?.into()),
            "--key-stdin" if embedded.is_none() => KeySource::Stdin,
            "--key-prompt" if embedded.is_none() => KeySource::Prompt,
            _ => {
                remaining.push(arg.clone());
                continue;
            }
        };
        if options
            .source
            .as_ref()
            .is_some_and(|prior| std::mem::discriminant(prior) != std::mem::discriminant(&source))
        {
            return Err(Error::usage(
                "give only one of --key-file, --key-stdin or --key-prompt",
            ));
        }
        options.source = Some(source);
    }
    Ok((options, remaining))
}
