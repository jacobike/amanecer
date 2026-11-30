// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_io::{
    luks::{KeyKind, Scheme, Secret},
    Image,
};
use amanecer_model::Error;
use serde_json::{json, Value};
use std::{io, path::PathBuf};

#[derive(Default)]
pub struct UnlockOptions {
    pub scheme: Option<Scheme>,
    pub offset: Option<u64>,
    pub key_kind: Option<KeyKind>,
    pub source: Option<KeySource>,
}

pub enum KeySource {
    File(PathBuf),
    Stdin,
    Prompt,
}

impl UnlockOptions {
    pub fn is_requested(&self) -> bool {
        self.scheme.is_some() || self.source.is_some()
    }

    /// The Python manifest records source and type, but the key's contents never enter JSON.
    pub(crate) fn options(&self) -> Value {
        let key_file = match &self.source {
            Some(KeySource::File(path)) => Some(path),
            _ => None,
        };
        json!({
            "unlock": self.scheme.map(Scheme::name), "unlock_offset": self.offset,
            "key_type": self.key_kind.map(KeyKind::name), "key_file": key_file,
            "key_stdin": matches!(self.source, Some(KeySource::Stdin)),
            "key_prompt": matches!(self.source, Some(KeySource::Prompt)),
        })
    }

    pub(crate) fn record(&self, image: &std::path::Path) -> Value {
        let options = self.options();
        let source = match self.source {
            Some(KeySource::File(_)) => "file",
            Some(KeySource::Stdin) => "stdin",
            Some(KeySource::Prompt) => "prompt",
            None => "none",
        };
        if self.scheme.is_none() {
            return json!({});
        }
        json!({"unlock":{"image":image,"scheme":options["unlock"],"key_type":options["key_type"],
            "offset":self.offset,"key_file":options["key_file"],"key_source":source}})
    }

    pub(crate) fn load(&self) -> Result<Option<Unlock>, Error> {
        let Some(scheme) = self.scheme else {
            if self.source.is_some() {
                return Err(Error::usage("a key was given without --unlock"));
            }
            return Ok(None);
        };
        let secret = match (&self.source, self.key_kind) {
            (None, None) => None,
            (Some(_), None) => {
                return Err(Error::usage(
                    "--key-type is required with a key (e.g. recovery-password, passphrase)",
                ));
            }
            (None, Some(_)) => {
                return Err(Error::usage(
                    "--key-type given without --key-file, --key-stdin or --key-prompt",
                ));
            }
            (Some(source), Some(kind)) => {
                let secret = match source {
                    KeySource::File(path) if path.as_os_str() == "-" => {
                        Secret::read(kind, io::stdin().lock(), true)
                    }
                    KeySource::File(path) => Secret::read_file(kind, path),
                    KeySource::Stdin => Secret::read(kind, io::stdin().lock(), true),
                    KeySource::Prompt => {
                        let text = rpassword::prompt_password(format!("{}: ", kind.name()))
                            .map_err(|error| Error::usage(error.to_string()))?;
                        if text.is_empty() {
                            return Err(Error::usage(format!("no {} entered", kind.name())));
                        }
                        Ok(Secret::new(kind, text.into_bytes()))
                    }
                };
                Some(secret.map_err(|error| Error::usage(error.to_string()))?)
            }
        };
        Ok(Some(Unlock {
            scheme,
            offset: self.offset,
            secret,
        }))
    }

    /// Apply the requested view after the caller has described the acquisition.
    pub(crate) fn open_image(
        &self,
        image: Image,
        facts: &mut Value,
        log: impl FnMut(&str),
    ) -> Result<Image, Error> {
        match self.load()? {
            Some(unlock) => {
                *facts = self.record(&image.path);
                unlock.open(image, log).map_err(super::read_only::usage)
            }
            None => Ok(image),
        }
    }
}

pub(crate) struct Unlock {
    scheme: Scheme,
    offset: Option<u64>,
    secret: Option<Secret>,
}

impl Unlock {
    pub(crate) fn open(&self, image: Image, mut log: impl FnMut(&str)) -> io::Result<Image> {
        let (view, note) = self.open_with_note(image)?;
        log(&note);
        Ok(view)
    }

    pub(crate) fn open_with_note(&self, image: Image) -> io::Result<(Image, String)> {
        image.unlock(self.scheme, self.offset, self.secret.as_ref())
    }
}
