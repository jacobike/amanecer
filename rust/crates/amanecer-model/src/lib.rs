// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Usage,
    Failed,
    CheckFailed,
    NothingFound,
}

#[derive(Debug, Serialize)]
pub struct Error {
    pub class: ErrorClass,
    pub message: String,
}

impl Error {
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            class: ErrorClass::Usage,
            message: message.into(),
        }
    }

    pub fn failed(message: impl Into<String>) -> Self {
        Self {
            class: ErrorClass::Failed,
            message: message.into(),
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self.class {
            ErrorClass::Usage => 2,
            ErrorClass::NothingFound => 3,
            ErrorClass::Failed | ErrorClass::CheckFailed => 1,
        }
    }
}

/// JSON command envelope. Empty manifest is written as null.
#[derive(Serialize)]
pub struct CommandResult<T, M> {
    pub amanecer_version: &'static str,
    pub error: Option<Error>,
    pub exit_code: u8,
    pub manifest: Option<M>,
    pub ok: bool,
    pub op: &'static str,
    pub result: Option<T>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum Verdict {
    #[serde(rename = "intact")]
    Intact,
    #[serde(rename = "intact (checksums)")]
    IntactChecksums,
    #[serde(rename = "intact (resident)")]
    IntactResident,
    #[serde(rename = "intact (older version)")]
    IntactOlderVersion,
    #[serde(rename = "complete (unchecked)")]
    CompleteUnchecked,
    #[serde(rename = "unconfirmed")]
    Unconfirmed,
    #[serde(rename = "partial")]
    Partial,
    #[serde(rename = "damaged")]
    Damaged,
    #[serde(rename = "lost")]
    Lost,
}

impl Verdict {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Intact => "intact",
            Self::IntactChecksums => "intact (checksums)",
            Self::IntactResident => "intact (resident)",
            Self::IntactOlderVersion => "intact (older version)",
            Self::CompleteUnchecked => "complete (unchecked)",
            Self::Unconfirmed => "unconfirmed",
            Self::Partial => "partial",
            Self::Damaged => "damaged",
            Self::Lost => "lost",
        }
    }
}

/// A contiguous region of logical bytes and its optional source offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extent {
    pub logical_offset: u64,
    pub length: u64,
    pub source_offset: Option<u64>,
}
