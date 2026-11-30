// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_fs::salvage::{keystream_candidates, native_zip, write_zip, ZipBody};
use amanecer_model::Error;
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};

#[derive(Serialize)]
#[serde(untagged)]
pub enum Findings {
    Empty {
        members_total: Option<usize>,
        members_intact: usize,
        lost: Vec<String>,
        logical_end: Option<usize>,
    },
    Recovered {
        members_total: usize,
        members_intact: usize,
        intact: Vec<String>,
        data_verified_name_unverified: Vec<Renamed>,
        via_central_directory: Vec<String>,
        lost: Vec<String>,
        recovered_by_keystream_reuse: Vec<String>,
        uncompressed_bytes_intact: u64,
        uncompressed_bytes_total: Option<u64>,
        survived_fraction: f64,
        logical_end: Option<usize>,
        verified_by: &'static str,
    },
}

impl Findings {
    pub fn survived_fraction(&self) -> Option<f64> {
        match self {
            Self::Empty { .. } => None,
            Self::Recovered {
                survived_fraction, ..
            } => Some(*survived_fraction),
        }
    }

    pub fn logical_end(&self) -> Option<usize> {
        match self {
            Self::Empty { logical_end, .. } | Self::Recovered { logical_end, .. } => *logical_end,
        }
    }
}

#[derive(Serialize)]
pub struct Renamed {
    written_as: String,
    damaged_name: String,
    how: String,
}

#[derive(Clone)]
struct Member {
    offset: usize,
    name: Vec<u8>,
    method: u16,
    body: Rc<Vec<u8>>,
    how: String,
}

impl Member {
    fn verified_name(&self) -> bool {
        !self.how.contains("NAME UNVERIFIED")
    }
}

#[derive(Clone)]
struct Archive {
    members: Vec<Member>,
    offsets: HashMap<usize, usize>,
    names: HashSet<Vec<u8>>,
    directory: Vec<(Vec<u8>, usize)>,
    recovered: Vec<String>,
    logical_end: Option<usize>,
}

fn name(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn parse(data: &[u8]) -> Result<Archive, Error> {
    let parsed = native_zip(data)
        .map_err(super::failed)?
        .ok_or_else(|| Error::usage("truncated ZIP data descriptor"))?;
    let members: Vec<_> = parsed
        .members
        .into_iter()
        .map(|member| Member {
            offset: member.offset,
            name: member.name.to_vec(),
            method: member.method,
            body: Rc::new(match member.body {
                ZipBody::Stored(bytes) => bytes.to_vec(),
                ZipBody::Deflated(bytes) => bytes,
            }),
            how: member.how,
        })
        .collect();
    Ok(Archive {
        offsets: members
            .iter()
            .enumerate()
            .map(|(index, member)| (member.offset, index))
            .collect(),
        names: members.iter().map(|member| member.name.clone()).collect(),
        directory: parsed
            .directory
            .into_iter()
            .map(|entry| (entry.name.to_vec(), entry.unpacked()))
            .collect(),
        members,
        recovered: Vec::new(),
        logical_end: parsed.logical_end,
    })
}

impl Archive {
    fn add(&mut self, extra: Archive, description: &str) {
        if self.directory.is_empty() {
            self.directory = extra.directory;
        }
        for mut member in extra.members {
            if !self.names.insert(member.name.clone()) {
                continue;
            }
            member.how.push_str("; decrypted by ");
            member.how.push_str(description);
            self.recovered.push(name(&member.name));
            let count = self.members.len();
            let index = *self.offsets.entry(member.offset).or_insert(count);
            if index == count {
                self.members.push(member);
            } else {
                self.members[index] = member;
            }
        }
    }

    fn intact(&self) -> usize {
        self.members
            .iter()
            .filter(|member| member.verified_name())
            .count()
    }

    fn render(self, identify: bool) -> Result<(Findings, Option<Vec<u8>>), Error> {
        let missing: HashSet<_> = self
            .directory
            .iter()
            .filter_map(|(name, _)| (!self.names.contains(name)).then_some(name.as_slice()))
            .collect();
        let total = self.names.len() + missing.len();
        let mut lost: Vec<_> = missing.into_iter().map(name).collect();
        lost.sort_unstable();
        if self.members.is_empty() {
            return Ok((
                Findings::Empty {
                    members_total: (total != 0).then_some(total),
                    members_intact: 0,
                    lost,
                    logical_end: self.logical_end,
                },
                None,
            ));
        }
        let mut sorted: Vec<_> = self.members.iter().collect();
        sorted.sort_unstable_by_key(|member| member.offset);

        let mut intact = Vec::new();
        let mut renamed = Vec::new();
        let written: Vec<_> = sorted
            .into_iter()
            .map(|member| {
                let arc = if member.verified_name() {
                    let label = name(&member.name);
                    intact.push(label.clone());
                    label
                } else {
                    let label = format!("amanecer-unverified-name/member-at-{}.bin", member.offset);
                    renamed.push(Renamed {
                        written_as: label.clone(),
                        damaged_name: member
                            .name
                            .iter()
                            .map(|byte| format!("{byte:02x}"))
                            .collect(),
                        how: member.how.clone(),
                    });
                    label
                };
                (arc, member.method, member.body.as_slice())
            })
            .collect();

        let bytes_intact = self
            .members
            .iter()
            .map(|member| member.body.len() as u64)
            .sum::<u64>();
        let missing_sizes = self
            .directory
            .iter()
            .filter(|(name, _)| !self.names.contains(name))
            .map(|(_, size)| *size as u64)
            .sum::<u64>();
        let members_intact = intact.len();
        let findings = Findings::Recovered {
            members_total: total,
            members_intact,
            intact,
            data_verified_name_unverified: renamed,
            via_central_directory: self.members.iter().filter(|member| member.how != "local header")
                .map(|member| name(&member.name)).collect(),
            lost,
            recovered_by_keystream_reuse: self.recovered,
            uncompressed_bytes_intact: bytes_intact,
            uncompressed_bytes_total: (!self.directory.is_empty()).then_some(bytes_intact + missing_sizes),
            survived_fraction: super::text::round_fraction(super::text::ratio(members_intact, total)),
            logical_end: self.logical_end,
            verified_by: "CRC-32 and sizes read from the original local header or central directory (never recomputed); names are not covered by the CRC and are checked separately",
        };
        let output = if identify {
            None
        } else {
            Some(
                write_zip(
                    written
                        .iter()
                        .map(|(name, method, body)| (name.as_str(), *method, *body)),
                )
                .map_err(super::failed)?,
            )
        };
        Ok((findings, output))
    }
}

pub fn recover(
    data: &[u8],
    try_keystream: bool,
    identify: bool,
) -> Result<(Findings, Option<Vec<u8>>), Error> {
    let base = parse(data)?;
    let mut alternate = None;
    if try_keystream
        && base
            .directory
            .iter()
            .any(|(name, _)| !base.names.contains(name))
    {
        keystream_candidates(data, |description, candidate| {
            let extra = parse(candidate)?;
            alternate
                .get_or_insert_with(|| base.clone())
                .add(extra, &description);
            Ok::<(), Error>(())
        })?;
    }
    alternate
        .filter(|other| other.intact() > base.intact())
        .unwrap_or(base)
        .render(identify)
}
