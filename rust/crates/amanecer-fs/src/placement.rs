// SPDX-License-Identifier: GPL-3.0-or-later
//! Evidence-based fragment boundaries and candidate scores.

use std::{collections::BTreeSet, ops::Range};

pub type Offset = i128;

pub struct HostHint {
    pub name: String,
    pub size: Option<u64>,
    /// File offset, length, and host offset.
    pub extents: Vec<(u64, u64, u64)>,
}

pub struct Anchor {
    pub offset: Offset,
    pub length: Offset,
    pub weight: f64,
    pub specific: bool,
    pub weak: bool,
}

pub struct Evidence(Vec<Anchor>);

pub struct Candidate {
    pub gap: Range<Offset>,
    pub base: Offset,
    pub at_free_start: bool,
    pub continuation: bool,
}

pub struct Policy {
    pub cluster: Offset,
    pub require_free: bool,
    pub min_accept: f64,
    pub weak_cap: f64,
}

pub struct Host {
    pub size: Offset,
    pub free: Vec<(Offset, Offset)>,
}

impl Host {
    fn free_extent(&self, offset: Offset) -> Option<(Offset, Offset)> {
        self.free[..self.free.partition_point(|&(start, _)| start <= offset)]
            .last()
            .copied()
            .filter(|&(start, length)| offset < start + length)
    }

    fn is_free_start(&self, offset: Offset) -> bool {
        self.free
            .binary_search_by_key(&offset, |&(start, _)| start)
            .is_ok()
    }
}

pub struct Score {
    pub weight: f64,
    pub matched: usize,
    pub mismatched: usize,
    pub range: Range<Offset>,
}

pub struct Fragment {
    pub start: Offset,
    pub length: Offset,
    pub host: Offset,
    pub source: String,
}

impl Fragment {
    fn end(&self) -> Offset {
        self.start + self.length
    }

    fn host_for(&self, offset: Offset) -> Offset {
        self.host + offset - self.start
    }
}

pub struct Confidence {
    pub wrap: Option<Offset>,
    pub min_support: f64,
    pub weak_cap: f64,
}

impl Evidence {
    pub fn new(anchors: Vec<Anchor>) -> Option<Self> {
        anchors
            .iter()
            .is_sorted_by_key(|anchor| anchor.offset)
            .then_some(Self(anchors))
    }

    fn anchors(&self, range: Range<Offset>) -> impl DoubleEndedIterator<Item = (usize, &Anchor)> {
        let lo = self.0.partition_point(|anchor| anchor.offset < range.start);
        let hi = self.0.partition_point(|anchor| anchor.offset < range.end);
        self.0[lo..hi.max(lo)]
            .iter()
            .enumerate()
            .map(move |(i, anchor)| (lo + i, anchor))
    }

    pub fn fragment_end<E>(
        &self,
        range: Range<Offset>,
        base: Offset,
        cluster: Offset,
        window: usize,
        check: &mut impl FnMut(usize, Offset) -> Result<Option<bool>, E>,
    ) -> Result<Offset, E> {
        let mut evidence = Vec::new();
        for (index, anchor) in self
            .anchors(range.clone())
            .filter(|(_, anchor)| !anchor.weak)
        {
            evidence.push((anchor.offset, check(index, anchor.offset + base)?));
        }
        let mut last_ok = range.start;
        for (i, &(offset, outcome)) in evidence.iter().enumerate() {
            match outcome {
                Some(true) => last_ok = offset,
                Some(false)
                    if sustained(
                        evidence
                            .iter()
                            .skip(i)
                            .take(window)
                            .map(|&(_, outcome)| outcome),
                    ) =>
                {
                    return Ok((range.start + cluster)
                        .max(offset.div_euclid(cluster) * cluster)
                        .max((last_ok.div_euclid(cluster) + 1) * cluster));
                }
                _ => {}
            }
        }
        Ok(range.end)
    }

    pub fn score<E>(
        &self,
        host: &Host,
        candidate: Candidate,
        policy: Policy,
        mut check: impl FnMut(usize, Offset) -> Result<Option<bool>, E>,
        mut multiplicity: impl FnMut(usize) -> Result<f64, E>,
        clip: impl Fn(Offset, Range<Offset>, Offset) -> Result<Range<Offset>, E>,
    ) -> Result<Score, E> {
        let Candidate {
            gap,
            base,
            at_free_start,
            continuation,
        } = candidate;
        let mut score = Score {
            weight: 0.0,
            matched: 0,
            mismatched: 0,
            range: gap.start..gap.start,
        };
        let gap_first = self.0.partition_point(|anchor| anchor.offset < gap.start);
        let gap_end = self
            .0
            .partition_point(|anchor| anchor.offset < gap.end)
            .max(gap_first);
        let mut checked = vec![None; gap_end - gap_first];
        let mut check = |index: usize, offset| {
            let Some(slot) = index
                .checked_sub(gap_first)
                .and_then(|i| checked.get_mut(i))
            else {
                return check(index, offset);
            };
            if let Some(outcome) = *slot {
                return Ok(outcome);
            }
            let outcome = check(index, offset)?;
            *slot = Some(outcome);
            Ok(outcome)
        };
        let mut pivot = None;
        for (index, anchor) in self.anchors(gap.clone()) {
            if (at_free_start || anchor.specific)
                && check(index, anchor.offset + base)? == Some(true)
            {
                pivot = Some(anchor.offset);
                break;
            }
        }
        if pivot.is_none() && !continuation {
            return Ok(score);
        }
        let pivot = pivot.unwrap_or(gap.start);
        let free = host.free_extent(pivot + base);
        if free.is_none() && policy.require_free && !host.free.is_empty() {
            return Ok(score);
        }
        let (lo, hi) = free.map_or((-base, host.size - base), |(start, length)| {
            (start - base, start + length - base)
        });
        let bounds = clip(pivot, lo.max(gap.start)..hi.min(gap.end), base)?;
        let left: Vec<_> = self
            .anchors(bounds.start.max(gap.start)..pivot)
            .rev()
            .filter(|(_, anchor)| !anchor.weak)
            .collect();
        let mut start = bounds.start;
        for (i, &(index, anchor)) in left.iter().enumerate() {
            if check(index, anchor.offset + base)? == Some(false) {
                let mut outcomes = Vec::new();
                for &(index, anchor) in left.iter().skip(i).take(6) {
                    outcomes.push(check(index, anchor.offset + base)?);
                }
                if sustained(outcomes.into_iter()) {
                    start = (anchor.offset.div_euclid(policy.cluster) + 1) * policy.cluster;
                    break;
                }
            }
        }
        let end = self.fragment_end(start..bounds.end, base, policy.cluster, 6, &mut check)?;
        if end <= start || start + base < 0 || end + base > host.size {
            return Ok(score);
        }
        score.range = start..end;
        let (mut specific, mut weak) = (0.0, 0.0);
        for (index, anchor) in self.anchors(score.range.clone()) {
            let Some(matched) = check(index, anchor.offset + base)? else {
                continue;
            };
            let weight = if matched {
                score.matched += 1;
                anchor.weight / multiplicity(index)?
            } else {
                score.mismatched += 1;
                -anchor.weight
            };
            if anchor.weak {
                weak += weight;
            } else {
                score.weight += weight;
                if anchor.specific {
                    specific += weight;
                }
            }
        }
        let weak = weak.min(policy.weak_cap);
        score.weight += weak;
        specific += weak;
        if continuation && score.mismatched == 0 {
            score.weight = score.weight.max(1e-6);
        } else if specific < policy.min_accept {
            let at_start = at_free_start && host.is_free_start(start + base);
            if !(at_start && specific >= 0.0 && score.weight > 0.0) {
                score.weight = 0.0;
            }
        }
        Ok(score)
    }

    pub fn fragment_stats<E>(
        &self,
        fragment: &Fragment,
        mut check: impl FnMut(usize, Offset) -> Result<Option<bool>, E>,
    ) -> Result<(usize, usize), E> {
        let (mut matched, mut mismatched) = (0, 0);
        for (index, anchor) in self.anchors(fragment.start..fragment.end()) {
            match check(index, fragment.host_for(anchor.offset))? {
                Some(true) => matched += 1,
                Some(false) => mismatched += 1,
                None => {}
            }
        }
        Ok((matched, mismatched))
    }

    pub fn unconfirmed<E>(
        &self,
        host: &Host,
        fragments: &[Fragment],
        policy: Confidence,
        mut check: impl FnMut(usize, Offset) -> Result<Option<bool>, E>,
        mut edge_fixed: impl FnMut(usize, usize) -> Result<bool, E>,
    ) -> Result<Vec<(Offset, Offset)>, E> {
        let free_ends: BTreeSet<_> = host
            .free
            .iter()
            .map(|&(start, length)| start + length)
            .collect();
        let mut ranges = Vec::new();
        for (i, pair) in fragments.windows(2).enumerate() {
            let (a, b) = (&pair[0], &pair[1]);
            if a.end() != b.start
                || free_ends.contains(&(a.host + a.length))
                || host.is_free_start(b.host)
                || edge_fixed(i, i + 1)?
            {
                continue;
            }
            let mut lo = a.start;
            for (index, anchor) in self.anchors(a.start..a.end()) {
                if check(index, a.host_for(anchor.offset))? == Some(true) {
                    lo = lo.max(anchor.offset + anchor.length);
                }
            }
            let mut hi = b.end();
            for (index, anchor) in self.anchors(b.start..b.end()) {
                if check(index, b.host_for(anchor.offset))? == Some(true) {
                    hi = hi.min(anchor.offset);
                }
            }
            if hi > lo {
                ranges.push((lo, hi));
            }
        }
        if let Some(capacity) = policy.wrap.filter(|capacity| *capacity > 0) {
            wrap_overlaps(fragments, capacity, &mut ranges);
        }
        for fragment in fragments {
            if fragment.source == "located" {
                continue;
            }
            if !host.free.is_empty() {
                let end = fragment.host + fragment.length;
                let mut pos = fragment.host;
                while pos < end {
                    if let Some((start, length)) = host.free_extent(pos) {
                        pos = end.min(start + length);
                        continue;
                    }
                    let index = host.free.partition_point(|&(offset, _)| offset <= pos);
                    let next = host
                        .free
                        .get(index)
                        .map_or(end, |&(offset, _)| offset.min(end));
                    ranges.push((
                        fragment.start + pos - fragment.host,
                        fragment.start + next - fragment.host,
                    ));
                    pos = next;
                }
            }
            if fragment.source.ends_with("-weak") {
                ranges.push((fragment.start, fragment.end()));
            } else if fragment.source != "header-fragment" {
                let (mut strong, mut weak) = (0.0, 0.0);
                for (index, anchor) in self
                    .anchors(fragment.start..fragment.end())
                    .filter(|(_, anchor)| anchor.specific)
                {
                    let outcome = check(index, fragment.host_for(anchor.offset))?;
                    let contribution = match outcome {
                        None => 0.0,
                        Some(true) => anchor.weight,
                        Some(false) => -anchor.weight,
                    };
                    if anchor.weak {
                        weak += contribution;
                    } else {
                        strong += contribution;
                    }
                }
                if strong + weak.min(policy.weak_cap) < policy.min_support {
                    ranges.push((fragment.start, fragment.end()));
                }
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(Offset, Offset)> = Vec::new();
        for (start, end) in ranges {
            if let Some(previous) = merged.last_mut().filter(|previous| start <= previous.1) {
                previous.1 = previous.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        Ok(merged)
    }
}

fn wrap_overlaps(fragments: &[Fragment], capacity: Offset, ranges: &mut Vec<(Offset, Offset)>) {
    let mut physical = Vec::new();
    for fragment in fragments {
        let mut pos = fragment.start;
        if fragment.length / capacity >= 2 {
            // Every byte of such a fragment has another alias in the same
            // fragment. Keep one complete physical period for overlap checks
            // with the other fragments.
            ranges.push((pos, fragment.end()));
            let first = fragment.host_for(pos).rem_euclid(capacity);
            let full_period = pos + (capacity - first).rem_euclid(capacity);
            physical.push((0, capacity, full_period));
            continue;
        }
        while pos < fragment.end() {
            let offset = fragment.host_for(pos).rem_euclid(capacity);
            let length = (fragment.end() - pos).min(capacity - offset);
            physical.push((offset, offset + length, pos));
            pos += length;
        }
    }
    physical.sort_unstable();
    for (i, &(a, end_a, file_a)) in physical.iter().enumerate() {
        for &(b, end_b, file_b) in &physical[i + 1..] {
            if b >= end_a {
                break;
            }
            let start = a.max(b);
            let end = end_a.min(end_b);
            if end > start {
                ranges.push((file_a + start - a, file_a + end - a));
                ranges.push((file_b + start - b, file_b + end - b));
            }
        }
    }
}

fn sustained(outcomes: impl Iterator<Item = Option<bool>>) -> bool {
    let (count, bad) = outcomes
        .flatten()
        .fold((0usize, 0), |(count, bad), outcome| {
            (count + 1, bad + usize::from(!outcome))
        });
    bad >= 2.max(count.div_ceil(2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multi_period_fragment_is_unconfirmed_and_covers_other_aliases() {
        let fragments = [
            Fragment {
                start: 0,
                length: 300,
                host: 25,
                source: "located".into(),
            },
            Fragment {
                start: 400,
                length: 20,
                host: 499,
                source: "located".into(),
            },
        ];
        let ranges = Evidence::new(Vec::new())
            .unwrap()
            .unconfirmed(
                &Host {
                    size: 600,
                    free: Vec::new(),
                },
                &fragments,
                Confidence {
                    wrap: Some(100),
                    min_support: 4.,
                    weak_cap: 2.,
                },
                |_, _| Ok::<_, ()>(None),
                |_, _| Ok(false),
            )
            .unwrap();
        assert_eq!(ranges, [(0, 300), (400, 420)]);
    }
}
