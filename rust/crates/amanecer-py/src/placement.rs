// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_fs::placement::{
    Anchor, Candidate, Confidence, Evidence, Fragment, Host, Offset, Policy,
};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyList};

type AnchorRow = (i64, i64, f64, bool, bool);
type FreeExtent = (i64, i64);
type ScoreResult = (f64, usize, usize, Offset, Offset);
type FragmentRow = (i64, i64, i64, String);

#[pyclass]
struct PlacementEvidence {
    evidence: Evidence,
    reference: Py<PyList>,
    host: Host,
    cluster: Offset,
}

#[pymethods]
impl PlacementEvidence {
    #[new]
    fn new(
        reference: Py<PyList>,
        anchors: Vec<AnchorRow>,
        free: Vec<FreeExtent>,
        size: i64,
        cluster: i64,
    ) -> PyResult<Self> {
        if cluster <= 0 || size < 0 || !free.is_sorted_by_key(|&(offset, _)| offset) {
            return Err(PyValueError::new_err("invalid placement geometry"));
        }
        let anchors = anchors
            .into_iter()
            .map(|(offset, length, weight, specific, weak)| Anchor {
                offset: offset.into(),
                length: length.into(),
                weight,
                specific,
                weak,
            })
            .collect();
        let evidence = Evidence::new(anchors)
            .ok_or_else(|| PyValueError::new_err("unordered placement evidence"))?;
        Ok(Self {
            evidence,
            reference,
            cluster: cluster.into(),
            host: Host {
                size: size.into(),
                free: free
                    .into_iter()
                    .map(|(offset, length)| (offset.into(), length.into()))
                    .collect(),
            },
        })
    }

    fn fragment_end(
        &self,
        geometry: (i64, i64, i64),
        window: usize,
        check: &Bound<'_, PyAny>,
    ) -> PyResult<Offset> {
        let (start, host, limit) = geometry;
        let (start, host, limit) = (Offset::from(start), Offset::from(host), Offset::from(limit));
        let reference = self.reference.bind(check.py());
        self.evidence.fragment_end(
            start..start + limit,
            host - start,
            self.cluster,
            window,
            &mut |index, offset| check.call1((reference.get_item(index)?, offset))?.extract(),
        )
    }

    fn score(
        &self,
        geometry: (i64, i64, i64),
        mode: (bool, bool, bool),
        weights: (f64, f64),
        check: &Bound<'_, PyAny>,
        multiplicity: &Bound<'_, PyAny>,
        clip: &Bound<'_, PyAny>,
    ) -> PyResult<ScoreResult> {
        let (start, end, base) = geometry;
        let (at_free_start, continuation, require_free) = mode;
        let (min_accept, weak_cap) = weights;
        let candidate = Candidate {
            gap: start.into()..end.into(),
            base: base.into(),
            at_free_start,
            continuation,
        };
        let policy = Policy {
            cluster: self.cluster,
            require_free,
            min_accept,
            weak_cap,
        };
        let reference = self.reference.bind(check.py());
        let score = self.evidence.score(
            &self.host,
            candidate,
            policy,
            |index, offset| check.call1((reference.get_item(index)?, offset))?.extract(),
            |index| multiplicity.call1((reference.get_item(index)?,))?.extract(),
            |pivot, bounds, base| {
                let (start, end): (i64, i64) = clip
                    .call1((pivot, bounds.start, bounds.end, base))?
                    .extract()?;
                Ok::<_, PyErr>(start.into()..end.into())
            },
        )?;
        Ok((
            score.weight,
            score.matched,
            score.mismatched,
            score.range.start,
            score.range.end,
        ))
    }

    fn fragment_stats(
        &self,
        fragments: Vec<FragmentRow>,
        check: &Bound<'_, PyAny>,
    ) -> PyResult<Vec<(usize, usize)>> {
        let reference = self.reference.bind(check.py());
        fragments
            .into_iter()
            .map(|row| {
                self.evidence
                    .fragment_stats(&fragment(row), |index, offset| {
                        check.call1((reference.get_item(index)?, offset))?.extract()
                    })
            })
            .collect()
    }

    fn unconfirmed(
        &self,
        fragments: Vec<FragmentRow>,
        fragments_ref: &Bound<'_, PyList>,
        policy: (Option<i64>, f64, f64),
        check: &Bound<'_, PyAny>,
        edge_fixed: &Bound<'_, PyAny>,
    ) -> PyResult<Vec<(Offset, Offset)>> {
        let fragments = fragments.into_iter().map(fragment).collect::<Vec<_>>();
        let (wrap, min_support, weak_cap) = policy;
        let reference = self.reference.bind(check.py());
        let confidence = Confidence {
            wrap: wrap.map(Into::into),
            min_support,
            weak_cap,
        };
        self.evidence.unconfirmed(
            &self.host,
            &fragments,
            confidence,
            |index, offset| check.call1((reference.get_item(index)?, offset))?.extract(),
            |a, b| {
                edge_fixed
                    .call1((fragments_ref.get_item(a)?, fragments_ref.get_item(b)?))?
                    .extract()
            },
        )
    }
}

fn fragment((start, length, host, source): FragmentRow) -> Fragment {
    Fragment {
        start: start.into(),
        length: length.into(),
        host: host.into(),
        source,
    }
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PlacementEvidence>()
}
