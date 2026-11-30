// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    anchors, be16, be32, be64, read_candidate, repr, scan_windows, wrap_period, ByteSource,
    ScanHit, MIB,
};
use std::io;

const SIGNATURE: &[u8] = b"QFI\xfb";
const LIMIT: u64 = 16 * MIB;

pub(super) fn scan(image: &mut impl ByteSource) -> io::Result<Vec<ScanHit>> {
    let mut lines = Vec::new();
    scan_windows(image, 0, |base, _, buffer, image| {
        for offset in anchors(buffer, SIGNATURE, base, wrap_period(image))
            .into_iter()
            .map(|off| base + off)
        {
            let mut header = [0; 104];
            image.read_at(offset, &mut header)?;
            let (version, bits, size) = (be32(&header, 4), be32(&header, 20), be64(&header, 24));
            if !matches!(version, 2 | 3) || !(9..=21).contains(&bits) || size == 0 {
                continue;
            }
            let cluster = 1u64 << bits;
            let extended = version == 3 && be64(&header, 72) & (1 << 4) != 0;
            let l2_entries = cluster / if extended { 16 } else { 8 };
            let tables = size.div_ceil(cluster).div_ceil(l2_entries);
            let l1 = be64(&header, 40);
            if u64::from(be32(&header, 36)) < tables || l1 == 0 || !l1.is_multiple_of(cluster) {
                continue;
            }
            let mut summary = format!("v{version} cluster={cluster} virtual={} MiB", size / MIB);
            if extended {
                summary.push_str(" extended-L2");
            }
            let (backing, length) = (be64(&header, 8), be32(&header, 16));
            if backing != 0 && (1..1024).contains(&length) {
                let mut bytes = vec![0; length as usize];
                read_candidate(image, offset, LIMIT, backing, &mut bytes)?;
                summary.push_str(" backing=");
                summary.push_str(&repr(&String::from_utf8_lossy(&bytes)));
            }
            match be32(&header, 32) {
                0 => {}
                1 => summary.push_str(" encrypted=aes"),
                2 => summary.push_str(" encrypted=luks"),
                _ => summary.push_str(" encrypted=?"),
            }
            let (count, names) = snapshots(image, offset, &header, cluster, tables)?;
            if count != 0 {
                summary.push_str(&format!(" snapshots={count} ({})", names.join(", ")));
            }
            lines.push(ScanHit::new("qcow2", offset, summary));
        }
        Ok(())
    })?;
    Ok(lines)
}

fn snapshots(
    image: &mut dyn ByteSource,
    base: u64,
    header: &[u8],
    cluster: u64,
    tables: u64,
) -> io::Result<(u32, Vec<String>)> {
    let mut offset = be64(header, 64);
    let mut count = 0;
    let mut names = Vec::new();
    if offset == 0 || !offset.is_multiple_of(8) {
        return Ok((count, names));
    }
    for _ in 0..be32(header, 60).min(65_536) {
        let mut entry = [0; 40];
        read_candidate(image, base, LIMIT, offset, &mut entry)?;
        if entry == [0; 40] {
            break;
        }
        let l1 = be64(&entry, 0);
        let (id, name, extra) = (
            u64::from(be16(&entry, 12)),
            u64::from(be16(&entry, 14)),
            u64::from(be32(&entry, 36)),
        );
        if l1 == 0
            || l1 >= 1 << 44
            || !l1.is_multiple_of(cluster)
            || u64::from(be32(&entry, 8)) > (4 * tables).max(64)
            || id > 1024
            || name > 1024
            || extra > 1024
            || !extra.is_multiple_of(8)
        {
            break;
        }
        if names.len() < 4 {
            let mut text = vec![0; name as usize];
            read_candidate(image, base, LIMIT, offset + 40 + extra + id, &mut text)?;
            names.push(String::from_utf8_lossy(&text).into_owned());
        }
        count += 1;
        offset += (40 + extra + id + name).next_multiple_of(8);
    }
    Ok((count, names))
}
