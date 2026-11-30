# Intermittent / partial encryption patterns used by ransomware

A catalogue of the partial-encryption layouts documented in public reverse-engineering
material. It feeds test-vector generation for amanecer's generic encrypted-region
detection.

**Verification key** (the `Src` column)
- **V**: the cited page opened and the figures come from its text.
- **V-partial**: the page opened, but it gives only some of the parameters. The rest are
  in figures that could not be read, or the page does not state them.
- **U**: Unverified. The figure appeared only in a search-result snippet, or the primary page
  could not be opened (HTTP 403/404/429). Treat these as leads, not facts.

Unless a row says otherwise, "MB" means what the source wrote. Where the source gave hex,
the hex value is shown.

## Summary table

| Family / variant | Pattern | Parameters | Size thresholds | Appended/prepended metadata | Configurable by affiliate | Src |
|---|---|---|---|---|---|---|
| LockBit 2.0 | head-only (Trend Micro, LIFARS); stripe for "large-file" extensions (Chuong Dong RE) | 4 KB per file. Chunk size is tied to sector size (default 512 B). Large-file extensions (.rar .zip .db .sql .sqlite .7z ...) get N chunks, one chunk per 1 MB | N runs from 2 up to 512 chunks (at >= 0x300000000 B); files smaller than a chunk are fully encrypted | footer ("LockBit file footer"), size not stated | no (built-in) | V-partial [6]; 4 KB figure U [7] |
| LockBit 3.0 (Black) | head + stripe groups of 0x20000 (128 KiB) chunks: "before" group, then repeating skip/"after" groups | chunk 0x20000; skip count = skipped_bytes/0x20000 - 1. Example file: skipped_bytes 0x520000, before=3, after=3 chunks | group sizes depend on file size (table only in an image) | footer: key_encryption_info 0x86 B (2 B len, 4 B checksum, 0x80 B RSA blob), preceded by a variable file_encryption_info (apLib-compressed filename + 2 B name size + 8 B skipped_bytes + 2x4 B chunk counts + 0x40 B key). Filename is stored in the footer | `encrypt_mode` ("encryption mode for large files") and `encrypt_filename` in the builder config | V [5], [8] |
| LockBit 3.0 (other reports) | percent / head | "10-30% of file" in some versions; first 4 KB in others (Deep Instinct, no RE detail) | - | - | - | V-partial (vague) [9] |
| LockBit 4.0 | percent | buffer = 9% of file size per cycle | files < 1 KB fully encrypted | not described | not described | V-partial [9] |
| BlackCat / ALPHV | configurable: Full, HeadOnly[N], DotPattern[N,Y], SmartPattern[N,P], AdvancedSmartPattern[N,P,B], Auto | DotPattern: encrypt N bytes every Y step. SmartPattern: head N, then the rest split into blocks of 10% each, P% of each block encrypted. ASP: head N, rest split into B equal blocks, P% of each | Auto picks Full, DotPattern or ASP by extension and size | not covered | **yes** (config / CLI) | V [1] |
| Black Basta (Windows, 2022 per S1) | fixed stripe | encrypt 64 B / skip 192 B (files < 4 KB); encrypt 64 B / skip 128 B (files > 4 KB) | < 704 B full | not covered | no | V [1], [2] |
| Black Basta (XChaCha, Nov 2022 to Dec 2023, per SRLabs) | head + fixed stripe | first 5000 B, then 64 B enc / 128 B skip; files >= 1 GB: first 5000 B, then 64 B enc / 6336 B skip | < 5000 B full; a version-gated branch below 0x0ccccccc B was not observed | ephemeral pubkey + encrypted key stored in the file (size not stated) | no | V [10] |
| Royal / BlackSuit | percent-spread | `-ep` percentage of the file; per search snippets, a value > 99 is reset to 50 | partial only above ~5.24 MB (snippet) | footer includes 8 B ep value (snippet) | **yes** (`-ep`) | CISA V-partial [11]; numbers U [12] |
| Play | fixed-count / alternating chunks | chunk 0x100000 (1 MiB). Earlier report: 2/3/5 chunks; observed sample: every other 1 MiB chunk to EOF | 2 chunks if <= 0x3fffffff; 3 if <= 0x27fffffff; 5 if > 0x280000000 | not covered | no | V [1] |
| Qilin / Agenda (Rust) | configurable: fast (head), skip-step, percent | fast: first N x 0x200000; skip/step: skip N after encrypting Y; n/p: encrypt N x 0x200000, then skip P% of file size. Test: n=1, p=1 on an 88,082,336 B file gave 0x200000 enc and 880,818 B skipped | - | not covered | **yes** (CLI flags) | V [1], [13] |
| Akira (C++, 2023, Avast decryptor era) | head-half / 4 blocks | <= 2,000,000 B: first 50%; > 2,000,000 B: 4 blocks (sizes computed, formula only in figures) | 2,000,000 B | footer with RSA-4096-wrapped key, "Conti-like" (layout only in figures) | percent via `-n/--encryption_percent` | V-partial [14], [15] |
| Akira_v2 (Rust, ESXi) | not described (SOSEMANUK, curve25519) | - | - | - | `-n` style percent (CISA, earlier versions) | V-partial [15], [16] |
| Conti | header / partial / full by extension and size | partial: encrypts 50% in "jumps" above ~5 MB (snippet) | 5 MB | - | Linux variant: `--size` = 10/15/20/25/30/35/40/50 (snippet) | U [17], [18] |
| Hive (Go, v1-v4) | fixed-size stripe, size-dependent skip | 4 KiB encrypted blocks alternating with skips; skip depends on size tier; last 4 KiB always encrypted | <= 4 KiB full | keystream offsets base64url-encoded in the **filename**, not a footer | no | V [19] |
| Hive (Rust, 2022) | block stripe | 0x100000 blocks, max 100 blocks, gap = `block_space` (value not given) | `-min-size` option | offsets in filename / .key file | `-min-size` only | V-partial [20] |
| Hunters International | Hive-derived; pattern not described | - | - | AES key appended after 16 x 0x00 separator | - | V-partial [21] |
| Rhysida (Windows PE) | evenly spaced fixed chunks (fixed count) | 1 MiB chunks at offsets floor(size/div) x i | < 1 MiB full; 1-2 MiB: first 1 MiB; 2-3: div=2; 3-4: div=3; >= 4 MiB: div=4 | 0x40C B footer (RSA key + RSA IV + 4 B version); strip it before computing offsets | no | V [22] |
| Cactus | percent | 50% by default (trailer byte 0x64 suggests 100 is also possible); `-c` changes it | > 8,074,034 B (~7.7 MB) partial (cryptPartFile), else full | trailer: RSA-encrypted AES key, plaintext IV, percent byte, magic "~~!!~~!" | **yes** (`-c`) | V [23] |
| BianLian (Go) | partial, tiny chunk loop | 10-byte read/encrypt/write loop (Cyble); NoMoreRansom: start and end offsets hardcoded per sample (snippet) | - | - | per-build offsets | V-partial [24]; offsets U [25] |
| Phobos / 8Base | full below threshold, scattered blocks above | "smaller blocks throughout the file", block list stored in metadata | < 1.5 MB full | footer: key + block list, RSA-1024 encrypted; 20 B zero separator + 16 B IV (Acronis snippet) | no | V-partial [26]; layout U [27] |
| Clop | not documented in the sources opened (Linux: mmap, full) | - | - | per-file key in separate `$file.$ext` key file (Linux) | - | U [28] |
| Ryuk | partial above threshold, 1,000,000 B blocks | which blocks not stated | > 57,000,000 B partial | footer: RSA-wrapped AES key, "HERMES" marker, count of encrypted 1,000,000 B blocks | no | V [29] |
| REvil / Sodinokibi | head-only or stripe (`et`) | et=0 full; et=1 first 1 MB (0x100000); et=2: encrypt 1 MB, skip `spsize` MB, repeat | smaller files fully encrypted | footer >= 224 B + IV (two 88 B wrapped keys, 32 B pubkey, CRC, et, spsize, encrypted null) | **yes** (config `et`/`fast`, `spsize`) | V [30], [31] |
| DarkSide | head (offset not explicit) | 512 KB, read/written in 64 KB blocks | - | 144 B footer blob | - | V [32] |
| BlackMatter | head (offset not explicit) | 1 MB (table says "1.024 KB", likely a typo) | - | 132 B footer blob | - | V [32] |
| Cuba | header + stripe with size-tiered skip | 1 MB encrypted, then skip 4/8/16/200/500 MB for files < 10 MB / < 50 MB / < 200 MB / < 10 GB / larger | < 2 MB full | **prepended** 1024 B header ("FIDEL.CA" + DWORDs in 256 B, 512 B RSA-wrapped ChaCha key/IV, zero pad) | no | V [33] |
| RansomHub (Knight lineage) | fixed stripe | encrypt 0x100000, skip 0x200000; the block-size value changes with file size | < 0x100000 full | 0x3A (58) B footer: size, block size, 32 B pubkey, checksum, end marker | not stated | V [34] |
| Mallox (TargetCompany) v1 | percent-spread, 100x100 grid | file split into 100 pieces x 100 chunks, each chunk encrypted (min 4096 B, padded) | <= 10240 B full | small footer: ChaCha key/nonce, AES IV, ECC pubkey | no | V [35] |
| Mallox v12 | head percent | first 60% in 0x800000 (8 MiB) chunks, AES-256-GCM | - | footer with markers 0x02010201 ... 0x04030403: chunk count, original size, key, IVs, pubkey | no | V [35] |
| Lynx | stripe | 1,000,000 B (0x0F4240) block, step 5 (encrypt 1 block, skip ~5 MB; 6.5 MB example: 0-1 MB and 6-6.5 MB) | - | 116 (0x74) B footer: 32 B Curve25519 pubkey, 64 B SHA-512, "LYNX", 4 x u32 (0, block size, step, skip count) | `--mode` fast 5% / medium 15% (default) / slow 25% / entire (help text, snippet) | V [36]; modes U [37] |
| INC | likely Lynx-like (48-70% code overlap); modes "fast/slow" per snippets | - | - | - | yes per snippets | U [38] |
| Interlock (FreeBSD) | growing-gap stripe | 1 MB chunk, gap 1 MB, 2 MB, 3 MB, ... (arithmetic); same key and IV every chunk | - | footer: ~512 B RSA-4096 blob + 2 B LE length; PKCS#7 padding | no | V [39] (single-researcher static analysis) |
| Medusa | cycle stripe: 4096-byte AES-256-CBC blocks (same key and IV each block); cycles of N blocks, first block of each cycle encrypted; the final cycle encrypts its first and last block | N > 1, chosen by file size (the values are in Table 2, an image that could not be read) | < 8 KB: whole file in consecutive blocks | 344 B footer: signature, original file size, interval N, encrypted file key, SHA-512 of the attacker public key (field offsets only in Fig. 5, unread). PKCS#7 padding only if the last block is < 4096 B | no | V-partial [43]; CISA [40] has no partial-encryption detail |
| Babuk ESXi and derivatives | Sosemanuk; partial/chunk logic not described in the pages opened | - | - | Cheerscrypt appends a per-file ECDH pubkey | - | U [41], [42] |
| MedusaLocker (not Medusa) | fixed stripe, configurable | v3 config: nEncryptionBlockBytes 750,016, nEncryptionSkipBytes 250,048, nEncryptionLimitBytes 7,707,136. The source does not state the order of blocks and skips, or what the limit means (likely: stop striping after 7,707,136 B). Earlier versions: no parameters published | - | no footer or marker in the file is documented. Extension varies by build (.ReadInstructions, .encrypted, .meduza216, ...). The marker is in the registry (HKCU\\SOFTWARE\\MDSLK\\Self) | config blob per build | V-partial [44], [45]; [46] |
| LockFile | fixed stripe | every other 16 bytes | - | - | no | V [1] |
| Qyick | advertised as intermittent; mechanism unknown | - | - | - | - | V [1] |

## Per-family notes

**LockBit.** Three generations, and the sources disagree. LockBit 2.0 is usually described
as "4 KB per file". Chuong Dong's reverse engineering shows the chunk size is tied to sector
size, and that for archive and database extensions the malware encrypts one chunk per 1 MB,
using up to 512 chunks. LockBit 3.0 (the leaked builder) uses 128 KiB chunks in
before/skip/after groups whose sizes depend on file size. Its footer is two-part. The fixed
0x86-byte tail is easy to detect, and the original filename is stored compressed inside the
footer. When `encrypt_filename` is set, the filename is encrypted, so a recovery tool should
read names from the footer. LockBit 4.0: Deep Instinct reports a 9% buffer and full
encryption below 1 KB. Treat that report as low detail.

**BlackCat/ALPHV.** The most configurable family, with six modes. Varonis has reported real
samples with SmartPattern 10 MiB and 30 MiB at step 10. That figure appeared only in a search snippet,
so it is U. Group-IB describes SmartPattern units differently (snippet, U). Generated tests
should vary N, P and B widely.

**Black Basta.** The two sources describe different builds. SentinelOne (2022) gives
64/192 and 64/128. SRLabs (XChaCha builds, Nov 2022 to Dec 2023) gives a 5000 B head, then
64/128, or 64/6336 for files of 1 GB or more. In that build every 64 B chunk reuses the same
keystream. So the tool can treat these files as XOR with a 64-byte key, and known zero
regions reveal the keystream.

**Royal/BlackSuit and Conti.** The primary sources could not be opened (Cybereason, which now
redirects to LevelBlue and returned 404; Trellix returned 403; SentinelOne Conti returned
429). CISA AA23-061A confirms only that the operator picks the percentage. Snippets put the
threshold at about 5.24 MB, the default at 50%, and Conti's Linux `--size` at 10-50%. All
are marked U.

**Hive.** The Go versions use 4 KiB encrypted blocks with size-tiered skips, and the last
4 KiB is always encrypted. The Rust version uses 1 MiB blocks, up to 100, separated by
`block_space`. Hive is **key-dependent**: the XOR keystream offsets are chosen at random per
file and stored in the filename. The layout of encrypted regions is deterministic, but the
keystream depends on the key.

**Rhysida.** An exact formula from the KISA/Kookmin paper. A good deterministic test case.

**Cactus.** Percent mode above 8,074,034 B. The trailer ends with the ASCII magic `~~!!~~!`.

**Cuba.** The only family here that **prepends** a header (1024 B). The skip grows in
tiers, up to 500 MB.

**Interlock.** The only **non-uniform (linearly growing) gap** pattern found. Its pseudocode
may have a clamping bug, so the real layout may drift near EOF.

**Mallox.** v1 spreads chunks across the whole file (100 x 100 grid). v12 encrypts the first
60% in 8 MiB chunks.

**Randomised / key-dependent.** None of the sources opened describes randomised region *placement*.
Hive's keystream offsets are random per file, but the region layout is size-based. BianLian's
start and end offsets vary per sample (snippet, U). Phobos stores a per-file block list in
its metadata, so the layout may vary per file, but the selection logic is not described.
LockBit 3.0 stores skipped_bytes per file, but that value is derived from file size.

**Academic surveys.**
- SentinelLabs 2022 (Milenkoski and Walter). Read through the CSA republication,
  because sentinelone.com returned 429.
- Ineza et al., arXiv 2510.15133 (2025). It sorts patterns into Head, Dot (periodic),
  Hybrid (head + dot) and Adaptive (picks the mode by size or type). It maps Qilin, BlackCat,
  Qyick, Play, Royal, Akira, DarkSide, BlackMatter and LockBit to those classes.
- CyberArk "White Phoenix" (recovery from intermittent encryption). The blog now redirects
  to a product page. The GitHub README lists BlackCat, Play, Qilin, BianLian and DarkBit as
  tested.

## Sources

1. SentinelLabs, "Crimeware Trends: Ransomware Developers Turn to Intermittent Encryption" (2022), opened via the CSA republication: https://cloudsecurityalliance.org/blog/2022/10/03/crimeware-trends-ransomware-developers-turn-to-intermittent-encryption-to-evade-detection/ (original https://www.sentinelone.com/labs/crimeware-trends-ransomware-developers-turn-to-intermittent-encryption-to-evade-detection/ returned 429)
2. BleepingComputer, "Ransomware gangs switching to new intermittent encryption tactic": https://www.bleepingcomputer.com/news/security/ransomware-gangs-switching-to-new-intermittent-encryption-tactic/
3. Ineza et al., "Intermittent File Encryption in Ransomware: Measurement, Modeling, and Detection", arXiv 2510.15133: https://arxiv.org/abs/2510.15133
4. CyberArk White-Phoenix README: https://github.com/cyberark/White-Phoenix (the blog post now redirects to a product page and was not read)
5. Calif, LockBit v3 analysis: https://blog.calif.io/i/144230301/flaws
6. Chuong Dong, "LockBit Ransomware v2.0": https://www.chuongdong.com/reverse%20engineering/2022/03/19/LockbitRansomware/
7. Trend Micro, LockBit 2.0 (4 KB claim, snippet only): https://www.trendmicro.com/en/research/21/h/lockbit-resurfaces-with-version-2-0-ransomware-detections-in-chi.html (U)
8. INCIBE-CERT, LockBit Analysis Study 2023 (config table: encrypt_mode, encrypt_filename): https://www.incibe.es/sites/default/files/contenidos/estudios/doc/incibe-cert_lockbit_analysis_study_2023_v1.pdf
9. Deep Instinct, "LockBit 3.0 vs LockBit 4.0": https://www.deepinstinct.com/blog/raas-evolved-lockbit-3-0-vs-lockbit-4-0
10. SRLabs, "Black Basta Buster": https://srlabs.de/blog/black-basta-buster-decrypting-files-without-paying-the-ransom
11. CISA AA23-061A (Royal/BlackSuit): https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-061a
12. Cybereason Royal analysis (redirects to LevelBlue, 404) and Trellix (403): https://www.trellix.com/en-us/about/newsroom/stories/research/a-royal-analysis-of-royal-ransom.html (U)
13. Trend Micro, "Agenda Ransomware Uses Rust": https://www.trendmicro.com/en_us/research/22/l/agenda-ransomware-uses-rust-to-target-more-vital-industries.html
14. Avast/Gen Digital, "Decrypted: Akira Ransomware": https://www.gendigital.com/blog/insights/research/decrypted-akira-ransomware
15. CISA AA24-109A (Akira): https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-109a
16. Check Point Research, "Inside Akira ransomware's Rust experiment": https://research.checkpoint.com/2024/inside-akira-ransomwares-rust-experiment/
17. SentinelLabs, "Conti Unpacked" (429, not read): https://www.sentinelone.com/labs/conti-unpacked-understanding-ransomware-development-as-a-response-to-detection/ (U)
18. Trellix, Conti Linux/ESXi variant (403, not read): https://www.trellix.com/en-us/about/newsroom/stories/threat-labs/conti-group-targets-esxi-hypervisors-with-its-linux-variant.html (U)
19. Kim et al., "A Method for Decrypting Data Infected with Hive Ransomware", arXiv 2202.08477: https://ar5iv.labs.arxiv.org/html/2202.08477
20. Microsoft, "Hive ransomware gets upgrades in Rust": https://www.microsoft.com/en-us/security/blog/2022/07/05/hive-ransomware-gets-upgrades-in-rust/
21. Acronis, Hunters International: https://www.acronis.com/en-us/cyber-protection-center/posts/hunters-international-new-ransomware-based-on-hive-source-code/
22. Kim et al. (Kookmin/KISA), Rhysida decryption, arXiv 2402.06440: https://arxiv.org/html/2402.06440
23. SecurityScorecard, Cactus whitepaper: https://securityscorecard.com/wp-content/uploads/2024/01/Whitepaper-Cactus-Ransomware.pdf
24. Cyble, BianLian: https://cyble.com/blog/bianlian-new-ransomware-variant-on-the-rise/
25. NoMoreRansom / Avast BianLian decryptor manual (snippet only): https://www.nomoreransom.org/uploads/Bianlian_Decryptor.pdf (U)
26. Cisco Talos, "Deep dive into Phobos ransomware": https://blog.talosintelligence.com/deep-dive-into-phobos-ransomware/
27. Acronis, 8Base (snippet only): https://www.acronis.com/en/tru/posts/8base-ransomware-stays-unseen-for-a-year.md (U)
28. SentinelLabs, Cl0p Linux (429, not read): https://www.sentinelone.com/labs/cl0p-ransomware-targets-linux-systems-with-flawed-encryption-decryptor-available/ (U)
29. Emsisoft, Ryuk decryptor bug: https://www.emsisoft.com/en/blog/35023/bug-in-latest-ryuk-decryptor-may-cause-data-loss/
30. malware.news, Sodinokibi analysis: https://malware.news/t/sodinokibi-ransomware-analysis/48721
31. Kaspersky Securelist, Sodin: https://securelist.com/sodin-ransomware/
32. Sophos, "BlackMatter ransomware emerges from the shadow of DarkSide": https://www.sophos.com/en-us/blog/blackmatter-ransomware-emerges-from-the-shadow-of-darkside/
33. Elastic Security Labs, Cuba: https://www.elastic.co/security-labs/cuba-ransomware-malware-analysis
34. CISA AA24-242A (RansomHub): https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-242a
35. Kaspersky Securelist, Mallox: https://securelist.com/mallox-ransomware/113529/
36. Nextron Systems, "In-depth analysis of Lynx ransomware": https://www.nextron-systems.com/2024/10/11/in-depth-analysis-of-lynx-ransomware/
37. Lynx `--mode` percentages (snippets: Group-IB, Blackpoint): https://www.group-ib.com/blog/cat-s-out-of-the-bag-lynx-ransomware/ (U)
38. Unit 42, "INC ransomware rebrand to Lynx" (opened; no encryption-mode detail): https://unit42.paloaltonetworks.com/inc-ransomware-rebrand-to-lynx/
39. malwarecakefactory, Interlock FreeBSD analysis: https://malwarecakefactory.github.io/malware-analysis/interlock-ransomware-freebsd-analysis
40. CISA AA25-071A (Medusa; opened, no partial-encryption detail): https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-071a
41. SentinelLabs, Babuk-derived ESXi lockers (429, not read): https://www.sentinelone.com/labs/hypervisor-ransomware-multiple-threat-actor-groups-hop-on-leaked-babuk-code-to-build-esxi-lockers/ (U)
42. Trend Micro, Cheerscrypt (Babuk-derived): https://www.trendmicro.com/en_us/research/22/e/new-linux-based-ransomware-cheerscrypt-targets-exsi-devices.html

43. KIISC journal, "A Method for Recovering Files Infected by Medusa Ransomware": https://koreascience.or.kr/article/JAKO202623839645258.page (text read; Fig. 5 and Table 2 are images and were not read). It also describes recovering the key by brute-forcing a weak seed; amanecer does not implement that.

44. Cyderes, "MedusaLocker v3 Ransomware Explained": https://www.cyderes.com/howler-cell/medusalocker-v3-ransomware-explained
45. CISA AA22-181A (MedusaLocker; AES-256 + RSA-2048, no partial-encryption detail): https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-181a
46. VMware Carbon Black TAU, MedusaLocker (registry marker, .ReadInstructions; seen in search results only, U): https://blogs.vmware.com/security/?p=73276 . The shaddy43 analysis was not found.

## Open gaps (next research pass)
Royal/BlackSuit exact layout. Conti modes. Akira block formula and footer layout. Babuk ESXi
chunking. Clop (Windows). Medusa N per size (Table 2) and footer offsets (Fig. 5). INC. Phobos block placement. LockBit 3.0 group-size table.
Hive Rust `block_space`. Several SentinelOne pages returned HTTP 429; retry later.
