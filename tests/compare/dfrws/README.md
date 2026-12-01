# DFRWS 2006 and 2007 carving challenges

An independent carving benchmark, not written by this project: the DFRWS 2006 and 2007 forensic challenge
images (https://github.com/dfrws/dfrws2006-challenge, https://github.com/dfrws/dfrws2007-challenge;
files under their original copyrights, public domain or non-commercial distribution, see the
2007 attribution page). Nothing here contains the images.

1. Download each archive into its own empty folder and check the published MD5
   (2006 raw `bd09d612fc8b3f92662b98f9456f2ada`, 2007 image `8a501f3f525c85a50a3aa0bf698bffe7`).
   Also fetch `file-image-layout.md` (2006), `challenge-file-info.txt` and `challenge-layout.txt` (2007)
   and the 2006 `dfrws-2006-challenge-files.zip` (the 32 original files).
2. In this folder, `python3 -I targets.py KEYS_DIR FULLFILES_2006_DIR targets.json`: the answer key. 2006: the 32
   original files; 2007: every file in `challenge-file-info.txt`, `complete` when the layout places all
   of its sectors (83 by this reading; the organisers count 85).
3. `amanecer carve IMAGE -o OUT`, then `python3 -I score.py targets.json YEAR OUT/carved`.
   Scoring the `carved` directory counts recovered files without the run manifests or reports.
4. PhotoRec, foremost and scalpel offline in `amanecer-carvecmp` (`Dockerfile.carve`):
   `docker run --rm --network none -v IMGDIR:/img:ro -v THISDIR:/tools:ro -v OUT:/out amanecer-carvecmp sh /tools/inside.sh /img/IMAGE /out YEAR`.
   `inside.sh` runs PhotoRec in paranoid mode without brute force. For the brute-force row, run
   PhotoRec with `paranoid_bf` in place of `paranoid` in the same `/cmd` option string, under
   `timeout 3600`, and score its output directory with `score.py`.

Score: a target counts when an output's MD5 equals the published one (`exact`), or when the output
starts with the whole file and has trailing bytes (`prefix_only`). Fragmented files must be
reassembled to count.
