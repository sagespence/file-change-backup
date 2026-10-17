# roundseal

Fingerprint a build round so its files can be checked and put back by copy, never by
replaying a patch. Written after an incident on 2026-10-12, when
`patch -p0 -s` over diffs with absolute `+++` paths silently reversed a round in the
real tree. Round 2 (same day) fixes what the independent check found (its finding ids are
cited in the code comments).

Stdlib only, Python 3.9 compatible. Exit codes: 0 ok, 1 checked and failed, 2 refused
before acting.

## Commands

```bash
# 1. Seal: record pre and post hashes of every file that differs from the pre copies,
#    plus any new path you name, and keep a copy of each post file under <seal>/blobs/.
#    It prints the manifest's sha256 and also writes it to <seal>/manifest.sha256.
#    KEEP THE PRINTED VALUE somewhere the seal dir is not (a handoff, a ledger line).
python3 roundseal.py seal --root <repo dir> --pre <pre folder with SHA256SUMS> --out <seal dir> [new/paths ...]

# 2. Verify (read-only): MATCH-POST, MATCH-PRE, DRIFT or MODE-DRIFT per file.
#    Exit 0 only when every file is MATCH-POST. Pass the value seal printed:
python3 roundseal.py verify --root <repo dir> --seal <seal dir> --expect-manifest-sha <sha256>

# 3. Restore: dry run by default. --apply copies blobs back only when every file is
#    MATCH-PRE, MATCH-POST or MODE-DRIFT; one DRIFT file refuses the whole restore.
python3 roundseal.py restore --root <repo dir> --seal <seal dir> --expect-manifest-sha <sha256> [--apply]

# 4. Apply diffs safely, into scratch: explicit input and output files, `patch -N -t -F 0 -o`,
#    so an applied or reversed hunk is an error. Absolute targets are refused unless
#    --strip-prefix maps them (the mapping is printed). --out inside a git work tree is
#    refused unless that tree is named with --allow-worktree.
python3 roundseal.py applydiff --diff a.diff [--diff b.diff] --base <pre copies> --out <scratch> [--strip-prefix /abs/prefix/]
```

## What was measured about the volume

On 2026-10-12 the author's Mac data volume (APFS, holding the project tree, the temp
dirs and the home directory, all one st_dev) was CASE-INSENSITIVE: a file created as probe.txt is found as PROBE.TXT, and an lstat of a
case variant of a project folder finds it (read-only check). So
`t/ROOT` and `t/root` are one directory, and `mv a.txt A.txt` leaves `open("a.txt")`
working. The tool therefore decides what a path names by (st_dev, st_ino) identity and by
the exact spelling a directory listing shows, never by comparing path strings. The test
suite measures the temp volume at start and skips the case-only tests on a case-sensitive
one.

## Guarantees

- Seal refuses: a seal dir inside the root (by inode identity, or by case-folded path,
  so `--out t/ROOT/seal` with `--root t/root` is refused); a non-empty seal dir; a pre
  copy that does not match its SHA256SUMS; a path whose on-disk spelling differs from
  the one given; two paths that name one file on this volume; an empty seal.
- The manifest is not trusted on its own word. verify and restore print its sha256,
  refuse unless it equals the value in manifest.sha256 (and --expect-manifest-sha when
  given), refuse a manifest whose file count differs from the count recorded at seal
  time, a duplicate path (case-folded), a non-canonical path, a pre or post hash that is
  neither 64 hex nor ABSENT/DELETED, a mode that is not four octal digits, a missing
  field, and any post hash whose blob is missing, a symlink, or does not hash and size
  to it. All of this runs before restore writes anything.
- Verify never writes. A symlink, a directory, a parent that is a file, an unreadable
  entry or a case-variant spelling at a sealed path is DRIFT with a reason, never a
  traceback. A hardlinked file is reported with its link count.
- Restore re-checks each file just before writing it, hashes each copy before installing
  it, re-verifies the tree afterwards and exits non-zero unless every file is
  MATCH-POST. It refuses the whole restore, naming the file, when a planned chmod, copy
  or delete would touch a file whose st_nlink is above 1.
- applydiff is all or nothing across every section of every diff given. A target already
  in --out must still equal its base copy, so a second application into the same out is
  refused; a second application onto an already-patched base fails in patch (-N). Fuzz
  is 0. Two sections naming one file (by case) are refused.

## Stated limits

- Someone who rewrites the manifest, its file count AND manifest.sha256 together is not
  caught unless you pass --expect-manifest-sha with the value seal printed. Pass it.
- No lock across sessions: an edit landing between a file's last re-check and its
  rename is overwritten by the rename and not reported (the re-verify sees the
  restored bytes). An edit after the rename is reported by the re-verify.
- The seal covers only files that differ from pre plus the paths named; a new file not
  named, or drift in an untouched pre file, is invisible to verify.
- A round that renames a file by case only cannot be sealed (seal refuses the spelling);
  two files differing only by case cannot be sealed together, even on a case-sensitive
  volume.
- Names that differ only by Unicode normalisation are treated as a spelling mismatch
  (DRIFT, or a refused seal), never silently as the same name.
- Hardlinks: seal records st_nlink and verify reports it, but a hardlink created to a
  sealed file whose bytes and mode still match is MATCH-POST (nothing to restore), and
  restore refuses rather than repairs any file with st_nlink above 1.
- Ownership, xattrs, ACLs and flags are not sealed. Restore across filesystems, GNU
  patch, binary diffs and git-quoted paths are not tested (binary and quoted are refused).
- A format-1 seal (round 1, no manifest.sha256) is refused: re-seal it.

## Tests

```bash
/usr/bin/python3 -B test_roundseal.py                 # temp dirs only
ROUNDSEAL_MODULE=/path/to/mutant.py /usr/bin/python3 -B test_roundseal.py   # run against a stub or mutant
```

A few tests load the module in-process and replace one seam (`_copy_blob`, `_install`,
`_run_patch`) to inject a fault deterministically, standing in for a race no scenario can
time: a failed post-write re-verify, a file changed between planning and writing, a copy
that does not hash to its blob, a file changed while sealing, and patch touching its input.
