# file-change-backup

![tests](https://github.com/sagespence/file-change-backup/actions/workflows/test.yml/badge.svg)

Seal a batch of file changes so it can be checked and put back by copy, never by
replaying a patch.

`file-change-backup` records the sha256 and mode of every changed file before and after, keeps a
copy of each finished file, and later tells you per file whether the tree is still in the
sealed state, back in the original state, or in some third state (someone else's edit).
Restores copy the saved files back and refuse to touch anything in a third state.

Stdlib only, Python 3.9 or newer. Exit codes: 0 ok, 1 checked and failed, 2 refused before
acting.

## What a refusal looks like

A file is sealed, then someone else edits it. Restore will not overwrite an edit it did not
make. Run from the repo folder:

```bash
D=$(mktemp -d /tmp/refusal.XXXX); mkdir $D/pre $D/work
printf 'rate = 10\n' > $D/pre/config.txt
(cd $D/pre && shasum -a 256 ./config.txt > SHA256SUMS)
printf 'rate = 20\n' > $D/work/config.txt     # the change you want sealed
python3 file-change-backup.py seal --root $D/work --pre $D/pre --out $D/seal
H=$(awk '{print $1}' $D/seal/manifest.sha256) # in real use, keep this value outside the seal folder
printf 'rate = 99\n' > $D/work/config.txt     # someone else's edit, made after the seal
python3 file-change-backup.py restore --root $D/work --seal $D/seal --expect-manifest-sha $H --apply; echo "exit $?"
cat $D/work/config.txt
```

Output from a real run (the folder name, timestamp and manifest sha256 will differ on your
machine):

```
SEALED  config.txt  pre 2553981eb838  post 38f3fe21be35
file-change-backup seal: 1 files, git HEAD UNKNOWN (not a git work tree or no HEAD), sealed_at 2026-12-01T12:56:01-05:00, manifest sha256 2a4559ba5fe5e1f0d922914e08ab2d2afd18d129501fec1deac3deeab6d47cfb (also in /private/tmp/refusal.4ywP/seal/manifest.sha256; keep this value and pass it to verify and restore as --expect-manifest-sha)
file-change-backup restore: manifest sha256 2a4559ba5fe5e1f0d922914e08ab2d2afd18d129501fec1deac3deeab6d47cfb (matches manifest.sha256 and --expect-manifest-sha)
DRIFT       config.txt  (sha 35c18b3287f4 matches neither pre nor post)
file-change-backup restore: REFUSED, 1 file(s) in a third state; nothing written
exit 2
rate = 99
```

The other person's `rate = 99` is still there, and exit 2 means nothing was touched.

## Background

Running `patch -p0 -s` over a set of diffs whose `+++` lines name real files by absolute
path can silently reverse work that is already in place: patch finds every hunk already
applied and, in batch mode, assumes `-R`. The tree can be put back from the same diffs, but
nothing recorded what the finished files should hash to, so the restore could be argued for
and not shown. This tool records the post-state hashes (and a copy of each post file) so a
restore is provable, and its `applydiff` command refuses the situations that caused the
silent reversal.

## Requirements

- Python 3.9 or newer. No third-party packages.
- `patch` on PATH, for `applydiff` only (developed against the BSD patch shipped with
  macOS; GNU patch is not tested).
- `git` on PATH, for the test suite only (one test makes a throwaway repository). `seal`
  also calls `git rev-parse HEAD` to record the commit when the root is a repository, and
  records an UNKNOWN note when it is not.

## Install

```bash
git clone https://github.com/sagespence/file-change-backup.git
cd file-change-backup
python3 file-change-backup.py --help
```

It is a single script with no packages to install.

Or install it as a command: `pip install git+https://github.com/sagespence/file-change-backup`

## Quick start

A real run in a throwaway directory (hashes and the timestamp will differ on your machine;
repeated manifest lines are trimmed from the later steps):

```bash
D=/tmp/file-change-backup-demo
mkdir -p $D/pre/src $D/work
printf 'hello\n' > $D/pre/src/greet.txt
printf 'keep me\n' > $D/pre/keep.txt
printf 'drop me\n' > $D/pre/old.txt

# The "before" folder needs a SHA256SUMS file in the format `<sha>  ./relative/path`.
(cd $D/pre && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS)
cat $D/pre/SHA256SUMS
```

```
2b8425c4d20e743705f4787b4dda39344b4242bc8636228a00b7d65378aa7694  ./keep.txt
99bd588bcd6a07fb448d71e2adcfc229763f1cdff492a30996e32bb835a4a978  ./old.txt
5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03  ./src/greet.txt
```

Make a working tree, then make the changes you want sealed: edit one file, delete one, add
one.

```bash
cp -R $D/pre/src $D/pre/keep.txt $D/pre/old.txt $D/work/
printf 'hello, world\n' > $D/work/src/greet.txt
rm $D/work/old.txt
printf 'brand new\n' > $D/work/new.txt

# Seal. Edited and deleted files are found by comparing with pre; new files are named.
python3 file-change-backup.py seal --root $D/work --pre $D/pre --out $D/seal new.txt
```

```
SEALED  new.txt  pre ABSENT  post 2189cef37533
SEALED  old.txt  pre 99bd588bcd6a  post DELETED
SEALED  src/greet.txt  pre 5891b5b522d5  post 853ff93762a0
file-change-backup seal: 3 files, git HEAD UNKNOWN (not a git work tree or no HEAD), sealed_at 2026-11-30T10:18:46-05:00, manifest sha256 8608f5f70e07566b476ad644b667ffa906c731a0450c76c2411526efe02da64e (also in /private/tmp/file-change-backup-demo/seal/manifest.sha256; keep this value and pass it to verify and restore as --expect-manifest-sha)
```

Keep the printed manifest sha256 somewhere the seal directory is not. Verify against it:

```bash
H=8608f5f70e07566b476ad644b667ffa906c731a0450c76c2411526efe02da64e
python3 file-change-backup.py verify --root $D/work --seal $D/seal --expect-manifest-sha $H
```

```
file-change-backup verify: manifest sha256 8608f5f7... (matches manifest.sha256 and --expect-manifest-sha)
MATCH-POST  new.txt
MATCH-POST  old.txt  (absent as sealed)
MATCH-POST  src/greet.txt
file-change-backup verify: 3 files: MATCH-POST 3, MATCH-PRE 0, DRIFT 0, MODE-DRIFT 0 -> PASS (...)
```

Now suppose something puts the original files back (a tool replays the wrong patch, a
checkout, a bad merge). Verify says so, and restore puts the sealed state back from the
saved copies:

```bash
cp $D/pre/src/greet.txt $D/work/src/greet.txt; cp $D/pre/old.txt $D/work/old.txt; rm $D/work/new.txt
python3 file-change-backup.py verify  --root $D/work --seal $D/seal --expect-manifest-sha $H   # exit 1
python3 file-change-backup.py restore --root $D/work --seal $D/seal --expect-manifest-sha $H           # dry run
python3 file-change-backup.py restore --root $D/work --seal $D/seal --expect-manifest-sha $H --apply
```

```
MATCH-PRE   new.txt  (absent before the change)
MATCH-PRE   old.txt
MATCH-PRE   src/greet.txt
file-change-backup verify: 3 files: MATCH-POST 0, MATCH-PRE 3, DRIFT 0, MODE-DRIFT 0 -> FAIL (...)
...
WOULD COPY  new.txt
WOULD DELETE  old.txt
WOULD COPY  src/greet.txt
file-change-backup restore: dry run, 3 action(s), nothing written; pass --apply
...
DOING COPY  new.txt
DOING DELETE  old.txt
DOING COPY  src/greet.txt
...
file-change-backup verify: 3 files: MATCH-POST 3, MATCH-PRE 0, DRIFT 0, MODE-DRIFT 0 -> PASS (...)
```

`applydiff` applies diffs with explicit input and output files, so nothing can be silently
reversed and no real tree is touched:

```bash
diff -u -L src/greet.txt -L src/greet.txt $D/pre/src/greet.txt <(printf 'hello, again\n') > $D/greet.diff
python3 file-change-backup.py applydiff --diff $D/greet.diff --base $D/pre --out $D/patched
```

```
APPLIED  src/greet.txt  sha256 aeac3c7989e787af3f62a1b932c47ac6afeaa79cf3281caf8a328ee055071fed
file-change-backup applydiff: 1 section(s) applied into /private/tmp/file-change-backup-demo/patched
```

## Commands

```bash
# 1. Seal: record pre and post hashes of every file that differs from the pre copies,
#    plus any new path you name, and keep a copy of each post file under <seal>/blobs/.
#    It prints the manifest's sha256 and also writes it to <seal>/manifest.sha256.
python3 file-change-backup.py seal --root <dir> --pre <pre folder with SHA256SUMS> --out <seal dir> [new/paths ...]

# 2. Verify (read-only): MATCH-POST, MATCH-PRE, DRIFT or MODE-DRIFT per file.
#    Exit 0 only when every file is MATCH-POST.
python3 file-change-backup.py verify --root <dir> --seal <seal dir> --expect-manifest-sha <sha256>

# 3. Restore: dry run by default. --apply copies blobs back only when every file is
#    MATCH-PRE, MATCH-POST or MODE-DRIFT; one DRIFT file refuses the whole restore.
python3 file-change-backup.py restore --root <dir> --seal <seal dir> --expect-manifest-sha <sha256> [--apply]

# 4. Apply diffs safely into scratch: explicit input and output files, `patch -N -t -F 0 -o`,
#    so an applied or reversed hunk is an error. Absolute targets are refused unless
#    --strip-prefix maps them (the mapping is printed). --out inside a git work tree is
#    refused unless that tree is named with --allow-worktree.
python3 file-change-backup.py applydiff --diff a.diff [--diff b.diff] --base <pre copies> --out <scratch> [--strip-prefix /abs/prefix/]
```

### The pre folder and SHA256SUMS

`--pre` is a folder holding copies of the files as they were before the change, plus a
`SHA256SUMS` file with one `<sha256>  ./relative/path` line per file. This produces it
(the `! -name` keeps the list from naming itself):

```bash
(cd pre && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS)
```

`shasum -a 256` prints the two-space format `seal` expects; on Linux, `sha256sum` prints the
same format and can replace it. `seal` checks that every pre copy still matches its line
before it records anything.

### Diff format for applydiff

Plain unified diffs, such as `diff -u` or `git diff --no-prefix`, with paths relative to the
`--base` folder. Git-style `a/` and `b/` prefixes are not stripped, so such a diff is
refused (the message says the base has no `b/...` file and suggests `git diff --no-prefix`).
Absolute paths in the headers are refused unless `--strip-prefix` names the directory to
remove; the prefix matches whole path components, so `--strip-prefix /abs/pre` maps
`/abs/pre/f.py` and does not match `/abs/prex/f.py`. Binary diffs and git-quoted paths are
refused.

## Case-insensitive volumes

The default macOS volume (APFS) is case-insensitive: a file created as `probe.txt` is found
as `PROBE.TXT`, so `t/ROOT` and `t/root` are one directory and `mv a.txt A.txt` leaves
`open("a.txt")` working. The tool therefore decides what a path names by (st_dev, st_ino)
identity and by the exact spelling a directory listing shows, never by comparing path
strings. The test suite measures its temp volume at start and skips the case-only tests on
a case-sensitive one.

## Guarantees

- Seal refuses: a root that is not a directory; a seal dir inside the root (by inode
  identity, or by case-folded path, so `--out t/ROOT/seal` with `--root t/root` is
  refused); a non-empty seal dir; a SHA256SUMS that is empty or not valid UTF-8; a pre copy
  that does not match its SHA256SUMS; a path whose on-disk spelling differs from the one
  given; two paths that name one file on this volume; an empty seal.
- The manifest is not trusted on its own word. verify and restore print its sha256,
  refuse unless it equals the value in manifest.sha256 (and --expect-manifest-sha when
  given), refuse a manifest whose file count differs from the count recorded at seal
  time, a duplicate path (case-folded), a non-canonical path, a pre or post hash that is
  neither 64 hex nor ABSENT/DELETED, a mode that is not four octal digits, a bad size or
  link count, a missing field, and any post hash whose blob is missing, a symlink, or does
  not hash and size to it. All of this runs before restore writes anything.
- verify and restore refuse (exit 2) a `--root` that is not an existing directory, so a
  mistyped root is never reported as drift and never created.
- Verify never writes. A symlink, a directory, a parent that is a file, an unreadable
  entry or a case-variant spelling at a sealed path is DRIFT with a reason, never a
  traceback. A hardlinked file is reported with its link count.
- Restore re-checks each file just before writing it, hashes each copy before installing
  it, re-verifies the tree afterwards and exits non-zero unless every file is
  MATCH-POST. It refuses the whole restore, naming the file, when a planned chmod, copy
  or delete would touch a file whose st_nlink is above 1.
- applydiff applies every section of every diff in scratch first and writes nothing to
  `--out` unless all of them apply. A target already in `--out` must still equal its base
  copy, so a second application into the same out is refused; a second application onto an
  already-patched base fails in patch (`-N`). Fuzz is 0. Two sections naming one file (by
  case) are refused. Written files keep the base file's permission bits.
- Input files that are not valid UTF-8 (SHA256SUMS, the manifest sidecar, a diff) are
  refused with a one-line message, not a traceback.

## Stated limits

- Someone who rewrites the manifest, its file count AND manifest.sha256 together is not
  caught unless you pass --expect-manifest-sha with the value seal printed. Pass it.
- No lock across sessions: an edit landing between a file's last re-check and its
  rename is overwritten by the rename and not reported (the re-verify sees the
  restored bytes). An edit after the rename is reported by the re-verify.
- applydiff's commit step (after every section has applied in scratch) installs files one
  at a time, each by an atomic rename. It is atomic per file, not across files: if the disk
  fills or a permission error hits partway, the files installed before the error stay in
  `--out`, and the command exits 1 with the error. Nothing is written to the base folder.
- The seal covers only files that differ from pre plus the paths named; a new file not
  named, or drift in an untouched pre file, is invisible to verify.
- A change that renames a file by case only cannot be sealed (seal refuses the spelling);
  two files differing only by case cannot be sealed together, even on a case-sensitive
  volume.
- Names that differ only by Unicode normalisation are treated as a spelling mismatch
  (DRIFT, or a refused seal), never silently as the same name.
- Hardlinks: seal records st_nlink and verify reports it, but a hardlink created to a
  sealed file whose bytes and mode still match is MATCH-POST (nothing to restore), and
  restore refuses rather than repairs any file with st_nlink above 1.
- Ownership, xattrs, ACLs and flags are not sealed. Restore across filesystems, GNU
  patch, binary diffs and git-quoted paths are not tested (binary and quoted are refused).
- A seal made by an older format without manifest.sha256 is refused: re-seal it.

## Tests

```bash
/usr/bin/python3 -B test_file_change_backup.py
```

Needs `git` for one test. Temp directories are created under the system temp dir, or
`/private/tmp` or `/tmp` if that is inside a git work tree, so the result does not depend
on `TMPDIR`; if no candidate is outside a work tree the tests skip with a message saying so.

`FILE_CHANGE_BACKUP_MODULE=/path/to/copy.py` runs the suite against another copy of the module. To
check that a guard is really tested, copy `file-change-backup.py`, delete or weaken one guard in the
copy, and run the suite against it: a test should go red.

```bash
FILE_CHANGE_BACKUP_MODULE=/path/to/broken-copy.py /usr/bin/python3 -B test_file_change_backup.py
```

A few tests load the module in-process and replace one seam (`_copy_blob`, `_install`,
`_run_patch`) to inject a fault deterministically, standing in for a race no scenario can
time: a failed post-write re-verify, a file changed between planning and writing, a copy
that does not hash to its blob, a file changed while sealing, and patch touching its input.

## License

MIT. See [LICENSE](LICENSE).
