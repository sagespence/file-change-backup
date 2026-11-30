#!/usr/bin/env python3
"""file-change-backup.py: fingerprint and seal a batch of file changes, so its files can be
verified and restored by COPY, never by replaying a patch.

BACKGROUND. Running `patch -p0 -s` over diffs whose `+++` lines name real files by absolute
path can silently reverse the change: patch finds every hunk already applied and, in batch
mode, assumes -R. The tree can be put back from the same diffs, but nothing recorded what
the finished files should hash to, so the restore could only be argued for, not shown. This
tool records the post-state hashes (and a copy of each post file) so a restore is provable.

WHY NOT AN EXISTING TOOL. A plain snapshot-and-rollback checkpoint saves the PRE state and
rolls back unconditionally; neither records the POST state, and neither refuses when a file
is in a third state (someone else's edit). This tool's whole job is those two things, so it
is standalone, stdlib only, Python 3.9 compatible.

DESIGN NOTES. Path identity is by (st_dev, st_ino) and exact on-disk spelling, because
common volumes (APFS by default) are case-insensitive. The manifest is not a trust root: its
sha256 is kept in manifest.sha256, printed, and checkable against a caller-held value, and
every entry and blob is validated before anything is written. Errors are classified, never
tracebacks. Hardlinked files are never written through.

SUBCOMMANDS (exit 0 ok, 1 checked and failed, 2 refused before acting):
  seal      --root R --pre P --out S [paths...]   record pre/post hashes + post blobs
  verify    --root R --seal S [--expect-manifest-sha H]   read-only per-file state
  restore   --root R --seal S [--apply] [--expect-manifest-sha H]   copy blobs back
  applydiff --diff D [--diff D2] --base B --out O [--strip-prefix X] [--allow-worktree W]
            apply diffs with explicit input and output files; a reversed or already
            applied hunk is an error, never a silent -R.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unicodedata
from typing import Dict, List, NamedTuple, Optional, Tuple

MANIFEST = "manifest.json"
MANIFEST_SHA = "manifest.sha256"   # sidecar: `<sha256>  manifest.json`, written at seal
FORMAT = 2                         # format 1 had no sidecar and is refused
ABSENT = "ABSENT"      # pre side: the file did not exist before the change
DELETED = "DELETED"    # post side: the change removed the file
EXIT_OK, EXIT_FAIL, EXIT_REFUSED = 0, 1, 2
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_MODE = re.compile(r"^[0-7]{4}$")   # what seal writes: "%04o" of S_IMODE
STATES = ("MATCH-POST", "MATCH-PRE", "DRIFT", "MODE-DRIFT")


class Refused(Exception):
    """Raised when an input is refused before anything is written. Carries the reason."""


class State(NamedTuple):
    """One path's observed state. kind is 'absent', 'file' or 'other' (anything that is
    not a regular file we can read: symlink, directory, a parent that is a file, an
    unreadable entry, a case-variant spelling). detail says which, for the report."""
    kind: str
    sha: Optional[str]
    mode: Optional[int]
    size: Optional[int]
    nlink: Optional[int]
    detail: str


def _other(detail: str) -> State:
    """Input: a reason. Output: a State of kind 'other' carrying it."""
    return State("other", None, None, None, None, detail)


# ---------------------------------------------------------------- small helpers

def sha256_file(path: str) -> str:
    """Input: a regular file path. Output: its sha256 hex digest (streamed, any size)."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def now_stamp() -> str:
    """Input: none. Output: this tool's own clock read, ISO 8601 with UTC offset.
    Why: the seal time always comes from this tool's own clock, not from the caller."""
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def safe_rel(rel: str) -> str:
    """Input: a path meant to be relative. Output: it normalised with '/' separators.
    Raises Refused for an absolute path, a '..' component, or an empty path, because
    each of those can name a file outside the tree the caller pointed at."""
    if not isinstance(rel, str) or not rel or "\x00" in rel:
        raise Refused("empty, NUL or non-string path: %r" % (rel,))
    if os.path.isabs(rel) or rel.startswith("~"):
        raise Refused("absolute path refused: %r" % rel)
    parts = [p for p in rel.replace("\\", "/").split("/") if p not in ("", ".")]
    if not parts:
        raise Refused("path names no file: %r" % rel)
    if ".." in parts:
        raise Refused("'..' escape refused: %r" % rel)
    return "/".join(parts)


def fold(rel: str) -> str:
    """Input: a relative path. Output: the key two spellings share on a case- and
    normalisation-insensitive volume (APFS default), so duplicates are caught."""
    return unicodedata.normalize("NFC", rel).casefold()


def same_or_below(child: str, parent: str) -> bool:
    """Input: two paths. Output: True only when the parent directory itself, by
    (st_dev, st_ino), is child or one of child's ancestors after symlink resolution.
    Identity, not string compare: on a case-insensitive volume t/ROOT and t/root are one
    directory with two spellings. Strict: used for escape checks, where a false
    'inside' would let a read or a write land outside the root."""
    try:
        pst = os.stat(parent)
    except FileNotFoundError:
        # A parent that does not exist yet (applydiff's --out before its first write)
        # has no identity to compare. Nothing below it exists either, so no symlink can
        # sit in that part of the path: the resolved strings decide.
        c, p = os.path.realpath(child), os.path.realpath(parent)
        return c == p or c.startswith(p.rstrip(os.sep) + os.sep)
    except OSError:
        return False
    q = os.path.realpath(child)
    while True:
        try:
            st = os.stat(q)
            if (st.st_dev, st.st_ino) == (pst.st_dev, pst.st_ino):
                return True
        except OSError:
            pass  # a component that does not exist yet: keep walking up
        up = os.path.dirname(q)
        if up == q:
            return False
        q = up


def may_be_inside(child: str, parent: str) -> bool:
    """Input: two paths. Output: True when child is, or might be, parent or below it:
    by inode identity (same_or_below) OR by a case-folded string compare of the resolved
    paths. Conservative: used to REFUSE a seal dir inside the root, where a false 'inside'
    only costs a refusal."""
    if same_or_below(child, parent):
        return True
    c, p = fold(os.path.realpath(child)), fold(os.path.realpath(parent))
    return c == p or c.startswith(p.rstrip(os.sep) + os.sep)


def resolve_under(root: str, rel: str) -> str:
    """Input: a root dir and a safe relative path. Output: the joined path.
    Raises Refused when the path's parent resolves outside root (a symlinked directory
    would otherwise let a read or a restore land somewhere else)."""
    path = os.path.join(root, rel)
    if not same_or_below(os.path.dirname(path), root):
        raise Refused("path escapes root through a symlink: %s" % rel)
    return path


def spelling_mismatch(root: str, rel: str) -> Optional[str]:
    """Input: root and a safe relative path. Output: None when every component of rel
    that exists on disk is listed in its parent directory under exactly that spelling,
    else a detail naming the on-disk spelling. Why: on a case-insensitive volume
    `mv a.txt A.txt` leaves open('a.txt') working, so hashing alone read MATCH-POST
    and seal recorded a spelling no directory listing shows."""
    cur = root
    for comp in rel.split("/"):
        try:
            names = os.listdir(cur)
        except (FileNotFoundError, NotADirectoryError):
            return None  # nothing further exists to be misspelled; file_state reports
        except OSError as exc:
            return "cannot list %s (%s)" % (cur, exc.strerror or exc.__class__.__name__)
        if comp in names:
            cur = os.path.join(cur, comp)
            continue
        if os.path.lexists(os.path.join(cur, comp)):
            alt = [n for n in names if fold(n) == fold(comp)]
            return ("on-disk name %r differs from sealed spelling %r"
                    % (alt[0] if alt else "?", comp))
        return None  # really absent
    return None


def file_state(path: str) -> State:
    """Input: a path. Output: its State. lstat first, so a symlink is 'other' and never
    followed; then the bytes are read through O_NOFOLLOW so a swap after the lstat cannot
    make us hash a symlink's target. Every OSError is classified, never raised: a sealed
    parent replaced by a file would otherwise crash verify with NotADirectoryError."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return State("absent", None, None, None, None, "")
    except NotADirectoryError:
        return _other("a parent of the path is not a directory")
    except OSError as exc:
        return _other("cannot stat (%s)" % (exc.strerror or exc.__class__.__name__))
    if stat.S_ISLNK(st.st_mode):
        return _other("not a regular file (symlink)")
    if stat.S_ISDIR(st.st_mode):
        return _other("not a regular file (directory)")
    if not stat.S_ISREG(st.st_mode):
        return _other("not a regular file")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        return _other("cannot open (%s)" % (exc.strerror or exc.__class__.__name__))
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or not stat.S_ISREG(fst.st_mode):
            return _other("changed while being read")
        h = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError as exc:
        return _other("cannot read (%s)" % (exc.strerror or exc.__class__.__name__))
    finally:
        os.close(fd)
    return State("file", h.hexdigest(), stat.S_IMODE(fst.st_mode), fst.st_size,
                 fst.st_nlink, "")


def path_state(root: str, rel: str) -> State:
    """Input: root and a safe relative path. Output: the State of root/rel, where an
    escape through a symlinked parent or a case-variant on-disk spelling is 'other'."""
    try:
        path = resolve_under(root, rel)
    except Refused as exc:
        return _other(str(exc))
    mis = spelling_mismatch(root, rel)
    if mis:
        return _other(mis)
    return file_state(path)


def _copy_blob(src: str, dst: str) -> None:
    """Input: source and destination paths. Output: none; copies the bytes.
    One named function for every byte copy seal and restore make, so a test can inject a
    fault here (a deterministic stand-in for a race that cannot be timed)."""
    shutil.copyfile(src, dst)


def _install(tmp: str, path: str) -> None:
    """Input: a finished temp file and its destination. Output: none; atomic rename.
    Named for the same reason as _copy_blob: tests inject a fault after it."""
    os.replace(tmp, path)


def git_head(root: str) -> str:
    """Input: a directory. Output: `git rev-parse HEAD` there, or an UNKNOWN reason.
    Read-only: rev-parse writes nothing, and optional locks are switched off."""
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    try:
        r = subprocess.run(["git", "-C", root, "rev-parse", "HEAD"], capture_output=True,
                           text=True, timeout=20, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "UNKNOWN (%s)" % exc.__class__.__name__
    if r.returncode != 0:
        return "UNKNOWN (not a git work tree or no HEAD)"
    return r.stdout.strip()


def git_worktree_of(path: str) -> Optional[str]:
    """Input: a path (may not exist yet). Output: the top of the git work tree holding it,
    or None. Walks up for a '.git' entry so no git process is needed."""
    p = os.path.realpath(path)
    while True:
        if os.path.exists(os.path.join(p, ".git")):
            return p
        up = os.path.dirname(p)
        if up == p:
            return None
        p = up


def read_sums(pre: str) -> Dict[str, str]:
    """Input: a pre folder holding SHA256SUMS (`<sha>  ./rel` lines). Output: {rel: sha}.
    Raises Refused on a malformed line, a duplicate (case-folded) path, an empty list
    (an empty pre list would make every later comparison vacuous) or a file that is not
    valid UTF-8."""
    sums_path = os.path.join(pre, "SHA256SUMS")
    if not os.path.isfile(sums_path):
        raise Refused("no SHA256SUMS in pre folder %s" % pre)
    out: Dict[str, str] = {}
    folded = set()
    try:
        with open(sums_path, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
    except UnicodeDecodeError:
        raise Refused("SHA256SUMS is not valid UTF-8: %s" % sums_path)
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        m = re.match(r"^([0-9a-fA-F]{64}) [ *](.+)$", line)
        if not m:
            raise Refused("SHA256SUMS line %d malformed: %r" % (n, line))
        rel = safe_rel(m.group(2))
        if fold(rel) in folded:
            raise Refused("SHA256SUMS lists %s twice (case-insensitive)" % rel)
        folded.add(fold(rel))
        out[rel] = m.group(1).lower()
    if not out:
        raise Refused("SHA256SUMS lists no files")
    return out


# ---------------------------------------------------------------- seal

def _entry(rel: str, pre_sha: str, st: State) -> dict:
    """Input: path, pre sha (or ABSENT), observed post State. Output: a manifest entry.
    nlink is recorded so verify can report a hardlink."""
    if st.kind == "absent":
        return {"path": rel, "pre_sha256": pre_sha, "post_sha256": DELETED,
                "mode": None, "size": None, "nlink": None}
    return {"path": rel, "pre_sha256": pre_sha, "post_sha256": st.sha,
            "mode": "%04o" % st.mode, "size": st.size, "nlink": st.nlink}


def _check_seal_dirs(root: str, pre: str, out: str) -> Tuple[str, str, str]:
    """Input: the root, pre and seal-dir arguments. Output: their realpaths.
    Raises Refused when root is not a directory, the seal dir sits inside root, or the
    seal dir exists and is not empty. Writes nothing."""
    if not os.path.isdir(root):
        raise Refused("root is not a directory: %s" % root)
    root_r, pre_r = os.path.realpath(root), os.path.realpath(pre)
    out_r = os.path.realpath(out)
    if may_be_inside(out_r, root_r):  # identity or case-folded
        raise Refused("seal dir sits inside root; refused (a restore must not read its "
                      "own blobs from the tree it is repairing): %s" % out_r)
    if os.path.lexists(out_r) and (not os.path.isdir(out_r) or os.listdir(out_r)):
        raise Refused("seal dir exists and is not empty; refusing to overwrite: %s" % out_r)
    return root_r, pre_r, out_r


def _check_pre_copies(pre_r: str, sums: Dict[str, str]) -> None:
    """Input: the pre folder and its parsed SHA256SUMS. Output: none. Raises Refused unless
    every pre copy matches its own list, or "differs from pre" would mean nothing."""
    for rel, want in sums.items():
        st = path_state(pre_r, rel)
        if st.kind != "file" or st.sha != want:
            raise Refused("pre copy does not match SHA256SUMS: %s%s"
                          % (rel, (" (" + st.detail + ")") if st.detail else ""))


def _changed_entries(root_r: str, sums: Dict[str, str]) -> Dict[str, dict]:
    """Input: root and the pre sums. Output: entries for every pre file that is absent
    from root or whose bytes differ from pre. Raises Refused on a non-regular file."""
    entries: Dict[str, dict] = {}
    for rel, pre_sha in sorted(sums.items()):
        st = path_state(root_r, rel)
        if st.kind == "other":
            raise Refused("root path is not a regular file: %s (%s)" % (rel, st.detail))
        if st.kind == "absent" or st.sha != pre_sha:
            entries[rel] = _entry(rel, pre_sha, st)
    return entries


def _extra_entries(root_r: str, sums: Dict[str, str], extra: List[str],
                   entries: Dict[str, dict]) -> None:
    """Input: root, pre sums, the caller's extra paths, and the entries dict to add to.
    Output: none; adds one entry per extra path. Raises Refused for a path that is a case
    variant of a pre path, is not a regular file (this includes a spelling that differs
    from the on-disk name, so the manifest only holds spellings a listing shows), or exists
    neither in root nor in pre."""
    for raw in extra:
        rel = safe_rel(raw)
        st = path_state(root_r, rel)
        # A case variant of a pre path names the same file here; record it once only.
        pre_sha = sums.get(rel, ABSENT)
        if pre_sha == ABSENT and any(fold(k) == fold(rel) for k in sums):
            raise Refused("given path %s is a case variant of pre path %s"
                          % (rel, [k for k in sums if fold(k) == fold(rel)][0]))
        if st.kind == "other":
            raise Refused("given path is not a regular file: %s (%s)" % (rel, st.detail))
        if st.kind == "absent" and pre_sha == ABSENT:
            raise Refused("given path exists neither in root nor in pre: %s" % rel)
        entries[rel] = _entry(rel, pre_sha, st)


def _check_fold_collisions(entries: Dict[str, dict]) -> None:
    """Input: the planned entries. Output: none. Raises Refused when two differently
    spelled paths fold to one name, because they are one file on a case-insensitive
    volume. Defence in depth: the checks that build the entries already catch the cases
    reachable on a case-insensitive volume."""
    seen: Dict[str, str] = {}
    for rel in entries:
        if fold(rel) in seen and seen[fold(rel)] != rel:
            raise Refused("two paths name one file on a case-insensitive volume: %s, %s"
                          % (seen[fold(rel)], rel))
        seen[fold(rel)] = rel


def _plan_seal(root_r: str, pre_r: str, extra: List[str]) -> Dict[str, dict]:
    """Input: resolved root and pre dirs, extra paths. Output: {path: entry} for the seal.
    Reads only. Raises Refused on any bad input or when nothing differs."""
    sums = read_sums(pre_r)
    _check_pre_copies(pre_r, sums)
    entries = _changed_entries(root_r, sums)
    _extra_entries(root_r, sums, extra, entries)
    if not entries:
        raise Refused("nothing differs from pre and no path was given; an empty seal "
                      "would verify as a pass over nothing")
    _check_fold_collisions(entries)
    return entries


def _write_blobs(root_r: str, out_r: str, entries: Dict[str, dict]) -> None:
    """Input: root, seal dir, planned entries. Output: none; copies each post file to
    <out>/blobs/<sha256>, read-only. A file that changes mid-copy is refused, never sealed
    as a blend of two states."""
    os.makedirs(os.path.join(out_r, "blobs"), mode=0o700, exist_ok=True)
    for e in entries.values():
        if e["post_sha256"] == DELETED:
            continue
        src = resolve_under(root_r, e["path"])
        blob = os.path.join(out_r, "blobs", e["post_sha256"])
        fd, tmp = tempfile.mkstemp(dir=os.path.join(out_r, "blobs"), prefix=".in-")
        os.close(fd)
        _copy_blob(src, tmp)
        # Hash the COPY, then the source again.
        if sha256_file(tmp) != e["post_sha256"] or sha256_file(src) != e["post_sha256"]:
            os.unlink(tmp)
            raise Refused("file changed while sealing: %s" % e["path"])
        os.replace(tmp, blob)
        os.chmod(blob, 0o400)


def _write_manifest(root_r: str, pre_r: str, out_r: str, entries: Dict[str, dict]) -> dict:
    """Input: resolved dirs and the entries. Output: the manifest dict plus
    '_manifest_sha256'; writes manifest.json and manifest.sha256 read-only."""
    files = [entries[k] for k in sorted(entries)]
    manifest = {"tool": "file-change-backup", "format": FORMAT, "root": root_r, "pre": pre_r,
                "git_head": git_head(root_r), "sealed_at": now_stamp(),
                "file_count": len(files), "files": files}
    data = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    digest = hashlib.sha256(data).hexdigest()
    with open(os.path.join(out_r, MANIFEST), "wb") as fh:
        fh.write(data)
    with open(os.path.join(out_r, MANIFEST_SHA), "w", encoding="utf-8") as fh:
        fh.write("%s  %s\n" % (digest, MANIFEST))
    for name in (MANIFEST, MANIFEST_SHA):  # read-only: an edit has to be deliberate
        os.chmod(os.path.join(out_r, name), 0o444)
    manifest["_manifest_sha256"] = digest
    return manifest


def seal(root: str, pre: str, out: str, extra: List[str]) -> dict:
    """Input: repo dir, pre folder, seal dir to create, extra relative paths (new files).
    Output: the manifest dict (plus '_manifest_sha256'), written to <out>/manifest.json
    with its sha256 in <out>/manifest.sha256 and every post file copied to
    <out>/blobs/<sha256>. Raises Refused before writing on any bad input."""
    root_r, pre_r, out_r = _check_seal_dirs(root, pre, out)
    entries = _plan_seal(root_r, pre_r, extra)
    _write_blobs(root_r, out_r, entries)
    return _write_manifest(root_r, pre_r, out_r, entries)


# ---------------------------------------------------------------- manifest validation

def _check_entry(e: object, blobs: str) -> str:
    """Input: one manifest entry and the blobs dir. Output: its path. Raises Refused on
    any field a restore or verify would trust: a non-canonical path, a pre or post hash
    that is neither 64 hex nor its marker, a mode that does not parse as octal, a bad
    size or nlink, and a post hash with no intact blob behind it."""
    if not isinstance(e, dict):
        raise Refused("manifest entry is not an object: %r" % (e,))
    raw = e.get("path")
    rel = safe_rel(raw)
    if rel != raw:
        raise Refused("non-canonical path in manifest: %r" % (raw,))
    pre, post = e.get("pre_sha256"), e.get("post_sha256")
    if not (pre == ABSENT or (isinstance(pre, str) and _HEX64.match(pre))):
        raise Refused("bad pre_sha256 for %s" % rel)
    if not (post == DELETED or (isinstance(post, str) and _HEX64.match(post))):
        raise Refused("bad post_sha256 for %s" % rel)
    if pre == ABSENT and post == DELETED:
        raise Refused("entry %s is ABSENT before and DELETED after: names nothing" % rel)
    for key in ("mode", "size", "nlink"):
        if key not in e:
            raise Refused("entry %s has no %s field" % (rel, key))
    mode, size, nlink = e["mode"], e["size"], e["nlink"]
    if post == DELETED:
        if mode is not None or size is not None or nlink is not None:
            raise Refused("entry %s is DELETED but carries mode/size/nlink" % rel)
        return rel
    if not (isinstance(mode, str) and _MODE.match(mode)):
        raise Refused("bad mode for %s: %r (want 4 octal digits)" % (rel, mode))
    if not (isinstance(size, int) and not isinstance(size, bool) and size >= 0):
        raise Refused("bad size for %s: %r" % (rel, size))
    if not (isinstance(nlink, int) and not isinstance(nlink, bool) and nlink >= 1):
        raise Refused("bad nlink for %s: %r" % (rel, nlink))
    st = file_state(os.path.join(blobs, post))
    # The blob's identity is fixed by its sha; the size comparison cross-checks the
    # manifest's own size field, so a hand-edited size is refused too.
    if st.kind != "file" or st.sha != post or st.size != size:
        raise Refused("blob missing or corrupt for %s (%s)" % (rel, post[:12]))
    return rel


def load_manifest(seal_dir: str, expect_sha: Optional[str] = None) -> Tuple[dict, str]:
    """Input: a seal dir and an optional caller-held manifest sha256. Output: (manifest,
    its sha256). Raises Refused unless the manifest's bytes hash to the value in
    manifest.sha256 (and to expect_sha when given), it is format 2, its file count equals
    the count recorded at seal time, no path appears twice (even by case), and every
    entry passes _check_entry. Everything is checked before any caller acts.
    Limit, stated in the README: someone who rewrites the manifest AND its sidecar
    together is caught only when the caller passes expect_sha."""
    path = os.path.join(seal_dir, MANIFEST)
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise Refused("cannot read manifest %s: %s" % (path, exc))
    digest = hashlib.sha256(data).hexdigest()
    try:
        with open(os.path.join(seal_dir, MANIFEST_SHA), "rb") as fh:
            side = fh.read().decode("utf-8", "replace")
    except OSError:
        raise Refused("no %s beside the manifest (sha256 %s); a format-1 seal must be "
                      "re-sealed" % (MANIFEST_SHA, digest))
    m = re.match(r"^([0-9a-f]{64})  %s\n?$" % re.escape(MANIFEST), side)
    if not m:
        raise Refused("%s is malformed" % MANIFEST_SHA)
    if m.group(1) != digest:  # an edited manifest no longer matches its seal
        raise Refused("manifest sha256 %s does not match %s (%s)"
                      % (digest, MANIFEST_SHA, m.group(1)))
    if expect_sha is not None:
        want = expect_sha.strip().lower()
        if not _HEX64.match(want):
            raise Refused("--expect-manifest-sha must be 64 hex characters")
        if want != digest:
            raise Refused("manifest sha256 %s is not the expected %s" % (digest, want))
    try:
        man = json.loads(data.decode("utf-8"))
    except ValueError as exc:
        raise Refused("manifest is not JSON: %s" % exc)
    if not isinstance(man, dict) or man.get("tool") != "file-change-backup" or man.get("format") != FORMAT:
        raise Refused("not a file-change-backup format-%d manifest" % FORMAT)
    files = man.get("files")
    if not isinstance(files, list) or not files:
        raise Refused("manifest lists no files; a verify over nothing is not a pass")
    count = man.get("file_count")
    if not isinstance(count, int) or isinstance(count, bool) or count != len(files):
        raise Refused("manifest lists %d files but recorded file_count %r at seal time"
                      % (len(files), count))
    blobs = os.path.join(seal_dir, "blobs")
    seen = set()
    for e in files:
        rel = _check_entry(e, blobs)
        if fold(rel) in seen:  # case variants name one file on a case-insensitive volume
            raise Refused("duplicate path in manifest: %s" % rel)
        seen.add(fold(rel))
    return man, digest


def _sha_note(digest: str, expect_sha: Optional[str]) -> str:
    """Input: the manifest sha and the caller's expected value. Output: the line that
    says what the sha was checked against, so a reader sees the trust boundary."""
    if expect_sha:
        return ("manifest sha256 %s (matches %s and --expect-manifest-sha)"
                % (digest, MANIFEST_SHA))
    return ("manifest sha256 %s (matches %s; not checked against a value you hold: pass "
            "--expect-manifest-sha)" % (digest, MANIFEST_SHA))


# ---------------------------------------------------------------- verify

def classify(root: str, e: dict) -> Tuple[str, str]:
    """Input: root dir and one validated manifest entry. Output: (state, detail), state
    one of MATCH-POST, MATCH-PRE, DRIFT, MODE-DRIFT (content is post, mode is not).
    Read-only. A hardlink (nlink > 1) is named in the detail."""
    st = path_state(root, e["path"])
    pre, post = e["pre_sha256"], e["post_sha256"]
    if st.kind == "other":
        return "DRIFT", st.detail
    if st.kind == "absent":
        if post == DELETED:
            return "MATCH-POST", "absent as sealed"
        if pre == ABSENT:
            return "MATCH-PRE", "absent before the change"
        return "DRIFT", "missing (sealed post %s)" % post[:12]
    link = ("hardlinked: nlink %d, sealed %s" % (st.nlink, e.get("nlink"))
            if st.nlink and st.nlink > 1 else "")
    if st.sha == post:
        if "%04o" % st.mode != e["mode"]:
            return "MODE-DRIFT", "; ".join(x for x in ("mode %04o, sealed %s"
                                                       % (st.mode, e["mode"]), link) if x)
        return "MATCH-POST", link
    if st.sha == pre:
        return "MATCH-PRE", link
    return "DRIFT", "; ".join(x for x in ("sha %s matches neither pre nor post"
                                          % st.sha[:12], link) if x)


def verify(root: str, seal_dir: str, quiet: bool = False,
           expect_sha: Optional[str] = None) -> Tuple[int, List[Tuple[str, str, str]]]:
    """Input: root dir, seal dir, quiet flag, optional expected manifest sha. Output:
    (exit code, [(state, path, detail)]). Writes nothing anywhere. Exit 0 only when every
    file is MATCH-POST. Raises Refused when root is not a directory or the manifest does
    not validate."""
    if not os.path.isdir(root):
        raise Refused("root is not a directory: %s" % root)
    m, digest = load_manifest(seal_dir, expect_sha)
    if not quiet:
        print("file-change-backup verify: " + _sha_note(digest, expect_sha))
    rows = [(s, e["path"], d) for e in m["files"] for s, d in [classify(root, e)]]
    counts = {k: 0 for k in STATES}
    for s, p, d in rows:
        counts[s] += 1
        if not quiet:
            print("%-10s  %s%s" % (s, p, ("  (" + d + ")") if d else ""))
    ok = counts["MATCH-POST"] == len(rows)
    if not quiet:
        print("file-change-backup verify: %d files: MATCH-POST %d, MATCH-PRE %d, DRIFT %d, "
              "MODE-DRIFT %d -> %s (manifest sha256 %s, seal %s, root %s)"
              % (len(rows), counts["MATCH-POST"], counts["MATCH-PRE"], counts["DRIFT"],
                 counts["MODE-DRIFT"], "PASS" if ok else "FAIL", digest, seal_dir, root))
    return (EXIT_OK if ok else EXIT_FAIL), rows


# ---------------------------------------------------------------- restore

def _plan_restore(root: str, m: dict) -> Tuple[list, list]:
    """Input: resolved root and a validated manifest. Output: (plan, drift). plan is a list
    of (action, entry) with action DELETE, COPY or CHMOD; drift is [(path, detail)] for
    every file in a third state. Read-only."""
    plan: list = []
    drift: list = []
    for e in m["files"]:
        s, d = classify(root, e)
        if s == "DRIFT":
            drift.append((e["path"], d))
        elif s == "MATCH-PRE":
            plan.append(("DELETE" if e["post_sha256"] == DELETED else "COPY", e))
        elif s == "MODE-DRIFT":
            plan.append(("CHMOD", e))
    return plan, drift


def _hardlinked(root: str, plan: list) -> List[str]:
    """Input: resolved root and a restore plan. Output: one label per planned file whose
    link count is above 1. Writing such a file would change it outside the root too."""
    linked = []
    for act, e in plan:
        st = path_state(root, e["path"])
        if st.kind == "file" and st.nlink and st.nlink > 1:
            linked.append("%s (nlink %d)" % (e["path"], st.nlink))
    return linked


def _apply_restore(root: str, seal_dir: str, plan: list) -> Optional[int]:
    """Input: resolved root, seal dir and a plan. Output: None when every action was
    done, else an exit code (after printing why). Each file is re-checked just before its
    write, and each copy is hashed before it is installed. A failing write removes its
    in-flight temp file."""
    tmp = None  # the in-flight temp copy, removed if a write fails part way
    try:
        for act, e in plan:
            tmp = None
            path = resolve_under(root, e["path"])
            before = classify(root, e)[0]
            st = path_state(root, e["path"])
            if before not in ("MATCH-PRE", "MODE-DRIFT") or (st.nlink or 1) > 1:
                print("file-change-backup restore: STOPPED, %s changed since planning (%s)"
                      % (e["path"], before))
                return EXIT_FAIL
            if act == "DELETE":
                os.unlink(path)
            elif act == "CHMOD":
                os.chmod(path, int(e["mode"], 8))
            else:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".file-change-backup-")
                os.close(fd)
                _copy_blob(os.path.join(seal_dir, "blobs", e["post_sha256"]), tmp)
                if sha256_file(tmp) != e["post_sha256"]:  # never install wrong bytes
                    os.unlink(tmp)
                    print("file-change-backup restore: STOPPED, copy of %s did not hash to its "
                          "blob; not installed" % e["path"])
                    return EXIT_FAIL
                os.chmod(tmp, int(e["mode"], 8))
                _install(tmp, path)
                tmp = None
    except (OSError, ValueError) as exc:
        if tmp and os.path.lexists(tmp):
            os.unlink(tmp)
        print("file-change-backup restore: STOPPED on an error while writing: %s: %s"
              % (exc.__class__.__name__, exc))
        return EXIT_FAIL
    return None


def restore(root: str, seal_dir: str, apply: bool, expect_sha: Optional[str] = None) -> int:
    """Input: root dir, seal dir, apply flag, optional expected manifest sha. Output: exit
    code. Refuses when root is not an existing directory. The whole manifest (hashes,
    modes, blobs) is validated first, so a bad one never leaves a half-restored tree. Dry
    run (default) prints the plan and writes nothing. --apply copies post blobs back only
    when every file is MATCH-PRE, MATCH-POST or MODE-DRIFT; one DRIFT refuses the whole
    restore, because a third state is someone else's edit; a planned action on a
    hardlinked file refuses it too. The tree is re-verified after; any failure exits
    non-zero."""
    if not os.path.isdir(root):
        raise Refused("root is not a directory: %s" % root)
    m, digest = load_manifest(seal_dir, expect_sha)
    print("file-change-backup restore: " + _sha_note(digest, expect_sha))
    root = os.path.realpath(root)
    plan, drift = _plan_restore(root, m)
    if drift:
        for p, d in drift:
            print("DRIFT       %s  (%s)" % (p, d))
        print("file-change-backup restore: REFUSED, %d file(s) in a third state; nothing written"
              % len(drift))
        return EXIT_REFUSED
    linked = _hardlinked(root, plan)
    if linked:
        print("file-change-backup restore: REFUSED, hardlinked file(s) would be written through: "
              "%s; nothing written" % ", ".join(linked))
        return EXIT_REFUSED
    for act, e in plan:
        print("%s %s  %s" % ("DOING" if apply else "WOULD", act, e["path"]))
    if not apply:
        print("file-change-backup restore: dry run, %d action(s), nothing written; pass --apply"
              % len(plan))
        return EXIT_OK
    failed = _apply_restore(root, seal_dir, plan)
    if failed is not None:
        return failed
    rc, _ = verify(root, seal_dir, expect_sha=expect_sha)
    return rc


# ---------------------------------------------------------------- applydiff

def _header_path(line: str, tag: str) -> str:
    """Input: a '--- ' or '+++ ' header line and its tag. Output: the path, with the
    tab-separated timestamp removed. Quoted (git-escaped) names are refused."""
    rest = line[len(tag):].rstrip("\n").rstrip("\r")
    rest = rest.split("\t", 1)[0]
    if rest.startswith('"'):
        raise Refused("quoted diff path not supported: %r" % rest)
    return rest


def parse_diff(text: str) -> List[dict]:
    """Input: unified diff text, one or more files. Output: [{old, new, text}], one per
    file section, text being that section alone. Raises Refused on a section with no
    hunk or on binary content, either of which patch would handle unpredictably."""
    lines = text.splitlines(keepends=True)
    if any(l.startswith(("GIT binary patch", "Binary files ")) for l in lines):
        raise Refused("binary diff refused")
    sections: List[dict] = []
    i = 0
    while i < len(lines):
        if lines[i].startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            sec = {"old": _header_path(lines[i], "--- "),
                   "new": _header_path(lines[i + 1], "+++ "), "lines": lines[i:i + 2]}
            i += 2
            while i < len(lines) and not (
                    lines[i].startswith("--- ") and i + 1 < len(lines)
                    and lines[i + 1].startswith("+++ ")):
                if lines[i].startswith("diff ") or lines[i].startswith("Index: "):
                    i += 1
                    continue
                sec["lines"].append(lines[i])
                i += 1
            if not any(l.startswith("@@ ") for l in sec["lines"]):
                raise Refused("diff section for %s has no hunk" % sec["new"])
            sec["text"] = "".join(sec["lines"])
            sections.append(sec)
        else:
            i += 1
    if not sections:
        raise Refused("no file sections found in diff")
    return sections


def map_path(path: str, strip_prefix: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Input: a header path and the optional --strip-prefix. Output: (relative path or
    None for /dev/null, mapping note or None). The prefix is matched on a path-component
    boundary (it is given a trailing '/' if it lacks one), so '/abs/pre' strips
    '/abs/pre/f.py' and leaves '/abs/prex/f.py' alone. An absolute path that the prefix
    does not match is refused: this stops a diff from naming a real file outside the
    scratch tree."""
    if path == "/dev/null":
        return None, None
    note = None
    if strip_prefix:
        prefix = strip_prefix if strip_prefix.endswith("/") else strip_prefix + "/"
    else:
        prefix = None
    if prefix and path.startswith(prefix):
        note = "MAP  %s  ->  %s" % (path, path[len(prefix):])
        path = path[len(prefix):]
    elif os.path.isabs(path):
        raise Refused("absolute diff target refused (pass --strip-prefix to map it): %s"
                      % path)
    return safe_rel(path), note


def _run_patch(section_text: str, orig: str, work: str, n: int) -> Tuple[int, str, str]:
    """Input: one diff section, the explicit input file, a scratch dir, a counter.
    Output: (patch rc, output file path, patch's combined output). patch runs with an
    explicit input and -o output, -N so an applied or reversed hunk is an error (with -t
    and no -N, BSD and GNU patch both assume -R silently), fuzz 0 so a hunk whose context
    has drifted is refused rather than placed by guess, and an empty cwd so no stray file
    can land anywhere but scratch."""
    dpath = os.path.join(work, "%03d.diff" % n)
    opath = os.path.join(work, "%03d.out" % n)
    rpath = os.path.join(work, "%03d.rej" % n)
    cwd = os.path.join(work, "cwd-%03d" % n)
    os.mkdir(cwd)
    with open(dpath, "w", encoding="utf-8", newline="") as fh:
        fh.write(section_text)
    cmd = ["patch", "-N", "-t", "-F", "0", "-o", opath, "-r", rpath, "-i", dpath, orig]
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace",
                           timeout=60,
                           env=dict(os.environ, LC_ALL="C", POSIXLY_CORRECT="1"))
    except subprocess.TimeoutExpired:
        return 124, opath, "patch timed out"
    if os.listdir(cwd):
        return 125, opath, "patch wrote into its cwd: %s" % os.listdir(cwd)
    return r.returncode, opath, (r.stdout + r.stderr).strip()


def _same_dir(a: str, b: str) -> bool:
    """Input: two paths. Output: True when both exist and are one directory by identity
    (so a case variant of --allow-worktree is not a different tree)."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _read_sections(diffs: List[str]) -> List[dict]:
    """Input: diff file paths. Output: the parsed sections of all of them, each tagged with
    its source file. Raises Refused for a diff file that is not valid UTF-8."""
    sections = []
    for d in diffs:
        try:
            with open(d, encoding="utf-8", newline="") as fh:
                text = fh.read()
        except UnicodeDecodeError:
            raise Refused("diff file is not valid UTF-8: %s" % d)
        for sec in parse_diff(text):
            sec["src"] = d
            sections.append(sec)
    return sections


def _plan_applydiff(sections: List[dict], base_r: str, out_r: str,
                    strip_prefix: Optional[str]) -> List[dict]:
    """Input: parsed sections, resolved base and out dirs, optional prefix. Output: one plan
    item per section (target, base and out paths, base sha and mode, create/delete flags).
    Reads only. Raises Refused for an escaping or doubled target, a non-regular file, a
    missing or unexpectedly present base file, or an out file that no longer equals base."""
    targets = set()
    plan = []
    for sec in sections:
        new_rel, note_n = map_path(sec["new"], strip_prefix)
        old_rel, note_o = map_path(sec["old"], strip_prefix) if new_rel is None else (None, None)
        rel = new_rel or old_rel
        if rel is None:
            raise Refused("diff section maps /dev/null to /dev/null")
        if fold(rel) in targets:  # case variants are one file on this volume
            raise Refused("two sections target %s" % rel)
        targets.add(fold(rel))
        for note in (note_n, note_o):
            if note:
                print(note)
        creating = sec["old"] == "/dev/null"
        deleting = new_rel is None
        bpath, opath = resolve_under(base_r, rel), resolve_under(out_r, rel)
        bst, ost = path_state(base_r, rel), path_state(out_r, rel)
        if bst.kind == "other" or ost.kind == "other":
            raise Refused("not a regular file: %s (%s)" % (rel, bst.detail or ost.detail))
        if creating and bst.kind != "absent":
            raise Refused("new-file diff but base already has %s (already applied?)" % rel)
        if not creating and bst.kind == "absent":
            hint = (" (git-style a/ and b/ prefixes are not stripped; make the diff with "
                    "`git diff --no-prefix`)") if rel[:2] in ("a/", "b/") else ""
            raise Refused("base has no %s to patch%s" % (rel, hint))
        if ost.kind == "file" and (creating or ost.sha != bst.sha):
            raise Refused("out already holds a %s that differs from base (applied "
                          "already, or another edit); refusing to overwrite" % rel)
        plan.append({"sec": sec, "rel": rel, "bpath": bpath, "opath": opath,
                     "bsha": bst.sha, "bmode": bst.mode, "creating": creating,
                     "deleting": deleting})
    return plan


def _patch_all(plan: List[dict], work: str) -> Optional[int]:
    """Input: the plan and a scratch dir. Output: None when every section applied cleanly
    in scratch (each plan item then gains a 'result' path), else an exit code after
    printing why. Nothing is written to out here, and patch must leave its input intact."""
    for n, p in enumerate(plan):
        orig = p["bpath"]
        if p["creating"]:
            orig = os.path.join(work, "%03d.empty" % n)
            open(orig, "wb").close()
        rc, res, msg = _run_patch(p["sec"]["text"], orig, work, n)
        if not p["creating"] and sha256_file(orig) != p["bsha"]:
            print("file-change-backup applydiff: patch MODIFIED its input %s" % orig)
            return EXIT_FAIL
        if rc != 0 or not os.path.isfile(res):
            print("file-change-backup applydiff: FAILED on %s (patch rc %d), nothing written "
                  "to out:\n%s" % (p["rel"], rc, msg))
            return EXIT_FAIL
        if p["deleting"] and os.path.getsize(res) != 0:
            print("file-change-backup applydiff: delete diff for %s left content" % p["rel"])
            return EXIT_FAIL
        p["result"] = res
    return None


def _commit_applydiff(plan: List[dict]) -> None:
    """Input: a plan whose sections all applied in scratch. Output: none; installs each
    result into out. Each file is installed by an atomic rename with the base file's mode,
    so no file is ever left half written. The commit is NOT atomic across files: if a later
    write fails with an OS error, the files installed before it stay installed."""
    for p in plan:
        if p["deleting"]:
            if os.path.lexists(p["opath"]):
                os.unlink(p["opath"])
            print("DELETED  %s" % p["rel"])
            continue
        os.makedirs(os.path.dirname(p["opath"]), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(p["opath"]), prefix=".file-change-backup-")
        os.close(fd)
        shutil.copyfile(p["result"], tmp)
        os.chmod(tmp, p["bmode"] if p["bmode"] is not None else 0o644)
        os.replace(tmp, p["opath"])
        print("APPLIED  %s  sha256 %s" % (p["rel"], sha256_file(p["opath"])))


def applydiff(diffs: List[str], base: str, out: str, strip_prefix: Optional[str],
              allow_worktree: Optional[str]) -> int:
    """Input: diff files, base folder (pre copies), out folder, optional prefix and
    allowed work tree. Output: exit code. Every section is applied in scratch first, and
    out is written only when all of them succeed. A target already in out must still equal
    its base copy, so a second application into the same out is refused. The write into
    out that follows is atomic per file, not across files (see _commit_applydiff)."""
    base_r, out_r = os.path.realpath(base), os.path.realpath(out)
    wt = git_worktree_of(out_r)
    if wt and not (allow_worktree and _same_dir(allow_worktree, wt)):
        raise Refused("--out is inside git work tree %s, which was not given "
                      "(--allow-worktree)" % wt)
    plan = _plan_applydiff(_read_sections(diffs), base_r, out_r, strip_prefix)
    work = tempfile.mkdtemp(prefix="file-change-backup-applydiff-")
    try:
        failed = _patch_all(plan, work)
        if failed is not None:
            return failed
        _commit_applydiff(plan)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("file-change-backup applydiff: %d section(s) applied into %s" % (len(plan), out_r))
    return EXIT_OK


# ---------------------------------------------------------------- cli

def main(argv: Optional[List[str]] = None) -> int:
    """Input: argv. Output: exit code (0 ok, 1 failed, 2 refused). Every error is
    printed as one classified line; no traceback reaches the caller."""
    ap = argparse.ArgumentParser(prog="file-change-backup", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seal")
    s.add_argument("--root", required=True)
    s.add_argument("--pre", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("paths", nargs="*")
    v = sub.add_parser("verify")
    v.add_argument("--root", required=True)
    v.add_argument("--seal", required=True)
    v.add_argument("--expect-manifest-sha")
    r = sub.add_parser("restore")
    r.add_argument("--root", required=True)
    r.add_argument("--seal", required=True)
    r.add_argument("--apply", action="store_true")
    r.add_argument("--expect-manifest-sha")
    a = sub.add_parser("applydiff")
    a.add_argument("--diff", required=True, action="append")
    a.add_argument("--base", required=True)
    a.add_argument("--out", required=True)
    a.add_argument("--strip-prefix")
    a.add_argument("--allow-worktree")
    ns = ap.parse_args(argv)
    try:
        if ns.cmd == "seal":
            m = seal(ns.root, ns.pre, ns.out, ns.paths)
            for e in m["files"]:
                print("SEALED  %s  pre %s  post %s" % (e["path"], e["pre_sha256"][:12],
                                                       e["post_sha256"][:12]))
            print("file-change-backup seal: %d files, git HEAD %s, sealed_at %s, manifest sha256 %s "
                  "(also in %s; keep this value and pass it to verify and restore as "
                  "--expect-manifest-sha)"
                  % (len(m["files"]), m["git_head"], m["sealed_at"], m["_manifest_sha256"],
                     os.path.join(os.path.realpath(ns.out), MANIFEST_SHA)))
            return EXIT_OK
        if ns.cmd == "verify":
            return verify(ns.root, ns.seal, expect_sha=ns.expect_manifest_sha)[0]
        if ns.cmd == "restore":
            return restore(ns.root, ns.seal, ns.apply, ns.expect_manifest_sha)
        return applydiff(ns.diff, ns.base, ns.out, ns.strip_prefix, ns.allow_worktree)
    except Refused as exc:
        print("file-change-backup %s: REFUSED: %s" % (ns.cmd, exc))
        return EXIT_REFUSED
    except OSError as exc:
        print("file-change-backup %s: ERROR: %s: %s" % (ns.cmd, exc.__class__.__name__, exc))
        return EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main())
