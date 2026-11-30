#!/usr/bin/env python3
"""Tests for file-change-backup.py. Most tests drive the real CLI in a subprocess (the path a
caller uses); a few load the module in-process to inject a deterministic fault at a named
seam (_copy_blob, _install, _run_patch), standing in for a race no scenario can time.
Every test works only in temp dirs.

FILE_CHANGE_BACKUP_MODULE=<path> points the suite at another copy (a stub or a deliberately broken
copy) so a mutation run can show each test turning red.

Temp dirs are created under a directory that is outside any git work tree (see make_tmp),
so the results do not depend on where TMPDIR points. git must be on PATH for one test.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True  # never drop __pycache__ beside the code under test

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from typing import Callable, Dict, Optional, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE = os.environ.get("FILE_CHANGE_BACKUP_MODULE", os.path.join(HERE, "file-change-backup.py"))


def run(*args: str) -> Tuple[int, str]:
    """Input: CLI args. Output: (exit code, combined stdout+stderr) of the real CLI."""
    r = subprocess.run([sys.executable, "-B", MODULE] + list(args), capture_output=True,
                       text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def load_module():
    """Input: none. Output: a fresh in-process copy of MODULE (stub or deliberately broken copy included),
    so a test can replace one seam on it without touching any other test."""
    spec = importlib.util.spec_from_file_location("file_change_backup_under_test", MODULE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def call(mod, *args: str) -> Tuple[int, str]:
    """Input: a loaded module and CLI args. Output: (exit code, stdout) of mod.main."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = mod.main(list(args))
    return rc, buf.getvalue()


def sha(path: str) -> str:
    """Input: file path. Output: sha256 hex."""
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def snapshot(*dirs: str) -> Dict[str, Tuple[str, int]]:
    """Input: dirs. Output: {path: (sha or 'DIR'/'LINK', mode)} over everything under
    them, so a test can prove a command wrote nothing at all."""
    out: Dict[str, Tuple[str, int]] = {}
    for d in dirs:
        if not os.path.exists(d):
            out[d] = ("ABSENT", 0)
            continue
        for dp, dns, fns in os.walk(d):
            out[dp] = ("DIR", stat.S_IMODE(os.lstat(dp).st_mode))
            for f in fns + [n for n in dns if os.path.islink(os.path.join(dp, n))]:
                p = os.path.join(dp, f)
                st = os.lstat(p)
                out[p] = (("LINK" if stat.S_ISLNK(st.st_mode) else sha(p)),
                          stat.S_IMODE(st.st_mode))
    return out


def write(path: str, data: str, mode: int = 0o644) -> None:
    """Input: path, text, mode. Output: none; writes the file, making parents."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(data)
    os.chmod(path, mode)


def slurp(path: str, binary: bool = False):
    """Input: path. Output: its contents (bytes if binary), file closed."""
    with open(path, "rb" if binary else "r") as fh:
        return fh.read()


def spit(path: str, data, mode: str = "w") -> None:
    """Input: path, data, open mode ('w', 'a', 'wb'). Output: none; file closed."""
    with open(path, mode) as fh:
        fh.write(data)


def write_seal_files(seal_dir: str, man: dict, sidecar: bool = True) -> str:
    """Input: seal dir, a manifest object, whether to rewrite the sidecar to match.
    Output: the new manifest's sha256. Used to tamper a manifest so that exactly ONE
    check is left to refuse it (otherwise removing that check would be hidden by another)."""
    os.makedirs(seal_dir, exist_ok=True)
    data = json.dumps(man, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    digest = hashlib.sha256(data).hexdigest()
    mp = os.path.join(seal_dir, "manifest.json")
    if os.path.exists(mp):
        os.chmod(mp, 0o644)
    spit(mp, data, "wb")
    if sidecar:
        sp = os.path.join(seal_dir, "manifest.sha256")
        if os.path.exists(sp):
            os.chmod(sp, 0o644)
        spit(sp, "%s  manifest.json\n" % digest, "w")
    return digest


def edit_manifest(seal_dir: str, fn: Callable[[dict], None], sidecar: bool = True,
                  recount: bool = False) -> str:
    """Input: seal dir, an in-place editor, sidecar and recount flags. Output: new sha."""
    man = json.loads(slurp(os.path.join(seal_dir, "manifest.json")))
    fn(man)
    if recount:
        man["file_count"] = len(man["files"])
    return write_seal_files(seal_dir, man, sidecar)


def _inside_git_worktree(path: str) -> bool:
    """Input: a directory. Output: True when it or an ancestor holds a '.git' entry."""
    p = os.path.realpath(path)
    while True:
        if os.path.exists(os.path.join(p, ".git")):
            return True
        up = os.path.dirname(p)
        if up == p:
            return False
        p = up


def _pick_tmp_base() -> Optional[str]:
    """Input: none. Output: a writable directory outside every git work tree, or None.
    file-change-backup refuses `applydiff --out` inside a work tree and records git HEAD at seal
    time, so tests that ran under a TMPDIR inside a repository would measure that setting
    instead of the code. Candidates: the system temp dir, then /private/tmp, then /tmp."""
    for cand in (tempfile.gettempdir(), "/private/tmp", "/tmp"):
        if os.path.isdir(cand) and os.access(cand, os.W_OK) and not _inside_git_worktree(cand):
            return os.path.realpath(cand)
    return None


TMP_BASE = _pick_tmp_base()


def make_tmp(prefix: str) -> str:
    """Input: a dir-name prefix. Output: a fresh temp dir under TMP_BASE. Skips the calling
    test, with a message, when every candidate temp directory is inside a git work tree."""
    if TMP_BASE is None:
        raise unittest.SkipTest("no temp directory outside a git work tree is available "
                                "(tried the system temp dir, /private/tmp and /tmp)")
    return tempfile.mkdtemp(prefix=prefix, dir=TMP_BASE)


def _measure_case_insensitive() -> bool:
    """Input: none. Output: True when the temp volume folds case (APFS default)."""
    if TMP_BASE is None:
        return False
    d = tempfile.mkdtemp(prefix="file-change-backup-case-", dir=TMP_BASE)
    try:
        open(os.path.join(d, "probe.txt"), "w").close()
        return os.path.exists(os.path.join(d, "PROBE.TXT"))
    finally:
        shutil.rmtree(d, ignore_errors=True)


CASE_INSENSITIVE = _measure_case_insensitive()


class SealFixture(unittest.TestCase):
    """A small synthetic change set: pre has a, b, c; the change edits a, deletes c and
    creates n (given as an extra path). b is untouched."""

    def setUp(self) -> None:
        self.tmp = make_tmp("file-change-backup-test-")
        self.pre = os.path.join(self.tmp, "pre")
        self.root = os.path.join(self.tmp, "root")
        self.seal_dir = os.path.join(self.tmp, "seal")
        self.ext = os.path.join(self.tmp, "ext")  # "outside the root"
        os.makedirs(self.ext)
        write(os.path.join(self.pre, "a.txt"), "alpha\none\n")
        write(os.path.join(self.pre, "sub/b.txt"), "bravo\n")
        write(os.path.join(self.pre, "c.txt"), "charlie\n")
        with open(os.path.join(self.pre, "SHA256SUMS"), "w") as fh:
            for rel in ("a.txt", "sub/b.txt", "c.txt"):
                fh.write("%s  ./%s\n" % (sha(os.path.join(self.pre, rel)), rel))
        shutil.copytree(self.pre, self.root)
        os.unlink(os.path.join(self.root, "SHA256SUMS"))
        write(os.path.join(self.root, "a.txt"), "alpha\nONE\n")
        os.unlink(os.path.join(self.root, "c.txt"))
        write(os.path.join(self.root, "sub/n.txt"), "november\n", 0o755)

    def tearDown(self) -> None:
        for dp, dns, fns in os.walk(self.tmp):  # read-only seal files: make removable
            for n in dns + fns:
                p = os.path.join(dp, n)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def do_seal(self) -> str:
        """Seal the change set; assert success; return output."""
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 0, out)
        return out

    def verify(self, *extra: str) -> Tuple[int, str]:
        """Run verify on this root and seal."""
        return run("verify", "--root", self.root, "--seal", self.seal_dir, *extra)

    def reset_root_to_pre(self) -> None:
        """Put root back in the pre state (a silent reversal, in miniature)."""
        shutil.rmtree(self.root)
        shutil.copytree(self.pre, self.root)
        os.unlink(os.path.join(self.root, "SHA256SUMS"))

    def manifest(self) -> dict:
        """The sealed manifest as an object."""
        return json.loads(slurp(os.path.join(self.seal_dir, "manifest.json")))


class TestSealVerify(SealFixture):
    def test_untouched_tree_all_match_post(self) -> None:
        out = self.do_seal()
        self.assertIn("file-change-backup seal: 3 files", out)
        rc, out = self.verify()
        self.assertEqual(rc, 0, out)
        self.assertEqual(out.count("MATCH-POST  "), 3, out)
        self.assertIn("-> PASS", out)

    def test_one_byte_flip_is_drift(self) -> None:
        self.do_seal()
        p = os.path.join(self.root, "a.txt")
        data = bytearray(slurp(p, True))
        data[0] ^= 0x01
        spit(p, bytes(data), "wb")
        rc, out = self.verify()
        self.assertNotEqual(rc, 0, out)
        self.assertIn("DRIFT       a.txt", out)
        self.assertIn("-> FAIL", out)

    def test_mode_change_reported(self) -> None:
        self.do_seal()
        os.chmod(os.path.join(self.root, "a.txt"), 0o600)
        rc, out = self.verify()
        self.assertNotEqual(rc, 0, out)
        self.assertIn("MODE-DRIFT  a.txt", out)

    def test_deleted_post_file_reported(self) -> None:
        self.do_seal()
        os.unlink(os.path.join(self.root, "a.txt"))
        rc, out = self.verify()
        self.assertNotEqual(rc, 0, out)
        self.assertIn("DRIFT       a.txt  (missing", out)

    def test_reverted_change_is_match_pre(self) -> None:
        self.do_seal()
        self.reset_root_to_pre()
        rc, out = self.verify()
        self.assertNotEqual(rc, 0, out)
        self.assertEqual(out.count("MATCH-PRE   "), 3, out)

    def test_verify_writes_nothing(self) -> None:
        self.do_seal()
        spit(os.path.join(self.root, "a.txt"), "x", "a")
        before = snapshot(self.root, self.seal_dir)
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertEqual(before, snapshot(self.root, self.seal_dir))

    def test_seal_records_hashes_and_head(self) -> None:
        self.do_seal()
        m = self.manifest()
        by = {e["path"]: e for e in m["files"]}
        self.assertEqual(sorted(by), ["a.txt", "c.txt", "sub/n.txt"])
        self.assertEqual(by["c.txt"]["post_sha256"], "DELETED")
        self.assertEqual(by["sub/n.txt"]["pre_sha256"], "ABSENT")
        self.assertEqual(by["sub/n.txt"]["mode"], "0755")
        self.assertEqual(by["a.txt"]["post_sha256"], sha(os.path.join(self.root, "a.txt")))
        self.assertTrue(os.path.isfile(os.path.join(self.seal_dir, "blobs",
                                                    by["a.txt"]["post_sha256"])))
        self.assertTrue(m["git_head"].startswith("UNKNOWN"))
        self.assertRegex(m["sealed_at"], r"[+-]\d\d:\d\d$")

    def test_seal_inside_root_refused(self) -> None:
        inside = os.path.join(self.root, "seal")
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out", inside,
                      "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("inside root", out)
        self.assertFalse(os.path.exists(inside))

    def test_empty_seal_refused(self) -> None:
        self.reset_root_to_pre()
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir)
        self.assertEqual(rc, 2, out)
        self.assertFalse(os.path.exists(os.path.join(self.seal_dir, "manifest.json")))

    def test_verify_empty_manifest_refused(self) -> None:
        # Sidecar and count written to match, so only the empty-list check can refuse.
        write_seal_files(self.seal_dir, {"tool": "file-change-backup", "format": 2,
                                         "file_count": 0, "files": []})
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("lists no files", out)


class TestRestore(SealFixture):
    def test_dry_run_writes_nothing(self) -> None:
        self.do_seal()
        self.reset_root_to_pre()
        before = snapshot(self.root, self.seal_dir)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir)
        self.assertEqual(rc, 0, out)
        self.assertIn("WOULD COPY  a.txt", out)
        self.assertIn("WOULD DELETE  c.txt", out)
        self.assertEqual(before, snapshot(self.root, self.seal_dir))

    def test_apply_from_match_pre_gives_all_match_post(self) -> None:
        self.do_seal()
        want = {r: sha(os.path.join(self.root, r)) for r in ("a.txt", "sub/n.txt")}
        self.reset_root_to_pre()
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 0, out)
        rc, out = self.verify()
        self.assertEqual(rc, 0, out)
        for r, h in want.items():
            self.assertEqual(sha(os.path.join(self.root, r)), h)
        self.assertFalse(os.path.exists(os.path.join(self.root, "c.txt")))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, "sub/n.txt")).st_mode),
                         0o755)

    def test_third_state_refuses_whole_restore(self) -> None:
        self.do_seal()
        self.reset_root_to_pre()
        write(os.path.join(self.root, "sub/n.txt"), "another session's edit\n")
        before = snapshot(self.root)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertIn("REFUSED", out)
        self.assertEqual(before, snapshot(self.root))

    def test_corrupt_blob_refuses(self) -> None:
        self.do_seal()
        self.reset_root_to_pre()
        blobs = os.path.join(self.seal_dir, "blobs")
        b = os.path.join(blobs, sorted(os.listdir(blobs))[0])
        os.chmod(b, 0o600)
        spit(b, "tamper", "a")
        before = snapshot(self.root)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertEqual(before, snapshot(self.root))

    def test_restore_fixes_mode_drift(self) -> None:
        self.do_seal()
        os.chmod(os.path.join(self.root, "a.txt"), 0o600)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 0, out)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, "a.txt")).st_mode),
                         0o644)


class TestApplyDiff(unittest.TestCase):
    """A decoy 'real' file under a temp dir stands in for a real project path; the diff names it
    by absolute path, the shape that makes a plain `patch` run touch the real tree."""

    def setUp(self) -> None:
        self.tmp = make_tmp("file-change-backup-apply-")
        self.decoy_root = os.path.join(self.tmp, "decoy-real-tree")
        self.decoy = os.path.join(self.decoy_root, "pkg", "x.py")
        self.base = os.path.join(self.tmp, "base")
        self.out = os.path.join(self.tmp, "out")
        old, new = "a = 1\nb = 2\nc = 3\n", "a = 1\nb = 20\nc = 3\n"
        self.new = new
        # The decoy already holds the POST state, as a real tree would after a first apply.
        write(self.decoy, new)
        write(os.path.join(self.base, "pkg", "x.py"), old)
        self.diff = os.path.join(self.tmp, "x.py.diff")
        spit(self.diff,
             "--- pre/pkg/x.py\t2000-01-01 10:00:00\n"
             "+++ %s\t2000-01-01 10:05:00\n"
             "@@ -1,3 +1,3 @@\n a = 1\n-b = 2\n+b = 20\n c = 3\n" % self.decoy, "w")
        self.prefix = self.decoy_root + "/"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_absolute_target_refused_and_decoy_untouched(self) -> None:
        before = snapshot(self.decoy_root, self.base)
        rc, out = run("applydiff", "--diff", self.diff, "--base", self.base, "--out",
                      self.out)
        self.assertEqual(rc, 2, out)
        self.assertIn("absolute diff target refused", out)
        self.assertEqual(before, snapshot(self.decoy_root, self.base))
        self.assertFalse(os.path.exists(os.path.join(self.out, "pkg", "x.py")))

    def test_strip_prefix_maps_and_applies_in_scratch(self) -> None:
        before = snapshot(self.decoy_root, self.base)
        rc, out = run("applydiff", "--diff", self.diff, "--base", self.base, "--out",
                      self.out, "--strip-prefix", self.prefix)
        self.assertEqual(rc, 0, out)
        self.assertIn("MAP  %s  ->  pkg/x.py" % self.decoy, out)
        self.assertEqual(slurp(os.path.join(self.out, "pkg", "x.py")), self.new)
        self.assertEqual(before, snapshot(self.decoy_root, self.base))

    def test_applied_twice_errors_and_reverses_nothing(self) -> None:
        rc, out = run("applydiff", "--diff", self.diff, "--base", self.base, "--out",
                      self.out, "--strip-prefix", self.prefix)
        self.assertEqual(rc, 0, out)
        before = snapshot(self.decoy_root, self.base, self.out)
        # (a) the same diff on a base that already carries it: the silent-reversal shape.
        out2 = os.path.join(self.tmp, "out2")
        rc, msg = run("applydiff", "--diff", self.diff, "--base", self.out, "--out", out2,
                      "--strip-prefix", self.prefix)
        self.assertNotEqual(rc, 0, msg)
        self.assertFalse(os.path.exists(os.path.join(out2, "pkg", "x.py")), msg)
        # (b) in place, base and out the same already-patched tree.
        rc, msg = run("applydiff", "--diff", self.diff, "--base", self.out, "--out",
                      self.out, "--strip-prefix", self.prefix)
        self.assertNotEqual(rc, 0, msg)
        # (c) again into the first out from the pristine base.
        rc, msg = run("applydiff", "--diff", self.diff, "--base", self.base, "--out",
                      self.out, "--strip-prefix", self.prefix)
        self.assertEqual(rc, 2, msg)
        self.assertEqual(before, snapshot(self.decoy_root, self.base, self.out))
        self.assertEqual(slurp(os.path.join(self.out, "pkg", "x.py")), self.new)

    def test_dotdot_escape_refused(self) -> None:
        d = os.path.join(self.tmp, "esc.diff")
        spit(d, "--- /dev/null\n+++ ../escaped.txt\n@@ -0,0 +1 @@\n+boom\n", "w")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 2, out)
        self.assertIn("'..' escape refused", out)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "escaped.txt")))

    def test_out_inside_git_worktree_refused_unless_given(self) -> None:
        repo = os.path.join(self.tmp, "repo")
        os.makedirs(repo)
        subprocess.run(["git", "init", "-q", repo], check=True, timeout=30)
        out = os.path.join(repo, "o")
        rc, msg = run("applydiff", "--diff", self.diff, "--base", self.base, "--out", out,
                      "--strip-prefix", self.prefix)
        self.assertEqual(rc, 2, msg)
        self.assertIn("git work tree", msg)
        self.assertFalse(os.path.exists(out))
        rc, msg = run("applydiff", "--diff", self.diff, "--base", self.base, "--out", out,
                      "--strip-prefix", self.prefix, "--allow-worktree", repo)
        self.assertEqual(rc, 0, msg)

    def test_new_file_and_all_or_nothing(self) -> None:
        d = os.path.join(self.tmp, "two.diff")
        spit(d,
             "--- /dev/null\n+++ pkg/new.py\n@@ -0,0 +1,2 @@\n+n = 1\n+m = 2\n"
             "--- pre/pkg/x.py\n+++ pkg/x.py\n@@ -1,3 +1,3 @@\n a = 1\n-b = 999\n+b = 7\n c = 3\n", "w")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 1, out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "pkg", "new.py")), out)
        d1 = os.path.join(self.tmp, "one.diff")
        spit(d1, "--- /dev/null\n+++ pkg/new.py\n@@ -0,0 +1,2 @@\n+n = 1\n+m = 2\n", "w")
        rc, out = run("applydiff", "--diff", d1, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 0, out)
        self.assertEqual(slurp(os.path.join(self.out, "pkg", "new.py")), "n = 1\nm = 2\n")
        # a new-file diff whose base already has the file is refused
        rc, out = run("applydiff", "--diff", d1, "--base", self.out, "--out",
                      os.path.join(self.tmp, "o3"))
        self.assertEqual(rc, 2, out)

    # ---- patch-phase guards and the case-variant target
    def test_partial_delete_diff_refused(self) -> None:
        """A delete diff (+++ /dev/null) that leaves content is a failure."""
        d = os.path.join(self.tmp, "del.diff")
        spit(d, "--- pkg/x.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a = 1\n-b = 2\n", "w")
        write(os.path.join(self.out, "pkg", "x.py"), "a = 1\nb = 2\nc = 3\n")
        before = snapshot(self.out, self.base)
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 1, out)
        self.assertIn("left content", out)
        self.assertEqual(before, snapshot(self.out, self.base))

    def test_fuzz_zero_rejects_drifted_context(self) -> None:
        """A hunk whose first context line no longer matches is refused (patch would
        place it with fuzz 1 or 2; seen with Apple patch 2.0-12u11)."""
        write(os.path.join(self.base, "pkg", "y.txt"), "l1\nl2\nl3\nl4\nl5\nl6\nl7\n")
        d = os.path.join(self.tmp, "fz.diff")
        spit(d, "--- pkg/y.txt\n+++ pkg/y.txt\n@@ -2,5 +2,5 @@\n XX\n l3\n l4\n-l5\n+L5\n l6\n",
             "w")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 1, out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "pkg", "y.txt")), out)

    def test_patch_modifying_its_input_is_refused(self) -> None:
        """patch must never touch the --base copy; a seam fault proves the check runs."""
        mod = load_module()
        real = mod._run_patch

        def evil(text, orig, work, n):
            r = real(text, orig, work, n)
            with open(orig, "a") as fh:
                fh.write("tampered\n")
            return r
        mod._run_patch = evil
        rc, out = call(mod, "applydiff", "--diff", self.diff, "--base", self.base, "--out",
                       self.out, "--strip-prefix", self.prefix)
        self.assertEqual(rc, 1, out)
        self.assertIn("MODIFIED its input", out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "pkg", "x.py")), out)

    @unittest.skipUnless(CASE_INSENSITIVE, "temp volume is case-sensitive")
    def test_case_variant_targets_refused(self) -> None:
        """Two sections naming pkg/x.py and PKG/X.py are one file on this volume."""
        d = os.path.join(self.tmp, "cv.diff")
        spit(d, "--- pkg/x.py\n+++ pkg/x.py\n@@ -1,3 +1,3 @@\n a = 1\n-b = 2\n+b = 20\n c = 3\n"
                "--- PKG/X.py\n+++ PKG/X.py\n@@ -1,3 +1,3 @@\n a = 1\n-b = 2\n+b = 30\n c = 3\n",
             "w")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 2, out)
        self.assertIn("two sections target", out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "pkg", "x.py")), out)


    def test_non_utf8_diff_refused_not_traceback(self) -> None:
        """A diff file with bytes that are not UTF-8 is refused (exit 2), one line."""
        d = os.path.join(self.tmp, "bad.diff")
        spit(d, b"--- pkg/x.py\n+++ pkg/x.py\n@@ -1 +1 @@\n-a = 1\n+a = \xff\xfe\n", "wb")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 2, out)
        self.assertIn("diff file is not valid UTF-8", out)
        self.assertNotIn("Traceback", out)
        self.assertFalse(os.path.exists(self.out), out)

    def test_strip_prefix_matches_whole_components_only(self) -> None:
        """--strip-prefix /abs/pre must map /abs/pre/f.py but not /abs/prex/f.py. A decoy
        base file x/f.py exists, so a plain string-prefix match would patch it, exit 0."""
        write(os.path.join(self.base, "f.py"), "k = 1\n")
        write(os.path.join(self.base, "x", "f.py"), "k = 1\n")
        hunk = "@@ -1 +1 @@\n-k = 1\n+k = 2\n"
        prefix = os.path.join(self.tmp, "abs", "pre")  # no trailing slash on purpose
        near = os.path.join(self.tmp, "abs", "prex", "f.py")
        d = os.path.join(self.tmp, "near.diff")
        spit(d, "--- f.py\n+++ %s\n%s" % (near, hunk), "w")
        before = snapshot(self.base)
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out,
                      "--strip-prefix", prefix)
        self.assertEqual(rc, 2, out)
        self.assertIn("absolute diff target refused", out)
        self.assertFalse(os.path.exists(self.out), out)
        self.assertEqual(before, snapshot(self.base))
        # The same prefix still maps a path that is under it.
        inside = os.path.join(prefix, "f.py")
        d2 = os.path.join(self.tmp, "inside.diff")
        spit(d2, "--- f.py\n+++ %s\n%s" % (inside, hunk), "w")
        rc, out = run("applydiff", "--diff", d2, "--base", self.base, "--out", self.out,
                      "--strip-prefix", prefix)
        self.assertEqual(rc, 0, out)
        self.assertIn("MAP  %s  ->  f.py" % inside, out)
        self.assertEqual(slurp(os.path.join(self.out, "f.py")), "k = 2\n")

    def test_git_style_prefixes_refused_with_hint(self) -> None:
        """a/ and b/ path prefixes are not stripped, so the diff names files the base does
        not have; the refusal says how to make a usable diff."""
        d = os.path.join(self.tmp, "ab.diff")
        spit(d, "--- a/pkg/x.py\n+++ b/pkg/x.py\n@@ -1,3 +1,3 @@\n a = 1\n-b = 2\n+b = 20\n c = 3\n",
             "w")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 2, out)
        self.assertIn("base has no b/pkg/x.py to patch", out)
        self.assertIn("git diff --no-prefix", out)
        self.assertFalse(os.path.exists(self.out), out)

    def test_out_file_keeps_base_file_mode(self) -> None:
        """The written file takes the base file's permission bits, not a default."""
        write(os.path.join(self.base, "tool.sh"), "echo a\n", 0o755)
        write(os.path.join(self.base, "conf.ini"), "k=1\n", 0o640)
        d = os.path.join(self.tmp, "modes.diff")
        spit(d, "--- tool.sh\n+++ tool.sh\n@@ -1 +1 @@\n-echo a\n+echo b\n"
                "--- conf.ini\n+++ conf.ini\n@@ -1 +1 @@\n-k=1\n+k=2\n", "w")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 0, out)
        for name, want in (("tool.sh", 0o755), ("conf.ini", 0o640)):
            got = stat.S_IMODE(os.stat(os.path.join(self.out, name)).st_mode)
            self.assertEqual(got, want, name)


class TestSealRestoreGuards(SealFixture):
    """One test per guard in seal, verify and restore; each guard is deleted in turn
    (a mutation run, see the README) and the matching test must go red."""

    def test_symlink_at_sealed_path_is_drift(self) -> None:
        """A symlink to an outside file holding the post bytes is not MATCH-POST."""
        self.do_seal()
        p = os.path.join(self.root, "a.txt")
        shutil.copyfile(p, os.path.join(self.ext, "a.txt"))
        os.unlink(p)
        os.symlink(os.path.join(self.ext, "a.txt"), p)
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       a.txt  (not a regular file", out)

    def test_directory_at_sealed_path_is_drift(self) -> None:
        """A directory where a file was sealed."""
        self.do_seal()
        os.unlink(os.path.join(self.root, "a.txt"))
        os.mkdir(os.path.join(self.root, "a.txt"))
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       a.txt", out)

    def test_pre_copy_mismatch_refused(self) -> None:
        """A pre copy edited after SHA256SUMS was written refuses the seal."""
        spit(os.path.join(self.pre, "a.txt"), "edited\n", "a")
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("pre copy does not match SHA256SUMS: a.txt", out)
        self.assertFalse(os.path.exists(self.seal_dir))

    def test_nonempty_seal_dir_refused(self) -> None:
        """An existing non-empty seal dir is never written into."""
        write(os.path.join(self.seal_dir, "keep.txt"), "mine\n")
        before = snapshot(self.seal_dir)
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("not empty", out)
        self.assertEqual(before, snapshot(self.seal_dir))

    def test_seal_out_symlink_into_root_refused(self) -> None:
        """A seal dir reached through a symlink that resolves inside root."""
        link = os.path.join(self.tmp, "sneaky")
        os.symlink(self.root, link)
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      os.path.join(link, "seal"), "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertFalse(os.path.exists(os.path.join(self.root, "seal")))

    def test_failed_reverify_exits_nonzero(self) -> None:
        """restore must return the re-verify's result. Fault: the installed file is
        changed right after its rename, so the re-verify deterministically finds DRIFT."""
        self.do_seal()
        self.reset_root_to_pre()
        mod = load_module()
        real = mod._install

        def install_then_damage(tmp, path):
            real(tmp, path)
            if path.endswith("a.txt"):
                with open(path, "a") as fh:
                    fh.write("damage\n")
        mod._install = install_then_damage
        rc, out = call(mod, "restore", "--root", self.root, "--seal", self.seal_dir,
                       "--apply")
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       a.txt", out)

    def test_file_changed_between_plan_and_write_stops(self) -> None:
        """Each file is re-checked just before its write. Fault: installing a.txt also
        plants another session's edit at sub/n.txt, which is planned later."""
        self.do_seal()
        self.reset_root_to_pre()
        mod = load_module()
        real = mod._install
        intruder = os.path.join(self.root, "sub", "n.txt")

        def install_and_intrude(tmp, path):
            real(tmp, path)
            if path.endswith("a.txt"):
                write(intruder, "another session\n")
        mod._install = install_and_intrude
        rc, out = call(mod, "restore", "--root", self.root, "--seal", self.seal_dir,
                       "--apply")
        self.assertEqual(rc, 1, out)
        self.assertIn("STOPPED, sub/n.txt changed since planning", out)
        self.assertEqual(slurp(intruder), "another session\n")

    def test_copy_hashed_before_install(self) -> None:
        """A copy that does not hash to its blob is never installed."""
        self.do_seal()
        self.reset_root_to_pre()
        mod = load_module()

        def bad_copy(src, dst):
            with open(dst, "w") as fh:
                fh.write("wrong bytes\n")
        mod._copy_blob = bad_copy
        rc, out = call(mod, "restore", "--root", self.root, "--seal", self.seal_dir,
                       "--apply")
        self.assertEqual(rc, 1, out)
        self.assertEqual(slurp(os.path.join(self.root, "a.txt")), "alpha\none\n")
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".file-change-backup")], [])

    def test_restore_symlinked_parent_refused(self) -> None:
        """root/sub a symlink to an outside dir; nothing is written outside."""
        self.do_seal()
        self.reset_root_to_pre()
        shutil.rmtree(os.path.join(self.root, "sub"))
        subx = os.path.join(self.ext, "subx")
        write(os.path.join(subx, "b.txt"), "bravo\n")
        os.symlink(subx, os.path.join(self.root, "sub"))
        before = snapshot(self.root, self.ext)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertIn("escapes root through a symlink", out)
        self.assertFalse(os.path.exists(os.path.join(subx, "n.txt")))
        self.assertEqual(before, snapshot(self.root, self.ext))

    def test_file_changed_while_sealing_refused(self) -> None:
        """The source is re-hashed after its blob copy. Fault: the copy seam edits
        the source right after copying it."""
        mod = load_module()
        real = mod._copy_blob

        def copy_then_edit(src, dst):
            real(src, dst)
            with open(src, "a") as fh:
                fh.write("late edit\n")
        mod._copy_blob = copy_then_edit
        rc, out = call(mod, "seal", "--root", self.root, "--pre", self.pre, "--out",
                       self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("changed while sealing", out)
        self.assertFalse(os.path.exists(os.path.join(self.seal_dir, "manifest.json")))


class TestManifestTrust(SealFixture):
    """The manifest is not a trust root: every field and blob is checked."""

    def test_sidecar_written_and_sha_printed(self) -> None:
        out = self.do_seal()
        digest = sha(os.path.join(self.seal_dir, "manifest.json"))
        self.assertEqual(slurp(os.path.join(self.seal_dir, "manifest.sha256")),
                         "%s  manifest.json\n" % digest)
        self.assertIn("manifest sha256 %s" % digest, out)
        self.assertEqual(self.manifest()["file_count"], 3)
        rc, out = self.verify()
        self.assertEqual(rc, 0, out)
        self.assertIn("manifest sha256 %s (matches manifest.sha256" % digest, out)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir)
        self.assertIn("manifest sha256 %s" % digest, out)

    def test_manifest_edit_without_sidecar_refused(self) -> None:
        """An edit that passes every other check (mode moved to match a chmod) is caught
        by the sidecar alone."""
        self.do_seal()
        os.chmod(os.path.join(self.root, "a.txt"), 0o600)

        def fn(m):
            for e in m["files"]:
                if e["path"] == "a.txt":
                    e["mode"] = "0600"
        edit_manifest(self.seal_dir, fn, sidecar=False)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("does not match manifest.sha256", out)

    def test_missing_sidecar_refused(self) -> None:
        self.do_seal()
        p = os.path.join(self.seal_dir, "manifest.sha256")
        os.chmod(p, 0o644)
        os.unlink(p)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("no manifest.sha256", out)

    def test_post_hash_without_blob_refused(self) -> None:
        """post_sha256 edited to a drifted file's sha, sidecar rewritten to match."""
        self.do_seal()
        p = os.path.join(self.root, "a.txt")
        spit(p, "drifted\n", "w")
        new = sha(p)

        def fn(m):
            for e in m["files"]:
                if e["path"] == "a.txt":
                    e["post_sha256"], e["size"] = new, os.path.getsize(p)
        edit_manifest(self.seal_dir, fn)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("blob missing or corrupt for a.txt", out)

    def test_corrupt_blob_refuses_verify(self) -> None:
        """A blob edited while the tree is untouched; verify refuses."""
        self.do_seal()
        blob = os.path.join(self.seal_dir, "blobs", sha(os.path.join(self.root, "a.txt")))
        os.chmod(blob, 0o600)
        spit(blob, "tamper", "a")
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("blob missing or corrupt for a.txt", out)

    def _bad_mode(self, how: str) -> Tuple[int, str]:
        """Seal, set a.txt mode 0600 on disk, make the manifest's mode null/absent/junk."""
        self.do_seal()
        os.chmod(os.path.join(self.root, "a.txt"), 0o600)

        def fn(m):
            for e in m["files"]:
                if e["path"] == "a.txt":
                    if how == "null":
                        e["mode"] = None
                    elif how == "missing":
                        del e["mode"]
                    else:
                        e["mode"] = "rwx"
        edit_manifest(self.seal_dir, fn)
        return self.verify()

    def test_mode_null_refused(self) -> None:
        rc, out = self._bad_mode("null")
        self.assertEqual(rc, 2, out)
        self.assertIn("bad mode for a.txt", out)

    def test_mode_missing_refused(self) -> None:
        rc, out = self._bad_mode("missing")
        self.assertEqual(rc, 2, out)
        self.assertIn("has no mode field", out)

    def test_mode_junk_refused(self) -> None:
        rc, out = self._bad_mode("junk")
        self.assertEqual(rc, 2, out)
        self.assertIn("bad mode for a.txt", out)

    def test_dropped_entry_refused_by_count(self) -> None:
        """An entry dropped, sidecar rewritten, recorded count left as sealed."""
        self.do_seal()
        spit(os.path.join(self.root, "a.txt"), "drifted\n", "w")
        edit_manifest(self.seal_dir, lambda m: m["files"].pop(0))
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("recorded file_count 3", out)

    def test_full_rewrite_caught_only_by_expect_sha(self) -> None:
        """The stated limit: manifest, count and sidecar all rewritten. Plain verify cannot
        see it; --expect-manifest-sha with the value seal printed refuses it."""
        out = self.do_seal()
        held = sha(os.path.join(self.seal_dir, "manifest.json"))
        self.assertIn(held, out)
        spit(os.path.join(self.root, "a.txt"), "drifted\n", "w")
        edit_manifest(self.seal_dir, lambda m: m["files"].pop(0), recount=True)
        rc, out = self.verify()
        self.assertEqual(rc, 0, out)  # the limit, recorded as behaviour
        rc, out = self.verify("--expect-manifest-sha", held)
        self.assertEqual(rc, 2, out)
        self.assertIn("is not the expected", out)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply",
                      "--expect-manifest-sha", held)
        self.assertEqual(rc, 2, out)

    def test_expect_sha_match_passes(self) -> None:
        self.do_seal()
        held = sha(os.path.join(self.seal_dir, "manifest.json"))
        rc, out = self.verify("--expect-manifest-sha", held)
        self.assertEqual(rc, 0, out)
        self.assertIn("and --expect-manifest-sha", out)

    def test_duplicate_path_refused(self) -> None:
        """A path listed twice, sidecar and count rewritten to match."""
        self.do_seal()
        edit_manifest(self.seal_dir, lambda m: m["files"].append(dict(m["files"][0])),
                      recount=True)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("duplicate path in manifest: a.txt", out)

    def test_bad_post_hash_shape_refused(self) -> None:
        """A post hash that is neither 64 hex nor DELETED."""
        self.do_seal()

        def fn(m):
            m["files"][0]["post_sha256"] = "zz"
        edit_manifest(self.seal_dir, fn)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("bad post_sha256 for a.txt", out)

    def test_noncanonical_path_refused(self) -> None:
        self.do_seal()

        def fn(m):
            m["files"][0]["path"] = "./a.txt"
        edit_manifest(self.seal_dir, fn)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("non-canonical path", out)


class TestClassifiedErrors(SealFixture):
    """Errors are classified, never tracebacks."""

    def test_parent_replaced_by_file_is_drift(self) -> None:
        """root/sub (holding sealed sub/n.txt) is now a regular file."""
        self.do_seal()
        shutil.rmtree(os.path.join(self.root, "sub"))
        write(os.path.join(self.root, "sub"), "i am a file\n")
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       sub/n.txt", out)
        self.assertNotIn("Traceback", out)

    def test_bad_manifest_restore_writes_nothing(self) -> None:
        """A hand-edited mode on the LAST file refuses before the first write."""
        self.do_seal()
        self.reset_root_to_pre()

        def fn(m):
            for e in m["files"]:
                if e["path"] == "sub/n.txt":
                    e["mode"] = None
        edit_manifest(self.seal_dir, fn)
        before = snapshot(self.root)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertNotIn("Traceback", out)
        self.assertEqual(before, snapshot(self.root))

    def test_write_error_is_classified(self) -> None:
        """An OSError during a restore write is one STOPPED line and exit 1."""
        self.do_seal()
        self.reset_root_to_pre()
        mod = load_module()

        def denied(tmp, path):
            raise PermissionError(13, "Permission denied", path)
        mod._install = denied
        rc, out = call(mod, "restore", "--root", self.root, "--seal", self.seal_dir,
                       "--apply")
        self.assertEqual(rc, 1, out)
        self.assertIn("STOPPED on an error while writing: PermissionError", out)
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".file-change-backup")], [])


class TestHardlinks(SealFixture):
    """Hardlinks are recorded, reported and never written through."""

    def test_seal_records_nlink(self) -> None:
        os.link(os.path.join(self.root, "sub/n.txt"), os.path.join(self.ext, "n-link"))
        self.do_seal()
        by = {e["path"]: e for e in self.manifest()["files"]}
        self.assertEqual(by["a.txt"]["nlink"], 1)
        self.assertEqual(by["sub/n.txt"]["nlink"], 2)
        self.assertIsNone(by["c.txt"]["nlink"])

    def test_verify_reports_hardlink(self) -> None:
        self.do_seal()
        os.link(os.path.join(self.root, "a.txt"), os.path.join(self.ext, "a-link"))
        rc, out = self.verify()
        self.assertEqual(rc, 0, out)
        self.assertIn("MATCH-POST  a.txt  (hardlinked: nlink 2, sealed 1)", out)

    def test_restore_refuses_chmod_through_hardlink(self) -> None:
        """MODE-DRIFT on a file hardlinked to an outside file."""
        self.do_seal()
        shared = os.path.join(self.ext, "shared.txt")
        os.link(os.path.join(self.root, "a.txt"), shared)
        os.chmod(shared, 0o600)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertIn("hardlinked file(s) would be written through: a.txt (nlink 2)", out)
        self.assertEqual(stat.S_IMODE(os.stat(shared).st_mode), 0o600)

    def test_restore_refuses_copy_over_hardlink(self) -> None:
        self.do_seal()
        self.reset_root_to_pre()
        shared = os.path.join(self.ext, "shared.txt")
        os.link(os.path.join(self.root, "a.txt"), shared)
        before = snapshot(self.root, self.ext)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertEqual(before, snapshot(self.root, self.ext))


@unittest.skipUnless(CASE_INSENSITIVE, "temp volume is case-sensitive")
class TestCaseInsensitiveVolume(SealFixture):
    """Case-insensitive volumes (APFS default) fold case; identity and exact
    on-disk spelling, not path strings, decide what a path names."""

    def test_seal_out_case_variant_of_root_refused(self) -> None:
        """--out t/ROOT/seal with --root t/root."""
        variant = os.path.join(self.tmp, "ROOT", "seal")
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out", variant,
                      "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("inside root", out)
        self.assertNotIn("seal", os.listdir(self.root))

    def test_case_rename_is_drift(self) -> None:
        """mv a.txt A.txt (via a temp name); verify DRIFT and restore refuses."""
        self.do_seal()
        os.rename(os.path.join(self.root, "a.txt"), os.path.join(self.root, "tmp-x"))
        os.rename(os.path.join(self.root, "tmp-x"), os.path.join(self.root, "A.txt"))
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       a.txt  (on-disk name 'A.txt' differs", out)
        before = snapshot(self.root)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertEqual(before, snapshot(self.root))

    def test_parent_case_rename_is_drift(self) -> None:
        self.do_seal()
        os.rename(os.path.join(self.root, "sub"), os.path.join(self.root, "tmp-x"))
        os.rename(os.path.join(self.root, "tmp-x"), os.path.join(self.root, "SUB"))
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       sub/n.txt  (on-disk name 'SUB' differs", out)

    def test_extra_path_other_case_refused(self) -> None:
        """An extra path spelled SUB/N.TXT is refused, never recorded as spelled."""
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "SUB/N.TXT")
        self.assertEqual(rc, 2, out)
        self.assertIn("differs from sealed spelling", out)
        self.assertFalse(os.path.exists(os.path.join(self.seal_dir, "manifest.json")))

    def test_case_variant_duplicate_in_manifest_refused(self) -> None:
        """a.txt and A.txt both listed (sidecar and count rewritten)."""
        self.do_seal()

        def fn(m):
            e = dict(m["files"][0])
            e["path"] = "A.txt"
            m["files"].append(e)
        edit_manifest(self.seal_dir, fn, recount=True)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("duplicate path in manifest: A.txt", out)


class TestRootMustExist(SealFixture):
    """verify and restore refuse a --root that is not an existing directory, instead of
    reporting FAIL or creating the directory."""

    def test_verify_missing_root_refused(self) -> None:
        self.do_seal()
        typo = os.path.join(self.tmp, "TYPO")
        rc, out = run("verify", "--root", typo, "--seal", self.seal_dir)
        self.assertEqual(rc, 2, out)
        self.assertIn("root is not a directory", out)
        self.assertFalse(os.path.exists(typo))

    def test_restore_missing_root_creates_nothing(self) -> None:
        """A seal of new files only: against a missing root every file looks 'absent as
        before', so without the check restore --apply would create the root and the files."""
        self.reset_root_to_pre()
        write(os.path.join(self.root, "sub/n.txt"), "november\n")
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 0, out)
        typo = os.path.join(self.tmp, "TYPO")
        rc, out = run("restore", "--root", typo, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)
        self.assertIn("root is not a directory", out)
        self.assertFalse(os.path.exists(typo), out)

    def test_root_that_is_a_file_refused(self) -> None:
        self.do_seal()
        afile = os.path.join(self.tmp, "afile")
        write(afile, "x\n")
        for cmd in (("verify",), ("restore", "--apply")):
            rc, out = run(cmd[0], "--root", afile, "--seal", self.seal_dir, *cmd[1:])
            self.assertEqual(rc, 2, out)


class TestInputGuards(SealFixture):
    """Inputs that used to be able to crash or slip through: non-UTF-8 files, an empty
    pre list, fold collisions and the --expect-manifest-sha format."""

    def test_non_utf8_sha256sums_refused_not_traceback(self) -> None:
        spit(os.path.join(self.pre, "SHA256SUMS"), b"\xff\xfe\n", "wb")
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("SHA256SUMS is not valid UTF-8", out)
        self.assertNotIn("Traceback", out)
        self.assertFalse(os.path.exists(self.seal_dir))

    def test_non_utf8_sidecar_refused_not_traceback(self) -> None:
        self.do_seal()
        side = os.path.join(self.seal_dir, "manifest.sha256")
        os.chmod(side, 0o644)
        spit(side, b"\xff\xfe\n", "wb")
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("malformed", out)
        self.assertNotIn("Traceback", out)

    def test_empty_sha256sums_refused(self) -> None:
        """An extra path is given, so only the empty-list check can refuse this seal."""
        for body in ("", "\n  \n"):
            spit(os.path.join(self.pre, "SHA256SUMS"), body, "w")
            rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                          self.seal_dir, "sub/n.txt")
            self.assertEqual(rc, 2, out)
            self.assertIn("lists no files", out)
            self.assertFalse(os.path.exists(self.seal_dir))

    def test_fold_collision_helper_refuses(self) -> None:
        """Two spellings of one name cannot be reached through the CLI on a
        case-insensitive volume, so the helper is called directly."""
        mod = load_module()
        mod._check_fold_collisions({"a.txt": {}, "b.txt": {}})  # no collision: no error
        with self.assertRaises(mod.Refused) as cm:
            mod._check_fold_collisions({"a.txt": {}, "A.txt": {}})
        self.assertIn("two paths name one file", str(cm.exception))

    def test_seal_runs_the_fold_collision_check(self) -> None:
        """seal must call the helper: a stand-in that always refuses makes seal refuse."""
        mod = load_module()

        def always(entries):
            raise mod.Refused("sentinel: collision check was called")
        mod._check_fold_collisions = always
        rc, out = call(mod, "seal", "--root", self.root, "--pre", self.pre, "--out",
                       self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("sentinel", out)
        self.assertFalse(os.path.exists(os.path.join(self.seal_dir, "manifest.json")))

    def test_expect_sha_must_be_64_hex(self) -> None:
        self.do_seal()
        rc, out = self.verify("--expect-manifest-sha", "xyz")
        self.assertEqual(rc, 2, out)
        self.assertIn("64 hex characters", out)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir,
                      "--expect-manifest-sha", "ab" * 31)
        self.assertEqual(rc, 2, out)
        self.assertIn("64 hex characters", out)

    def test_expect_sha_ignores_case_and_surrounding_space(self) -> None:
        self.do_seal()
        held = sha(os.path.join(self.seal_dir, "manifest.json"))
        rc, out = self.verify("--expect-manifest-sha", "  " + held.upper() + " ")
        self.assertEqual(rc, 0, out)


class TestEntryFieldGuards(SealFixture):
    """Each manifest field is validated on its own. The sidecar is rewritten to match the
    edit, so the field check is the only thing left that can refuse the manifest."""

    def _fresh(self) -> None:
        """Start from a new fixture (for loops over several bad values)."""
        self.tearDown()
        self.setUp()

    def _refuse(self, fn: Callable[[dict], None], text: str) -> None:
        """Seal, apply fn to the manifest, and require verify and restore to refuse."""
        self.do_seal()
        edit_manifest(self.seal_dir, fn)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn(text, out)
        rc, out = run("restore", "--root", self.root, "--seal", self.seal_dir, "--apply")
        self.assertEqual(rc, 2, out)

    def _entry_edit(self, path: str, **fields) -> Callable[[dict], None]:
        """Input: an entry path and field values. Output: an editor for edit_manifest."""
        def fn(m):
            for e in m["files"]:
                if e["path"] == path:
                    e.update(fields)
        return fn

    def test_bad_pre_hash_shape_refused(self) -> None:
        for bad in ("zz", "ABSENTX", None, 7):
            with self.subTest(bad=bad):
                self._fresh()
                self._refuse(self._entry_edit("a.txt", pre_sha256=bad),
                             "bad pre_sha256 for a.txt")

    def test_absent_before_and_deleted_after_refused(self) -> None:
        """A new file (pre ABSENT) turned into 'deleted' names no file at all."""
        self._refuse(self._entry_edit("sub/n.txt", post_sha256="DELETED", mode=None,
                                      size=None, nlink=None),
                     "ABSENT before and DELETED after")

    def test_bad_nlink_refused(self) -> None:
        for bad in (0, -1, "2", True, None, 1.5):
            with self.subTest(bad=bad):
                self._fresh()
                self._refuse(self._entry_edit("a.txt", nlink=bad), "bad nlink for a.txt")

    def test_bad_size_refused(self) -> None:
        for bad in (-1, "5", True, None):
            with self.subTest(bad=bad):
                self._fresh()
                self._refuse(self._entry_edit("a.txt", size=bad), "bad size for a.txt")

    def test_size_that_disagrees_with_blob_refused(self) -> None:
        """The size field is cross-checked against the blob it describes."""
        self.do_seal()
        size = {e["path"]: e["size"] for e in self.manifest()["files"]}["a.txt"]
        self._fresh()
        self._refuse(self._entry_edit("a.txt", size=size + 1),
                     "blob missing or corrupt for a.txt")

    def test_deleted_entry_with_extra_fields_refused(self) -> None:
        self._refuse(self._entry_edit("c.txt", mode="0644"),
                     "is DELETED but carries mode/size/nlink")


if __name__ == "__main__":
    unittest.main(verbosity=2)
