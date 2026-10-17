#!/usr/bin/env python3
"""Tests for roundseal.py. Most tests drive the real CLI in a subprocess (the path a
caller uses); a few load the module in-process to inject a deterministic fault at a named
seam (_copy_blob, _install, _run_patch), standing in for a race no scenario can time.
Every test works only in temp dirs.

ROUNDSEAL_MODULE=<path> points the suite at another copy (a stub or a mutant) so the
mutation runs can show each test turning red. 
Round 2 adds the classes below TestApplyDiff; their docstrings cite the independent
check's finding and mutant ids.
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
from typing import Callable, Dict, Tuple

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE = os.environ.get("ROUNDSEAL_MODULE", os.path.join(HERE, "roundseal.py"))


def run(*args: str) -> Tuple[int, str]:
    """Input: CLI args. Output: (exit code, combined stdout+stderr) of the real CLI."""
    r = subprocess.run([sys.executable, "-B", MODULE] + list(args), capture_output=True,
                       text=True, timeout=120)
    return r.returncode, r.stdout + r.stderr


def load_module():
    """Input: none. Output: a fresh in-process copy of MODULE (stub or mutant included),
    so a test can replace one seam on it without touching any other test."""
    spec = importlib.util.spec_from_file_location("roundseal_under_test", MODULE)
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
    check is left to refuse it (otherwise a mutant of that check hides behind another)."""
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


def _measure_case_insensitive() -> bool:
    """Input: none. Output: True when the temp volume folds case (APFS default here)."""
    d = tempfile.mkdtemp(prefix="roundseal-case-")
    try:
        open(os.path.join(d, "probe.txt"), "w").close()
        return os.path.exists(os.path.join(d, "PROBE.TXT"))
    finally:
        shutil.rmtree(d, ignore_errors=True)


CASE_INSENSITIVE = _measure_case_insensitive()


class Round(unittest.TestCase):
    """A small synthetic round: pre has a, b, c; the round edits a, deletes c and
    creates n (given as an extra path). b is untouched."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="roundseal-test-")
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
        """Seal the round; assert success; return output."""
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 0, out)
        return out

    def verify(self, *extra: str) -> Tuple[int, str]:
        """Run verify on this round's root and seal."""
        return run("verify", "--root", self.root, "--seal", self.seal_dir, *extra)

    def reset_root_to_pre(self) -> None:
        """Put root back in the pre state (the 11:08 reversal, in miniature)."""
        shutil.rmtree(self.root)
        shutil.copytree(self.pre, self.root)
        os.unlink(os.path.join(self.root, "SHA256SUMS"))

    def manifest(self) -> dict:
        """The sealed manifest as an object."""
        return json.loads(slurp(os.path.join(self.seal_dir, "manifest.json")))


class TestSealVerify(Round):
    def test_untouched_tree_all_match_post(self) -> None:
        out = self.do_seal()
        self.assertIn("roundseal seal: 3 files", out)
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

    def test_reverted_round_is_match_pre(self) -> None:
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
        write_seal_files(self.seal_dir, {"tool": "roundseal", "format": 2,
                                         "file_count": 0, "files": []})
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("lists no files", out)


class TestRestore(Round):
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
    by absolute path, exactly the shape of the round-7 diffs."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="roundseal-apply-")
        self.decoy_root = os.path.join(self.tmp, "decoy-real-tree")
        self.decoy = os.path.join(self.decoy_root, "pkg", "x.py")
        self.base = os.path.join(self.tmp, "base")
        self.out = os.path.join(self.tmp, "out")
        old, new = "a = 1\nb = 2\nc = 3\n", "a = 1\nb = 20\nc = 3\n"
        self.new = new
        # The decoy already holds the POST state, as the real tree did at 11:08.
        write(self.decoy, new)
        write(os.path.join(self.base, "pkg", "x.py"), old)
        self.diff = os.path.join(self.tmp, "x.py.diff")
        spit(self.diff,
             "--- pre/pkg/x.py\t2026-10-12 10:00:00\n"
             "+++ %s\t2026-10-12 10:05:00\n"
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
        # (a) the same diff on a base that already carries it: the 11:08 shape.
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

    # ---- round 2: survivors MM, MI, MY and the case-variant target
    def test_partial_delete_diff_refused(self) -> None:
        """MM: a delete diff (+++ /dev/null) that leaves content is a failure."""
        d = os.path.join(self.tmp, "del.diff")
        spit(d, "--- pkg/x.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a = 1\n-b = 2\n", "w")
        write(os.path.join(self.out, "pkg", "x.py"), "a = 1\nb = 2\nc = 3\n")
        before = snapshot(self.out, self.base)
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 1, out)
        self.assertIn("left content", out)
        self.assertEqual(before, snapshot(self.out, self.base))

    def test_fuzz_zero_rejects_drifted_context(self) -> None:
        """MI: a hunk whose first context line no longer matches is refused (patch would
        place it with fuzz 1 or 2; measured on Apple patch 2.0-12u11)."""
        write(os.path.join(self.base, "pkg", "y.txt"), "l1\nl2\nl3\nl4\nl5\nl6\nl7\n")
        d = os.path.join(self.tmp, "fz.diff")
        spit(d, "--- pkg/y.txt\n+++ pkg/y.txt\n@@ -2,5 +2,5 @@\n XX\n l3\n l4\n-l5\n+L5\n l6\n",
             "w")
        rc, out = run("applydiff", "--diff", d, "--base", self.base, "--out", self.out)
        self.assertEqual(rc, 1, out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "pkg", "y.txt")), out)

    def test_patch_modifying_its_input_is_refused(self) -> None:
        """MY: patch must never touch the --base copy; a seam fault proves the check runs."""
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


class TestSurvivors(Round):
    """Round 2, RS2-3: one test per checker survivor in seal/verify/restore (MD, MG, MH,
    MA, MB, ME, MO, MP, MX, MT); each fails under its mutant (proofs/mutations2.txt)."""

    def test_symlink_at_sealed_path_is_drift(self) -> None:
        """MD (B1): a symlink to an outside file holding the post bytes is not MATCH-POST."""
        self.do_seal()
        p = os.path.join(self.root, "a.txt")
        shutil.copyfile(p, os.path.join(self.ext, "a.txt"))
        os.unlink(p)
        os.symlink(os.path.join(self.ext, "a.txt"), p)
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       a.txt  (not a regular file", out)

    def test_directory_at_sealed_path_is_drift(self) -> None:
        """MD (B4a): a directory where a file was sealed."""
        self.do_seal()
        os.unlink(os.path.join(self.root, "a.txt"))
        os.mkdir(os.path.join(self.root, "a.txt"))
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       a.txt", out)

    def test_pre_copy_mismatch_refused(self) -> None:
        """MG (E3): a pre copy edited after SHA256SUMS was written refuses the seal."""
        spit(os.path.join(self.pre, "a.txt"), "edited\n", "a")
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("pre copy does not match SHA256SUMS: a.txt", out)
        self.assertFalse(os.path.exists(self.seal_dir))

    def test_nonempty_seal_dir_refused(self) -> None:
        """MH (E4): an existing non-empty seal dir is never written into."""
        write(os.path.join(self.seal_dir, "keep.txt"), "mine\n")
        before = snapshot(self.seal_dir)
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("not empty", out)
        self.assertEqual(before, snapshot(self.seal_dir))

    def test_seal_out_symlink_into_root_refused(self) -> None:
        """MT (E2): a seal dir reached through a symlink that resolves inside root."""
        link = os.path.join(self.tmp, "sneaky")
        os.symlink(self.root, link)
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      os.path.join(link, "seal"), "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertFalse(os.path.exists(os.path.join(self.root, "seal")))

    def test_failed_reverify_exits_nonzero(self) -> None:
        """MA: restore must return the re-verify's result. Fault: the installed file is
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
        """MB: each file is re-checked just before its write. Fault: installing a.txt also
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
        """Round 2: a copy that does not hash to its blob is never installed."""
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
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".roundseal")], [])

    def test_restore_symlinked_parent_refused(self) -> None:
        """ME (C3): root/sub a symlink to an outside dir; nothing is written outside."""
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
        """MX: the source is re-hashed after its blob copy. Fault: the copy seam edits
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


class TestManifestTrust(Round):
    """RS2-2: the manifest is not a trust root (B5a, B5b, B6, B7, B14, B15, MO, MP)."""

    def test_sidecar_written_and_sha_printed(self) -> None:
        out = self.do_seal()
        digest = sha(os.path.join(self.seal_dir, "manifest.json"))
        self.assertEqual(slurp(os.path.join(self.seal_dir, "manifest.sha256")),
                         "%s  manifest.json\n" % digest)
        self.assertIn("manifest sha256 %s" % digest, out)
        self.assertEqual(self.manifest()["file_count"], 3)
        rc, out = self.verify()
        self.assertEqual(rc, 0, out)
        self.assertIn("manifest sha256 %s (matches manifest.sha256" % digest, out)  # B15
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
        """B5a: post_sha256 edited to a drifted file's sha, sidecar rewritten to match."""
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
        """B6: a blob edited while the tree is untouched; verify refuses."""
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
        rc, out = self._bad_mode("null")  # B5b
        self.assertEqual(rc, 2, out)
        self.assertIn("bad mode for a.txt", out)

    def test_mode_missing_refused(self) -> None:
        rc, out = self._bad_mode("missing")  # B14
        self.assertEqual(rc, 2, out)
        self.assertIn("has no mode field", out)

    def test_mode_junk_refused(self) -> None:
        rc, out = self._bad_mode("junk")
        self.assertEqual(rc, 2, out)
        self.assertIn("bad mode for a.txt", out)

    def test_dropped_entry_refused_by_count(self) -> None:
        """B7: an entry dropped, sidecar rewritten, recorded count left as sealed."""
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
        """MO (B8): a path listed twice, sidecar and count rewritten to match."""
        self.do_seal()
        edit_manifest(self.seal_dir, lambda m: m["files"].append(dict(m["files"][0])),
                      recount=True)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("duplicate path in manifest: a.txt", out)

    def test_bad_post_hash_shape_refused(self) -> None:
        """MP: a post hash that is neither 64 hex nor DELETED."""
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


class TestClassifiedErrors(Round):
    """RS2-4: errors are classified, never tracebacks (B4b, C6)."""

    def test_parent_replaced_by_file_is_drift(self) -> None:
        """B4b: root/sub (holding sealed sub/n.txt) is now a regular file."""
        self.do_seal()
        shutil.rmtree(os.path.join(self.root, "sub"))
        write(os.path.join(self.root, "sub"), "i am a file\n")
        rc, out = self.verify()
        self.assertEqual(rc, 1, out)
        self.assertIn("DRIFT       sub/n.txt", out)
        self.assertNotIn("Traceback", out)

    def test_bad_manifest_restore_writes_nothing(self) -> None:
        """C6: a hand-edited mode on the LAST file refuses before the first write."""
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
        self.assertEqual([n for n in os.listdir(self.root) if n.startswith(".roundseal")], [])


class TestHardlinks(Round):
    """RS2-5: hardlinks are recorded, reported and never written through (C4)."""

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
        """C4: MODE-DRIFT on a file hardlinked to an outside file."""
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
class TestCaseInsensitiveVolume(Round):
    """RS2-1 (E1, B3, E10, B8b): this machine's volumes fold case; identity and exact
    on-disk spelling, not path strings, decide what a path names."""

    def test_seal_out_case_variant_of_root_refused(self) -> None:
        """E1: --out t/ROOT/seal with --root t/root."""
        variant = os.path.join(self.tmp, "ROOT", "seal")
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out", variant,
                      "sub/n.txt")
        self.assertEqual(rc, 2, out)
        self.assertIn("inside root", out)
        self.assertNotIn("seal", os.listdir(self.root))

    def test_case_rename_is_drift(self) -> None:
        """B3: mv a.txt A.txt (via a temp name); verify DRIFT and restore refuses."""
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
        """E10: an extra path spelled SUB/N.TXT is refused, never recorded as spelled."""
        rc, out = run("seal", "--root", self.root, "--pre", self.pre, "--out",
                      self.seal_dir, "SUB/N.TXT")
        self.assertEqual(rc, 2, out)
        self.assertIn("differs from sealed spelling", out)
        self.assertFalse(os.path.exists(os.path.join(self.seal_dir, "manifest.json")))

    def test_case_variant_duplicate_in_manifest_refused(self) -> None:
        """B8b/C5: a.txt and A.txt both listed (sidecar and count rewritten)."""
        self.do_seal()

        def fn(m):
            e = dict(m["files"][0])
            e["path"] = "A.txt"
            m["files"].append(e)
        edit_manifest(self.seal_dir, fn, recount=True)
        rc, out = self.verify()
        self.assertEqual(rc, 2, out)
        self.assertIn("duplicate path in manifest: A.txt", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
