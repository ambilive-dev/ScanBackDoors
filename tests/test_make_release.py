# -*- coding: utf-8 -*-
"""tools/make_release.py - the release ritual as a command instead of as a habit.

The release assets of this project were assembled by hand up to v3.4, which is how a
promised sha256sums.txt can lag the release it belongs to. What is checked here is the
part that a person used to do by eye:

  * the bundle carries the code a user actually runs (engines/, the shipped tools, the
    whitelist) and none of what a release note promises is absent (tests/, .github/);
  * the same ref builds the same bytes - the property that makes a published sha256
    checkable years later;
  * the sums file is the exact one line every release has carried;
  * a file the ref no longer holds REFUSES the build instead of shipping a thinner
    bundle;
  * the tool reaches no network and imports no third-party name - --upload shells out
    to gh, and only when a tag is named.

Skipped where git is not on PATH (the python:3.x-slim containers of the floor jobs
mount the checkout but carry no git to ask it anything): everything that builds a ref.
What the tool may import and what it declares it ships do not need git, and run there.
"""

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402

sys.path.insert(0, os.path.join(h.REPO, "tools"))
import make_release as mr  # noqa: E402

STD_LIB_ONLY = {"argparse", "hashlib", "io", "os", "re", "shutil", "subprocess",
                "sys", "zipfile"}


def have_git():
    """Whether git can be asked anything. The python:3.x-slim containers of the floor
    jobs mount the checkout - so .git is there - but carry no git binary to ask it, and
    the answer must be "skip", not an error out of the class decorator."""
    if not os.path.isdir(os.path.join(h.REPO, ".git")):
        return False
    if not shutil.which("git"):
        return False
    try:
        return subprocess.call(["git", "--version"], stdout=subprocess.DEVNULL) == 0
    except OSError:
        return False


def a_ref():
    """A ref to build: the v3.4 tag if this checkout has it, else the commit it is on."""
    proc = subprocess.Popen(["git", "-C", h.REPO, "rev-parse", "--verify", "--quiet",
                             "v3.4^{commit}"], stdout=subprocess.PIPE,
                            universal_newlines=True)
    proc.communicate()
    if proc.returncode == 0:
        return "v3.4"
    proc = subprocess.Popen(["git", "-C", h.REPO, "rev-parse", "HEAD"],
                            stdout=subprocess.PIPE, universal_newlines=True)
    return proc.communicate()[0].strip()


def run_main(argv):
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            rc = mr.main(argv)
    except SystemExit as exc:                        # argparse usage errors
        rc = exc.code if isinstance(exc.code, int) else 1
    return rc, buf.getvalue()


@unittest.skipUnless(have_git(), "no git to build a ref from")
class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sbd-rel-")
        self.ref = a_ref()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def names_in(self, zip_path):
        with zipfile.ZipFile(zip_path) as archive:
            return set(archive.namelist())

    def test_the_bundle_carries_the_code_a_user_runs(self):
        rc, zip_path, _ = mr.build(h.REPO, self.ref, self.tmp)
        self.assertEqual(rc, 0, "building %s failed" % self.ref)
        names = self.names_in(zip_path)
        for needed in ("engines/yara_engine.py", "engines/vuln_engine.py",
                       "src/scan_backdoors.py", "src/updater.py", "src/version.py",
                       "src/joomla_baseline.py",
                       "data/whitelist-known-clean.txt", "README.md",
                       "docs/README_RU.md", "start.bat"):
            # the ref built is the released tag, so this list can only name what that tag shipped:
            # a tool added after it (component_baseline.py) is covered by test_release's src/ list
            self.assertIn(needed, names,
                          "a bundle without %s does not run, or does not explain itself"
                          % needed)

    def test_the_bundle_leaves_out_what_a_release_promises_to_leave_out(self):
        rc, zip_path, _ = mr.build(h.REPO, self.ref, self.tmp)
        self.assertEqual(rc, 0)
        tops = set(name.split("/")[0] for name in self.names_in(zip_path))
        for absent in ("tests", ".github", "benchmarks"):
            self.assertNotIn(absent, tops, "%s is not part of a release bundle" % absent)
        self.assertNotIn("requirements-dev.txt", self.names_in(zip_path),
                         "the development tools belong to the repository, not the bundle")

    def test_the_same_ref_builds_the_same_bytes(self):
        """A published sha256 must stay checkable: no mtime, no cwd, no chance."""
        rc1, zip1, sha1 = mr.build(h.REPO, self.ref, os.path.join(self.tmp, "a"))
        rc2, zip2, sha2 = mr.build(h.REPO, self.ref, os.path.join(self.tmp, "b"))
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(sha1, sha2)
        with open(zip1, "rb") as first, open(zip2, "rb") as second:
            self.assertEqual(first.read(), second.read())
        with zipfile.ZipFile(zip1) as archive:
            stamps = set(info.date_time for info in archive.infolist())
        self.assertEqual(len(stamps), 1,
                         "every entry must carry one timestamp, or the same ref builds "
                         "different bytes from a different directory")

    def test_the_sums_file_is_the_line_every_release_carried(self):
        rc, zip_path, digest = mr.build(h.REPO, self.ref, self.tmp)
        self.assertEqual(rc, 0)
        with open(os.path.join(self.tmp, "sha256sums.txt"), "rb") as fh:
            raw = fh.read()
        self.assertNotIn(b"\r", raw, "a sums file with CRLF is not what sha256sum reads")
        self.assertEqual(raw.count(b"\n"), 1, "one line, one file")
        text = raw.decode("ascii")
        self.assertRegex(text, r"^[0-9a-f]{64}  [A-Za-z0-9._-]+\.zip\n$")
        want, gap, name = text.strip().partition("  ")
        self.assertEqual(gap, "  ", "two spaces: one is a separator, this is the format")
        self.assertEqual(want, digest)
        self.assertEqual(name, os.path.basename(zip_path),
                         "the sums file must name the file a user downloaded")

    def test_a_path_the_ref_no_longer_holds_refuses_the_build(self):
        """A renamed document must stop a release, not ship a quieter bundle."""
        original = list(mr.BUNDLE_PATHS)
        try:
            mr.BUNDLE_PATHS.append("docs/A-Document-Nobody-Wrote.md")
            rc, zip_path, digest = mr.build(h.REPO, self.ref, self.tmp)
        finally:
            mr.BUNDLE_PATHS[:] = original
        self.assertEqual(rc, 1)
        self.assertIsNone(zip_path)
        self.assertFalse(os.listdir(os.path.join(self.tmp)),
                         "a refused build must not leave a half bundle behind")

    def test_an_unknown_ref_is_refused(self):
        rc, zip_path, _ = mr.build(h.REPO, "v0.0-this-tag-does-not-exist", self.tmp)
        self.assertEqual(rc, 1)
        self.assertIsNone(zip_path)

    def test_verify_agrees_and_catches_one_changed_byte(self):
        rc, zip_path, _ = mr.build(h.REPO, self.ref, self.tmp)
        self.assertEqual(rc, 0)
        self.assertEqual(mr.verify(zip_path), 0, "the tool's own sums must satisfy it")
        with open(zip_path, "ab") as fh:
            fh.write(b" ")                           # one byte: a downloaded file truncated
        self.assertEqual(mr.verify(zip_path), 1,
                         "a sum that no longer matches the bytes must not verify")

    def test_verify_refuses_a_sums_file_that_is_not_the_format(self):
        rc, zip_path, digest = mr.build(h.REPO, self.ref, self.tmp)
        self.assertEqual(rc, 0)
        sums = os.path.join(self.tmp, "other-sums.txt")
        with io.open(sums, "w", encoding="ascii", newline="") as fh:
            fh.write("%s %s\n" % (digest, os.path.basename(zip_path)))   # one space
        self.assertEqual(mr.verify(zip_path, sums), 1,
                         "one space instead of two is not the format, and a tool that "
                         "accepts either cannot tell a hand-edited file from a written one")

    def test_upload_is_only_a_suggestion_until_a_tag_is_named(self):
        calls = []
        real = mr.upload
        try:
            mr.upload = lambda gh, repo, tag, paths: calls.append(tag) or 0
            rc, out = run_main(["--ref", self.ref, "--out-dir", os.path.join(self.tmp, "u")])
            self.assertEqual(rc, 0, out)
            self.assertEqual(calls, [], "without --upload nothing may be uploaded")
            self.assertIn("gh release upload", out,
                          "the next step must be printed, that is how the ritual is "
                          "performed the same way every time")
            rc, _ = run_main(["--ref", self.ref, "--out-dir", os.path.join(self.tmp, "v"),
                              "--upload", "v3.4"])
            self.assertEqual(rc, 0)
            self.assertEqual(calls, ["v3.4"])
        finally:
            mr.upload = real

    def test_a_missing_gh_is_said_plainly_and_stops_at_two(self):
        rc, _ = run_main(["--ref", self.ref, "--out-dir", os.path.join(self.tmp, "w"),
                          "--upload", self.ref, "--gh", "gh-that-is-not-installed"])
        self.assertEqual(rc, 2, "the external tool failed: that is exit 2, not a crash")

class ToolContractTest(unittest.TestCase):
    """Two properties that need no git binary: what the tool is allowed to import, and
    what it declares it ships. They run on every leg - including the slim containers,
    where the build tests above have to skip because there is nothing to ask for a ref.
    """

    def test_the_tool_touches_no_network_and_imports_nothing_third_party(self):
        """A release tool runs on the maintainer's machine with a real key nearby."""
        with io.open(os.path.join(h.REPO, "tools", "make_release.py"), encoding="utf-8") as fh:
            source = fh.read()
        imported = set(re.findall(r"(?m)^import\s+([a-z_][a-z0-9_]*)", source))
        self.assertTrue(imported, "the import scan found nothing: the pattern is broken")
        self.assertEqual(imported - STD_LIB_ONLY, set(),
                         "a release builder that grows a third-party dependency grows "
                         "a way to reach the network")
        for name in ("urllib", "http.client", "socket", "requests"):
            self.assertNotIn(name, source, "%s in a release tool is an unaudited exit" % name)

    def test_the_list_of_shipped_paths_is_stated_once(self):
        rc, out = run_main(["--list"])
        self.assertEqual(rc, 0, out)
        for path in mr.BUNDLE_PATHS:
            self.assertIn(path, out)
        self.assertIn("left out on purpose", out,
                      "what is absent from a bundle is a promise, so it belongs in the "
                      "same output as what is present")


if __name__ == "__main__":
    unittest.main()
