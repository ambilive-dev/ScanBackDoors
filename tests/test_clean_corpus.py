# -*- coding: utf-8 -*-
"""The clean-CMS corpus and the false-positive budget built on it.

Two tools, one contract: `tools/fetch_clean_corpus.py` decides what may be downloaded and
from where, `tools/check_fp_budget.py` decides what the scanner may say about it. The
corpus itself (73 MB of archives, 204 MB unpacked, GPL vendor code) never appears here:
these tests work on tiny
synthetic archives, and no test in this file opens a socket.

What is pinned by these tests, and why each one is worth its place:

  * the host allowlist is in the tool, not in the manifest - so an entry that names
    downloads.joomla.org (whose robots.txt disallows the download path) or an http:// URL
    is refused before any request exists;
  * a fetch hands the pinned digest, the pinned size and a plain tool UA to the downloader
    - if any of those three ever stops being passed, the corpus stops being a check;
  * an archive that is short, wrong, or holds a different number of files than the manifest
    records is not a measurement opportunity, it is a refusal;
  * the corpus unpacks with the updater's own zip guards, and the updater's default filter
    still installs only rule files: the corpus asked for a `keep` argument, and the shipped
    behaviour must not have noticed;
  * HIGH is a named list with no headroom while MEDIUM/LOW carry +10 %; a corpus that moved
    is reported as "not comparable" rather than as a rise in false positives.
"""

import io
import json
import os
import socket
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402

sys.path.insert(0, os.path.join(h.REPO, "tools"))
import fetch_clean_corpus as corpus      # noqa: E402
import check_fp_budget as fpb            # noqa: E402
import updater                           # noqa: E402


def entry(**over):
    """A manifest entry for a one-file plugin; digests are filled in by the fixtures."""
    e = {"name": "tiny-plugin", "version": "1.0",
         "url": "https://downloads.wordpress.org/plugin/tiny-plugin.1.0.zip",
         "sha256": None, "size": 1, "license": "GPL-2.0-or-later", "files": 1,
         "extract_dir": "tiny-plugin-1.0"}
    e.update(over)
    return e


def write_manifest(entries, name="manifest.json"):
    path = os.path.join(h.workdir("corpus-manifest-"), name)
    with io.open(path, "w", encoding="utf-8") as fh:
        json.dump({"_readme": "test fixture", "entries": entries}, fh)
    return path


def make_zip(path, members):
    """members: {name: bytes}; the archive is what the manifest must describe."""
    with zipfile.ZipFile(path, "w") as zf:
        for name, blob in members.items():
            zf.writestr(name, blob)
    return path


class ManifestTest(unittest.TestCase):
    def test_a_pinned_list_loads(self):
        path = write_manifest([entry(sha256="a" * 64, size=7)])
        got = corpus.load_manifest(path)
        self.assertEqual([e["name"] for e in got], ["tiny-plugin"])
        self.assertEqual(got[0]["archive"], "tiny-plugin.1.0.zip")

    def test_the_allowlist_lives_in_the_tool_not_in_the_data(self):
        """The manifest is a file someone edits; where bytes may come from is code."""
        for host in ("evil.example.com", "downloads.joomla.org"):
            with self.subTest(host=host):
                path = write_manifest([entry(url="https://%s/x/a.zip" % host, sha256="a" * 64)])
                with self.assertRaises(corpus.CorpusError) as cm:
                    corpus.load_manifest(path)
                self.assertIn("allowlist", str(cm.exception))

    def test_the_host_github_redirects_an_archive_to_is_allowed(self):
        """github.com answers a release download with a 302 to one of its own asset hosts, and a
        list that names the wrong one makes the corpus unreachable rather than safe: the first
        run of the fp-corpus job on a runner died on exactly that, refusing a redirect to
        release-assets.githubusercontent.com (CI run 46294695981, job 141445903280). Pinned so
        that the next edit of ALLOWED_HOSTS is made against an observed redirect, not a guess."""
        for host in ("release-assets.githubusercontent.com", "objects.githubusercontent.com"):
            with self.subTest(host=host):
                self.assertIn(host, corpus.ALLOWED_HOSTS)
                path = write_manifest([entry(url="https://%s/x/Joomla.zip" % host,
                                             sha256="a" * 64)])
                self.assertEqual(len(corpus.load_manifest(path)), 1)

    def test_plain_http_is_refused(self):
        path = write_manifest([entry(url="http://downloads.wordpress.org/plugin/a.zip",
                                     sha256="a" * 64)])
        with self.assertRaises(corpus.CorpusError) as cm:
            corpus.load_manifest(path)
        self.assertIn("https", str(cm.exception))

    def test_a_digest_that_is_not_sixty_four_hex_is_refused(self):
        path = write_manifest([entry(sha256="deadbeef")])
        with self.assertRaises(corpus.CorpusError) as cm:
            corpus.load_manifest(path)
        self.assertIn("sha256", str(cm.exception))

    def test_a_null_digest_is_a_candidate_not_an_error(self):
        """Pinning is a human edit: an unpinned entry may be fetched to LEARN its digest and
        is never unpacked, so a missing digest is a state, not a broken manifest."""
        path = write_manifest([entry(sha256=None)])
        self.assertEqual(corpus.load_manifest(path)[0]["sha256"], None)

    def test_a_repeated_entry_name_is_refused(self):
        path = write_manifest([entry(sha256="a" * 64), entry(sha256="b" * 64)])
        with self.assertRaises(corpus.CorpusError) as cm:
            corpus.load_manifest(path)
        self.assertIn("repeated", str(cm.exception))

    def test_a_folder_that_would_escape_the_cache_is_refused(self):
        path = write_manifest([entry(sha256="a" * 64, extract_dir="../../evil")])
        with self.assertRaises(corpus.CorpusError) as cm:
            corpus.load_manifest(path)
        self.assertIn("extract_dir", str(cm.exception))

    def test_an_unknown_entry_name_names_the_manifest(self):
        entries = corpus.load_manifest(write_manifest([entry(sha256="a" * 64)]))
        with self.assertRaises(corpus.CorpusError) as cm:
            corpus.pick(entries, ["joomla-core"])
        self.assertIn("tiny-plugin", str(cm.exception), "the refusal says what does exist")


class CacheLocationTest(unittest.TestCase):
    def test_the_default_cache_is_outside_the_checkout(self):
        cache = corpus.corpus_dir()
        root = os.path.realpath(h.REPO)
        self.assertFalse(os.path.realpath(cache).startswith(root + os.sep),
                         "the default corpus cache would sit inside the repository")

    def test_a_cache_inside_the_checkout_needs_a_decision(self):
        inside = os.path.join(h.REPO, "corpus-cache")
        with self.assertRaises(corpus.CorpusError) as cm:
            corpus.refuse_inside_repo(inside)
        self.assertIn("inside this checkout", str(cm.exception))
        corpus.refuse_inside_repo(inside, allow=True)          # explicit, and it stays rare


class FakeDownload(object):
    """Stands in for updater.download and records exactly what it was asked for."""

    def __init__(self, blob, raises=None):
        self.blob = blob
        self.raises = raises
        self.calls = []

    def __call__(self, url, dest, max_bytes=None, allowed_hosts=None, expected_sha256=None,
                 timeout=None, ua=None):
        import hashlib
        self.calls.append({"url": url, "max_bytes": max_bytes, "allowed_hosts": allowed_hosts,
                           "expected_sha256": expected_sha256, "ua": ua})
        if self.raises:
            raise self.raises
        if expected_sha256 and expected_sha256 != hashlib.sha256(self.blob).hexdigest():
            raise updater.UpdateError("sha256 mismatch")
        if max_bytes is not None and len(self.blob) > max_bytes:
            raise updater.UpdateError("response exceeds the size limit (%d bytes)" % max_bytes)
        with open(dest, "wb") as f:
            f.write(self.blob)
        return hashlib.sha256(self.blob).hexdigest()


class FetchTest(unittest.TestCase):
    BLOB = b"a zip-ish body"

    def setUp(self):
        import hashlib
        self.cache = h.workdir("corpus-cache-")
        self.sha = hashlib.sha256(self.BLOB).hexdigest()
        self.manifest = write_manifest([entry(sha256=self.sha, size=len(self.BLOB))])
        self.entries = corpus.load_manifest(self.manifest)
        self.paths = corpus.entry_paths(self.cache, self.entries[0])

    def test_the_fetcher_passes_the_pin_to_the_downloader(self):
        fake = FakeDownload(self.BLOB)
        self.assertEqual(corpus.fetch_entry(self.entries[0], self.paths, _download=fake), corpus.OK)
        call = fake.calls[0]
        self.assertEqual(call["expected_sha256"], self.sha)
        self.assertEqual(call["max_bytes"], len(self.BLOB))
        self.assertEqual(call["allowed_hosts"], corpus.ALLOWED_HOSTS)
        self.assertEqual(call["ua"], "sbd-corpus/1.0")

    def test_a_downloaded_archive_lands_in_the_cache(self):
        fake = FakeDownload(self.BLOB)
        corpus.fetch_entry(self.entries[0], self.paths, _download=fake)
        self.assertTrue(os.path.isfile(self.paths["archive"]))
        self.assertFalse(os.path.exists(self.paths["archive"] + ".part"))

    def test_a_failed_download_leaves_nothing_behind(self):
        fake = FakeDownload(self.BLOB, raises=updater.UpdateError("404"))
        self.assertEqual(corpus.fetch_entry(self.entries[0], self.paths, _download=fake),
                         corpus.MISSING)
        self.assertFalse(os.path.exists(self.paths["archive"]))
        self.assertFalse(os.path.exists(self.paths["archive"] + ".part"))

    def test_an_answer_with_another_digest_is_integrity_not_noise(self):
        """A channel that hands back different bytes is a different alarm from a channel
        that hands back nothing, and the exit codes have to be able to tell them apart."""
        fake = FakeDownload(b"a zip-ish bodyXX")      # the pinned size, another digest
        self.assertEqual(corpus.fetch_entry(self.entries[0], self.paths, _download=fake),
                         corpus.INTEGRITY)
        self.assertFalse(os.path.exists(self.paths["archive"]))

    def test_a_short_answer_is_refused_and_not_kept(self):
        """The size is capped at the pinned number during the stream and compared again
        afterwards: a truncated answer never becomes a cache entry."""
        fake = FakeDownload(b"a zip-ish")          # nine bytes where fourteen are pinned
        self.assertEqual(corpus.fetch_entry(self.entries[0], self.paths, _download=fake),
                         corpus.INTEGRITY)
        self.assertEqual(fake.calls[0]["max_bytes"], len(self.BLOB))
        self.assertFalse(os.path.exists(self.paths["archive"]))

    def test_a_valid_cached_archive_is_not_fetched_again(self):
        os.makedirs(os.path.dirname(self.paths["archive"]))
        with open(self.paths["archive"], "wb") as f:
            f.write(self.BLOB)
        fake = FakeDownload(self.BLOB)
        self.assertEqual(corpus.fetch_entry(self.entries[0], self.paths, _download=fake), corpus.OK)
        self.assertEqual(fake.calls, [])

    def test_a_candidate_is_fetched_but_never_unpacked(self):
        """sha256: null means "we are here to learn the digest": the bytes arrive, the tree
        does not, and the run is not a success."""
        entries = corpus.load_manifest(write_manifest([entry(sha256=None, size=len(self.BLOB))]))
        paths = corpus.entry_paths(self.cache, entries[0])
        fake = FakeDownload(self.BLOB)
        out = io.StringIO()
        saved, sys.stdout = sys.stdout, out
        try:
            state = corpus.fetch_entry(entries[0], paths, _download=fake)
        finally:
            sys.stdout = saved
        self.assertEqual(fake.calls[0]["expected_sha256"], None)
        self.assertEqual(state, corpus.INTEGRITY)
        self.assertIn("CANDIDATE", out.getvalue())
        self.assertFalse(os.path.isdir(paths["tree"]))

    def test_listing_opens_no_socket(self):
        real_socket, real_connect = socket.socket, socket.create_connection
        socket.socket = socket.create_connection = lambda *a, **kw: self.fail("--list fetched")
        try:
            out = io.StringIO()
            saved, sys.stdout = sys.stdout, out
            try:
                code = corpus.main(["--list", "--cache", self.cache])
            finally:
                sys.stdout = saved
        finally:
            socket.socket, socket.create_connection = real_socket, real_connect
        self.assertEqual(code, 0)
        self.assertIn("not fetched", out.getvalue())

    def test_the_only_action_that_downloads_is_fetch(self):
        real_socket, real_connect = socket.socket, socket.create_connection
        socket.socket = socket.create_connection = lambda *a, **kw: self.fail("--verify fetched")
        try:
            code = corpus.main(["--verify", "--cache", self.cache, "--manifest", self.manifest])
        finally:
            socket.socket, socket.create_connection = real_socket, real_connect
        self.assertEqual(code, corpus.EXIT_MISSING, "an empty cache is a refusal, not a fetch")


class IntegrityTest(unittest.TestCase):
    def setUp(self):
        import hashlib
        self.cache = h.workdir("corpus-cache-")
        self.blob = b"the bytes of a release"
        self.sha = hashlib.sha256(self.blob).hexdigest()
        self.entries = corpus.load_manifest(
            write_manifest([entry(sha256=self.sha, size=len(self.blob))]))
        self.paths = corpus.entry_paths(self.cache, self.entries[0])
        os.makedirs(os.path.dirname(self.paths["archive"]))
        with open(self.paths["archive"], "wb") as f:
            f.write(self.blob)

    def quiet(self, entry, paths):
        out = io.StringIO()
        saved, sys.stdout = sys.stdout, out
        try:
            state = corpus.verify_entry(entry, paths)
        finally:
            sys.stdout = saved
        return state, out.getvalue()

    def test_the_pinned_bytes_are_ok(self):
        state, text = self.quiet(self.entries[0], self.paths)
        self.assertEqual(state, corpus.OK)
        self.assertIn("ok", text)

    def test_a_wrong_digest_is_integrity_not_noise(self):
        with open(self.paths["archive"], "wb") as f:
            f.write(b"the bytes of a releasE")
        state, text = self.quiet(self.entries[0], self.paths)
        self.assertEqual(state, corpus.INTEGRITY)
        self.assertIn("sha256", text)

    def test_the_publishers_own_anchor_is_checked_too(self):
        """WordPress pins this archive by MD5 in its own headers: checking only our own
        digest would let the two anchors drift apart without anyone noticing."""
        import hashlib
        entries = corpus.load_manifest(write_manifest([
            entry(sha256=self.sha, size=len(self.blob),
                  official={"content_md5": "0" * 32})]))
        state, text = self.quiet(entries[0], self.paths)
        self.assertEqual(state, corpus.INTEGRITY)
        self.assertIn("Content-MD5", text)
        good = corpus.load_manifest(write_manifest([
            entry(sha256=self.sha, size=len(self.blob),
                  official={"content_md5": hashlib.md5(self.blob).hexdigest()})]))
        self.assertEqual(self.quiet(good[0], self.paths)[0], corpus.OK)

    def test_a_missing_archive_is_missing_not_corrupt(self):
        state, text = self.quiet(self.entries[0], corpus.entry_paths(h.workdir("corpus-"),
                                                                    self.entries[0]))
        self.assertEqual(state, corpus.MISSING)
        self.assertIn("MISSING", text)


class ExtractTest(unittest.TestCase):
    def setUp(self):
        import hashlib
        self.cache = h.workdir("corpus-cache-")
        archive = os.path.join(self.cache, "archives")
        os.makedirs(archive)
        self.blob_path = make_zip(os.path.join(archive, "tiny-plugin.1.0.zip"),
                                  {"tiny/a.php": b"<?php echo 1;", "tiny/b.php": b"<?php echo 2;"})
        with open(self.blob_path, "rb") as f:
            blob = f.read()
        self.entries = corpus.load_manifest(write_manifest([
            entry(sha256=hashlib.sha256(blob).hexdigest(), size=len(blob), files=2,
                  extract_dir="tiny-1.0")]))
        self.paths = corpus.entry_paths(self.cache, self.entries[0])

    def quiet(self, entry, paths):
        out = io.StringIO()
        saved, sys.stdout = sys.stdout, out
        try:
            state = corpus.extract_entry(entry, paths)
        finally:
            sys.stdout = saved
        return state, out.getvalue()

    def test_the_tree_holds_what_the_manifest_records(self):
        state, text = self.quiet(self.entries[0], self.paths)
        self.assertEqual(state, corpus.OK, text)
        self.assertTrue(os.path.isfile(os.path.join(self.paths["tree"], "tiny", "a.php")))

    def test_a_tree_of_another_size_is_refused(self):
        """The count is the one statement about the unpacked tree that does not rest on the
        digest: a version bump fails here instead of moving the FP numbers quietly."""
        entries = corpus.load_manifest(write_manifest([dict(self.entries[0], files=3)]))
        state, text = self.quiet(entries[0], self.paths)
        self.assertEqual(state, corpus.INTEGRITY)
        self.assertIn("the manifest records 3", text)

    def test_a_member_that_would_escape_is_refused(self):
        """The corpus unpacks with the updater's guards, so a `../` member is a refusal on
        the first bad path and not a file written outside the cache."""
        import hashlib
        path = os.path.join(self.cache, "archives", "evil.zip")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("../../evil.php", b"<?php system($_GET[c]);")
        with open(path, "rb") as f:
            blob = f.read()
        entries = corpus.load_manifest(write_manifest([
            entry(url="https://downloads.wordpress.org/release/evil.zip",
                  sha256=hashlib.sha256(blob).hexdigest(), size=len(blob), files=1,
                  extract_dir="evil-1.0")]))
        paths = corpus.entry_paths(self.cache, entries[0])
        state, text = self.quiet(entries[0], paths)
        self.assertEqual(state, corpus.INTEGRITY)
        self.assertIn("unpacking", text)
        self.assertFalse(os.path.isfile(os.path.join(self.cache, "..", "..", "evil.php")))

    def test_the_updater_still_installs_only_rule_files_by_default(self):
        """The corpus asked safe_extract_zip for a `keep` argument. The shipped default must
        not have noticed: a release archive still contributes rules and licences only."""
        path = os.path.join(self.cache, "archives", "pack.zip")
        make_zip(path, {"rules/a.yar": b"rule x {}", "plugin/b.php": b"<?php echo 1;",
                        "LICENSE": b"mit"})
        kept = sorted(updater.safe_extract_zip(path, h.workdir("upd-default-")))
        self.assertEqual(kept, ["LICENSE", "rules/a.yar"])
        all_of_it = sorted(updater.safe_extract_zip(path, h.workdir("upd-all-"),
                                                   keep=lambda name, info: True))
        self.assertEqual(all_of_it, ["LICENSE", "plugin/b.php", "rules/a.yar"])
        self.assertTrue(updater.is_rule_package_file("rules/a.yar"))
        self.assertFalse(updater.is_rule_package_file("plugin/b.php"))


class BudgetRuleTest(unittest.TestCase):
    """compare() is the gate; the scanner is not run here, so the rules are read directly."""

    def want(self, **over):
        w = {"name": "tiny-plugin", "version": "1.0", "sha256": "a" * 64,
             "files_visited": 100, "levels": {"HIGH": 1, "MEDIUM": 10, "LOW": 50},
             "budget": {"high_files": ["tiny/evil.php"], "max_medium": 11, "max_low": 55},
             "by_signature": {"base64_decode(": 3}}
        w.update(over)
        return w

    def got(self, **over):
        g = {"name": "tiny-plugin", "version": "1.0", "sha256": "a" * 64, "files_visited": 100,
             "files_flagged": 20, "by_level": {"HIGH": 1, "MEDIUM": 10, "LOW": 50},
             "by_signature": {"base64_decode(": 3},
             "high": [{"path": "tiny/evil.php", "score": 40, "critical_hits": ["x"]}]}
        g.update(over)
        return g

    def quiet(self, entry, got, want):
        out = io.StringIO()
        saved, sys.stdout = sys.stdout, out
        try:
            problems = fpb.compare(entry, got, want)
        finally:
            sys.stdout = saved
        return problems, out.getvalue()

    def entry(self):
        return entry(sha256="a" * 64)

    def test_the_recorded_measurement_is_within_budget(self):
        problems, _ = self.quiet(self.entry(), self.got(), self.want())
        self.assertEqual(problems, [])

    def test_a_new_high_file_is_named_and_there_is_no_headroom(self):
        got = self.got(high=[{"path": "tiny/evil.php", "score": 40, "critical_hits": []},
                             {"path": "tiny/vendor-clean.php", "score": 31,
                              "critical_hits": ["typical webshell filename"]}])
        problems, _ = self.quiet(self.entry(), got, self.want())
        self.assertEqual(len(problems), 1)
        self.assertIn("NEW HIGH", problems[0])
        self.assertIn("tiny/vendor-clean.php", problems[0])
        self.assertIn("typical webshell filename", problems[0],
                      "the refusal says which hit carried it")

    def test_a_high_file_that_disappeared_is_a_note_not_a_failure(self):
        got = self.got(high=[])
        want = self.want(levels={"HIGH": 1, "MEDIUM": 10, "LOW": 50})
        problems, text = self.quiet(self.entry(), got, want)
        self.assertEqual(problems, [])
        self.assertIn("no longer HIGH", text)

    def test_a_level_may_reach_its_ceiling_but_not_pass_it(self):
        ok, _ = self.quiet(self.entry(), self.got(by_level={"HIGH": 1, "MEDIUM": 11, "LOW": 55}),
                           self.want())
        self.assertEqual(ok, [])
        problems, _ = self.quiet(self.entry(),
                                 self.got(by_level={"HIGH": 1, "MEDIUM": 12, "LOW": 56}),
                                 self.want())
        self.assertEqual(len(problems), 2)
        self.assertTrue(any("MEDIUM is 12" in p for p in problems))
        self.assertTrue(any("LOW is 56" in p for p in problems))

    def test_a_corpus_that_moved_is_not_comparable(self):
        """The comparison that matters is between what the budget recorded and what the
        manifest pins now: a measurement taken on some other tree is not even looked at."""
        problems, _ = self.quiet(entry(sha256="a" * 64, version="2.0"), self.got(), self.want())
        self.assertEqual(len(problems), 1)
        self.assertIn("the corpus moved", problems[0])

    def test_a_manifest_that_pins_another_digest_is_not_comparable(self):
        problems, _ = self.quiet(entry(sha256="b" * 64), self.got(), self.want())
        self.assertEqual(len(problems), 1)
        self.assertIn("the corpus moved", problems[0])

    def test_a_tree_that_does_not_match_the_record_is_refused(self):
        problems, _ = self.quiet(self.entry(), self.got(files_visited=101), self.want())
        self.assertEqual(len(problems), 1)
        self.assertIn("not the tree that produced this budget", problems[0])

    def test_a_budget_without_a_ceiling_is_repaired_not_assumed(self):
        want = self.want(budget={"high_files": ["tiny/evil.php"]})
        problems, _ = self.quiet(self.entry(), self.got(), want)
        self.assertEqual(len(problems), 2)
        self.assertTrue(all("re-record" in p for p in problems))

    def test_the_headroom_is_computed_in_integers(self):
        self.assertEqual(fpb.max_for(0), 0)
        self.assertEqual(fpb.max_for(1), 2)
        self.assertEqual(fpb.max_for(87), 96)
        self.assertEqual(fpb.max_for(380), 418)       # not 419: no binary rounding artefact
        self.assertEqual(fpb.max_for(973), 1071)

    def test_paths_are_written_with_forward_slashes(self):
        self.assertEqual(fpb.rel_path("tiny/a.php", os.path.join(os.getcwd(), "trees", "t")),
                         "tiny/a.php")
        folder = os.path.join(os.getcwd(), "trees", "t")
        self.assertEqual(fpb.rel_path(os.path.join(folder, "a", "b.php"), folder), "a/b.php")

    def test_high_files_are_relative_sorted_and_carry_the_hit_that_mattered(self):
        report = {"files": [
            {"path": "z/high.php", "verdict": "HIGH", "score": 30,
             "hits": [{"severity": "[CRITICAL]", "line": 3, "signature": "eval("}]},
            {"path": "a/high.php", "verdict": "HIGH", "score": 40,
             "hits": [{"severity": "[WARNING]", "line": 1, "signature": "$_POST"}]},
            {"path": "b/low.php", "verdict": "LOW", "score": 5, "hits": []}]}
        rows = fpb.high_files(report, os.path.join(os.getcwd(), "trees", "t"))
        self.assertEqual([r["path"] for r in rows], ["a/high.php", "z/high.php"])
        self.assertEqual(rows[1]["critical_hits"], ["eval("])
        self.assertEqual(rows[0]["critical_hits"], [])


class GateRunTest(unittest.TestCase):
    """The two tools end to end on a synthetic corpus: the cache is filled by hand, the
    budget is recorded from a real scan of three small files, and the gate is then pointed at
    targets it must refuse. The scanner really runs - over a tree of two files, in a data
    folder of its own."""

    def setUp(self):
        import hashlib
        self.cache = h.workdir("corpus-gate-")
        os.makedirs(os.path.join(self.cache, "archives"))
        path = make_zip(os.path.join(self.cache, "archives", "tiny-plugin.1.0.zip"),
                        {"tiny/index.php": b"<?php\n$a = base64_decode($_POST['a']);\n",
                         "tiny/readme.txt": b"nothing to see"})
        with open(path, "rb") as f:
            blob = f.read()
        self.sha = hashlib.sha256(blob).hexdigest()
        self.manifest = write_manifest([entry(sha256=self.sha, size=len(blob), files=2)])
        self.budget_file = os.path.join(h.workdir("corpus-budget-"), "fp_budget.json")
        self.base = ["--cache", self.cache, "--manifest", self.manifest,
                     "--budget", self.budget_file]
        code = corpus.main(["--extract", "--cache", self.cache, "--manifest", self.manifest])
        self.assertEqual(code, 0, "the fixture archive must unpack for these tests to run")

    def rewrite_budget(self, **changes):
        doc = json.load(io.open(self.budget_file, encoding="utf-8"))
        doc["corpora"][0].update(changes)
        with io.open(self.budget_file, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        return doc["corpora"][0]

    def quiet(self, argv):
        out, err = io.StringIO(), io.StringIO()
        saved_out, saved_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = out, err
        try:
            code = fpb.main(argv)
        finally:
            sys.stdout, sys.stderr = saved_out, saved_err
        return code, out.getvalue() + err.getvalue()

    def test_recording_then_checking_a_synthetic_corpus_passes(self):
        code, text = self.quiet(self.base + ["--record"])
        self.assertEqual(code, 0, text)
        doc = json.load(io.open(self.budget_file, encoding="utf-8"))
        self.assertEqual(len(doc["corpora"]), 1)
        self.assertEqual(doc["corpora"][0]["files_visited"], 2)
        self.assertEqual(doc["corpora"][0]["sha256"], self.sha)
        code, text = self.quiet(self.base)
        self.assertEqual(code, 0, text)
        self.assertIn("within budget", text)

    def test_a_corpus_that_moved_is_refused_as_a_changed_corpus(self):
        """Not as "false positives went up": the numbers are meaningless once the tree is a
        different tree, and the message has to say which of the two happened."""
        self.quiet(self.base + ["--record"])
        self.rewrite_budget(files_visited=99)
        code, text = self.quiet(self.base)
        self.assertEqual(code, fpb.EXIT_BUDGET)
        self.assertIn("not the tree that produced this budget", text)

    def test_a_version_bump_is_refused_before_anything_is_compared(self):
        self.quiet(self.base + ["--record"])
        self.rewrite_budget(version="2.0")
        code, text = self.quiet(self.base)
        self.assertEqual(code, fpb.EXIT_BUDGET)
        self.assertIn("the corpus moved", text)

    def test_a_ceiling_that_cannot_be_met_fails_the_gate(self):
        """The ceilings in the file are hand-editable on purpose - that is how a tightened
        budget is proposed in a pull request - so the gate has to obey a number the
        measurement cannot reach, not only a number max_for() would have produced."""
        self.quiet(self.base + ["--record"])
        doc = json.load(io.open(self.budget_file, encoding="utf-8"))
        doc["corpora"][0]["budget"]["max_medium"] = -1
        doc["corpora"][0]["budget"]["max_low"] = -1
        with io.open(self.budget_file, "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        code, text = self.quiet(self.base)
        self.assertEqual(code, fpb.EXIT_BUDGET)
        self.assertIn("OVER BUDGET", text)

    def test_a_cache_without_the_pinned_archive_is_not_measured(self):
        self.quiet(self.base + ["--record"])
        code, text = self.quiet(["--cache", h.workdir("corpus-empty-"),
                                 "--manifest", self.manifest, "--budget", self.budget_file])
        self.assertEqual(code, fpb.EXIT_USAGE)
        self.assertIn("is not in the cache", text)

    def test_a_pinned_archive_that_was_never_unpacked_is_said_so(self):
        """The two refusals are different: "not in the cache" and "not unpacked" need
        different commands, and a gate that says "missing" for both wastes the reader."""
        import shutil
        self.quiet(self.base + ["--record"])
        for root in sorted(os.listdir(os.path.join(self.cache, "trees")), reverse=True):
            shutil.rmtree(os.path.join(self.cache, "trees", root))
        code, text = self.quiet(self.base)
        self.assertEqual(code, fpb.EXIT_USAGE)
        self.assertIn("is not unpacked", text)

    def test_a_broken_archive_in_the_cache_stops_the_measurement(self):
        """The budget is a statement about pinned bytes: if the archive is not the pinned
        one, nothing is scanned and the exit code is the usage-side one, not a verdict."""
        self.quiet(self.base + ["--record"])
        path = os.path.join(self.cache, "archives", "tiny-plugin.1.0.zip")
        with open(path, "ab") as f:
            f.write(b"tampered")
        code, text = self.quiet(self.base)
        self.assertEqual(code, fpb.EXIT_USAGE)
        self.assertIn("not the pinned one", text)


if __name__ == "__main__":
    unittest.main()
