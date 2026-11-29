# -*- coding: utf-8 -*-
"""The CI files themselves are data the repository promises about itself.

A workflow can be wrong in ways that never show up as a failing test: a step that
launches something that does not exist, an action pinned to a tag instead of a commit,
a Python version the project does not support, a job that no longer mentions the
directory it is supposed to gate. Those are the mistakes this file looks for, by reading
the YAML as text (the repository has no YAML parser in the standard library, and the
assertions are about tokens, not about the document tree).

The second class of checks is the one that needs no CI to be meaningful: the pieces CI
runs must work when they are invoked exactly the way the workflow invokes them. A
benchmark that crashes on its smallest invocation, or a linter that cannot answer
without the optional library, is a red pipeline tomorrow either way - better to learn
it here.
"""

import io
import json
import os
import re
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h          # noqa: E402
import fixtures_sites as fx  # noqa: E402

WORKFLOW = os.path.join(h.REPO, ".github", "workflows", "ci.yml")
DEPENDABOT = os.path.join(h.REPO, ".github", "dependabot.yml")
DEV_TOOLS = os.path.join(h.REPO, "requirements-dev.txt")
BENCH = os.path.join(h.REPO, "benchmarks", "bench_scan.py")


def workflow_text():
    if not os.path.isfile(WORKFLOW):
        return None
    with open(WORKFLOW, "rb") as fh:
        return fh.read().decode("utf-8")


@unittest.skipUnless(workflow_text() is not None, "no workflow file")
class WorkflowTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = workflow_text()

    def test_every_action_is_pinned_to_a_commit(self):
        unpinned = []
        for line in self.text.splitlines():
            m = re.match(r"\s*-?\s*uses:\s*(\S+)@", line)
            if not m:
                continue
            ref = line.split("@", 1)[1].split()[0].split("#")[0]
            if not re.match(r"^[0-9a-f]{40}$", ref):
                unpinned.append(line.strip())
        self.assertFalse(unpinned,
                         "actions must be pinned to a 40-character commit, not a tag "
                         "someone can move: %s" % "\n".join(unpinned))

    def test_a_pin_is_written_with_the_version_it_is(self):
        """A SHA nobody can name is a lock that no one will ever update: the comment has
        to say which release the commit is."""
        bad = []
        for line in self.text.splitlines():
            if line.lstrip().startswith("#") or "uses:" not in line or "@" not in line:
                continue
            comment = line.split("#", 1)[1].strip() if "#" in line else ""
            if not re.match(r"^v\d", comment):
                bad.append(line.strip())
        self.assertFalse(bad, "every pinned action needs `# vN...` next to it: %s"
                         % "\n".join(bad))

    def test_the_interpreters_it_installs_are_the_ones_we_promise(self):
        floor = (3, 6)
        for m in re.finditer(r"python-version:\s*[\"']?([0-9]+\.[0-9]+)", self.text):
            version = tuple(int(x) for x in m.group(1).split("."))
            self.assertGreaterEqual(version, floor,
                                    "CI would test Python %s, which the tools do not "
                                    "support" % m.group(1))
            self.assertLess(version, (3, 14), "a version this suite has never seen")
        self.assertIn("3.6", self.text, "the oldest promised interpreter must be tested")

    def test_it_gates_the_directories_that_hold_code(self):
        for target in ("src", "engines", "tests", "tools", "benchmarks"):
            self.assertRegex(self.text, r"ruff check[^\n]*\b%s\b" % target,
                             "the lint job does not look at %s/" % target)
        self.assertRegex(self.text, r"bandit[^\n]*-r[^\n]*\bsrc\b")
        self.assertRegex(self.text, r"coverage_run\.py[^\n]*--require\s+(\d+)",
                         "the coverage job must set a threshold, not just print numbers")

    def test_the_optional_engine_is_installed_and_absent_on_purpose(self):
        self.assertRegex(self.text, r"pip install[\s\S]{0,40}yara-python",
                         "no leg installs the optional engine: the YARA promise would "
                         "go untested")
        self.assertRegex(self.text, r"yara:\s*false",
                         "no leg runs with nothing installed, which is the mode most "
                         "users are in")

    def test_no_job_writes_secrets_or_uses_a_floating_container(self):
        self.assertNotIn("secrets.", self.text,
                         "nothing here needs a secret; a token in CI is an attack surface")
        for m in re.finditer(r"image:\s*(\S+)", self.text):
            if m.group(1).startswith("${{"):
                continue                    # the real value is in the matrix, checked below
            self.assertIn("@sha256:", m.group(1),
                          "%s is not pinned by digest: the interpreter under the job "
                          "would be whatever the registry serves that day" % m.group(1))
        containers = re.findall(r"python:[0-9.]+-[a-z]+@(sha256:[0-9a-f]{64})", self.text)
        self.assertGreaterEqual(len(containers), 2,
                                "the floor jobs must run in a digest-pinned image")
        self.assertRegex(self.text, r"permissions:\s*\n\s*contents:\s*read",
                         "the workflow must not get write permissions by default")

    def test_the_one_write_permission_belongs_to_the_self_scan_alone(self):
        """The Security-tab upload is the owner's decision (docs/OPEN_QUESTIONS.md #17),
        and it is the only thing in this workflow allowed to write - held by one job,
        beside its own contents: read, never lifted to the whole workflow."""
        writers = [ln.strip() for ln in self.text.splitlines()
                   if re.match(r"security-events:\s*write", ln.strip())]
        self.assertEqual(len(writers), 1,
                         "exactly one job may hold security-events: write, found %d"
                         % len(writers))
        job = self.text.split("\n  self-scan:", 1)
        self.assertEqual(len(job), 2, "there is no self-scan job to own the write bit")
        scoped = job[1].split("\n  benchmark:", 1)[0]
        self.assertIn("security-events: write", scoped,
                      "the write bit must live inside the self-scan job's permissions")
        self.assertTrue(re.search(r"^      - uses: github/codeql-action/upload-sarif@[0-9a-f]{40}",
                                  self.text, re.MULTILINE),
                        "the SARIF upload must be an active pinned step, not a comment "
                        "someone half-enables without re-reading the pin")

    def test_the_clean_corpus_gate_exists_and_only_runs_on_demand(self):
        """TZ §6.5's false-positive gate over unmodified CMS releases. It is the one job that
        leaves the repository (110 MB from two vendors), so it fires when a person decides:
        in a repository that deliberately has no schedule (#18), `workflow_dispatch` is the
        substitute - and the job must still name the two tools the acceptance document
        promises, or §6.5 is a claim about a job that does not exist."""
        parts = self.text.split("\n  fp-corpus:", 1)
        self.assertEqual(len(parts), 2, "there is no fp-corpus job: the corpus gate is missing")
        body = parts[1]
        self.assertRegex(body, r"if:\s*github\.event_name == 'workflow_dispatch'",
                         "the corpus job would download 110 MB of GPL vendor code on every push")
        self.assertIn("tools/fetch_clean_corpus.py --fetch", body)
        self.assertIn("tools/check_fp_budget.py", body)
        self.assertNotIn("secrets.", body)
        self.assertNotIn("--record", body.split("steps:")[1],
                         "CI may check the budget; re-recording it is a human editing a diff")

    def test_no_job_carries_the_corpus_itself(self):
        """The archives are GPL vendor code and 73 MB: only the manifest of facts about them
        is in the repository, and CI fetches the bytes when it is asked to."""
        for name in ("wordpress-7.1.5.zip", "Joomla_6.2.1-Stable-Full_Package.zip",
                     "contact-form-7.6.2.6.zip"):
            self.assertNotIn(name, self.text,
                             "CI refers to a corpus archive that is not in the checkout")

    def test_no_job_can_talk_to_malwarebazaar(self):
        """The hash channel is a personal-key channel: abuse.ch grants access to authenticated
        users for not-for-profit purposes, so a runner - a shared, automated, commercial-ish
        machine - is not who the key was issued to, and a CI secret would be a second person's
        credential used by a fleet. If a future commit wires it into CI, that is a decision
        about someone's account, and this test is where it has to be made."""
        for token in ("malwarebazaar", "mb-api.abuse.ch", "MB_AUTH_KEY", "Auth-Key"):
            self.assertNotIn(token.lower(), self.text.lower(),
                             "CI must not use anyone's personal abuse.ch key: %r" % token)


class CorpusContractTest(unittest.TestCase):
    """The two files that describe the clean-CMS corpus have to describe the SAME corpus.

    `tools/clean_corpus_manifest.json` pins what is fetched; the budget file in tests/golden
    records what the scanner said about exactly those bytes. If the digests stop agreeing,
    the false-positive budget is being checked against software nobody pinned, which is the
    one way this pair can be quietly wrong."""

    MANIFEST = os.path.join(h.REPO, "tools", "clean_corpus_manifest.json")
    BUDGET = os.path.join(h.REPO, "tests", "golden", "fp_budget_clean_corpus.json")

    @classmethod
    def setUpClass(cls):
        if not (os.path.isfile(cls.MANIFEST) and os.path.isfile(cls.BUDGET)):
            raise unittest.SkipTest("no corpus manifest or budget file")
        cls.manifest = json.load(io.open(cls.MANIFEST, encoding="utf-8"))
        cls.budget = json.load(io.open(cls.BUDGET, encoding="utf-8"))

    def entries(self):
        return {e["name"]: e for e in self.manifest["entries"]}

    def corpora(self):
        return {c["name"]: c for c in self.budget["corpora"]}

    def test_every_entry_is_pinned_by_digest_size_and_licence(self):
        for name, e in self.entries().items():
            self.assertRegex(str(e["sha256"]), r"^[0-9a-f]{64}$",
                             "%s is fetched on a promise, not a digest" % name)
            self.assertGreater(int(e["size"]), 0, name)
            self.assertGreater(int(e["files"]), 0, name)
            self.assertTrue(str(e.get("license") or "").strip(),
                            "%s states no licence, and the whole point of recording one is "
                            "to notice that vendor code is copyleft" % name)
            self.assertTrue(str(e["url"]).startswith("https://"), name)

    def test_the_budget_describes_the_pinned_corpus(self):
        entries, corpora = self.entries(), self.corpora()
        self.assertEqual(sorted(entries), sorted(corpora),
                         "the corpus and the budget no longer list the same entries")
        for name, e in entries.items():
            self.assertEqual(corpora[name]["sha256"], e["sha256"], name)
            self.assertEqual(corpora[name]["version"], e["version"], name)

    def test_high_findings_are_named_exactly_once_and_scored(self):
        for name, c in self.corpora().items():
            listed = c["budget"]["high_files"]
            self.assertEqual(listed, sorted(set(listed)),
                             "%s: HIGH files must be named once, in order" % name)
            self.assertEqual(sorted(row["path"] for row in c["high_detail"]), listed,
                             "%s: the detail must be about the files the budget names" % name)
            self.assertEqual(c["levels"]["HIGH"], len(listed),
                             "%s: the count and the list disagree" % name)
            for row in c["high_detail"]:
                self.assertIsInstance(row["score"], int)
                self.assertIsInstance(row["critical_hits"], list)
                self.assertFalse(os.path.isabs(row["path"]), row["path"])
                self.assertNotIn("\\", row["path"], "the budget must read the same on any OS")

    def test_the_ceiling_is_the_recorded_number_plus_the_promised_headroom(self):
        sys.path.insert(0, os.path.join(h.REPO, "tools"))
        import check_fp_budget as fpb                     # noqa: E402
        for name, c in self.corpora().items():
            levels, cap = c["levels"], c["budget"]
            self.assertEqual(cap["max_medium"], fpb.max_for(levels["MEDIUM"]), name)
            self.assertEqual(cap["max_low"], fpb.max_for(levels["LOW"]), name)
            self.assertEqual(levels["HIGH"], len(cap["high_files"]),
                             "%s: HIGH has no headroom, so its ceiling is the list itself" % name)


class DevRequirementsTest(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(DEV_TOOLS), "no requirements-dev.txt")
    def test_the_development_tools_are_pinned(self):
        for line in open(DEV_TOOLS, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            self.assertRegex(line, r"^[A-Za-z0-9._-]+==[0-9][0-9a-zA-Z.]*$",
                             "a development tool must be pinned with ==: %s" % line)

    @unittest.skipUnless(os.path.isfile(DEV_TOOLS), "no requirements-dev.txt")
    def test_the_declared_tools_are_the_ones_ci_calls(self):
        text, workflow = open(DEV_TOOLS, encoding="utf-8").read(), workflow_text()
        declared = {line.split("==")[0].strip().lower()
                    for line in text.splitlines() if "==" in line}
        for tool in ("coverage", "ruff", "bandit"):
            self.assertIn(tool, declared)
            self.assertRegex(workflow, r"(python -m )?%s" % tool,
                             "%s is installed but never run: delete it from the file"
                             % tool)


class DependabotConfigTest(unittest.TestCase):
    """.github/dependabot.yml is the repository's policy about its own supply chain.

    Nothing in the settings turns version updates on: the file is the switch, so a
    change to it is a change of policy, and it is read here as the pinned CI files
    are read. What is being protected: the SHA-plus-`# vN` pins (a bump must stay one
    reviewable line), the digest-pinned floor images (a rotating digest is how a
    supported interpreter stops existing without anyone noticing), and the promise in
    requirements-optional.txt - the lowest versions we promise a user are not a
    dependency to be raised by a bot.
    """

    @classmethod
    def setUpClass(cls):
        if not os.path.isfile(DEPENDABOT):
            return
        with io.open(DEPENDABOT, encoding="utf-8") as fh:
            cls.text = fh.read()

    def config(self):
        """The configuration without its comments: the file is allowed to explain what it
        leaves out, but only the settings say what Dependabot is actually told to do."""
        return "\n".join(line for line in self.text.splitlines()
                         if not line.lstrip().startswith("#"))

    def test_the_switch_exists_and_names_exactly_three_ecosystems(self):
        self.assertTrue(os.path.isfile(DEPENDABOT),
                        ".github/dependabot.yml is missing: the CI pins have no policy "
                        "for being kept up to date (docs/OPEN_QUESTIONS.md #4, TZ 9.2)")
        eco = set(re.findall(r"package-ecosystem:\s*\"?([a-z-]+)\"?", self.config()))
        self.assertEqual(eco, {"github-actions", "docker", "pip"},
                         "the policy is: actions and container digests and the pinned "
                         "development tools, nothing else - and nothing of that dropped")

    def test_the_optional_requirements_stay_out_of_its_hands(self):
        config = self.config()
        self.assertNotIn("requirements-optional", config,
                         "requirements-optional.txt holds the LOWEST versions promised to "
                         "a user; raising them is a public-contract change, not a bump")
        self.assertIn("requirements-dev.txt", config,
                      "pip must be scoped to requirements-dev.txt, not to the whole tree")
        named = re.findall(r"^\s*-\s*(\"?[A-Za-z0-9._/-]+\.txt\"?)", config, re.MULTILINE)
        self.assertEqual([item.strip('"') for item in named], ["requirements-dev.txt"],
                         "the pip block must name exactly the development file")

    def test_every_ecosystem_is_scheduled_and_capped(self):
        eco = re.findall(r"package-ecosystem:\s*\"?([a-z-]+)\"?", self.text)
        self.assertEqual(self.text.count('interval: "weekly"'), len(eco),
                         "an ecosystem with no schedule never runs")
        self.assertEqual(self.text.count("open-pull-requests-limit"), len(eco),
                         "an uncapped queue of bump PRs is how a small repository stops "
                         "reading its own pull requests")
        for cap in (int(m.group(1)) for m in
                    re.finditer(r"open-pull-requests-limit:\s*(\d+)", self.text)):
            self.assertLessEqual(cap, 5, "a cap of %d is not a policy, it is a flood" % cap)

    def test_updates_are_neither_grouped_nor_ignored(self):
        config = self.config()
        self.assertNotIn("groups:", config,
                         "grouped bumps hide which SHA moved: reviewing one of these PRs "
                         "is checking that the SHA and its `# vN` comment agree")
        self.assertNotIn("ignore:", config,
                         "an ignore block drops a pin out of the policy silently, and a "
                         "silently rotting pin is the defect this file exists to prevent")

    def test_the_things_it_watches_are_still_there(self):
        """A config that quietly stops matching reality is worse than no config."""
        workflow = workflow_text() or ""
        digests = re.findall(r"image:\s*python:[0-9.]+-[a-z]+@sha256:[0-9a-f]{64}", workflow)
        self.assertGreaterEqual(len(digests), 2,
                                "the docker ecosystem exists for the floor images; if they "
                                "are gone, delete that ecosystem from the file as well")
        actions = re.findall(r"uses:\s*(\S+)@[0-9a-f]{40}", workflow)
        self.assertGreaterEqual(len(actions), 4,
                                "the github-actions ecosystem exists for the pinned steps")


@unittest.skipUnless(h.have_yara(), "yara-python is not installed")
class BenchmarkTest(unittest.TestCase):
    """CI runs benchmarks/bench_scan.py; here it runs on its smallest sensible corpus.

    The point is not the timing - a test process on a shared machine measures nothing
    reliable. The point is that the harness starts, produces a record with every field a
    later reader needs, refuses to compare unlike runs, and reports the ratio against
    the budget instead of a bare number.
    """

    @classmethod
    def setUpClass(cls):
        cls.rules = h.workdir("bench-rules-")
        for i in range(3):
            with open(os.path.join(cls.rules, "t%d.yar" % i), "wb") as fh:
                fh.write(('rule SbTestBench%d {\n  strings:\n    $a = "SBD_TEST_%d"'
                          ' ascii wide\n  condition:\n    $a\n}\n' % (i, i)).encode())

    def run_bench(self, args):
        """Every bench here runs against a budget it cannot miss, unless the test names
        its own: the exit code of `bench_scan.py` IS the timing verdict (0 inside the
        budget, 3 over), and by the docstring above a test process on a shared runner
        measures nothing worth a verdict. On 2026-11-29 (run 46255841567) a
        windows-latest/3.11 job failed `test_a_record_never_carries_the_paths…` because
        its 30-file warm run came out 1.389 the baseline - the test is about paths
        leaking into a published record, and it died on the runner's mood. The budget
        gate itself has exactly one test below, and it passes an impossible number."""
        cmd = [sys.executable, BENCH] + (args if "--budget" in args
                                         else args + ["--budget", "1000"])
        proc = subprocess.Popen(cmd, cwd=h.REPO, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True,
                                encoding="utf-8", errors="replace")
        try:
            out, _ = proc.communicate(timeout=1800)
        except Exception:
            h.kill_tree(proc)          # a benchmark that outran its timeout must not keep
            proc.wait()                # burning a machine behind the failure it raised
            raise
        return proc.returncode, out

    def test_the_smallest_run_produces_a_record_that_explains_itself(self):
        out = os.path.join(h.workdir("bench-record-"), "record.json")
        code, text = self.run_bench(["--files", "40", "--yara-rules", self.rules,
                                     "--workers", "1", "--out", out])
        self.assertEqual(code, 0, text[-1500:])
        with open(out, "rb") as fh:
            rec = json.loads(fh.read().decode("utf-8"))
        self.assertEqual(rec["record"], 1, "the record format has a version: a reader "
                                          "from next year has to know what it holds")
        for field in ("python", "platform", "machine_cpus", "corpus", "runs",
                      "budget_ratio", "verdict"):
            self.assertIn(field, rec)
        self.assertIn("baseline", rec["runs"])
        run = rec["runs"]["baseline"]
        for field in ("wall_s", "files_per_s", "peak_rss_bytes", "peak_rss_source",
                      "files_scanned", "exit_code", "command", "yara_rules_loaded"):
            self.assertIn(field, run, "a record without one of these cannot be compared")
        self.assertGreater(run["files_scanned"], 0)
        self.assertIsNotNone(run["peak_rss_source"],
                             "a memory number without the name of the source that "
                             "produced it is not a measurement")
        self.assertIs(rec["verdict"]["same_tree_scanned"], True,
                      "the same corpus was scanned twice: the record has to say so")

    def test_a_record_never_carries_the_paths_of_the_machine_that_made_it(self):
        """The reference records live in the repository; a corpus path would carry a user
        name into a published file (tests/test_release.py would reject it, but by then
        the file already exists)."""
        out = os.path.join(h.workdir("bench-record-"), "record.json")
        code, text = self.run_bench(["--files", "30", "--yara-rules", self.rules,
                                     "--workers", "1", "--out", out])
        self.assertEqual(code, 0, text[-1500:])
        with open(out, "rb") as fh:
            raw = fh.read().decode("utf-8")
        leak = re.search(r"[A-Za-z]:[\\/]", raw)
        self.assertIsNone(leak, "a drive-absolute path leaked into the record: %r"
                          % (raw[max(0, leak.start() - 40):leak.start() + 40]
                             if leak else ""))
        self.assertNotIn(h.REPO, raw, "the checkout path leaked into a record")
        for part in json.loads(raw)["runs"]["baseline"]["command"]:
            self.assertFalse(os.path.isabs(part), "absolute path in the command: %s" % part)

    def test_the_budget_verdict_is_part_of_the_run_not_an_eye_test(self):
        """--budget decides the exit code. A CI job that prints a ratio and always passes
        measures nothing."""
        out = os.path.join(h.workdir("bench-record-"), "record.json")
        code, text = self.run_bench(["--files", "40", "--yara-rules", self.rules,
                                     "--workers", "1", "--budget", "0.001", "--out", out])
        self.assertEqual(code, 3, "an impossible budget must fail the run:\n%s" % text[-800:])
        self.assertIn("OVER", text)
        with open(out, "rb") as fh:
            rec = json.loads(fh.read().decode("utf-8"))
        self.assertIs(rec["verdict"]["yara_cold_within_budget"], False)

    def test_it_says_so_when_the_two_records_are_not_the_same_work(self):
        """The corpus size and seed are part of the record for this reason: the only
        meaningful benchmark difference is the same tree scanned twice."""
        first = os.path.join(h.workdir("bench-record-"), "a.json")
        second = os.path.join(h.workdir("bench-record-"), "b.json")
        code, text = self.run_bench(["--files", "30", "--out", first])
        self.assertEqual(code, 0, text[-800:])
        code, text = self.run_bench(["--files", "45", "--out", second, "--compare", first])
        self.assertEqual(code, 0, text[-1500:])
        self.assertIn("different corpus", text,
                      "comparing 45 files against 30 is how a benchmark starts lying: "
                      "%s" % text[-800:])
        code, text = self.run_bench(["--files", "30", "--out", second, "--compare", first])
        self.assertEqual(code, 0, text[-800:])
        self.assertNotIn("different corpus", text)


class CoverageToolTest(unittest.TestCase):
    """tools/coverage_run.py decides the number CI gates on; it has to refuse the setups
    that produce a confident wrong answer."""

    def script(self):
        return os.path.join(h.REPO, "tools", "coverage_run.py")

    def test_it_refuses_a_data_directory_inside_a_test_scratch_tree(self):
        inside = os.path.join(fx.fixtures_root(), "sbd-cov-inside")
        if not os.path.isdir(inside):
            os.makedirs(inside)
        proc = subprocess.Popen([sys.executable, self.script(), "--data-dir", inside,
                                 "--report-only"], cwd=h.REPO, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, universal_newlines=True,
                                encoding="utf-8", errors="replace")
        try:
            out, _ = proc.communicate(timeout=300)
        except Exception:
            h.kill_tree(proc)          # the same reason as in run_bench: no orphan on timeout
            proc.wait()
            raise
        self.assertEqual(proc.returncode, 2,
                         "data files written next to fixture trees are scanned as files "
                         "of the site: %s" % out)
        self.assertIn("inside a tree the tests write to", out)


if __name__ == "__main__":
    unittest.main()
