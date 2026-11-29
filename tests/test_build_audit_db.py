# -*- coding: utf-8 -*-
"""tools/build_audit_db.py - the offline pipeline behind #16.

Everything here runs against fixtures shaped by the service's own OpenAPI
(docs.wpvulnerability.com/openapi.yaml, read 2026-11-29) and the KEV catalog
shape probed the same day: envelopes, operator blocks (version_compare),
impact.cvss3/ssvc. No test opens a socket - the fetch is driven through a fake
urllib opener, exactly like the audit client's own tests.

What is pinned: the range translation (ge/lt -> introduced/fixed, le ->
last_affected, gt/ge at the top -> open-ended + counted), core point ranges,
the KEV overlay by CVE, the dedupe-by-(component,cve)-keeping-the-worst,
the refusal of a PARTIAL database, the self-check through the engine's own
loader, byte-deterministic rebuilds, and the rule that a personal api key
never reaches the cache or the output.
"""

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402

sys.path.insert(0, h.REPO)
sys.path.insert(0, os.path.join(h.REPO, "tools"))

import build_audit_db as bd  # noqa: E402
from engines import cms_api, vuln_engine  # noqa: E402

APIKEY = "PERSONAL-KEY-abcdef12345"


def vuln(name, operator, sources, impact=None):
    v = {"uuid": "u-" + name, "name": name, "description": None,
         "source": sources, "impact": impact if impact is not None else []}
    if operator is not None:
        v["operator"] = operator
    return v


def envelope(kind_key, ident, vulns):
    return {"error": 0, "message": None, "updated": 1795000000,
            "data": {kind_key: ident, "link": None, "vulnerability": vulns}}


PLUGIN_FIXTURE = envelope("plugin", "hello-world", [
    vuln("XSS in 1.x",
         {"min_version": "1.0", "min_operator": "ge", "max_version": "1.7.2",
          "max_operator": "lt", "unfixed": "0", "closed": "0"},
         [{"id": "CVE-2026-1111", "name": "XSS", "link": "https://example.org/a",
           "description": "XSS via the greeting parameter.", "date": "2026-01-02"}],
         {"cvss3": {"version": "3.1", "score": "6.1", "severity": "medium",
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
          "ssvc": {"exploitation": "poc", "automatable": "no", "technical_impact": "partial",
                   "kev": False, "kev_date": None}}),
    vuln("SQLi unfixed",
         {"min_version": None, "min_operator": None, "max_version": "2.0",
          "max_operator": "le", "unfixed": "1"},
         [{"id": "JVNDB-2026-000001", "description": "early report", "link": "", "date": ""},
          {"id": "CVE-2026-2222", "description": "SQLi, no fix", "link": "", "date": ""}],
         []),
])

THEME_FIXTURE = envelope("theme", "twentyfix", [
    vuln("theme rce",
         {"min_version": "1.0", "min_operator": "ge", "max_version": "2.4",
          "max_operator": "le", "unfixed": "0"},
         [{"id": "CVE-2026-3333", "description": "timthumb RCE", "link": "", "date": ""}],
         {"ssvc": {"exploitation": "active", "kev": True, "kev_date": "2026-03-01"}}),
])

CORE_FIXTURE = envelope("core", "6.4.2", [
    vuln("old core bug", None,
         [{"id": "CVE-2022-9999", "description": "XSS in the customizer", "link": "", "date": ""}],
         {"cvss3": {"score": "5.0", "severity": "medium", "vector": "CVSS:3.1/AV:N"}}),
])

KEV_FIXTURE = {"title": "CISA Catalog of Known Exploited Vulnerabilities",
               "catalogVersion": "2026.11.27", "dateReleased": "2026-11-27T18:03:12.5733Z",
               "count": 1, "vulnerabilities": [
                   {"cveID": "CVE-2026-2222", "vendorProject": "hello-world",
                    "product": "plugin", "vulnerabilityName": "hello-world SQLi",
                    "dateAdded": "2026-02-01", "shortDescription": "x",
                    "requiredAction": "x", "dueDate": "2026-02-21",
                    "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []}]}


class CacheTestCase(unittest.TestCase):
    """A workdir filled the way --fetch would fill it (the fixtures above)."""

    def setUp(self):
        self.wd = tempfile.mkdtemp(prefix="sbd-audit-")
        paths = bd.cache_paths(self.wd)
        for kind in ("core", "plugin", "theme"):
            os.makedirs(paths[kind])
        os.makedirs(paths["index"])
        self.save(os.path.join(paths["plugin"], "hello-world.json"), PLUGIN_FIXTURE)
        self.save(os.path.join(paths["theme"], "twentyfix.json"), THEME_FIXTURE)
        self.save(os.path.join(paths["core"], "6.4.2.json"), CORE_FIXTURE)
        self.save(paths["kev"], KEV_FIXTURE)

    @staticmethod
    def save(path, doc):
        with io.open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False)

    @staticmethod
    def read_json(path):
        with io.open(path, encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def read_bytes(path):
        with open(path, "rb") as f:
            return f.read()

    def tearDown(self):
        shutil.rmtree(self.wd, ignore_errors=True)

    def build(self, *extra):
        out = os.path.join(self.wd, "vulnerabilities.json")
        buf = io.StringIO()
        argv = ["--workdir", self.wd, "--build", "--out", out,
                "--generated", "2026-11-29T00:00:00Z"] + list(extra)
        try:
            with redirect_stdout(buf):
                rc = bd.main(argv)
        except SystemExit as exc:
            rc = exc.code if isinstance(exc.code, int) else 1
        return rc, out, buf.getvalue()

    def entries_by_cve(self, doc):
        out = {}
        for e in doc["entries"]:
            out.setdefault(e["cve"], []).append(e)
        return out


class BuildTest(CacheTestCase):
    def test_the_built_database_is_what_the_engine_loads_with_zero_problems(self):
        rc, out, log = self.build()
        self.assertEqual(rc, 0, log)
        accepted, problems = vuln_engine.load_database(out)
        self.assertEqual(problems, [], "the consumer's loader found issues: %s" % problems)
        doc = self.read_json(out)
        self.assertEqual(doc["schema"], 3)
        self.assertEqual(doc["generated"], "2026-11-29T00:00:00Z")
        self.assertEqual(len(accepted), len(doc["entries"]))
        self.assertEqual(doc["covers"], {"wordpress": ["core", "plugin", "theme"]},
                         "the cache held all three WordPress kinds, so the file may say so")
        self.assertIn("`covers`", doc["_readme"],
                      "the prose and the field a program reads must not drift apart")

    def test_ranges_carry_what_the_operators_claim(self):
        rc, out, log = self.build()
        self.assertEqual(rc, 0, log)
        by_cve = self.entries_by_cve(self.read_json(out))
        one = by_cve["CVE-2026-1111"][0]
        self.assertEqual(one["type"], "plugin")
        self.assertEqual(one["component"], "hello-world")
        self.assertEqual(one["affected"], [{"introduced": "1.0", "fixed": "1.7.2"}])
        self.assertAlmostEqual(one["cvss"], 6.1)
        self.assertTrue(one["cvss_vector"].startswith("CVSS:3.1/"))
        self.assertFalse(one["kev"])
        two = by_cve["CVE-2026-2222"][0]
        self.assertEqual(two["affected"], [{"last_affected": "2.0"}])   # le: itself is bad
        self.assertTrue(two["kev"], "a CVE in the KEV fixture must raise the kev flag")
        three = by_cve["CVE-2026-3333"][0]
        self.assertEqual(three["type"], "theme")
        self.assertTrue(three["kev"])                                    # from ssvc.kev
        core = by_cve["CVE-2022-9999"][0]
        self.assertEqual(core["type"], "core")
        self.assertEqual(core["component"], "core")          # the inventory's core slug
        self.assertEqual(core["affected"], [{"introduced": "6.4.2", "last_affected": "6.4.2"}])

    def test_rebuilds_with_the_same_stamp_are_byte_identical(self):
        rc1, out1, _ = self.build()
        first = self.read_bytes(out1)
        rc2, _out, _ = self.build()
        second = self.read_bytes(out1)
        self.assertEqual((rc1, rc2), (0, 0))
        self.assertEqual(first, second,
                         "the same cache must produce the same bytes - a pinned hash "
                         "may not depend on when the build ran")

    def test_a_failed_source_refuses_the_whole_database_unless_declared_partial(self):
        paths = bd.cache_paths(self.wd)
        self.save(os.path.join(paths["plugin"], "broken.json"), {"error": 1, "message": "db down"})
        rc, out, log = self.build()
        self.assertEqual(rc, 1)
        self.assertIn("FAILED SOURCE", log)
        self.assertFalse(os.path.exists(out))
        rc, out, log = self.build("--allow-partial")
        self.assertEqual(rc, 3)                    # PARTIAL: loud, not silent
        self.assertTrue(os.path.exists(out))

    def test_entries_dedupe_keeping_the_highest_cvss(self):
        paths = bd.cache_paths(self.wd)
        other = envelope("plugin", "hello-world", [
            vuln("same cve weaker", {"min_version": "1.0", "min_operator": "ge",
                                     "max_version": "9", "max_operator": "lt", "unfixed": "0"},
                 [{"id": "CVE-2026-1111", "description": "x", "link": "", "date": ""}],
                 {"cvss3": {"score": "2.0", "severity": "low", "vector": ""}})])
        self.save(os.path.join(paths["plugin"], "other-slug.json"), other)
        # the same CVE on another slug is a different entry (different component);
        # twice inside one slug it must collapse to the worst one:
        dupe = envelope("plugin", "twice", [
            vuln("a", {"min_version": "1.0", "min_operator": "ge", "max_version": "2",
                       "max_operator": "lt", "unfixed": "0"},
                 [{"id": "CVE-2026-1111", "description": "x", "link": "", "date": ""}],
                 {"cvss3": {"score": "3.0", "vector": ""}}),
            vuln("b", {"min_version": "1.0", "min_operator": "ge", "max_version": "4",
                       "max_operator": "lt", "unfixed": "0"},
                 [{"id": "CVE-2026-1111", "description": "x", "link": "", "date": ""}],
                 {"cvss3": {"score": "8.0", "vector": ""}})])
        self.save(os.path.join(paths["plugin"], "twice.json"), dupe)
        rc, out, log = self.build()
        self.assertEqual(rc, 0, log)
        doc = self.read_json(out)
        twice = [e for e in doc["entries"] if e["component"] == "twice"]
        self.assertEqual(len(twice), 1)
        self.assertAlmostEqual(twice[0]["cvss"], 8.0)


class ConsumerLimitTest(CacheTestCase):
    """The database is written for one reader: engines/vuln_engine.py. Its caps are
    the guard - not a number this tool invents - and exceeding them refuses the
    build instead of letting the scanner quietly read a truncated file."""

    def test_more_entries_than_the_engine_reads_refuses_the_build(self):
        real = vuln_engine.MAX_ENTRIES
        vuln_engine.MAX_ENTRIES = 3
        try:
            rc, out, log = self.build()
        finally:
            vuln_engine.MAX_ENTRIES = real
        self.assertEqual(rc, 1)
        self.assertIn("more than the engine reads", log)
        self.assertFalse(os.path.exists(out))

    def test_more_bytes_than_the_engine_accepts_refuses_and_names_the_way_out(self):
        real = vuln_engine.DB_MAX_BYTES
        vuln_engine.DB_MAX_BYTES = 200
        try:
            rc, out, log = self.build()
        finally:
            vuln_engine.DB_MAX_BYTES = real
        self.assertEqual(rc, 1)
        self.assertIn("--compact", log)
        self.assertFalse(os.path.exists(out), "a refused file must not stay on disk")

    def test_compact_keeps_every_entry_and_spends_fewer_bytes(self):
        rc1, out, _ = self.build()
        indented = self.read_bytes(out)
        rc2, _o, log = self.build("--compact")
        compact = self.read_bytes(out)
        self.assertEqual((rc1, rc2), (0, 0), log)
        self.assertEqual(len(self.read_json(out)["entries"]), 4)
        self.assertIn(b"\n    {", indented)
        self.assertNotIn(b"\n    {", compact)
        self.assertLess(len(compact), len(indented))


class RangeTest(unittest.TestCase):
    def cases(self, operator):
        problems = []
        return bd.affected_from_operator(operator, problems), problems

    def test_lt_max_is_a_fix_and_le_is_the_last_affected(self):
        got, problems = self.cases({"min_version": "2.0", "min_operator": "ge",
                                    "max_version": "2.5", "max_operator": "lt"})
        self.assertEqual(got, [{"introduced": "2.0", "fixed": "2.5"}])
        got, _ = self.cases({"min_version": "2.0", "max_version": "2.5", "max_operator": "le"})
        self.assertEqual(got, [{"introduced": "2.0", "last_affected": "2.5"}])

    def test_eq_and_missing_bounds(self):
        got, _ = self.cases({"min_version": None, "min_operator": None,
                             "max_version": "3.3", "max_operator": "eq"})
        self.assertEqual(got, [{"introduced": "3.3", "last_affected": "3.3"}])
        got, _ = self.cases({"min_version": "4.0", "max_version": None})
        self.assertEqual(got, [{"introduced": "4.0"}])       # open-ended, unfixed

    def test_unusable_bounds_are_refused_not_guessed(self):
        for bad in (None, {}, {"min_version": None, "max_version": None},
                    {"min_version": "nonsense..", "max_version": None},
                    {"min_version": None, "max_version": "rc", "max_operator": "lt"}):
            got, problems = self.cases(bad)
            self.assertEqual(got, [], "must refuse the range for %r" % (bad,))
            self.assertTrue(problems, "and say why for %r" % (bad,))

    def test_a_max_bound_opening_upwards_becomes_open_ended_and_is_counted(self):
        got, problems = self.cases({"min_version": "1.0", "max_version": "9",
                                    "max_operator": "ge"})
        self.assertEqual(got, [{"introduced": "1.0"}])
        self.assertIn("odd max_operator", problems[0])


class SafetyTest(unittest.TestCase):
    def test_names_from_the_index_cannot_steer_the_file_system(self):
        for bad in ("../evil", "sub/dir", "", "a" * 101, "..\\windows"):
            with self.assertRaises(bd.BuildError):
                bd.safe_component_name(bad)
        self.assertEqual(bd.safe_component_name("ok-slug.2"), "ok-slug.2")
        self.assertEqual(bd.safe_component_name("6.4.2"), "6.4.2")

    def test_a_personal_key_never_survives_into_printed_lines(self):
        masked = bd.mask_url("https://api.wpvulnerability.com/all/plugin/%s/" % APIKEY, APIKEY)
        self.assertNotIn(APIKEY, masked)
        self.assertIn(APIKEY[:3] + "***", masked)

    def test_fetch_without_a_key_refuses_before_any_request(self):
        env = os.environ.pop(bd.APIKEY_ENV, None)
        wd = tempfile.mkdtemp(prefix="sbd-audit-key-")
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = bd.main(["--workdir", wd, "--fetch"])
            self.assertEqual(rc, 1)
            self.assertIn("api key", buf.getvalue())
        finally:
            if env is not None:
                os.environ[bd.APIKEY_ENV] = env
            shutil.rmtree(wd, ignore_errors=True)


class _FakeResponse(object):
    def __init__(self, body):
        self._body = body

    def read(self, _n):
        body, self._body = self._body, b""
        return body

    def close(self):
        pass


class FakeOpener(object):
    """A urllib opener standing where the network would be."""

    def __init__(self, routes):
        self.routes = routes              # {url: response-object or int status}
        self.calls = []
        self.user_agents = []

    def open(self, req, timeout=None):
        url = req.full_url
        self.calls.append(url)
        ua = None
        for name, value in (req.headers or {}).items():
            if name.lower() == "user-agent":
                ua = value
        self.user_agents.append(ua or "")
        hit = self.routes.get(url)
        if hit is None:
            raise AssertionError("unexpected URL fetched: %s" % url)
        if isinstance(hit, int):
            from urllib.error import HTTPError
            raise HTTPError(url, hit, "nope", {}, None)
        return _FakeResponse(json.dumps(hit).encode("utf-8"))


class FetchTest(CacheTestCase):
    """--fetch driven through the audit client with a fake opener: files land,
    the personal key stays out of them, and a refused host is never fetched."""

    def _opener(self):
        host = cms_api.WPVULN_HOSTS[0]
        bulk = "https://%s/all/%s/%s/"
        routes = {}
        for kind, items in (
                ("plugin", [{"slug": "hello-world", "updated": 1,
                             "apiurl": "https://www.wpvulnerability.net/plugin/hello-world/"}]),
                ("theme", [{"slug": "twentyfix", "updated": 1,
                            "apiurl": "https://www.wpvulnerability.net/theme/twentyfix/"}]),
                ("core", [{"version": "6.4.2", "updated": 1,
                           "apiurl": "https://www.wpvulnerability.net/core/6.4.2/"}])):
            routes[bulk % (host, kind, APIKEY)] = {"error": 0, "message": None,
                                                   "updated": 1, "data": items}
        routes["https://www.wpvulnerability.net/plugin/hello-world/"] = PLUGIN_FIXTURE
        routes["https://www.wpvulnerability.net/theme/twentyfix/"] = THEME_FIXTURE
        routes["https://www.wpvulnerability.net/core/6.4.2/"] = CORE_FIXTURE
        routes[bd.KEV_URL_DEFAULT] = KEV_FIXTURE
        return FakeOpener(routes)

    def test_fetch_writes_the_cache_and_keeps_the_key_out_of_every_file(self):
        wd = tempfile.mkdtemp(prefix="sbd-audit-fetch-")
        try:
            op = self._opener()
            wpv = cms_api.AuditClient(budget=None, opener=op)
            kev = cms_api.AuditClient(budget=None, opener=op,
                                      allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {"www.cisa.gov"})
            buf = io.StringIO()
            with redirect_stdout(buf):
                fetched, skipped, failures = bd.fetch_workdir(
                    wd, APIKEY, sleep=0, clients=(wpv, kev))
            self.assertEqual(failures, [])
            self.assertEqual(fetched, 7)                 # 3 indexes + 3 details + kev
            paths = bd.cache_paths(wd)
            self.assertTrue(os.path.isfile(os.path.join(paths["plugin"], "hello-world.json")))
            self.assertTrue(os.path.isfile(paths["kev"]))
            for base, _dirs, files in os.walk(wd):
                for name in files:
                    with io.open(os.path.join(base, name), encoding="utf-8") as f:
                        blob = f.read()
                    self.assertNotIn(APIKEY, blob,
                                     "%s would leak the personal bulk key" % name)
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    def test_an_index_pointing_off_the_host_allowlist_is_refused_not_fetched(self):
        wd = tempfile.mkdtemp(prefix="sbd-audit-host-")
        try:
            op = self._opener()
            host = cms_api.WPVULN_HOSTS[0]
            op.routes["https://%s/all/plugin/%s/" % (host, APIKEY)] = {
                "error": 0, "message": None, "updated": 1,
                "data": [{"slug": "evil", "updated": 1,
                          "apiurl": "https://evil.example.org/plugin/evil/"}]}
            wpv = cms_api.AuditClient(budget=None, opener=op)
            kev = cms_api.AuditClient(budget=None, opener=op,
                                      allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {"www.cisa.gov"})
            buf = io.StringIO()
            with redirect_stdout(buf):
                _f, _s, failures = bd.fetch_workdir(wd, APIKEY, sleep=0, clients=(wpv, kev))
            self.assertTrue(any("evil.example.org" in f and "allowlist" in f for f in failures),
                            str(failures))
            self.assertNotIn("https://evil.example.org/plugin/evil/", op.calls)
        finally:
            shutil.rmtree(wd, ignore_errors=True)


    def test_an_answer_that_echoes_the_key_is_never_written_to_disk(self):
        """The service's documentation says the key stays in the path. The tool does
        not trade that documentation for safety: an answer carrying the key back is
        refused, and the cache stays clean."""
        wd = tempfile.mkdtemp(prefix="sbd-audit-echo-")
        try:
            op = self._opener()
            host = cms_api.WPVULN_HOSTS[0]
            op.routes["https://%s/all/theme/%s/" % (host, APIKEY)] = {
                "error": 0, "message": None, "updated": 1, "data": [], "apikey": APIKEY}
            wpv = cms_api.AuditClient(budget=None, opener=op)
            kev = cms_api.AuditClient(budget=None, opener=op,
                                      allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {"www.cisa.gov"})
            buf = io.StringIO()
            with redirect_stdout(buf):
                _f, _s, failures = bd.fetch_workdir(wd, APIKEY, sleep=0, clients=(wpv, kev))
            self.assertTrue(any("echoes" in f and "theme" in f for f in failures), str(failures))
            index = os.path.join(bd.cache_paths(wd)["index"], "theme.json")
            self.assertFalse(os.path.exists(index), "the refused answer must leave no file")
            self.assertFalse(os.path.exists(index + ".part"), "and no half-written one")
            for base, _dirs, files in os.walk(wd):
                for name in files:
                    with io.open(os.path.join(base, name), encoding="utf-8") as f:
                        self.assertNotIn(APIKEY, f.read(), "%s would hold the key" % name)
        finally:
            shutil.rmtree(wd, ignore_errors=True)


VEL_FIXTURE = {"success": True, "data": {
    "api_version": "1.0", "api_version_name": "Chuckles",
    "timestamp": "2026-07-31T15:19:41+00:00", "license": "GNU/GPL",
    "items": [
        {"id": "900", "title": "EasyStore Pro 2.0.1, ,  Component", "status": "1",
         "statusText": "Live", "created": "2026-07-21T00:00:00+00:00",
         "cve_id": "CVE-2026-2222", "vulnerable_version": "5.1.3",
         "patch_version": "5.1.4"},
        {"id": "880", "title": " Phoca Guestbook, ,  Other", "status": "2",
         "statusText": "Resolved", "created": "2026-07-20T00:00:00+00:00",
         "vulnerable_version": "1.4.2", "patch_version": "1.4.2"},
        {"id": "870", "title": "Foo Gallery,, ,  Template", "status": "1",
         "statusText": "Live", "start_version": "4.0.x", "vulnerable_version": "4.1"},
        {"id": "860", "title": "Bar Module, ,  Module", "status": "1",
         "statusText": "Live", "created": "2026-01-05T00:00:00+00:00"}]}}


class JoomlaTestCase(unittest.TestCase):
    """The VEL contour: fetch -> worksheet -> answered worksheet -> entries -> build.

    Shapes are the live feed's (probed 2026-11-29: free-text `title`, one reported
    version, `start_version` sometimes "4.0.x", CVE on 49 of 463 items), so the
    parsers are pinned to what the feed really sends and not to what it should send.
    """

    def setUp(self):
        self.wd = tempfile.mkdtemp(prefix="sbd-vel-")
        paths = bd.cache_paths(self.wd)
        os.makedirs(paths["joomla"])
        with io.open(paths["vel"], "w", encoding="utf-8") as f:
            json.dump(VEL_FIXTURE, f, ensure_ascii=False)
        with io.open(paths["kev"], "w", encoding="utf-8") as f:
            json.dump(KEV_FIXTURE, f, ensure_ascii=False)

    def tearDown(self):
        shutil.rmtree(self.wd, ignore_errors=True)

    def worksheet(self, out=None):
        out = out or os.path.join(self.wd, "vel.tsv")
        buf = io.StringIO()
        with redirect_stdout(buf):
            bd.joomla_worksheet(self.wd, out)
        return out, buf.getvalue()

    def read_tsv(self, path):
        lines = io.open(path, encoding="utf-8").read().splitlines()
        head = lines[0].split("\t")
        return [dict(zip(head, line.split("\t"))) for line in lines[1:]]

    @staticmethod
    def read_json(path):
        with io.open(path, encoding="utf-8") as f:
            return json.load(f)

    def fill(self, rows):
        """A worksheet a human answered: `rows` are dicts of the columns to set."""
        out = os.path.join(self.wd, "answered.tsv")
        source, _log = self.worksheet()
        by_id = {row["vel_id"]: row for row in self.read_tsv(source)}
        columns = bd.WORKSHEET_COLUMNS
        with io.open(out, "w", encoding="utf-8", newline="\n") as f:
            f.write("\t".join(columns) + "\n")
            for row_id, changes in rows:
                row = dict(by_id[row_id])
                row.update(changes)
                f.write("\t".join(row.get(col, "") for col in columns) + "\n")
        return out


class JoomlaFetchTest(unittest.TestCase):
    def test_the_feed_is_fetched_with_a_plain_tool_name_not_the_product_name(self):
        """Probed 2026-11-29: extensions.joomla.org answers 403 to any User-Agent
        containing "backdoor" (our product name does) and 200 to a plain tool name.
        The scanner's UA is untouched; only this host gets the neutral one."""
        wd = tempfile.mkdtemp(prefix="sbd-vel-fetch-")
        try:
            op = FakeOpener({bd.KEV_URL_DEFAULT: KEV_FIXTURE,
                             bd.VEL_URL_DEFAULT: VEL_FIXTURE})
            client = cms_api.AuditClient(budget=None, opener=op,
                                         allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {bd.VEL_HOST},
                                         user_agent=bd.VEL_UA)
            buf = io.StringIO()
            with redirect_stdout(buf):
                fetched, _skipped, failures = bd.joomla_fetch(wd, client=client)
            self.assertEqual(failures, [])
            self.assertEqual(fetched, 1)
            self.assertEqual(op.calls, [bd.VEL_URL_DEFAULT])
            self.assertEqual(op.user_agents, [bd.VEL_UA])
            self.assertNotIn("ScanBackDoors", " ".join(op.user_agents))
            self.assertTrue(os.path.isfile(bd.cache_paths(wd)["vel"]))
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    def test_a_vel_url_off_the_allowlist_is_refused_before_any_request(self):
        wd = tempfile.mkdtemp(prefix="sbd-vel-host-")
        try:
            op = FakeOpener({})
            client = cms_api.AuditClient(budget=None, opener=op,
                                         allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {bd.VEL_HOST},
                                         user_agent=bd.VEL_UA)
            with self.assertRaises(bd.BuildError):
                bd.joomla_fetch(wd, client=client,
                                vel_url="https://evil.example.org/vel.json")
            self.assertEqual(op.calls, [])
        finally:
            shutil.rmtree(wd, ignore_errors=True)


class JoomlaWorksheetTest(JoomlaTestCase):
    def test_the_worksheet_offers_the_data_and_leaves_the_join_key_empty(self):
        path, log = self.worksheet()
        rows = self.read_tsv(path)
        self.assertEqual([row["vel_id"] for row in rows], ["900", "880", "870", "860"],
                         "newest advisory first, deterministically")
        for row in rows:
            self.assertEqual(row["include"], "", "a tool must not decide what to ship")
            self.assertEqual(row["type"], "", "the feed's wording is a hint, not a type")
            self.assertEqual(row["component"], "", "the join key is a human's decision")
        self.assertEqual(rows[0]["identifier"], "CVE-2026-2222")
        self.assertEqual(rows[0]["last_affected"], "5.1.3")   # the ONE reported version
        self.assertEqual(rows[0]["fixed"], "5.1.4")
        self.assertEqual(rows[1]["identifier"], "VEL-880",
                         "no CVE: the VEL id says which source made the claim")
        self.assertEqual(rows[2]["introduced"], "4.1", "no usable start: a point range")
        self.assertEqual(rows[2]["last_affected"], "4.1")
        self.assertIn("unparseable start_version", rows[2]["review_note"])
        self.assertIn("no usable version", rows[3]["review_note"])
        self.assertIn("4 row(s)", log)
        self.assertIn("1 carry a CVE", log)


class JoomlaImportTest(JoomlaTestCase):
    def cache_plugin(self, *rows):
        return self.fill(list(rows))

    def test_only_answered_rows_become_entries_and_the_versions_are_point_ranges(self):
        tsv = self.cache_plugin(
            ("900", {"include": "y", "type": "component", "component": "com_easystore"}),
            ("880", {"include": "", "type": "module", "component": "mod_phoca"}))
        buf = io.StringIO()
        with redirect_stdout(buf):
            count, refused = bd.joomla_import(self.wd, tsv)
        self.assertEqual(refused, [])
        self.assertEqual(count, 1, "an unanswered row was imported: %s" % buf.getvalue())
        entries = json.load(io.open(os.path.join(bd.cache_paths(self.wd)["joomla"],
                                                "entries.json"), encoding="utf-8"))
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["cms"], "joomla")
        self.assertEqual(entry["type"], "component")
        self.assertEqual(entry["component"], "com_easystore")
        self.assertEqual(entry["affected"],
                         [{"introduced": "5.1.3", "last_affected": "5.1.3", "fixed": "5.1.4"}])
        self.assertEqual(entry["source"], "joomla-vel")

    def test_the_built_file_claims_only_the_joomla_kinds_a_human_answered(self):
        tsv = self.cache_plugin(
            ("900", {"include": "y", "type": "component", "component": "com_easystore"}))
        with redirect_stdout(io.StringIO()):
            bd.joomla_import(self.wd, tsv)
        out = os.path.join(self.wd, "vulnerabilities.json")
        with redirect_stdout(io.StringIO()):
            built = bd.build_database(self.wd, out, generated="2026-11-29T00:00:00Z")
        self.assertEqual(built[0], 1)
        doc = self.read_json(out)
        self.assertEqual(doc["schema"], 3)
        self.assertEqual(doc["covers"], {"joomla": ["component"]},
                         "the claim names the one kind a human answered - VEL declares no "
                         "kinds of its own, so a wider claim would be invented here")

    def test_a_row_with_a_guessed_join_key_or_version_is_refused_not_repaired(self):
        tsv = self.cache_plugin(
            ("880", {"include": "y", "type": "", "component": ""}),
            ("870", {"include": "y", "type": "template", "component": "tpl_foo"}),
            ("860", {"include": "y", "type": "widget", "component": "mod_bar"}))
        buf = io.StringIO()
        with redirect_stdout(buf):
            count, refused = bd.joomla_import(self.wd, tsv)
        self.assertEqual(count, 1, "only the row with a real folder name is honest")
        joined = " | ".join(refused)
        self.assertIn("not a name the inventory can match", joined)
        self.assertIn("no usable version bound", joined)
        self.assertIn("widget", joined)
        entries = json.load(io.open(os.path.join(bd.cache_paths(self.wd)["joomla"],
                                                "entries.json"), encoding="utf-8"))
        self.assertEqual([e["component"] for e in entries], ["tpl_foo"])
        self.assertEqual(entries[0]["affected"],
                         [{"introduced": "4.1", "last_affected": "4.1"}],
                         "one reported version claims one version, not everything older")

    def test_a_worksheet_from_another_tool_is_refused(self):
        path = os.path.join(self.wd, "other.tsv")
        with io.open(path, "w", encoding="utf-8") as f:
            f.write("id\tname\n1\tsomething\n")
        with self.assertRaises(bd.BuildError):
            bd.joomla_import(self.wd, path)


class JoomlaBuildTest(JoomlaTestCase):
    def seed_entries(self):
        with io.open(os.path.join(bd.cache_paths(self.wd)["joomla"], "entries.json"),
                     "w", encoding="utf-8") as f:
            json.dump([
                {"cve": "CVE-2026-2222", "cms": "joomla", "type": "component",
                 "component": "com_easystore",
                 "affected": [{"introduced": "5.1.3", "last_affected": "5.1.3"}],
                 "cvss": None, "cvss_vector": "", "kev": False,
                 "source": "joomla-vel", "summary": "EasyStore Pro 2.0.1, ,  Component"},
                {"cve": "VEL-880", "cms": "joomla", "type": "module",
                 "component": "mod_phoca", "affected": [{"last_affected": "1.4.2"}],
                 "cvss": None, "cvss_vector": "", "kev": False,
                 "source": "joomla-vel", "summary": "Phoca Guestbook"}], f)

    def build(self, *extra):
        out = os.path.join(self.wd, "vulnerabilities.json")
        buf = io.StringIO()
        argv = ["--workdir", self.wd, "--build", "--out", out,
                "--generated", "2026-11-29T00:00:00Z"] + list(extra)
        with redirect_stdout(buf):
            rc = bd.main(argv)
        return rc, out, buf.getvalue()

    def test_a_one_sided_database_says_what_it_does_not_cover(self):
        self.seed_entries()
        rc, out, log = self.build()
        self.assertEqual(rc, 0, log)
        self.assertIn("COVERAGE: this database holds no wordpress data", log)
        readme = self.read_json(out)["_readme"]
        self.assertIn("covers joomla only", readme)
        self.assertIn("no verdict here rather than a clean one", readme)

    def test_only_narrows_by_name_and_a_name_without_cache_is_refused(self):
        self.seed_entries()
        rc, _out, log = self.build("--only", "joomla")
        self.assertEqual(rc, 0, log)
        rc, _out, log = self.build("--only", "wordpress")
        self.assertEqual(rc, 1)
        self.assertIn("the cache holds nothing for it", log)
        rc, _out, log = self.build("--only", "drupal")
        self.assertEqual(rc, 1)
        self.assertIn("--only does not know drupal", log)

    def test_joomla_entries_survive_the_engine_loader_and_the_kev_overlay(self):
        self.seed_entries()
        rc, out, log = self.build()
        self.assertEqual(rc, 0, log)
        accepted, problems = vuln_engine.load_database(out)
        self.assertEqual(problems, [], problems)
        by_id = {e["cve"]: e for e in accepted}
        self.assertEqual(sorted(by_id), ["CVE-2026-2222", "VEL-880"])
        self.assertTrue(by_id["CVE-2026-2222"]["kev"],
                        "a Joomla CVE in the KEV catalog must raise the flag")
        self.assertFalse(by_id["VEL-880"]["kev"])
        self.assertEqual({e["cms"] for e in accepted if e["cve"] == "VEL-880"}, {"joomla"})

    def test_a_cached_feed_alone_builds_nothing_at_all(self):
        """The raw VEL cache is not a source of entries: without --import-joomla the
        build has nothing to say about Joomla and refuses rather than writing a file
        that looks like a database."""
        rc, out, log = self.build()
        self.assertEqual(rc, 1, log)
        self.assertIn("the cache holds no answers for anything", log)
        self.assertFalse(os.path.exists(out))


class KevOnlyTest(unittest.TestCase):
    """`--fetch-kev` - the source that asks for neither a key nor money.

    The owner declined the WPVulnerability bulk key (OPEN_QUESTIONS #16) on 2026-11-29,
    and until then KEV lived inside `--fetch`, which refuses to start without that key.
    These tests hold the repaired property: CISA's catalog refreshes with no key in the
    environment, and refreshing it sends exactly one request, to cisa.gov.
    """

    def _kev(self, routes):
        op = FakeOpener(routes)
        client = cms_api.AuditClient(budget=None, opener=op,
                                     allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {"www.cisa.gov"})
        return op, client

    def test_the_catalog_refreshes_with_no_key_at_all(self):
        env = os.environ.pop(bd.APIKEY_ENV, None)
        wd = tempfile.mkdtemp(prefix="sbd-audit-kev-")
        try:
            op, kev = self._kev({bd.KEV_URL_DEFAULT: KEV_FIXTURE})
            buf = io.StringIO()
            with redirect_stdout(buf):
                fetched, skipped, failures = bd.fetch_kev(wd, clients=(None, kev))
            self.assertEqual(failures, [])
            self.assertEqual((fetched, skipped), (1, 0))
            with io.open(bd.cache_paths(wd)["kev"], encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["catalogVersion"], "2026.11.27")
            self.assertEqual(op.calls, [bd.KEV_URL_DEFAULT],
                             "refreshing KEV must not touch the keyed service: that is "
                             "the whole point of its own action")
        finally:
            if env is not None:
                os.environ[bd.APIKEY_ENV] = env
            shutil.rmtree(wd, ignore_errors=True)

    def test_a_cached_catalog_is_reused_until_asked_again(self):
        wd = tempfile.mkdtemp(prefix="sbd-audit-kev-")
        try:
            op1, kev1 = self._kev({bd.KEV_URL_DEFAULT: KEV_FIXTURE})
            buf = io.StringIO()
            with redirect_stdout(buf):
                bd.fetch_kev(wd, clients=(None, kev1))                   # writes it
                fetched, skipped, _ = bd.fetch_kev(wd, clients=(None, kev1))
                self.assertEqual((fetched, skipped), (0, 1), "resumable by default")
            self.assertEqual(len(op1.calls), 1, "the second call was answered from disk")
            # A FRESH client: the audit client also caches answers in memory, and what
            # --refresh has to defeat is the file on disk, not that cache.
            op2, kev2 = self._kev({bd.KEV_URL_DEFAULT: KEV_FIXTURE})
            with redirect_stdout(buf):
                fetched, _s, _f = bd.fetch_kev(wd, refresh=True, clients=(None, kev2))
            self.assertEqual(fetched, 1, "--refresh must actually re-fetch")
            self.assertEqual(len(op2.calls), 1)
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    def test_a_failed_catalog_is_a_failure_and_writes_nothing(self):
        wd = tempfile.mkdtemp(prefix="sbd-audit-kev-")
        try:
            op, kev = self._kev({bd.KEV_URL_DEFAULT: 503})
            buf = io.StringIO()
            with redirect_stdout(buf):
                _f, _s, failures = bd.fetch_kev(wd, clients=(None, kev))
            self.assertEqual(len(failures), 1)
            self.assertFalse(os.path.isfile(bd.cache_paths(wd)["kev"]),
                             "a half-written catalog is worse than a stale one: the "
                             "engine would read it as 'nothing is exploited'")
        finally:
            shutil.rmtree(wd, ignore_errors=True)

    def test_the_action_is_dispatched_without_reading_the_key(self):
        """main() must not route this action through the keyed path."""
        env = os.environ.pop(bd.APIKEY_ENV, None)
        wd = tempfile.mkdtemp(prefix="sbd-audit-kev-")
        seen = {}

        def fake_fetch_kev(workdir, kev_url=bd.KEV_URL_DEFAULT, refresh=False, **kw):
            seen["workdir"] = workdir
            seen["refresh"] = refresh
            return 1, 0, []

        real = bd.fetch_kev
        try:
            bd.fetch_kev = fake_fetch_kev
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = bd.main(["--workdir", wd, "--fetch-kev"])
        finally:
            bd.fetch_kev = real
            if env is not None:
                os.environ[bd.APIKEY_ENV] = env
            shutil.rmtree(wd, ignore_errors=True)
        self.assertEqual(rc, 0, buf.getvalue())
        self.assertEqual(seen.get("workdir"), wd)
        self.assertNotIn("api key", buf.getvalue(),
                         "the KEV action has no business asking for the bulk key")


class CliGuardTest(unittest.TestCase):
    def test_no_action_is_a_usage_error(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = bd.main(["--workdir", tempfile.gettempdir()])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
