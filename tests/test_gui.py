# -*- coding: utf-8 -*-
"""The GUI: it boots, it answers, it scans, and it never touches the real home.

The GUI is a subprocess on a private port with a private home directory, exactly
like a user launching it. The scan test runs the real scanner against the
synthetic site, so it works without a real Joomla installation.
"""

import json
import os
import shutil
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402
import fixtures_sites as fx  # noqa: E402


class VersionTest(unittest.TestCase):
    def test_version_flag_prints_the_bundle_version(self):
        res = h.run("scan_backdoors_gui.py", ["--version"])
        self.assertEqual(res.returncode, 0, res.out)
        self.assertIn("scan_backdoors_gui", res.out)
        self.assertIn(h.bundle_version(), res.out)


class BootTest(unittest.TestCase):
    def test_the_gui_boots_and_answers_ping(self):
        home = h.workdir("sbd-gui-")
        with h.Gui(home) as gui:
            ping = gui.api("GET", "/api/ping")
            self.assertEqual(ping["version"], h.bundle_version())
            self.assertTrue(ping.get("app"))

    def test_the_api_requires_the_gui_header(self):
        # /api/ping is a lightweight health check and is deliberately exempt;
        # the guarded routes must reject a request without the header.
        home = h.workdir("sbd-gui-")
        with h.Gui(home) as gui:
            for bad in ({"X-Requested-With": ""}, {"X-Requested-With": "wrong"}):
                with self.assertRaises(h.ApiError) as cm:
                    gui.api("GET", "/api/state", headers=bad)
                self.assertEqual(cm.exception.status, 403)


class SettingsTest(unittest.TestCase):
    def test_settings_default_to_the_shipped_scanner(self):
        home = h.workdir("sbd-gui-")
        with h.Gui(home) as gui:
            settings = gui.settings()
            self.assertTrue(os.path.isfile(settings["scanner_path"]))
            self.assertEqual(os.path.basename(settings["scanner_path"]), "scan_backdoors.py")

    def test_settings_are_saved_into_the_isolated_home(self):
        home = h.workdir("sbd-gui-")
        site_dir = os.path.join(home, "site")
        os.makedirs(site_dir)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site_dir}})
        saved = os.path.join(home, ".scan_backdoors_gui.json")
        self.assertTrue(os.path.isfile(saved), "settings must be saved next to the private home")
        with open(saved, encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(data["site_dir"], site_dir)

    def test_the_real_home_is_never_touched(self):
        real = Path.home() / ".scan_backdoors_gui.json"
        before = None
        try:
            before = os.path.getmtime(real)
        except OSError:
            before = None
        home = h.workdir("sbd-gui-")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings",
                    {"settings": {"site_dir": os.path.join(home, "site")}})
        after = None
        try:
            after = os.path.getmtime(real)
        except OSError:
            after = None
        self.assertEqual(before, after, "the real settings file must not be modified")


class ScanTest(unittest.TestCase):
    """The GUI launches the real scanner against the synthetic site."""

    def test_scan_finishes_with_critical_findings(self):
        home = h.workdir("sbd-gui-")
        site = fx.build("gui-planted", planted=True)
        present, _vanished = fx.wait_readables(site, list(fx.PLANTED))
        if len(present) < 2:
            raise unittest.SkipTest(
                "only %d planted samples reached the scanner: %s" % (len(present), h.AV_HINT))
        csv_path = os.path.join(home, "report.csv")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/scan/start", {"settings": {
                "site_dir": site, "csv_path": csv_path, "workers": "1"}})
            state = gui.wait_scan(timeout=120)
        status = state.get("status") or ""
        self.assertIn("critical findings detected", status,
                      "the planted site must be reported as critical: %s" % status)
        self.assertIn("Files scanned", status)

    def test_scan_of_a_clean_site_reports_no_critical_findings(self):
        home = h.workdir("sbd-gui-")
        site = fx.build("gui-clean", planted=False)
        csv_path = os.path.join(home, "report.csv")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/scan/start", {"settings": {
                "site_dir": site, "csv_path": csv_path, "workers": "1"}})
            state = gui.wait_scan(timeout=120)
        status = state.get("status") or ""
        self.assertIn("no critical findings", status,
                      "a clean site must not be reported as critical: %s" % status)


class BaselineFetchTest(unittest.TestCase):
    """The 'Fetch baseline' flow: version detection from the site's own files, and the
    fetch job wiring. The job itself is exercised with a stub joomla_baseline.py so the
    test never touches the network."""

    @staticmethod
    def _fake_site(home):
        site = os.path.join(home, "site")
        ver = os.path.join(site, "libraries", "cms", "version")
        os.makedirs(ver)
        with open(os.path.join(ver, "version.php"), "w", encoding="utf-8") as f:
            f.write("<?php class JVersion { public $RELEASE = '3.10'; public $DEV_LEVEL = '12'; }\n")
        return site

    def test_detect_reports_the_site_version(self):
        home = h.workdir("sbd-gui-")
        site = self._fake_site(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            d = gui.api("POST", "/api/baseline/detect", {})
            self.assertEqual(d["version"], "3.10.12")

    def test_detect_refuses_without_a_site(self):
        home = h.workdir("sbd-gui-")
        with h.Gui(home) as gui:
            with self.assertRaises(h.ApiError):
                gui.api("POST", "/api/baseline/detect", {})

    def test_fetch_job_fills_the_baseline_dir_setting(self):
        home = h.workdir("sbd-gui-")
        site = self._fake_site(home)
        tools = os.path.join(home, "tools")
        os.makedirs(tools)
        stub = os.path.join(tools, "scan_backdoors.py")
        with open(stub, "w", encoding="utf-8") as f:
            f.write("# stub scanner - only the folder location matters here\n")
        fetcher = os.path.join(tools, "joomla_baseline.py")
        with open(fetcher, "w", encoding="utf-8") as f:
            f.write("import pathlib, sys\n"
                    "a = sys.argv[1:]\n"
                    "out = pathlib.Path(a[a.index('--out') + 1])\n"
                    "d = out / ('Joomla_' + a[0])\n"
                    "(d / 'libraries').mkdir(parents=True, exist_ok=True)\n"
                    "(d / 'index.php').write_text('<?php // stub baseline\\n')\n")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site, "scanner_path": stub}})
            r = gui.api("POST", "/api/baseline/fetch", {})
            self.assertEqual(r["version"], "3.10.12")
            deadline = time.time() + 60
            while True:
                state = gui.api("GET", "/api/state")
                if state["job"] is None:
                    break
                if time.time() > deadline:
                    self.fail("the baseline job never finished")
                time.sleep(0.5)
            baseline_dir = gui.settings()["baseline_dir"]
        self.assertIn("Baseline ready", state.get("status") or "")
        # the baseline cache is data, not code: it belongs to the data folder, not to
        # the folder of the stub tools (SBD_DATA_DIR is set by the harness)
        expected = os.path.join(h.data_dir(), "joomla-baselines", "Joomla_3.10.12")
        self.assertEqual(os.path.normpath(baseline_dir), os.path.normpath(expected))


class SignaturesTest(unittest.TestCase):
    """The signature endpoints: status from the manifest, update/rollback as a job.

    The browser never sends a path or a URL, so the tests only check what the server
    decides for itself: the private home (HOME/USERPROFILE are redirected by the
    harness), the installed release, and the scanner command line the GUI builds.
    """

    RULE = ('rule GuiProbe {\n    strings:\n        $a = "SBD_GUI_SIG_PROBE_771" ascii wide\n'
            "    condition:\n        $a\n}\n")

    @staticmethod
    def _root(home):
        return os.path.join(home, ".scan_backdoors")

    def _bundle(self, home, name):
        import hashlib
        import zipfile
        bundle = os.path.join(home, name + ".zip")
        entries = [{"path": "rules/a.yar",
                    "sha256": hashlib.sha256(self.RULE.encode("utf-8")).hexdigest()}]
        manifest = {"schema": 2, "package": {"name": name, "license": "CC0-1.0"}, "files": entries}
        with zipfile.ZipFile(bundle, "w") as z:
            z.writestr("rules/a.yar", self.RULE)
            z.writestr("manifest.json", json.dumps(manifest))
        return bundle

    def _install(self, home, name):
        bundle = self._bundle(home, name)
        res = h.run("updater.py", ["--update-from-bundle", bundle, "--data-dir", self._root(home),
                                   "--allow-unverified"])
        self.assertEqual(res.returncode, 0, res.out)

    def _wait_job(self, gui, timeout=90):
        deadline = time.time() + timeout
        while True:
            state = gui.api("GET", "/api/state")
            if state["job"] is None:
                return state
            if time.time() > deadline:
                self.fail("the signatures job never finished: %r" % (state.get("status"),))
            time.sleep(0.3)

    def _gui(self, home):
        """A started GUI whose data folder is pinned inside the private home (an
        inherited SBD_DATA_DIR must never point a test at the developer's real one)."""
        gui = h.Gui(home)
        gui.env["SBD_DATA_DIR"] = self._root(home)
        gui.start()
        return gui

    def test_status_reports_no_package_in_a_clean_home(self):
        home = h.workdir("sbd-gui-")
        gui = self._gui(home)
        try:
            st = gui.api("GET", "/api/signatures/status")
        finally:
            gui.stop()
        self.assertFalse(st["present"])
        self.assertIsNone(st["active"])
        self.assertTrue(st["tool"], "updater.py ships next to the GUI")
        self.assertEqual(os.path.normpath(st["data_dir"]),
                         os.path.normpath(os.path.join(self._root(home), "signatures")),
                         "the data folder must be inside the private home, never the real one")

    @unittest.skipUnless(h.have_yara(), "installing a release runs the real compile check")
    def test_an_installed_package_shows_up_and_rolls_back(self):
        home = h.workdir("sbd-gui-")
        self._install(home, "sbd-gui-sig-1")
        self._install(home, "sbd-gui-sig-2")
        gui = self._gui(home)
        try:
            st = gui.api("GET", "/api/signatures/status")
            self.assertTrue(st["present"])
            self.assertEqual(st["active"], "sbd-gui-sig-2")
            self.assertEqual(st["rules"], 1)
            self.assertEqual(sorted(st["releases"]), ["sbd-gui-sig-1", "sbd-gui-sig-2"])
            gui.api("POST", "/api/signatures/rollback", {})
            state = self._wait_job(gui)
            self.assertIn("Signature rollback done", state.get("status") or "")
            after = gui.api("GET", "/api/signatures/status")
        finally:
            gui.stop()
        self.assertEqual(after["active"], "sbd-gui-sig-1")

    @unittest.skipUnless(h.have_yara(), "installing a release runs the real compile check")
    def test_a_scan_gets_the_installed_rules_and_the_state_the_status(self):
        home = h.workdir("sbd-gui-")
        site = fx.build("gui-sig-scan", planted=False)
        self._install(home, "sbd-gui-sig-1")
        gui = self._gui(home)
        try:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site, "workers": "1"}})
            state = gui.api("GET", "/api/state")
            self.assertTrue(state["signatures"]["present"])
            gui.api("POST", "/api/scan/start", {"settings": {"site_dir": site, "workers": "1"}})
            gui.wait_scan(timeout=180)
            log = "\n".join(gui.api("GET", "/api/state?since=0")["log"]["lines"])
        finally:
            gui.stop()
        rules = os.path.join(self._root(home), "signatures", "releases", "sbd-gui-sig-1", "rules")
        log_fwd = log.replace("\\", "/")
        self.assertIn("--yara-rules", log_fwd,
                      "an installed package must be passed to the scanner (server-side path)")
        self.assertIn(rules.replace("\\", "/"), log_fwd)
        self.assertIn("YARA: 1 rule(s)", log_fwd, "the installed rule must actually load")

    def test_update_without_a_configured_channel_fails_loudly(self):
        # the job runs the real updater: with an empty sources.json template the project
        # channel refuses, and the GUI must report it as a failure (never as success)
        home = h.workdir("sbd-gui-")
        gui = self._gui(home)
        try:
            gui.api("POST", "/api/signatures/update", {})
            state = self._wait_job(gui)
            st = gui.api("GET", "/api/signatures/status")
        finally:
            gui.stop()
        self.assertIn("failed", (state.get("status") or "").lower())
        self.assertFalse(st["present"], "a refused update must not change the active package")

    @unittest.skipUnless(h.have_yara(), "installing a release runs the real compile check")
    def test_the_card_reports_how_the_active_package_was_verified(self):
        """Who signed the active rules is a security statement, so the GUI has to carry
        updater's answer out of the data folder: the signature state, the key id, and
        whether a signature could be checked at all on this machine."""
        home = h.workdir("sbd-gui-")
        self._install(home, "sbd-gui-sig-1")
        doc_path = os.path.join(self._root(home), "signatures", "releases",
                                "sbd-gui-sig-1", "RELEASE.json")
        with open(doc_path, encoding="utf-8") as f:
            doc = json.load(f)
        doc.update({"verified": True, "verification": "minisign-ed25519",
                    "signature": "verified", "signature_key_id": "0123456789abcdef"})
        with open(doc_path, "w", encoding="utf-8") as f:
            json.dump(doc, f)
        gui = self._gui(home)
        try:
            st = gui.api("GET", "/api/signatures/status")
        finally:
            gui.stop()
        self.assertEqual(st["signature"], "verified")
        self.assertEqual(st["key_id"], "0123456789abcdef")
        self.assertEqual(st["verification"], "minisign-ed25519")
        self.assertIn(st["signature_library"], (True, False),
                      "reported as a bool: whether cryptography is importable here")


class PreflightTest(unittest.TestCase):
    """The check before a scan: the detected core version vs. the loaded clean baseline,
    and the engines list for the footer. Everything runs on synthetic folders."""

    @staticmethod
    def _site(home, version=("3", "10", "12"), ext=True):
        site = os.path.join(home, "site")
        ver = os.path.join(site, "libraries", "cms", "version")
        os.makedirs(ver)
        with open(os.path.join(ver, "version.php"), "w", encoding="utf-8") as f:
            f.write("<?php class JVersion { const RELEASE = '%s.%s'; const DEV_LEVEL = '%s'; }\n"
                    % version)
        if ext:
            comp = os.path.join(site, "administrator", "components", "com_fooext")
            os.makedirs(comp)
            with open(os.path.join(comp, "com_fooext.xml"), "w", encoding="utf-8") as f:
                f.write('<extension type="component" version="3.0" id="com_fooext">'
                        "<name>Foo Ext</name><version>1.2.3</version></extension>\n")
            core = os.path.join(site, "administrator", "components", "com_content")
            os.makedirs(core)
            with open(os.path.join(core, "com_content.xml"), "w", encoding="utf-8") as f:
                f.write('<extension type="component" version="3.0" id="com_content">'
                        "<name>Content</name><version>3.10.12</version></extension>\n")
        return site

    @staticmethod
    def _baseline(home, version):
        b = os.path.join(home, "Joomla_" + version)
        ver = os.path.join(b, "libraries", "src")
        os.makedirs(ver)
        major, minor, patch = version.split(".")
        with open(os.path.join(ver, "Version.php"), "w", encoding="utf-8") as f:
            f.write("<?php class Version { const MAJOR_VERSION = %s; const MINOR_VERSION = %s;"
                    " const PATCH_VERSION = %s; }\n" % (major, minor, patch))
        return b

    def test_preflight_without_a_baseline(self):
        home = h.workdir("sbd-gui-")
        site = self._site(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            pf = gui.api("POST", "/api/preflight", {})
        self.assertEqual(pf["mode"], "no_baseline")
        self.assertEqual(pf["joomla"], "3.10.12")

    def test_preflight_mismatch(self):
        home = h.workdir("sbd-gui-")
        site = self._site(home)
        base = self._baseline(home, "4.2.1")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site, "baseline_dir": base}})
            pf = gui.api("POST", "/api/preflight", {})
        self.assertEqual(pf["mode"], "mismatch")
        self.assertEqual(pf["baseline"]["version"], "4.2.1")

    def test_preflight_match_is_ok(self):
        home = h.workdir("sbd-gui-")
        site = self._site(home)
        base = self._baseline(home, "3.10.12")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site, "baseline_dir": base}})
            pf = gui.api("POST", "/api/preflight", {})
        self.assertEqual(pf["mode"], "ok")

    def test_preflight_without_a_detectable_engine(self):
        home = h.workdir("sbd-gui-")
        site = self._site(home, ext=False)
        os.remove(os.path.join(site, "libraries", "cms", "version", "version.php"))
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            pf = gui.api("POST", "/api/preflight", {})
        self.assertEqual(pf["mode"], "no_engine")

    def test_engines_list_third_party_but_not_core(self):
        home = h.workdir("sbd-gui-")
        site = self._site(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            names = {(e["name"], e["version"]) for e in gui.api("POST", "/api/preflight", {})["engines"]}
            self.assertIn(("Joomla", "3.10.12"), names)
            self.assertIn(("Foo Ext", "1.2.3"), names)
            self.assertNotIn(("Content", "3.10.12"), names)   # bundled core: not an engine
            # the same list reaches the footer through /api/state (refreshed on settings save)
            deadline = time.time() + 20
            while time.time() < deadline:
                st = gui.api("GET", "/api/state")
                names = {(e["name"], e["version"]) for e in st["engines"]}
                if ("Foo Ext", "1.2.3") in names:
                    break
                time.sleep(0.4)
            self.assertIn(("Foo Ext", "1.2.3"), names)
            # the Engines tab's 'original loaded' mark comes with it in /api/state
            self.assertEqual(st["baseline"]["dir"], "")
            self.assertFalse(st["baseline"]["match"])
            base = self._baseline(home, "3.10.12")
            gui.api("POST", "/api/settings", {"settings": {"baseline_dir": base}})
            deadline = time.time() + 20
            while time.time() < deadline:
                st = gui.api("GET", "/api/state")
                if st["baseline"]["match"]:
                    break
                time.sleep(0.4)
            self.assertTrue(st["baseline"]["match"])
            self.assertEqual(st["baseline"]["version"], "3.10.12")


class ComponentRecognitionTest(unittest.TestCase):
    """What the Engines tab sees on a real Joomla: the shop component has to be in that list.

    The shape of the fixtures is copied from a live site (VirtueMart 4.6.4): its manifest
    qualifies the version tag, it states the version again as class statics, and the core
    extensions it shares a folder with are signed 'Joomla! Project'. A list that caps itself at a
    dozen entries, or that reads only a bare <version> tag, drops the one component whose files a
    visitor can reach - which is the opposite of what this tab is for.
    """

    @staticmethod
    def _clear_component_cache():
        """The baseline cache is one folder for the whole test run, and the 'original loaded' mark
        reads it - so a test that asks what is loaded starts from an empty one.
        """
        base = os.path.join(h.data_dir(), "joomla-baselines")
        if not os.path.isdir(base):
            return
        for name in os.listdir(base):
            if "virtuemart" in name.lower() or "quietshop" in name.lower():
                shutil.rmtree(os.path.join(base, name), ignore_errors=True)
                other = os.path.join(base, name + ".baseline.json")
                if os.path.isfile(other):
                    os.remove(other)

    @staticmethod
    def _site(home):
        site = os.path.join(home, "site")
        os.makedirs(os.path.join(site, "libraries", "src"))
        with open(os.path.join(site, "libraries", "src", "Version.php"), "w", encoding="utf-8") as f:
            f.write("<?php\nclass Version\n{\n\tconst MAJOR_VERSION = 5;\n\tconst MINOR_VERSION = 4;"
                    "\n\tconst PATCH_VERSION = 10;\n}\n")
        vm = os.path.join(site, "administrator", "components", "com_virtuemart")
        os.makedirs(vm)
        with open(os.path.join(vm, "virtuemart.xml"), "w", encoding="utf-8") as f:
            f.write('<extension type="component" version="4.2" method="upgrade">\n'
                    "\t<name>VIRTUEMART</name>\n\t<creationDate>2024-10-01</creationDate>\n"
                    "\t<author>VirtueMart.net</author>\n\t<element>com_virtuemart</element>\n"
                    '\t<version status="MAJOR">4.6.4</version>\n</extension>\n')
        with open(os.path.join(vm, "version.php"), "w", encoding="utf-8") as f:
            f.write("<?php\nclass vmVersion\n{\n\tstatic $PRODUCT = 'VirtueMart';\n"
                    "\tstatic $RELEASE = '4.6.4';\n\tstatic $DEV_STATUS = 'MAJOR';\n}\n")
        core = os.path.join(site, "administrator", "components", "com_actionlogs")
        os.makedirs(core)
        with open(os.path.join(core, "actionlogs.xml"), "w", encoding="utf-8") as f:
            f.write('<extension type="component" version="3.0" method="upgrade">'
                    "<name>com_actionlogs</name><author>Joomla! Project</author>"
                    "<version>3.9.0</version></extension>\n")
        # a third-party plugin and a module: Joomla 4/5 keep them out of administrator/, so a
        # walk that looks only at components and administrator/modules never sees them
        plugin = os.path.join(site, "plugins", "system", "mygateway")
        os.makedirs(plugin)
        with open(os.path.join(plugin, "mygateway.xml"), "w", encoding="utf-8") as f:
            f.write('<extension type="plugin" group="system" method="upgrade">'
                    "<name>plg_system_mygateway</name><author>Some Vendor</author>"
                    "<version>1.4.2</version></extension>\n")
        module = os.path.join(site, "modules", "mod_cart")
        os.makedirs(module)
        with open(os.path.join(module, "mod_cart.xml"), "w", encoding="utf-8") as f:
            f.write('<extension type="module" method="upgrade"><name>mod_cart</name>'
                    "<author>Another Vendor</author><version>0.9.1</version></extension>\n")
        # an extension that states its version only the class-members way, no <version> tag
        quiet = os.path.join(site, "administrator", "components", "com_quietshop")
        os.makedirs(quiet)
        with open(os.path.join(quiet, "version.php"), "w", encoding="utf-8") as f:
            f.write("<?php\nclass QuietShopVersion\n{\n\tstatic $PRODUCT = 'QuietShop';\n"
                    "\tstatic $RELEASE = '2.1.0';\n}\n")
        return site

    def test_the_shop_component_is_listed_and_the_core_one_is_not(self):
        home = h.workdir("sbd-gui-comp-")
        self._clear_component_cache()
        site = self._site(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            engines = gui.api("POST", "/api/preflight", {})["engines"]
        names = {(e["name"], e["version"]) for e in engines}
        self.assertIn(("Joomla", "5.4.10"), names)
        self.assertIn(("VIRTUEMART", "4.6.4"), names,
                      "<version status=\"MAJOR\"> is a version too: %s" % sorted(names))
        vm = [e for e in engines if "virtuemart" in (e.get("slug") or "")]
        self.assertTrue(vm, "the Fetch button is keyed by a slug that names the component")
        self.assertEqual(vm[0]["folder"], "administrator/components/com_virtuemart")
        self.assertIn(("mod_cart", "0.9.1"), names, "a module outside administrator/ is still an extension")
        self.assertIn(("plg_system_mygateway", "1.4.2"), names, "so is a plugin two levels down")
        self.assertIn(("com_quietshop", "2.1.0"), names,
                      "a version written as class statics, not define(), counts as well - and when "
                      "the file states no name, the folder is the name")
        self.assertNotIn("com_actionlogs", [e["name"].lower() for e in engines],
                         "a Joomla! Project manifest is core: its files are in the core package")

    def test_detect_offers_every_component_for_download(self):
        home = h.workdir("sbd-gui-detect-")
        self._clear_component_cache()
        site = self._site(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            d = gui.api("POST", "/api/baseline/detect", {})
        self.assertEqual(d["version"], "5.4.10")
        got = {c["slug"]: c for c in d["components"]}
        vm = [c for c in d["components"] if "virtuemart" in c["slug"]]
        self.assertEqual(vm[0]["version"], "4.6.4")
        self.assertFalse(vm[0]["loaded"], "nothing has been fetched in this test")
        self.assertIn("modcart", got)

    def test_an_unknown_slug_is_refused_and_nothing_is_started(self):
        home = h.workdir("sbd-gui-slug-")
        site = self._site(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            with self.assertRaises(h.ApiError) as cm:
                gui.api("POST", "/api/baseline/fetch", {"slug": "NoSuchShop", "version": "1.2.3"})
            self.assertIn("No component", str(cm.exception))
            self.assertIsNone(gui.api("GET", "/api/state")["job"])


    @staticmethod
    def _put_reference(slug, version, installs_to):
        """A clean reference already in the cache, written the way component_baseline.py writes one.

        What makes a reference is not its folder name but the manifest next to it: the name is
        whatever the publisher is called, the manifest says which paths of a site it answers for.
        """
        base = os.path.join(h.data_dir(), "joomla-baselines")
        os.makedirs(base, exist_ok=True)
        tree = os.path.join(base, "%s-%s" % (slug, version))
        for rel in installs_to:
            os.makedirs(os.path.join(tree, rel.replace("/", os.sep)), exist_ok=True)
        with open(os.path.join(base, "%s-%s.baseline.json" % (slug, version)), "w",
                  encoding="utf-8") as f:
            json.dump({"component": slug.title(), "slug": slug, "version": version,
                       "installs_to": installs_to,
                       "files": {"%s/version.php" % installs_to[0]: "0" * 64}}, f)
        return tree

    def test_the_loaded_mark_follows_the_install_paths_not_the_similar_names(self):
        """"Original loaded" is a statement about one extension's files. The cache of com_virtuemart
        says nothing about the module of the same shop or the plugin whose folder is even named
        com_virtuemart - marking them loaded too would let a changed file pass for a compared one."""
        home = h.workdir("sbd-gui-loaded-")
        self._clear_component_cache()
        self._put_reference("virtuemart", "4.6.4", ["administrator/components/com_virtuemart"])
        site = self._site(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            engines = gui.api("POST", "/api/preflight", {})["engines"]
        by_folder = {e["folder"]: e for e in engines if e.get("folder")}
        self.assertTrue(by_folder["administrator/components/com_virtuemart"]["loaded"],
                        "the folder the reference installs into is the one that is loaded")
        self.assertFalse(by_folder["modules/mod_cart"]["loaded"],
                         "a module of the site shares nothing with that reference")
        self.assertFalse(by_folder["plugins/system/mygateway"]["loaded"])

    def test_an_extension_that_is_not_a_component_is_not_fetchable(self):
        """osmap's shop plugin keeps a folder named com_virtuemart; the button that starts with the
        shop's name must not be offered for it, because what it would download is the component."""
        home = h.workdir("sbd-gui-notcom-")
        self._clear_component_cache()
        site = self._site(home)
        plugin = os.path.join(site, "plugins", "osmap", "com_virtuemart")
        os.makedirs(plugin)
        with open(os.path.join(plugin, "com_virtuemart.xml"), "w", encoding="utf-8") as f:
            f.write('<extension type="plugin" group="osmap" method="upgrade">'
                    "<name>PLG_OSMAP_VM</name><author>OSMap</author>"
                    "<version>5.1.4</version></extension>\n")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site}})
            found = [c for c in gui.api("POST", "/api/baseline/detect", {})["components"]
                     if c["folder"] == "plugins/osmap/com_virtuemart"]
            self.assertEqual(len(found), 1, "the plugin is on the list of detected extensions")
            self.assertFalse(found[0]["component"], "and the interface knows it is not a component")
            with self.assertRaises(h.ApiError) as cm:
                # exactly what the Fetch button of that row sends
                gui.api("POST", "/api/baseline/fetch", {"slug": found[0]["slug"],
                                                        "version": found[0]["version"],
                                                        "folder": found[0]["folder"]})
            self.assertIn("not a component", str(cm.exception))
            self.assertIsNone(gui.api("GET", "/api/state")["job"])
            # and the name alone is not allowed to choose: the shop and this plugin slug the same
            with self.assertRaises(h.ApiError) as cm:
                gui.api("POST", "/api/baseline/fetch", {"slug": found[0]["slug"], "version": "5.1.4"})
            self.assertIn("more than one extension", str(cm.exception))
            self.assertIsNone(gui.api("GET", "/api/state")["job"])


class ComponentFetchTest(unittest.TestCase):
    """The Fetch button of one component: which program is started, and what the GUI does after.

    The job runs a stub component_baseline.py, so no test here can reach the network; the seam is
    the folder the settings point at as 'scanner_path', exactly like BaselineFetchTest. The stub
    behaves like the real fetcher, which names its folder after the publisher it knows
    (virtuemart-4.6.4) and not after the site's install folder (com_virtuemart) - the GUI has to
    find the result by the manifest, and this test fails if it re-derives the name instead.
    """

    def _tools(self, home):
        tools = os.path.join(home, "tools")
        os.makedirs(tools)
        stub = os.path.join(tools, "scan_backdoors.py")
        with open(stub, "w", encoding="utf-8") as f:
            # the GUI hands a flag to the scanner only when the scanner's own file mentions it,
            # so the stub has to mention the ones this test is about
            f.write("# stub scanner: --progress-lines --component-baseline --baseline-dir\n")
        fetcher = os.path.join(tools, "component_baseline.py")
        with open(fetcher, "w", encoding="utf-8") as f:
            f.write("import json, pathlib, sys\n"
                    "a = sys.argv[1:]\n"
                    "out = pathlib.Path(a[a.index('--out') + 1])\n"
                    "version = a[1]\n"
                    "slug = 'virtuemart'          # the source the fetcher knows, not what was asked\n"
                    "installs = ['administrator/components/com_virtuemart',\n"
                    "            'components/com_virtuemart']\n"
                    "d = out / (slug + '-' + version)\n"
                    "for rel in installs:\n"
                    "    (d / rel).mkdir(parents=True, exist_ok=True)\n"
                    "    (d / rel / 'product.php').write_text('<?php // stub\\n')\n"
                    "(out / (slug + '-' + version + '.baseline.json')).write_text(json.dumps(\n"
                    "    {'component': 'VirtueMart', 'slug': slug, 'version': version,\n"
                    "     'installs_to': installs,\n"
                    "     'files': {'administrator/components/com_virtuemart/product.php': '0'*64}}))\n"
                    "(out / (slug + '-' + version + '.zip')).write_bytes(b'PK not really a zip')\n")
        return stub

    def test_the_component_job_is_wired_and_its_folder_reaches_the_scan(self):
        home = h.workdir("sbd-gui-cfetch-")
        ComponentRecognitionTest._clear_component_cache()
        site = ComponentRecognitionTest._site(home)
        stub = self._tools(home)
        with h.Gui(home) as gui:
            gui.api("POST", "/api/settings", {"settings": {"site_dir": site, "scanner_path": stub}})
            detected = [c for c in gui.api("POST", "/api/baseline/detect", {})["components"]
                        if c["component"] and "virtuemart" in c["slug"]]
            self.assertEqual(len(detected), 1, "the component is offered for fetching")
            r = gui.api("POST", "/api/baseline/fetch", {"slug": detected[0]["slug"],
                                                        "version": detected[0]["version"],
                                                        "folder": detected[0]["folder"]})
            self.assertTrue(r["ok"])
            deadline = time.time() + 60
            while True:
                state = gui.api("GET", "/api/state")
                if state["job"] is None:
                    break
                if time.time() > deadline:
                    self.fail("the component job never finished")
                time.sleep(0.5)
            settings = gui.settings()
            log = "\n".join(gui.api("GET", "/api/state?since=0")["log"]["lines"])
            folder = os.path.join(h.data_dir(), "joomla-baselines", "virtuemart-4.6.4")
            self.assertIn("component_baseline.py", log.replace("\\", "/"))
            self.assertNotIn("finished with an error", log,
                             "a fetch that succeeded must not be reported as a failure:\n%s"
                             % log[-2500:])
            # the archive the stub left behind is dead weight once the tree exists
            self.assertFalse(os.path.isfile(folder + ".zip"),
                             "the fetched zip has to be cleaned out of the cache")
            self.assertIn(folder.replace("\\", "/"),
                          settings["component_baselines"].replace("\\", "/"),
                          "the fetched folder has to join the settings the scan is built from;\nlog: %s"
                          % log[-2500:])
            # and the folder is handed to the scanner as a second, component-sized reference
            gui.api("POST", "/api/scan/start", {"settings": {
                "site_dir": site, "csv_path": os.path.join(home, "r.csv"), "workers": "1"}})
            gui.wait_scan(timeout=180)
            log = "\n".join(gui.api("GET", "/api/state?since=0")["log"]["lines"]).replace("\\", "/")
            self.assertIn("--component-baseline", log)
            self.assertIn(folder.replace("\\", "/"), log)
            # the Engines tab then marks exactly that extension as having its originals on disk
            engines = gui.api("POST", "/api/preflight", {})["engines"]
            by_folder = {e["folder"]: e for e in engines if e.get("folder")}
            self.assertTrue(by_folder["administrator/components/com_virtuemart"]["loaded"])
            self.assertFalse(by_folder["modules/mod_cart"]["loaded"])


class SiteSwitchTest(unittest.TestCase):
    """Changing the site folder must not leave the previous site's findings on screen.

    Report names are not unique per site: the default is report-data.csv next to the scanner, and
    the interface reads exactly one report. Without a reset the Results tab, the AI verdicts and
    the audit panel keep answering with the site that was open before - and the next scan writes
    over the same file. Both moments matter: the instant the path is edited, and the next start of
    the program with the old report still lying there.
    """

    def test_a_new_site_folder_clears_the_previous_results(self):
        home = h.workdir("sbd-gui-switch-")
        site_a = fx.build("gui-switch-a", planted=True)
        site_b = os.path.join(home, "site-b")
        os.makedirs(site_b)
        csv_path = os.path.join(home, "report.csv")
        json_path = os.path.join(home, "report.json")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/scan/start", {"settings": {
                "site_dir": site_a, "csv_path": csv_path, "json_path": json_path, "workers": "1"}})
            state = gui.wait_scan(timeout=180)
            self.assertIn("Finished", state.get("status") or "")
            first = gui.api("GET", "/api/findings")
            self.assertGreater(first["total"], 0, "the scan has to have produced findings")
            self.assertTrue(gui.api("GET", "/api/state")["reports"]["csv"]["exists"])

            res = gui.api("POST", "/api/settings", {"settings": {"site_dir": site_b}})
            self.assertTrue(res["site_changed"], "the answer has to say what happened")
            self.assertFalse(res["site_pending_apply"])
            after = gui.api("GET", "/api/findings")
            self.assertEqual(after["total"], 0, "the findings on screen belong to nothing now")
            self.assertGreater(after["version"], first["version"])
            st = gui.api("GET", "/api/state")
            self.assertFalse(st["reports"]["csv"]["exists"],
                             "a report of another site must not be offered as this site's report")
            self.assertEqual(st["findings_total"], 0)
            self.assertFalse(st["audit"]["available"], "the audit panel belongs to the previous site")
            self.assertGreater(st["audit"]["version"], 0, "the panel is told to refetch")
            # the files of the first scan are still on disk: nothing here deletes a report
            self.assertTrue(os.path.isfile(csv_path) and os.path.isfile(json_path))

    def test_the_folder_of_a_running_job_keeps_its_own_results(self):
        """A scan that is running belongs to the folder it started on: switching the setting while
        it runs must neither wipe its results nor show them under the new folder afterwards."""
        home = h.workdir("sbd-gui-switch3-")
        site_a = fx.build("gui-switch-d", planted=False)
        site_b = os.path.join(home, "site-b")
        os.makedirs(site_b)
        csv_path = os.path.join(home, "report.csv")
        with h.Gui(home) as gui:
            gui.api("POST", "/api/scan/start", {"settings": {
                "site_dir": site_a, "csv_path": csv_path, "json_path": os.path.join(home, "r.json"),
                "workers": "1"}})
            res = gui.api("POST", "/api/settings", {"settings": {"site_dir": site_b}})
            self.assertTrue(res["site_pending_apply"], "a job is running: the switch is not applied yet")
            state = gui.wait_scan(timeout=180)
            self.assertIn("Finished", state.get("status") or "")
            self.assertEqual(gui.api("GET", "/api/findings")["total"], 0,
                             "the finished scan examined another folder: its report stays out of view")
            log = "\n".join(gui.api("GET", "/api/state?since=0")["log"]["lines"])
            self.assertIn("belongs to", log)


if __name__ == "__main__":
    unittest.main()
