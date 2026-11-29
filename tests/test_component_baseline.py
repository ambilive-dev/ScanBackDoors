# -*- coding: utf-8 -*-
"""component_baseline.py - the official files of one third-party component, as a hash reference.

Why this file exists: a Joomla site's shop component is not covered by the clean Joomla
distribution, and the vendor of such a component publishes no checksum. The tool therefore has to
be strict in places where Joomla's fetcher can relax: the source is a table in the code, the
version has to be stated by the package itself, and the digests it writes are labelled as its own
measurements. Those decisions are what these tests pin down.

No test here opens a socket. The download seam is the same one joomla_baseline.py uses - an
explicit --archive-url pointing at a local file - and the page-reading logic is tested on an HTML
string, not on a server. The tests that must prove the absence of a request also replace
socket.socket with a failure, so a future change that starts fetching will fail loudly instead of
silently reaching the internet.

What is pinned by these tests, and why each one is worth its place:

  * a component that is not in the table of sources is refused by name, before any request;
  * a package handed over by hand has to be pinned by --archive-sha256, and a mismatched digest
    leaves no tree behind;
  * the version the package states about itself must be the requested one, and saying otherwise
    is an explicit, loud flag rather than a silent default;
  * an archive that is not a Joomla extension, or that carries a path outside the destination,
    is never unpacked into the cache;
  * the manifest is what the scanner reads (files + installs_to), so a rerun answers from cache
    without touching the network;
  * the vendor's robots.txt is obeyed for our agent, and an unreadable robots.txt is not a ban.
"""

import hashlib
import io
import json
import os
import socket
import sys
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402

sys.path.insert(0, os.path.join(h.REPO, "src"))
import component_baseline as cb  # noqa: E402

SCRIPT = "component_baseline.py"


def zip_of(name, files, version="4.6.4", release=None, manifest_version=None, wrapper="", extra=None,
           shape="full"):
    """A component distribution as a real zip, in one of the shapes vendors actually use.

    shape "full"  - the way VirtueMart ships a full package: the root already carries the site's
                    own paths (administrator/components/com_virtuemart/..., components/...).
    shape "flat"  - the component-only package: the root of the archive IS the component
                    (virtuemart.xml, version.php, models/...), so the install path has to be
                    added from the manifest.
    version.php states the version the way the real one does (a class with statics, not define()),
    the manifest qualifies its tag (<version status="MAJOR">). wrapper= nests everything,
    extra= adds a raw member ("../x.php").
    """
    release = version if release is None else release
    manifest_version = version if manifest_version is None else manifest_version
    prefix = (wrapper + "/") if wrapper else ""
    admin = "administrator/components/com_virtuemart/"
    body = {
        admin + "version.php":
            "<?php\nclass vmVersion {\n"
            "\tstatic $PRODUCT = 'VirtueMart';\n"
            "\tstatic $RELEASE = '%s';\n"
            "\tstatic $DEV_STATUS = 'MAJOR';\n"
            "}\n" % release,
        admin + "virtuemart.xml":
            '<extension type="component" version="4.2" method="upgrade">'
            "<name>VIRTUEMART</name><author>VirtueMart.net</author>"
            "<element>com_virtuemart</element>"
            '<version status="MAJOR">%s</version></extension>\n' % manifest_version,
        admin + "models/product.php":
            "<?php\ndefined('_JEXEC') or die;\nclass VirtueMartModelProduct {}\n",
        "components/com_virtuemart/controller.php":
            "<?php\ndefined('_JEXEC') or die;\nclass VirtueMartControllerCart {}\n",
        "license.txt": "GNU GENERAL PUBLIC LICENSE\n",
    }
    if shape == "flat":
        # the component-only package: the root of the archive is the component itself
        body = {
            "version.php": body[admin + "version.php"],
            "virtuemart.xml": body[admin + "virtuemart.xml"],
            "models/product.php": body[admin + "models/product.php"],
            "controller.php": "<?php\ndefined('_JEXEC') or die;\nclass VirtueMartControllerCart {}\n",
        }
    fd, path = h.workfile("sbd-cbz-%s-" % name, ".zip")
    os.close(fd)
    with zipfile.ZipFile(path, "w") as z:
        for rel, text in body.items():
            z.writestr(prefix + rel, text)
        for rel in (extra or []):
            z.writestr(rel, "<?php // planted\n")
    return path


def modules_archive_bytes(version="4.6.4"):
    """The archive of a module, as it sits inside a vendor's package: a loose folder, no site path."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("mod_vmmenu.xml", '<extension type="module"><name>mod_vmmenu</name>'
                                     "<version>%s</version></extension>" % version)
        z.writestr("mod_vmmenu.php", "<?php\nclass ModVmmenuHelper {}\n")
    return buf.getvalue()


def wrapper_zip_of(name, version="4.6.4", element="com_virtuemart"):
    """An archive that is a Joomla *package* - the way VirtueMart really ships 4.6.4.

    Measured on com_virtuemart.4.6.4.11226_package_or_extract.zip: the archive a downloader hands
    over holds no file of the component at all. It holds an install script, the manifest
    `<extension type="package">` saying which inner archive installs which extension, and six
    archives. So the answer to "hash this archive" is "nothing the site contains" unless the
    wrapper is taken apart by its own manifest.
    """
    component = zip_of(name + "-inner", {}, version=version)
    with open(component, "rb") as fh:
        inner = fh.read()
    fd, path = h.workfile("sbd-cbz-%s-" % name, ".zip")
    os.close(fd)
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("pkg_virtuemart.xml", (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            '<extension type="package" version="3.5" method="upgrade">\n'
            "  <name>VirtueMart Package</name>\n"
            "  <version>%s</version>\n"
            "  <scriptfile>script.vmpackage.php</scriptfile>\n"
            "  <files>\n"
            '    <file type="component" id="%s">com_virtuemart.%s.zip</file>\n'
            '    <file type="module" id="mod_vmmenu" client="administrator">vmadmin_%s.zip</file>\n'
            "  </files>\n</extension>\n" % (version, element, version, version)))
        z.writestr("script.vmpackage.php", "<?php\nclass pkg_virtuemart_script {}\n")
        z.writestr("com_virtuemart.%s.zip" % version, inner)
        z.writestr("vmadmin_%s.zip" % version, modules_archive_bytes(version))
    return path


def read_json(path):
    with io.open(path, encoding="utf-8") as fh:
        return json.load(fh)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        digest.update(fh.read())
    return digest.hexdigest()


def no_network(test):
    """Fail the test the moment anything tries to open a socket."""
    real = (socket.socket, socket.create_connection)
    socket.socket = socket.create_connection = lambda *a, **kw: test.fail("a request was attempted")
    return real


def restore_network(real):
    socket.socket, socket.create_connection = real


class SourceTableTest(unittest.TestCase):
    """The table of sources is the whole network policy of the tool, so it is tested as such."""

    def test_the_component_is_found_by_its_install_folder(self):
        slug, rec = cb.lookup_component("com_virtuemart")
        self.assertEqual(slug, "virtuemart")
        self.assertEqual(rec["name"], "VirtueMart")
        self.assertTrue(any("dev.virtuemart.net" in host for host in rec["download_hosts"]),
                        "the host that actually serves the packages has to be named")
        self.assertIn("administrator/components/com_virtuemart", rec["installs_to"])

    def test_an_unlisted_component_is_refused_without_a_request(self):
        real = no_network(self)
        try:
            with self.assertRaises(ValueError) as cm:
                cb.lookup_component("com_somerandomshop")
            self.assertIn("No official source", str(cm.exception))
            res = h.run(SCRIPT, ["com_somerandomshop", "1.2.3"])
        finally:
            restore_network(real)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("No official source", res.out)

    def test_only_https_links_to_a_named_host_are_packages(self):
        page = "https://virtuemart.net/download"
        html = (
            '<a href="http://dev.virtuemart.net/attachments/download/9/VirtueMart_4.6.4.zip">http</a>'
            '<a href="https://evil.example.com/VirtueMart_4.6.4.zip">other host</a>'
            '<a href="//dev.virtuemart.net/attachments/download/12/VirtueMart_4.6.4.zip">same file again</a>'
            '<a href="https://dev.virtuemart.net/attachments/download/12/VirtueMart_4.6.4.zip">right one</a>'
            '<a href="https://dev.virtuemart.net/attachments/download/3/VirtueMart_4.6.4.tar.gz">not a zip</a>'
        )
        _slug, rec = cb.lookup_component("VirtueMart")
        chosen = cb.pick_packages(html, page, "4.6.4", rec)
        self.assertEqual(chosen, ["https://dev.virtuemart.net/attachments/download/12/VirtueMart_4.6.4.zip"])

    def test_a_package_of_another_version_is_not_taken_for_this_one(self):
        html = ('<a href="https://dev.virtuemart.net/attachments/download/9/'
                'VirtueMart_4.0.20_Joomla_3.10.11-Stable-Full_Package.zip">older</a>')
        _slug, rec = cb.lookup_component("VirtueMart")
        with self.assertRaises(ValueError) as cm:
            cb.pick_packages(html, "https://virtuemart.net/download", "4.6.4", rec)
        self.assertIn("no package whose name contains 4.6.4", str(cm.exception))

    def test_the_hotfixes_and_addons_of_the_family_do_not_pick_the_package(self):
        """Measured on the vendor's own list of releases: the entry for 4.6.0 is accompanied by a
        hotfix and by the template of the same family, and the entry for 4.8.10 by two hotfixes. A
        rule that only asks "which names contain the version" answers "ambiguous" for every version
        but one, so the candidate has to be named for the extension, and of those the plainest name
        is the extension itself rather than a wrapper built around it."""
        html = ('<a href="https://dev.virtuemart.net/a/com_virtuemart.4.6.0.11214_package_or_extract.zip">wrapper</a>'
                '<a href="https://dev.virtuemart.net/b/com_virtuemart.4.6.0.11214.zip">the extension itself</a>'
                '<a href="https://dev.virtuemart.net/c/com_virtuemart.4.6.0.11214_ext_aio.zip">all in one</a>'
                '<a href="https://dev.virtuemart.net/d/HOTFIX_com_virtuemart_patcher_vm3.6_vm4.6.0.zip">hotfix</a>'
                '<a href="https://dev.virtuemart.net/e/vmadmin_4.6.0.11214.zip">template</a>')
        _slug, rec = cb.lookup_component("VirtueMart")
        got = [u.rsplit("/", 1)[-1] for u in cb.pick_packages(html, "https://x/", "4.6.0", rec)]
        self.assertEqual(got[0], "com_virtuemart.4.6.0.11214.zip",
                         "the archive of the extension itself comes first: %s" % got)
        self.assertNotIn("HOTFIX_com_virtuemart_patcher_vm3.6_vm4.6.0.zip", got,
                         "a hotfix is not the package of the extension: %s" % got)
        self.assertNotIn("vmadmin_4.6.0.11214.zip", got, "so is a template of the family: %s" % got)

    def test_the_policy_of_the_vendor_is_read_as_written(self):
        def policy(text):
            def fetch(url, max_bytes):
                self.assertTrue(url.endswith("/robots.txt"), url)
                return text
            return fetch

        url = "https://dev.virtuemart.net/attachments/download/12/VirtueMart_4.6.4.zip"
        self.assertTrue(cb.robots_allow(url, fetch=policy("User-agent: *\n")))
        self.assertFalse(cb.robots_allow(url, fetch=policy("User-agent: *\nDisallow: /attachments\n")))
        self.assertTrue(cb.robots_allow(url, fetch=policy("User-agent: googlebot\nDisallow: /\n")),
                        "a rule aimed at another agent does not speak for ours")

        def broken(url, max_bytes):
            raise ValueError("HTTP 500 for %s" % url)

        self.assertTrue(cb.robots_allow(url, fetch=broken),
                        "a server that gives no readable policy publishes no refusal")

    def test_a_download_url_on_another_host_is_refused(self):
        _slug, rec = cb.lookup_component("virtuemart")
        for bad in ("http://dev.virtuemart.net/a.zip", "https://evil.example/a.zip", ""):
            with self.assertRaises(ValueError):
                cb._require_source_host(bad, rec)


class ArchiveTest(unittest.TestCase):
    """The fetch pipeline against a local archive: nothing here can reach the network."""

    def setUp(self):
        self.out = h.workdir("sbd-cb-out-")

    def _fetch(self, zip_path, version="4.6.4", digest="pin", extra=()):
        args = ["VirtueMart", version, "--out", self.out, "--archive-url",
                "file:///" + zip_path.replace("\\", "/")]
        if digest == "pin":
            args += ["--archive-sha256", sha256(zip_path)]
        elif digest:
            args += ["--archive-sha256", digest]
        return h.run(SCRIPT, list(args) + list(extra))

    def test_a_hand_handed_package_needs_a_pinned_digest(self):
        z = zip_of("nopin", {})
        real = no_network(self)
        try:
            res = self._fetch(z, digest="")
        finally:
            restore_network(real)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("--archive-sha256", res.out)
        self.assertFalse(os.path.isdir(os.path.join(self.out, "virtuemart-4.6.4")),
                         "a refused package must leave no reference behind")

    def test_a_digest_mismatch_leaves_no_baseline(self):
        z = zip_of("mismatch", {})
        res = self._fetch(z, digest="0" * 64)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("does not match the pinned sha256", res.out)
        self.assertFalse(os.path.isdir(os.path.join(self.out, "virtuemart-4.6.4")))

    def test_a_valid_package_becomes_a_hash_baseline(self):
        z = zip_of("ok", {})
        res = self._fetch(z)
        self.assertEqual(res.returncode, 0, res.out)
        self.assertIn("Done: clean VirtueMart 4.6.4", res.out)
        tree = os.path.join(self.out, "virtuemart-4.6.4")
        self.assertTrue(os.path.isfile(os.path.join(
            tree, "administrator", "components", "com_virtuemart", "version.php")), res.out)
        manifest = read_json(os.path.join(self.out, "virtuemart-4.6.4.baseline.json"))
        self.assertEqual(manifest["version"], "4.6.4")
        self.assertEqual(manifest["installs_to"], ["administrator/components/com_virtuemart",
                                                  "components/com_virtuemart"])
        self.assertEqual(manifest["archive_sha256"], sha256(z))
        self.assertIn("administrator/components/com_virtuemart/models/product.php", manifest["files"])
        self.assertIn("measured here", manifest["verified_by"],
                      "the manifest must not present our digests as the vendor's statement")
        # the archive itself is dead weight once the tree and the hashes exist
        self.assertFalse(os.path.isfile(os.path.join(self.out, "virtuemart-4.6.4.zip")),
                         "the cache folder must not fill up with archives")

    def test_the_archive_stays_when_it_was_asked_for(self):
        z = zip_of("keep", {})
        res = self._fetch(z, extra=["--keep-archive"])
        self.assertEqual(res.returncode, 0, res.out)
        self.assertTrue(os.path.isfile(os.path.join(self.out, "virtuemart-4.6.4.zip")))

    def test_the_second_run_answers_from_the_cache_without_a_request(self):
        z = zip_of("cache", {})
        self.assertEqual(self._fetch(z).returncode, 0)
        real = no_network(self)
        try:
            res = h.run(SCRIPT, ["VirtueMart", "4.6.4", "--out", self.out, "--archive-url",
                                 "file:///" + z.replace("\\", "/"),
                                 "--archive-sha256", sha256(z)])
        finally:
            restore_network(real)
        self.assertEqual(res.returncode, 0, res.out)
        self.assertIn("already in the cache", res.out)

    def test_a_package_that_states_another_version_is_refused(self):
        z = zip_of("other", {}, release="4.6.2", manifest_version="4.6.2")
        res = self._fetch(z)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("the package states 4.6.2", res.out)
        self.assertFalse(os.path.isdir(os.path.join(self.out, "virtuemart-4.6.4")))

    def test_the_version_mismatch_can_be_overridden_loudly(self):
        z = zip_of("override", {}, release="4.6.2", manifest_version="4.6.2")
        res = self._fetch(z, extra=["--allow-version-mismatch"])
        self.assertEqual(res.returncode, 0, res.out)
        self.assertIn("WARNING", res.out)

    def test_an_archive_that_is_not_a_joomla_extension_is_not_used(self):
        fd, path = h.workfile("sbd-cb-notext-", ".zip")
        os.close(fd)
        with zipfile.ZipFile(path, "w") as z:
            # two top-level folders: the archive has no single wrapper, so it really is unpacked
            # and only then found not to be an extension
            z.writestr("docs/version.php", "<?php\nstatic $RELEASE = '4.6.4';\n")
            z.writestr("misc/tool.php", "<?php\n")
        res = self._fetch(path)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("installation (no administrator/components", res.out)
        self.assertFalse(os.path.isdir(os.path.join(self.out, "virtuemart-4.6.4")))

    def test_a_member_outside_the_destination_is_refused(self):
        z = zip_of("slip", {}, extra=["../escaped.php"])
        res = self._fetch(z)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("was not unpacked", res.out)
        self.assertFalse(os.path.isfile(os.path.join(self.out, "escaped.php")))
        self.assertFalse(os.path.isdir(os.path.join(self.out, "virtuemart-4.6.4")))

    def test_a_package_nested_in_one_folder_is_still_understood(self):
        z = zip_of("wrapped", {}, wrapper="VirtueMart_Basic")
        res = self._fetch(z)
        self.assertEqual(res.returncode, 0, res.out)
        self.assertTrue(os.path.isfile(os.path.join(
            self.out, "virtuemart-4.6.4", "administrator", "components", "com_virtuemart",
            "virtuemart.xml")))

    def test_a_package_wrapper_is_taken_apart_to_the_component_inside_it(self):
        """The vendor archive of 4.6.4 holds no component file: only its own manifest says which of
        the six inner archives installs com_virtuemart. The archives of the sibling extensions are
        laid out for the installer, not for a site, so they must not reach the reference."""
        z = wrapper_zip_of("wrapper")
        res = self._fetch(z)
        self.assertEqual(res.returncode, 0, res.out)
        self.assertIn("the archive is a package", res.out)
        manifest = read_json(os.path.join(self.out, "virtuemart-4.6.4.baseline.json"))
        self.assertIn("administrator/components/com_virtuemart/models/product.php", manifest["files"])
        self.assertNotIn("script.vmpackage.php", json.dumps(manifest["files"]),
                         "the install script of the wrapper is not a file of the component")
        strays = [k for k in manifest["files"] if "mod_vmmenu" in k or k.startswith("modulesBE/")]
        self.assertEqual(strays, [], "the module archive of the same wrapper is not the component: %s"
                         % sorted(strays))

    def test_a_wrapper_that_names_no_archive_for_the_component_is_refused(self):
        z = wrapper_zip_of("unnamed", element="com_something_else")
        res = self._fetch(z)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("is a package whose manifest installs com_virtuemart", res.out)
        self.assertFalse(os.path.isdir(os.path.join(self.out, "virtuemart-4.6.4")))

    def test_an_archive_of_a_sibling_extension_is_refused_by_name(self):
        """The name said 4.6.4, the manifest says `com_virtuemart_allinone`. Hashing it as VirtueMart
        would compare the shop's files with another extension's bytes and call the result a check."""
        fd, path = h.workfile("sbd-cb-sibling-", ".zip")
        os.close(fd)
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("virtuemart_allinone.xml",
                       '<extension type="component" version="4.2" method="upgrade">'
                       "<name>VirtueMart_allinone</name><element>com_virtuemart_allinone</element>"
                       "<version>4.6.4</version></extension>\n")
            z.writestr("virtuemart_allinone.php", "<?php\ndefined('_JEXEC') or die;\n")
        res = self._fetch(path)
        self.assertEqual(res.returncode, 1, res.out)
        self.assertIn("what this archive installs is not com_virtuemart", res.out.lower())
        self.assertFalse(os.path.isdir(os.path.join(self.out, "virtuemart-4.6.4")))

    def test_a_bad_version_is_rejected_before_anything_else(self):
        for bad in ("4.6", "latest", "4.6.4.1", "../x"):
            res = h.run(SCRIPT, ["VirtueMart", bad, "--out", self.out])
            self.assertEqual(res.returncode, 1, "%s: %s" % (bad, res.out))
            self.assertIn("Invalid version", res.out)


class ScannerIntegrationTest(unittest.TestCase):
    """The point of the whole exercise: the scanner must compare a shop's files with them."""

    def _site(self, home, modified=False):
        """A tiny Joomla-like site with the component installed where the manifest says it lives.

        The files are written as bytes: the reference hashes are the bytes of the vendor's
        archive, and the comparison is byte-exact on purpose (a line-ending rewrite is one of the
        ways a modified file hides). A Windows text-mode write would put CRLF in the fixture and
        the test would measure the wrong thing.
        """
        site = os.path.join(home, "site")
        admin = os.path.join(site, "administrator", "components", "com_virtuemart", "models")
        os.makedirs(admin)
        with open(os.path.join(site, "index.php"), "wb") as f:
            f.write(b"<?php\ndefined('_JEXEC') or die;\n")
        clean = b"<?php\ndefined('_JEXEC') or die;\nclass VirtueMartModelProduct {}\n"
        planted = b"<?php\ndefined('_JEXEC') or die;\nclass VirtueMartModelProduct {" \
                  b"\n public $x;\n}\neval($_GET[\"p\"]); // planted\n"
        with open(os.path.join(admin, "product.php"), "wb") as f:
            f.write(clean if not modified else planted)
        return site

    def _baseline(self, home, zip_path):
        out = os.path.join(home, "baselines")
        os.makedirs(out)
        res = h.run(SCRIPT, ["VirtueMart", "4.6.4", "--out", out, "--archive-url",
                             "file:///" + zip_path.replace("\\", "/"),
                             "--archive-sha256", sha256(zip_path)])
        self.assertEqual(res.returncode, 0, res.out)
        return os.path.join(out, "virtuemart-4.6.4")

    def test_a_clean_component_file_is_skipped_and_a_changed_one_is_named(self):
        home = h.workdir("sbd-cb-scan-")
        site = self._site(home)
        folder = self._baseline(home, zip_of("scan", {}))
        report = os.path.join(home, "report.json")
        h.run("scan_backdoors.py", [site, "--component-baseline", folder, "--no-csv",
                                    "--json", report, "--workers", "1"])
        clean = read_json(report)
        self.assertEqual(clean["stats"]["Identical to the official component files (skipped)"], 1,
                         "the component's own file must be recognised, not judged by heuristics")
        self.assertNotIn("differs from the official file of the component", json.dumps(clean))

        home2 = h.workdir("sbd-cb-scan2-")
        site = self._site(home2, modified=True)
        report = os.path.join(home2, "report.json")
        res = h.run("scan_backdoors.py", [site, "--component-baseline", folder, "--no-csv",
                                          "--json", report, "--workers", "1"])
        self.assertIn("differs from the official file of the component", res.out)
        data = read_json(report)
        flagged = [r for r in data["files"]
                   if "differs from the official file of the component" in json.dumps(r)]
        self.assertEqual(len(flagged), 1, "exactly the planted file must be named")
        self.assertIn("administrator/components/com_virtuemart/models/product.php",
                      json.dumps(flagged[0]))

    def test_a_flat_package_is_matched_through_the_install_path_of_the_manifest(self):
        """com_virtuemart_<version>.zip: the root of the archive is the component itself, so its
        models/product.php only meets the site's file once the install path is put in front of it."""
        home = h.workdir("sbd-cb-flat-")
        site = self._site(home)
        folder = self._baseline(home, zip_of("flat", {}, shape="flat"))
        report = os.path.join(home, "report.json")
        h.run("scan_backdoors.py", [site, "--component-baseline", folder, "--no-csv",
                                    "--json", report, "--workers", "1"])
        data = read_json(report)
        self.assertEqual(data["stats"]["Identical to the official component files (skipped)"], 1,
                         "the flat package's file must be recognised at the site's own path")

    def test_a_reference_built_from_a_package_wrapper_still_matches_the_site(self):
        """The whole chain on the shape the vendor really publishes: the wrapper is taken apart by
        the loader, and the paths inside the inner archive are already the site's own paths."""
        home = h.workdir("sbd-cb-wrap-scan-")
        site = self._site(home)
        folder = self._baseline(home, wrapper_zip_of("scan-wrapper"))
        report = os.path.join(home, "report.json")
        h.run("scan_backdoors.py", [site, "--component-baseline", folder, "--no-csv",
                                    "--json", report, "--workers", "1"])
        data = read_json(report)
        self.assertEqual(data["stats"]["Identical to the official component files (skipped)"], 1,
                         "the file of the installed component has to meet its official digest")

    def test_a_folder_without_a_manifest_is_refused_by_name(self):
        home = h.workdir("sbd-cb-nomanifest-")
        site = self._site(home)
        folder = os.path.join(home, "somebodyelses-joomla-5.1.0")
        os.makedirs(os.path.join(folder, "administrator", "components", "com_virtuemart"))
        res = h.run("scan_backdoors.py", [site, "--component-baseline", folder, "--no-csv",
                                          "--json", os.path.join(home, "r.json"), "--workers", "1"])
        self.assertEqual(res.returncode, 0, res.out)
        self.assertIn("no manifest", res.out)
        self.assertIn("it is not used", res.out)


if __name__ == "__main__":
    unittest.main()
