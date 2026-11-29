# -*- coding: utf-8 -*-
"""tools/publish_rules.py - the publisher's side of the signed rule channel (#13).

Two layers, no network and no key material anywhere:
  * the tool itself: the deterministic build (same rule bytes -> the same zip),
    the manifest it declares, and every refusal (empty rules folder, name
    collisions, a bad package name, an unsigned upload, a stale signature of
    DIFFERENT bytes, a --pubkey that is not a minisign key record);
  * the contract with the consumer: a package built by this tool installs
    through updater.channel_bundle unchanged - the two ends of the channel are
    checked against each other, not against each file's own idea of the format.
    The install needs yara-python for the compile check (skipped without it,
    like the updater's own install tests).
"""

import base64
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import harness as h  # noqa: E402

sys.path.insert(0, h.REPO)
sys.path.insert(0, h.SRC)
sys.path.insert(0, os.path.join(h.REPO, "tools"))

import publish_rules as pr  # noqa: E402
import updater as up        # noqa: E402

up.logging.getLogger("updater").addHandler(up.logging.NullHandler())

try:
    import yara as _yara                              # noqa: F401
    HAVE_YARA = True
except ImportError:
    HAVE_YARA = False

RULE_A = 'rule SbPubProbeA {\n    strings:\n        $a = "SBD_PUB_PROBE_MARKER_5501" ascii wide\n' \
         '    condition:\n        $a\n}\n'
RULE_B = 'rule SbPubProbeB {\n    strings:\n        $a = "SBD_PUB_PROBE_MARKER_5502" ascii wide\n' \
         '    condition:\n        $a\n}\n'

# a well-formed minisign public key RECORD (Ed + 8-byte key id + 32-byte key), base64:
# not a usable trust anchor - just a record with the right shape. The maths of real
# keys belong to updater.py's own signature tests, not to this tool.
PUB_BLOB = b"Ed" + b"\x01" * 8 + b"\x02" * 32
PUB_LINE = base64.b64encode(PUB_BLOB).decode("ascii")


def run_tool(argv):
    buf = io.StringIO()
    try:
        with redirect_stdout(buf):
            rc = pr.main(argv)
    except SystemExit as exc:                        # argparse usage errors
        rc = exc.code if isinstance(exc.code, int) else 1
    return rc, buf.getvalue()


class PublishTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sbd-pub-")
        self.rules = os.path.join(self.tmp, "rules")
        os.makedirs(self.rules)
        with io.open(os.path.join(self.rules, "a.yar"), "w", encoding="utf-8") as f:
            f.write(RULE_A)
        with io.open(os.path.join(self.rules, "b.yar"), "w", encoding="utf-8") as f:
            f.write(RULE_B)
        self.out = os.path.join(self.tmp, "dist")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build(self, *extra):
        argv = ["--rules-dir", self.rules, "--out-dir", self.out] + list(extra)
        return run_tool(argv)


class BuildTest(PublishTestCase):
    def test_the_package_is_manifest_plus_flat_rules(self):
        rc, out = self.build("--name", "rules-test-1")
        self.assertEqual(rc, 0, out)
        zip_path = os.path.join(self.out, "rules.zip")
        with zipfile.ZipFile(zip_path) as z:
            names = sorted(z.namelist())
            self.assertEqual(names, ["manifest.json", "rules/a.yar", "rules/b.yar"])
            manifest = json.loads(z.read("manifest.json").decode("utf-8"))
            bodies = {n: z.read(n) for n in names if n != "manifest.json"}
        self.assertEqual(manifest["package"]["name"], "rules-test-1")
        for entry in manifest["files"]:
            self.assertEqual(entry["sha256"],
                             hashlib.sha256(bodies[entry["path"]]).hexdigest(),
                             "the manifest must declare the bytes that are really inside")
        self.assertIn("sha256 ", out)

    def test_two_builds_of_the_same_rules_are_byte_identical(self):
        rc1, out1 = self.build("--name", "rules-test-1")
        with open(os.path.join(self.out, "rules.zip"), "rb") as f:
            first_bytes = f.read()
        self.out = os.path.join(self.tmp, "dist2")          # a different folder: same rules
        rc2, out2 = self.build("--name", "rules-test-1")
        self.assertEqual((rc1, rc2), (0, 0))
        with open(os.path.join(self.out, "rules.zip"), "rb") as f:
            second_bytes = f.read()
        self.assertEqual(first_bytes, second_bytes,
                         "the build must be deterministic: a pinned sha256 may not depend "
                         "on when the zip was packed")
        self.assertEqual(out1.splitlines()[1], out2.splitlines()[1])   # the printed sha256 too

    def test_nested_rules_are_flattened_and_collisions_refused(self):
        sub = os.path.join(self.rules, "sub")
        os.makedirs(sub)
        shutil.move(os.path.join(self.rules, "a.yar"), os.path.join(sub, "a.yar"))
        with io.open(os.path.join(self.rules, "a.yar"), "w", encoding="utf-8") as f:
            f.write(RULE_B)                                  # same flat name from two places
        rc, out = self.build("--name", "rules-test-1")
        self.assertEqual(rc, 1)
        self.assertIn("same name", out)

    def test_an_empty_rules_folder_is_refused_not_shipped_empty(self):
        shutil.rmtree(self.rules)
        os.makedirs(self.rules)
        rc, out = self.build()
        self.assertEqual(rc, 1)
        self.assertIn("no .yar/.yara", out)

    def test_a_package_name_the_installer_rejects_is_refused_early(self):
        rc, out = self.build("--name", "nope!")     # argparse-safe: NAME_RE rejects the '!'
        self.assertEqual(rc, 1)
        self.assertIn("REFUSED", out)
        self.assertFalse(os.path.exists(os.path.join(self.out, "rules.zip")))

    def test_a_signature_of_previous_different_bytes_does_not_ride_along(self):
        rc, _ = self.build("--name", "rules-test-1")
        self.assertEqual(rc, 0)
        zip_path = os.path.join(self.out, "rules.zip")
        sig_path = zip_path + ".minisig"
        with io.open(sig_path, "w", encoding="utf-8") as f:
            f.write("untrusted comment: a signature of THESE bytes\n")
        # a rebuild of the same bytes: the signature still signs exactly them - it stays
        rc, _ = self.build("--name", "rules-test-1")
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(sig_path))
        # rules change -> new bytes -> the old signature is about different bytes: dropped
        with io.open(os.path.join(self.rules, "a.yar"), "w", encoding="utf-8") as f:
            f.write(RULE_A.replace("5501", "5503"))
        rc, _ = self.build("--name", "rules-test-1")
        self.assertEqual(rc, 0)
        self.assertFalse(os.path.isfile(sig_path),
                         "an upload must never attach a signature that covers other bytes")

    def test_upload_without_a_signature_is_refused_before_gh_is_touched(self):
        rc, out = self.build("--name", "rules-test-1", "--upload", "vTEST",
                             "--gh", os.path.join(self.tmp, "no-such-gh"))
        self.assertEqual(rc, 1)
        self.assertIn("UNSIGNED", out)              # the refusal is about the policy...
        self.assertNotIn("no-such-gh", out)         # ...and it comes before any gh call

    def test_sign_without_minisign_refuses_loudly_and_uploads_nothing(self):
        rc, out = self.build("--name", "rules-test-1", "--sign", "--minisign",
                             os.path.join(self.tmp, "no-such-minisign"))
        self.assertEqual(rc, 1)
        self.assertIn("REFUSED", out)

    def test_the_pubkey_line_is_checked_as_a_minisign_record(self):
        bad = os.path.join(self.tmp, "bad.pub")
        with io.open(bad, "w", encoding="utf-8") as f:
            f.write("not a key\n")
        rc, out = self.build("--name", "rules-test-1", "--pubkey", bad)
        self.assertEqual(rc, 1)
        self.assertIn("minisign public key", out)

        good = os.path.join(self.tmp, "minisign.pub")
        with io.open(good, "w", encoding="utf-8") as f:
            f.write("untrusted comment: minisign public key: 0101010101010101\n%s\n" % PUB_LINE)
        rc, out = self.build("--name", "rules-test-1", "--pubkey", good)
        self.assertEqual(rc, 0, out)
        doc = json.loads(out[out.index("{"):out.rindex("}") + 1])
        self.assertEqual(doc["package_source"]["minisign_pub"], PUB_LINE)


class UpdaterContractTest(unittest.TestCase):
    """A package built by this tool installs through updater.channel_bundle - the
    #13 channel's two ends agree on the format without trusting each other's docs."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sbd-pub-up-")
        self.rules = os.path.join(self.tmp, "rules")
        os.makedirs(self.rules)
        for name, body in (("a.yar", RULE_A), ("b.yar", RULE_B)):
            with io.open(os.path.join(self.rules, name), "w", encoding="utf-8") as f:
                f.write(body)
        self.out = os.path.join(self.tmp, "dist")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipUnless(HAVE_YARA, "installing a release needs yara-python")
    def test_the_built_package_installs_as_its_declared_release(self):
        rc, out = run_tool(["--rules-dir", self.rules, "--out-dir", self.out,
                            "--name", "rules-probe-1"])
        self.assertEqual(rc, 0, out)
        store = up.Store(os.path.join(self.tmp, "data"))
        store.ensure()
        name = up.channel_bundle(store, os.path.join(self.out, "rules.zip"),
                                 None, True, [])     # unverified on purpose: no key here
        self.assertEqual(name, "rules-probe-1")      # the manifest's package name won
        self.assertEqual(store.active(), "rules-probe-1")
        rules_dir = os.path.join(store.releases, name, "rules")
        self.assertEqual(sorted(os.listdir(rules_dir)), ["a.yar", "b.yar"])

    def test_the_built_package_still_needs_a_verification_anchor(self):
        """The tool builds an honest package, not a trusted one: without a pinned key
        or --package-sha256 the updater still refuses it by default."""
        rc, out = run_tool(["--rules-dir", self.rules, "--out-dir", self.out,
                            "--name", "rules-probe-1"])
        self.assertEqual(rc, 0, out)
        store = up.Store(os.path.join(self.tmp, "data"))
        store.ensure()
        with self.assertRaises(up.UpdateError) as cm:
            up.channel_bundle(store, os.path.join(self.out, "rules.zip"),
                              None, False, [])       # allow_unverified=False
        self.assertIn("verify", str(cm.exception).lower())


if __name__ == "__main__":
    unittest.main()
