#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rule-package publication tool for the project's own signature channel (TZ v2,
OPEN_QUESTIONS #13). A maintainer tool - NOT part of the shipped bundle and NOT
part of the scanner's attack surface: it runs on the publisher's machine, on
files the publisher owns. Standard library only, Python 3.6+.

What it does, in this order, each step only when asked for:
    1. BUILD    a rule package (zip: manifest.json + rules/<file>.yar) from a
                folder of .yar/.yara files, deterministically: the same rule
                bytes always produce the same zip bytes and the same sha256.
    2. SIGN     shell out to the real `minisign -S` to produce <zip>.minisig.
                This tool never reads, writes or handles a SECRET KEY: minisign
                asks for the key password itself, the key stays wherever the
                publisher keeps it (offline, per the agreed recipe).
    3. UPLOAD   shell out to `gh release upload` to attach the package and its
                signature to a GitHub Release of --repo. The only step that
                touches the network, and only when --upload names a tag.

Counterpart on the user side: `src/updater.py` installs such a package only if
the pinned minisign key signed exactly these bytes (or, weaker, the pinned
sha256 matches); the zip layout here is exactly what `updater.py`'s channels
unpack, and tests/test_publish_rules.py installs a built package through
`updater.channel_bundle` to prove the two ends agree.

The sources.json snippet it prints is a TEMPLATE: the owner pastes it into
$SBD_DATA_DIR/signatures/sources.json after deciding the key and the tag; the
channel stays closed (unconfigured) until then.

Usage:
    python3 tools/publish_rules.py --rules-dir ../sbd-rules
    python3 tools/publish_rules.py --rules-dir ../sbd-rules --sign
    python3 tools/publish_rules.py --rules-dir ../sbd-rules --sign --upload v3.4 --pubkey minisign.pub

Exit codes: 0 ok, 1 usage/build refusal, 2 the external tool (minisign/gh) failed.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import time
import zipfile

# same constants updater.py enforces on install - a package this tool builds must
# survive them (tests assert that end-to-end)
RULE_EXTS = (".yar", ".yara")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")

DEFAULT_REPO = "ambilive-dev/ScanBackDoors"   # where releases of this project live
ZIP_NAME = "rules.zip"                        # the published file name; updater looks
                                              # for its signature at "<url>.minisig"


class PublishError(Exception):
    """A refusal before anything is written or sent."""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_rules(rules_dir):
    """[(flat name, path)] of every .yar/.yara under rules_dir, sorted, flattened
    (updater.py installs rules into ONE flat folder - a nested name would be
    rewritten there anyway, so this tool flattens first and refuses collisions)."""
    if not os.path.isdir(rules_dir):
        raise PublishError("the rules folder does not exist: %s" % rules_dir)
    found = {}
    for base, _dirs, files in os.walk(rules_dir):
        for n in files:
            if not n.lower().endswith(RULE_EXTS):
                continue
            path = os.path.join(base, n)
            flat = n.replace(os.sep, "_")
            if flat in found:
                raise PublishError("two rule files would install as the same name %r "
                                   "(%s and %s): rename one of them"
                                   % (flat, found[flat], path))
            found[flat] = path
    if not found:
        raise PublishError("no .yar/.yara files found under %s: the project keeps its "
                           "rules OUTSIDE this repository, point --rules-dir at the "
                           "real rules folder" % rules_dir)
    return sorted(found.items())


def read_pubkey(path):
    """The base64 key line of a minisign.pub, verified to be the record updater.py
    accepts: 42 bytes = 'Ed' + 8-byte key id + 32-byte Ed25519 key."""
    try:
        with io.open(path, encoding="utf-8") as f:
            lines = [ln.strip() for ln in f.read().splitlines() if ln.strip()]
    except (OSError, UnicodeDecodeError) as exc:
        raise PublishError("the --pubkey file cannot be read: %s" % exc)
    body = lines[-1] if lines else ""
    try:
        blob = base64.b64decode(body)
    except Exception:
        blob = b""
    if len(blob) != 42 or blob[:2] != b"Ed":
        raise PublishError("--pubkey is not a minisign public key record "
                           "(expected the base64 line of a minisign.pub: 'Ed' + key id + key)")
    return body


def build_package(rules_dir, zip_path, package_name, license_str):
    """Write the deterministic package zip; return (n_rules, sha256).

    Deterministic = sorted members, fixed 1980-01-01 timestamps, fixed attrs: two
    builds of the same rule bytes are byte-identical, so a pinned sha256 and a
    printed hash never depend on WHEN the zip was packed. The date a set was
    published belongs in the package NAME and the release tag, not in the bytes."""
    entries = collect_rules(rules_dir)
    manifest = {"schema": 2,
                "package": {"name": package_name},
                "files": []}
    if license_str:
        manifest["package"]["license"] = license_str[:120]
    payload = {}
    for flat, path in entries:
        with open(path, "rb") as f:
            payload["rules/" + flat] = f.read()
    manifest["files"] = [{"path": rel, "sha256": hashlib.sha256(payload[rel]).hexdigest()}
                         for rel in sorted(payload)]
    out_dir = os.path.dirname(os.path.abspath(zip_path))
    if not os.path.isdir(out_dir):
        os.makedirs(out_dir)
    tmp_path = zip_path + ".part"
    with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as z:
        members = dict(payload)
        members["manifest.json"] = json.dumps(manifest, indent=2, sort_keys=True,
                                              ensure_ascii=False).encode("utf-8") + b"\n"
        for rel in sorted(members):
            info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16        # a plain file, nothing exotic
            z.writestr(info, members[rel])
    same_bytes = (os.path.isfile(zip_path)
                  and sha256_file(zip_path) == sha256_file(tmp_path))
    os.replace(tmp_path, zip_path)                  # never leave a half zip under the real name
    stale = zip_path + ".minisig"
    if not same_bytes and os.path.isfile(stale):
        os.remove(stale)   # a signature of DIFFERENT bytes must never ride along; a rebuild
                           # of identical bytes keeps the signature that signs exactly them
    return len(entries), sha256_file(zip_path), manifest


def sign_package(zip_path, minisign_bin, secret_key):
    """Run the real minisign -S. The password prompt and the key file belong to
    minisign: this process pipes nothing to it and stores nothing from it."""
    exe = minisign_bin or shutil.which("minisign")
    if not exe:
        raise PublishError("minisign was not found on PATH: install it (https://github.com/"
                           "jedisct1/minisign) or pass --minisign PATH; nothing was signed "
                           "and nothing was uploaded")
    sig_path = zip_path + ".minisig"
    cmd = [exe, "-S", "-m", zip_path, "-x", sig_path]
    if secret_key:
        cmd += ["-s", secret_key]
    print("$ %s" % " ".join(cmd))
    sys.stdout.flush()
    try:
        rc = subprocess.call(cmd)                   # interactive: minisign asks for the password
    except OSError as exc:
        raise PublishError("minisign could not be started: %s" % exc)
    if rc != 0:
        raise PublishError("minisign exited with %d: nothing was uploaded" % rc)
    if not os.path.isfile(sig_path):
        raise PublishError("minisign exited 0 but %s was not written" % sig_path)
    return sig_path


def upload_package(zip_path, sig_path, tag, repo, gh_bin, allow_unsigned=False):
    """gh release upload --clobber: attach the package (+ its signature) to a release.
    Requires an already-created release tag and an authenticated gh CLI."""
    if not sig_path and not allow_unsigned:
        raise PublishError("refusing to publish an UNSIGNED package: the agreed model is "
                           "minisign-signed bytes (see README). Sign first, or pass "
                           "--allow-unsigned-upload if you really know why")
    exe = gh_bin or shutil.which("gh")
    if not exe:
        raise PublishError("gh was not found on PATH: install the GitHub CLI or pass "
                           "--gh PATH; nothing was uploaded")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", tag or ""):
        raise PublishError("bad release tag: %r" % tag)
    if not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo or ""):
        raise PublishError("bad repo: %r" % repo)
    cmd = [exe, "release", "upload", tag, zip_path, "--clobber", "--repo", repo]
    if sig_path:
        cmd.append(sig_path)
    print("$ %s" % " ".join(cmd))
    sys.stdout.flush()
    try:
        rc = subprocess.call(cmd)
    except OSError as exc:
        raise PublishError("gh could not be started: %s" % exc)
    if rc != 0:
        raise PublishError("gh release upload exited with %d (was the release tag created "
                           "first? is gh authenticated?)" % rc)


def sources_snippet(repo, tag, sha256, pubkey_line):
    """The sources.json entry the owner pastes after publishing - a template, not
    something this tool ever writes into a live sources.json."""
    entry = {"url": "https://github.com/%s/releases/download/%s/%s" % (repo, tag, ZIP_NAME),
             "sha256": sha256}
    if pubkey_line:
        entry["minisign_pub"] = pubkey_line
        note = ("the key printed here came from --pubkey; verify it against the .pub file "
                "you generated BEFORE pasting (a pinned key is an anchor of trust)")
    else:
        entry["_todo_minisign_pub"] = ("paste the single base64 line of your minisign.pub "
                                       "here as \"minisign_pub\" - until you do, installs "
                                       "verify by the pinned sha256 only")
        note = "pin a key AND this sha256 while the channel is young"
    doc = {"_readme": "paste this into $SBD_DATA_DIR/signatures/sources.json; " + note,
           "package_source": entry}
    return json.dumps(doc, indent=2, sort_keys=True)


def build_parser():
    ap = argparse.ArgumentParser(description="build/sign/upload the project's signed rule "
                                             "package (maintainer tool; never part of the bundle)")
    ap.add_argument("--rules-dir", required=True,
                    help="folder of .yar/.yara files (the project's own rules; they live "
                         "outside this repository on purpose)")
    ap.add_argument("--out-dir", default="dist", help="where to write the package (default: dist/)")
    ap.add_argument("--name", default="", help="package/release name recorded in the manifest "
                                               "(default: rules-<UTC date>; must match the "
                                               "installer's name rules)")
    ap.add_argument("--license", default="", help="licence string to record in the manifest "
                                                  "(informational: the installer stores it, "
                                                  "it judges nothing)")
    ap.add_argument("--pubkey", default="", help="minisign.pub: its base64 key line goes into "
                                                 "the printed sources.json snippet")
    ap.add_argument("--sign", action="store_true",
                    help="run the real minisign -S on the built package (it asks for the key "
                         "password itself; this tool never sees key material)")
    ap.add_argument("--minisign", default="", help="path to the minisign binary (default: PATH)")
    ap.add_argument("--secret-key", default="", help="path to minisign.key (default: minisign's "
                                                     "own location, ~/.minisign/minisign.key)")
    ap.add_argument("--upload", default="", metavar="TAG",
                    help="after building (and signing): gh release upload to this EXISTING "
                         "release tag - the only network step, only when asked")
    ap.add_argument("--allow-unsigned-upload", action="store_true",
                    help="allow --upload without a .minisig (loudly not the agreed model; "
                         "users can only install such a package by pinned sha256)")
    ap.add_argument("--gh", default="", help="path to the gh binary (default: PATH)")
    ap.add_argument("--repo", default=DEFAULT_REPO,
                    help="owner/name the release lives on (default: %s)" % DEFAULT_REPO)
    ap.add_argument("--tag", default="", help="release tag to show in the printed sources.json "
                                              "snippet (default: the --upload value)")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    package_name = args.name or "rules-" + time.strftime("%Y%m%d", time.gmtime())
    if not NAME_RE.match(package_name):
        print("REFUSED: --name %r does not match the installer's release-name rules (%s)"
              % (package_name, NAME_RE.pattern))
        return 1
    zip_path = os.path.join(args.out_dir, ZIP_NAME)
    sig_path = zip_path + ".minisig"
    try:
        pubkey_line = read_pubkey(args.pubkey) if args.pubkey else ""
        n, sha256, _manifest = build_package(args.rules_dir, zip_path, package_name, args.license)
        print("built %s: %d rule file(s), package '%s'" % (zip_path, n, package_name))
        print("sha256 %s" % sha256)
        sig_on_disk = sig_path if os.path.isfile(sig_path) else ""
        if args.sign:
            sig_on_disk = sign_package(zip_path, args.minisign, args.secret_key)
            print("signed -> %s (publish BOTH files together)" % sig_on_disk)
        if args.upload:
            upload_package(zip_path, sig_on_disk, args.upload, args.repo, args.gh,
                           allow_unsigned=args.allow_unsigned_upload)
            print("uploaded to the release %s of %s" % (args.upload, args.repo))
        tag = args.tag or args.upload or "<TAG>"
        print()
        print("sources.json entry (a template - a human pins it after reviewing):")
        print(sources_snippet(args.repo, tag, sha256, pubkey_line))
        if not args.upload:
            print()
            print("Nothing was uploaded: this tool only touches the network with --upload TAG.")
        return 0
    except PublishError as exc:
        print("REFUSED: %s" % exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
