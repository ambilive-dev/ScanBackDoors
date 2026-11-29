#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Release-bundle builder for this project's own GitHub Releases. A maintainer tool -
NOT part of the bundle, NOT part of the scanner's attack surface. Standard library
only, Python 3.6+.

Why it exists: the zip and its sha256sums.txt used to be assembled by hand, so the
file README promised could lag the release it belongs to, and "the maintainer
computes the sums" described a person instead of a command.

What it does, in order, each step only when asked for:

    1. BUILD   a bundle from a git ref - a tag or a commit, never from the working
               tree. The tree can hold files that were never committed and miss files
               that were; `git archive` yields exactly the bytes of the commit with
               one timestamp for every entry, so the same ref gives the same zip and
               the same sha256 forever after.
    2. SUMS    write sha256sums.txt next to the zip: "<sha256><two spaces><name>" and
               a single LF. That is the format `sha256sum -c` reads and the format
               every release of this project has carried (91 bytes for v3.3.1, 89 for
               v3.4 - the only difference is the length of the file name).
    3. VERIFY  re-read a built zip against its sums file (--verify PATH): the
               difference between "I built it" and "the bytes are what they claim".
    4. UPLOAD  print the `gh release upload` command; run it only with --upload TAG.
               The only step that touches the network. The release itself - title,
               notes, what is a release of what - stays a human act; this tool only
               attaches the two files to a tag that already has a Release.

The file list is the layout the v3.3.1 and v3.4 bundles carry, with the reason for
each entry. A path the ref does not contain is a REFUSAL, not a smaller bundle: a
renamed document must stop a release, not silently ship without it.

Usage:
    python3 tools/make_release.py                        # builds v<src/version.py>
    python3 tools/make_release.py --ref v3.4 --out-dir dist
    python3 tools/make_release.py --list                 # what ships, and why
    python3 tools/make_release.py --verify dist/ScanBackDoors-v3.4.zip
    python3 tools/make_release.py --ref v3.4 --upload v3.4

Exit codes: 0 ok, 1 refusal (no git, unknown ref, a path missing from the ref, a sum
that does not match), 2 the external tool (git/gh) could not be run.
"""

import argparse
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import zipfile

DEFAULT_REPO = "ambilive-dev/ScanBackDoors"    # where this project's releases live
SHA_RE = re.compile(r"^[0-9a-f]{64}$")

# The bundle: what a person needs to run the five tools, plus what README points at.
BUNDLE_PATHS = [
    ".gitignore",                  # in v3.3.1's bundle; harmless, kept for parity
    "CHANGELOG.md",                # what changed, and the version a user is reading
    "LICENSE",
    "README.md",
    "SECURITY.md",
    "THIRD_PARTY_LICENSES.md",     # what is not ours, and where each fact was read
    "requirements-optional.txt",   # README tells a user to install this for YARA
    "start.bat",                   # the Windows double-click entry point
    "assets",                      # the icon and the emblem the GUI shows, and the README screenshot
    "data",                        # data/whitelist-known-clean.txt, the ready whitelist
    "engines",                     # the scanner does not start without this package
    "src",                         # the five tools and version.py
    "docs/README_RU.md",           # the Russian reference: a reference, not a summary
    "docs/ARCHITECTURE.md",        # README links it (what the coverage number means)
    "docs/OPEN_QUESTIONS.md",      # README links it; the honest list of what is open
    "tools/build_allowlist.py",    # README's tool, and in v3.3.1's bundle already
    "tools/build_audit_db.py",     # the only way to fill the offline CVE database
    "tools/publish_rules.py",      # the publisher's side of the signed rule channel
]

# Deliberately absent, and why a reader should not "just add" them:
#   tests/, benchmarks/, tools/coverage_run.py, tools/fp_measure.py,
#   tools/record_golden.py, requirements-dev.txt, ruff.toml, .coveragerc, .github/ -
#   development and measurement, useless without the repository;
#   docs/RECON.md, docs/ACCEPTANCE_TZ_v2.md - sprint notes and an internal act.
NOT_SHIPPED = "tests, benchmarks, .github, requirements-dev.txt and the dev tools"


def repo_root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def git(root, args):
    """Run git, returning (returncode, text). 2 means git could not be run at all."""
    program = shutil.which("git")
    if not program:
        return 2, "git is not on PATH: a release is built from a ref, and there is no ref " \
                  "without it"
    try:
        proc = subprocess.Popen([program, "-C", root] + list(args),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                universal_newlines=True, encoding="utf-8", errors="replace")
    except OSError as exc:
        return 2, "git could not be started: %s" % exc
    out = proc.communicate()[0] or ""
    return proc.returncode, out


def tree_paths(root, ref):
    """Every path the ref holds (files only), or None when the ref does not exist."""
    rc, _ = git(root, ["rev-parse", "--verify", "--quiet", ref + "^{commit}"])
    if rc != 0:
        return None
    rc, out = git(root, ["ls-tree", "-r", "--name-only", ref])
    if rc != 0:
        return None
    return set(line for line in out.splitlines() if line.strip())


def version_from_tree(root):
    """The version the tree declares: the default ref is v<that>, never a guess."""
    path = os.path.join(root, "src", "version.py")
    if not os.path.isfile(path):
        return None
    with io.open(path, encoding="utf-8") as fh:
        found = re.search(r'^VERSION\s*=\s*["\']([^"\']+)["\']', fh.read(), re.MULTILINE)
    return found.group(1) if found else None


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def sums_line(zip_name, digest):
    """The one line a release has always carried: two spaces, one LF, nothing else."""
    return "%s  %s\n" % (digest, zip_name)


def build(root, ref, out_dir):
    """Write <out_dir>/ScanBackDoors-<ref>.zip and its sha256sums.txt.

    Returns (exit_code, zip_path, digest). A path of BUNDLE_PATHS the ref does not
    contain stops the build: a thinner bundle must be a decision, not an accident.
    """
    held = tree_paths(root, ref)
    if held is None:
        sys.stderr.write("unknown ref %r: build from a tag that exists (`git tag -l`); "
                         "a release is a ref, not the state of a working tree\n" % ref)
        return 1, None, None
    missing = [want for want in BUNDLE_PATHS
               if want not in held and not any(p.startswith(want + "/") for p in held)]
    if missing:
        sys.stderr.write("REFUSED: %s does not contain: %s\n" % (ref, ", ".join(missing)))
        sys.stderr.write("A bundle that is quietly missing a file it is supposed to carry "
                         "is worse than no bundle: move the entry in BUNDLE_PATHS with the "
                         "file, or fix the ref.\n")
        return 1, None, None

    if not os.path.isdir(out_dir):
        os.makedirs(out_dir)
    zip_name = "ScanBackDoors-%s.zip" % ref
    zip_path = os.path.join(out_dir, zip_name)
    rc, out = git(root, ["archive", "--format=zip", "-o", zip_path, ref, "--"] + BUNDLE_PATHS)
    if rc == 2:
        sys.stderr.write("%s\n" % out)
        return 2, None, None
    if rc != 0:
        sys.stderr.write("git archive refused: %s" % out)
        return 1, None, None

    digest = sha256_of(zip_path)
    with open(os.path.join(out_dir, "sha256sums.txt"), "wb") as fh:
        fh.write(sums_line(zip_name, digest).encode("ascii"))

    with zipfile.ZipFile(zip_path) as archive:
        entries = len(archive.namelist())
    print("built  %s" % zip_path)
    print("       %d entries, %d bytes, one timestamp for all of them"
          % (entries, os.path.getsize(zip_path)))
    print("sha256 %s" % digest)
    print("sums   %s" % os.path.join(out_dir, "sha256sums.txt"))
    print("next   gh release upload %s \"%s\" \"%s\" --clobber --repo %s"
          % (ref, zip_path, os.path.join(out_dir, "sha256sums.txt"), DEFAULT_REPO))
    return 0, zip_path, digest


def verify(zip_path, sums_path=None):
    """Re-read the sums file against the bytes on disk. 0 means they agree."""
    if not os.path.isfile(zip_path):
        sys.stderr.write("no such zip: %s\n" % zip_path)
        return 1
    if sums_path is None:
        sums_path = os.path.join(os.path.dirname(os.path.abspath(zip_path)),
                                 "sha256sums.txt")
    if not os.path.isfile(sums_path):
        sys.stderr.write("no sums file beside it: %s\n" % sums_path)
        return 1
    with io.open(sums_path, encoding="ascii") as fh:
        text = fh.read()
    if text.count("\n") != 1 or "\r" in text:
        sys.stderr.write("%s must be exactly one line, ended by LF\n" % sums_path)
        return 1
    want, gap, name = text.strip().partition("  ")
    if not gap or not SHA_RE.match(want):
        sys.stderr.write("%s is not '<sha256><two spaces><name>': %r\n" % (sums_path, text))
        return 1
    if os.path.basename(zip_path) != name:
        sys.stderr.write("the sums file is about %s, not about %s\n" % (name, zip_path))
        return 1
    got = sha256_of(zip_path)
    if got != want:
        sys.stderr.write("MISMATCH %s\n  the sums say %s\n  the bytes say %s\n"
                         % (name, want, got))
        return 1
    print("OK     %s\n       %s" % (name, got))
    return 0


def upload(gh, repo, tag, paths):
    """Attach the built files to an EXISTING release. Never creates the release."""
    program = shutil.which(gh)
    if not program:
        sys.stderr.write("cannot find %s: install gh, or upload the two files yourself\n" % gh)
        return 2
    try:
        proc = subprocess.Popen([program, "release", "upload", tag] + list(paths)
                                + ["--clobber", "--repo", repo],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                universal_newlines=True, encoding="utf-8", errors="replace")
    except OSError as exc:
        sys.stderr.write("gh could not be started: %s\n" % exc)
        return 2
    sys.stdout.write(proc.communicate()[0] or "")
    if proc.returncode != 0:
        sys.stderr.write("gh failed with code %d. Does the release for %s exist yet? The "
                         "release itself - title and notes - is a human act; this tool "
                         "only attaches files to it.\n" % (proc.returncode, tag))
        return 2
    print("uploaded to %s: %s" % (tag, ", ".join(os.path.basename(p) for p in paths)))
    return 0


def main(argv=None):
    root = repo_root()
    ap = argparse.ArgumentParser(prog="make_release.py",
                                 description="build a release bundle from a git ref")
    ap.add_argument("--ref", default="",
                    help="the tag or commit to build (default: v<version in src/version.py>)")
    ap.add_argument("--out-dir", default=os.path.join(root, "dist"),
                    help="where to write the zip and sha256sums.txt (default: ./dist)")
    ap.add_argument("--list", action="store_true",
                    help="print what would ship, and what is deliberately left out")
    ap.add_argument("--verify", metavar="ZIP", default="",
                    help="check a built zip against the sha256sums.txt beside it")
    ap.add_argument("--sums", metavar="FILE", default="",
                    help="the sums file to check --verify against (default: beside the zip)")
    ap.add_argument("--upload", metavar="TAG", default="",
                    help="the ONLY network step: gh release upload TAG of the two files")
    ap.add_argument("--gh", default="gh", help="path to the gh binary (default: PATH)")
    ap.add_argument("--repo", default=DEFAULT_REPO, help="owner/name the release lives on")
    args = ap.parse_args(argv)

    if args.list:
        print("this bundle carries %d paths (a directory means everything under it):"
              % len(BUNDLE_PATHS))
        for path in BUNDLE_PATHS:
            print("   " + path)
        print("left out on purpose: %s" % NOT_SHIPPED)
        return 0

    if args.verify:
        return verify(args.verify, args.sums or None)

    ref = args.ref or (("v" + version_from_tree(root)) if version_from_tree(root) else "")
    if not ref:
        sys.stderr.write("no --ref, and src/version.py gives no version to build a tag from\n")
        return 1
    rc, zip_path, _digest = build(root, ref, args.out_dir)
    if rc != 0:
        return rc
    if not args.upload:
        return 0
    return upload(args.gh, args.repo, args.upload,
                  [zip_path, os.path.join(args.out_dir, "sha256sums.txt")])


if __name__ == "__main__":
    sys.exit(main())
