#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fetch and verify the pinned clean-CMS corpus (TZ v2 §5.1 p.4, §6.5, §9.2; #1).

A maintainer tool - NOT part of the shipped bundle. It fills a cache with the source
trees of real, unmodified CMS releases so that `tools/check_fp_budget.py` can measure
what the scanner says about software that contains no backdoor. Standard library only,
Python 3.6+.

    --list      what the manifest pins, where the cache is, what is already in it
    --fetch     download what the cache lacks, verify it, unpack it
    --verify    recompute digests and sizes of what the cache holds (no network at all)
    --extract   (re)unpack the cached archives into the trees the budget is measured on

    python3 tools/fetch_clean_corpus.py --list
    python3 tools/fetch_clean_corpus.py --fetch
    python3 tools/fetch_clean_corpus.py --fetch --entry joomla-core

Why this corpus exists: §6.5 promises "0 new HIGH findings on a clean-CMS corpus, the
growth of MEDIUM/LOW inside the recorded budget", and until 2026-11-29 the only FP
measurement in the repository was `tools/fp_measure.py` over a synthetic fixture. A
synthetic fixture cannot show what 5 931 lines of honest vendor PHP look like to a
heuristic that hunts `base64_decode` and `shell_exec`.

What is in it, and what it costs (tools/clean_corpus_manifest.json is the whole list):
WordPress core 7.1.5 (37 MB / 3 783 files), Contact Form 7 6.2.6 (0.4 MB / 218), Joomla
6.2.1 (35 MB / 9 826) - 73 MB in archives, 204 MB unpacked. Versions are pinned by
digest, so the corpus moves only when a human edits the manifest.

Licences: the code inside these archives is GPL (GPL-2.0-or-later for both projects).
That is the second reason - after the size - why the trees never enter this repository:
the manifest is what is committed, and a manifest holds facts (URL, version, size,
digest, licence, file counts), not anybody's code. The default cache is
`<data folder>/corpus` - outside the checkout - and a cache inside the repository is
refused unless --allow-in-repo says otherwise. Nothing here is ever added to a release.

Integrity, and where each pinned digest came from (all read live 2026-11-29; the
`official` block of each entry repeats it next to the entry itself):
  * WordPress publishes a `Content-MD5` for the release zip and a per-file MD5 manifest
    at api.wordpress.org/core/checksums/1.0/, but no SHA-256 for the archive. The pinned
    sha256 is ours; the MD5 in the manifest is the publisher's, and --verify checks both,
    so "our digest" and "their digest" cannot quietly drift apart.
  * Plugins have no integrity anchor at all: api.wordpress.org has no plugin or theme
    checksums endpoint (both answer 404) and the plugin-info API returns no checksum. The
    plugin digest is ours, from two fetches that agreed. Saying so is the point: a corpus
    that implies an anchor it does not have is worse than one that admits the gap.
  * Joomla publishes a SHA-256 with the GitHub release of this exact package, and that
    value is the pinned one.

Host policy is code, not data: ALLOWED_HOSTS below decides where bytes may come from, and
a manifest entry cannot widen it. downloads.joomla.org is deliberately absent - its
robots.txt disallows the download path (read 2026-11-29), so the identical package is
taken from the project's GitHub release, with update.joomla.org allowed as a mirror.

The User-Agent is `sbd-corpus/1.0`, a plain tool name: extensions.joomla.org answers 403
to any UA containing "backdoor" (verified 2026-11-29), and the corpus should not be the
first request to learn that. It is not a browser impersonation, and the scanner's own UA
is unchanged.

Nothing is downloaded unless --fetch is on the command line. Exit codes: 0 ok, 1 usage or
a manifest that does not make sense, 3 something could not be obtained (network failure,
archive missing), 4 something is present but is not the pinned thing (digest, size, file
count) - the distinction matters because only the second one is alarming.
"""
from __future__ import print_function

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import sys
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "src"))

import updater                                                   # noqa: E402

MANIFEST_DEFAULT = os.path.join(HERE, "clean_corpus_manifest.json")
# Read live 2026-11-29. downloads.joomla.org is absent on purpose (its robots.txt
# disallows the download path); api.github.com is where a release digest is re-read from.
#
# The two githubusercontent names are the release-asset hosts. The pinned Joomla archive answers
# 302 with a Location on release-assets.githubusercontent.com - seen twice on 2026-11-29, once
# from this machine (a HEAD, only the Location host read) and once on a GitHub runner. The runner
# run is what proved the first version of this list wrong: it named only
# objects.githubusercontent.com, so the corpus job exited 3 on a redirect it refused itself
# (CI run 46294695981, job 141445903280). objects.githubusercontent.com stays listed as GitHub's
# other asset host, but it is honest to record that no live redirect named it that day. Both
# stay because which of its own hosts GitHub answers from is GitHub's to change, and the first
# URL still has to be one of these hosts before a request is made: what the tool trusts is the
# pinned SHA-256 of the archive, the allowlist is only there so a manifest edit cannot send it
# somewhere else.
ALLOWED_HOSTS = {"downloads.wordpress.org", "github.com", "objects.githubusercontent.com",
                 "release-assets.githubusercontent.com", "update.joomla.org", "api.github.com"}
CORPUS_UA = "sbd-corpus/1.0"
DOWNLOAD_TIMEOUT = 60
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MD5_RE = re.compile(r"^[0-9a-f]{32}$")
ENTRY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
FOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
ARCHIVE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\.zip$")

EXIT_OK, EXIT_USAGE, EXIT_MISSING, EXIT_INTEGRITY = 0, 1, 3, 4

OK, MISSING, INTEGRITY = "ok", "missing", "integrity"


class CorpusError(Exception):
    """A refusal to touch the network or the disk in a way this file cannot justify."""


# ---------------------------------------------------------------------------
# where things live
# ---------------------------------------------------------------------------

def corpus_dir(cli=None):
    """The cache: <data folder>/corpus unless a directory was named on the command line."""
    if cli:
        return os.path.abspath(os.path.expanduser(str(cli)))
    return os.path.join(updater.data_dir(), "corpus")


def refuse_inside_repo(cache, allow=False):
    """A corpus inside the checkout reaches `git status`, then a commit, then a release
    built from the working tree: three steps nobody intended. GPL vendor code is not
    source material for this repository."""
    real, root = os.path.realpath(cache), os.path.realpath(REPO)
    if (real == root or real.startswith(root + os.sep)) and not allow:
        raise CorpusError("the corpus cache would be inside this checkout (%s). Use --cache "
                          "outside it, or --allow-in-repo if that is really what is wanted" % real)
    return real


def entry_paths(cache, entry):
    """Where one entry's archive and unpacked tree live. Every name in it came out of a
    data file, so each one is checked before it is joined and the result is checked again
    against the two folders it is allowed to land in."""
    archive = os.path.join(cache, "archives", entry["archive"])
    tree = os.path.join(cache, "trees", entry["extract_dir"])
    roots = (os.path.join(cache, "archives"), os.path.join(cache, "trees"))
    for path in (archive, tree):
        norm = os.path.normpath(path)
        if not any(norm == root or norm.startswith(root + os.sep) for root in roots):
            raise CorpusError("%s: %r would land outside the cache folders" % (entry["name"], path))
    return {"archive": archive, "tree": tree}


def load_manifest(path=MANIFEST_DEFAULT):
    """The pinned list, validated before anything is fetched.

    `sha256: null` is legal and means "candidate": the entry may be fetched, its digest is
    printed, and it is never unpacked or measured - pinning stays a human edit of a file,
    which is the only reason a pinned digest means anything."""
    try:
        with io.open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise CorpusError("the corpus manifest cannot be read (%s): %s" % (path, exc))
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list) or not entries:
        raise CorpusError("%s: expected an object with a non-empty `entries` list" % path)
    seen, out = set(), []
    for raw in entries:
        if not isinstance(raw, dict):
            raise CorpusError("%s: an entry is not an object" % path)
        e = dict(raw)
        for field in ("name", "version", "url", "size", "license", "files", "extract_dir"):
            if e.get(field) in (None, ""):
                raise CorpusError("%s: the entry %r lacks %s" % (path, raw.get("name"), field))
        name = str(e["name"])
        if not ENTRY_NAME_RE.match(name) or name in seen:
            raise CorpusError("%s: bad or repeated entry name %r" % (path, name))
        seen.add(name)
        url = str(e["url"])
        if not url.startswith("https://"):
            raise CorpusError("%s: %s is not https - the corpus is fetched over TLS only" % (name, url))
        host = (urlsplit(url).hostname or "").lower()
        if host not in ALLOWED_HOSTS:
            raise CorpusError("%s: the host %s is not on this tool's allowlist (the manifest is "
                              "data; where bytes come from is code)" % (name, host))
        sha = e.get("sha256")
        if sha is not None and not HEX64_RE.match(str(sha).lower()):
            raise CorpusError("%s: sha256 is neither null nor 64 hex characters" % name)
        e["sha256"] = str(sha).lower() if sha else None
        try:
            e["size"], e["files"] = int(e["size"]), int(e["files"])
        except (TypeError, ValueError):
            raise CorpusError("%s: size and files must be integers" % name)
        if e["size"] <= 0 or e["files"] <= 0:
            raise CorpusError("%s: size and files must be positive" % name)
        fname = os.path.basename(urlsplit(url).path or "")
        if not ARCHIVE_RE.match(fname):
            raise CorpusError("%s: the URL does not end in a usable file name: %r" % (name, fname))
        e["archive"] = fname
        if not FOLDER_RE.match(str(e["extract_dir"])):
            raise CorpusError("%s: extract_dir is not a plain folder name: %r"
                              % (name, e["extract_dir"]))
        out.append(e)
    return out


def pick(entries, only):
    if not only:
        return entries
    wanted = set(only)
    unknown = wanted - set(e["name"] for e in entries)
    if unknown:
        raise CorpusError("no such corpus %s; the manifest has: %s"
                          % (", ".join(sorted(unknown)), ", ".join(e["name"] for e in entries)))
    return [e for e in entries if e["name"] in wanted]


# ---------------------------------------------------------------------------
# integrity
# ---------------------------------------------------------------------------

def file_md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cached_is_pinned(entry, path):
    """Is this cached archive already the pinned one? Nothing is re-fetched for no reason."""
    try:
        if entry["sha256"] is None or os.path.getsize(path) != entry["size"]:
            return False
        return updater.sha256_file(path) == entry["sha256"]
    except OSError:
        return False


def verify_entry(entry, paths, say=print):
    """Size, the pinned sha256, and the publisher's own anchor where it has one.

    Returns a status instead of raising: a cache of three entries with one broken file
    should report all three, and the exit code is decided once, at the end."""
    path = paths["archive"]
    if not os.path.isfile(path):
        say("%-16s MISSING     %s is not in the cache" % (entry["name"], entry["archive"]))
        return MISSING
    problems = []
    actual = os.path.getsize(path)
    if actual != entry["size"]:
        problems.append("the size is %d, the manifest pins %d" % (actual, entry["size"]))
    sha = updater.sha256_file(path)
    if entry["sha256"] is None:
        problems.append("no sha256 is pinned (a candidate); this file is %s" % sha)
    elif sha != entry["sha256"]:
        problems.append("the sha256 is %s, the manifest pins %s" % (sha, entry["sha256"]))
    official = entry.get("official") or {}
    want_md5 = str(official.get("content_md5") or "").lower()
    if want_md5:
        got = file_md5(path)
        if got != want_md5:
            problems.append("the publisher's Content-MD5 is %s, this file is %s" % (want_md5, got))
    for text in problems:
        say("%-16s BAD         %s" % (entry["name"], text))
    if problems:
        return INTEGRITY
    say("%-16s ok          %s  %s bytes  %s%s"
        % (entry["name"], entry["archive"], actual, sha[:16],
           "  (+ the publisher's md5)" if want_md5 else ""))
    return OK


def tree_is_there(entry, paths):
    return os.path.isdir(paths["tree"]) and bool(os.listdir(paths["tree"]))


# ---------------------------------------------------------------------------
# the actions
# ---------------------------------------------------------------------------

def fetch_entry(entry, paths, refresh=False, _download=updater.download, say=print):
    """One archive: streamed, capped at the pinned size, written as .part then moved.

    The expected digest is handed to the downloader, so a mismatched answer never becomes
    the cache entry, and the size is compared again afterwards: a short answer is as wrong
    as a long one."""
    path = paths["archive"]
    if os.path.isfile(path) and not refresh and cached_is_pinned(entry, path):
        say("%-16s cached      %s" % (entry["name"], entry["archive"]))
        return OK
    if entry["sha256"] is None:
        say("%-16s CANDIDATE   no sha256 is pinned: fetching without an expected digest; the "
            "digest below is for a human to paste into the manifest" % entry["name"])
    if not os.path.isdir(os.path.dirname(path)):
        os.makedirs(os.path.dirname(path))
    part = path + ".part"
    say("%-16s fetching    %s" % (entry["name"], entry["url"]))
    try:
        _download(entry["url"], part, max_bytes=entry["size"], allowed_hosts=ALLOWED_HOSTS,
                  expected_sha256=entry["sha256"], timeout=DOWNLOAD_TIMEOUT, ua=CORPUS_UA)
    except updater.UpdateError as exc:
        remove(part)
        say("%-16s FAILED      %s" % (entry["name"], str(exc)[:300]))
        # Two different alarms share one exception type: a channel that gave back nothing
        # (DNS, 404, a refused host) and a channel that gave back OTHER bytes. The second is
        # the alarming one and it must not come out of the tool as "could not obtain", so the
        # mismatch is recognised in the only place it is stated - the message the downloader
        # writes when it refuses to move a .part file into place.
        return INTEGRITY if "sha256" in str(exc).lower() else MISSING
    except Exception as exc:                        # a socket failure is a fetch failure, not a bug
        remove(part)
        say("%-16s FAILED      %s: %s" % (entry["name"], type(exc).__name__, str(exc)[:200]))
        return MISSING
    actual = os.path.getsize(part)
    if actual != entry["size"]:
        remove(part)
        say("%-16s FAILED      the answer is %d bytes, the manifest pins %d"
            % (entry["name"], actual, entry["size"]))
        return INTEGRITY
    os.replace(part, path)
    return verify_entry(entry, paths, say)


def extract_entry(entry, paths, say=print):
    """Unpack with the updater's own guards (zip slip, symlink, compression ratio, total
    size) with nothing filtered out - the same code path a rule package goes through, with
    a different answer to "what do we keep".

    The file count is then compared with the manifest. That is not decoration: it is the
    only statement about the unpacked tree that does not rest on the archive digest, so a
    version bump fails here instead of silently moving the numbers the budget records."""
    tree = paths["tree"]
    if not os.path.isfile(paths["archive"]):
        say("%-16s MISSING     %s is not in the cache" % (entry["name"], entry["archive"]))
        return MISSING
    if tree_is_there(entry, paths):
        shutil.rmtree(tree)
    os.makedirs(tree)
    try:
        written = updater.safe_extract_zip(paths["archive"], tree, keep=lambda name, info: True)
    except updater.UpdateError as exc:
        say("%-16s FAILED      unpacking: %s" % (entry["name"], str(exc)[:300]))
        return INTEGRITY
    if len(written) != entry["files"]:
        say("%-16s FAILED      the archive holds %d files, the manifest records %d"
            % (entry["name"], len(written), entry["files"]))
        return INTEGRITY
    say("%-16s unpacked    %d files -> %s" % (entry["name"], len(written), tree))
    return OK


def remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def report_list(entries, cache, say=print):
    say("corpus cache: %s" % cache)
    say("%-16s %-8s %-7s %-7s %s" % ("entry", "version", "files", "size", "state"))
    for e in entries:
        paths = entry_paths(cache, e)
        if os.path.isfile(paths["archive"]):
            state = "cached, unpacked" if tree_is_there(e, paths) else "cached, not unpacked"
            if not cached_is_pinned(e, paths["archive"]):
                state = "in the cache, but NOT the pinned bytes"
        else:
            state = "not fetched"
        say("%-16s %-8s %-7d %-7s %s"
            % (e["name"], e["version"], e["files"],
               "%d MB" % max(1, int(round(e["size"] / 1048576.0))), state))


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def build_parser():
    ap = argparse.ArgumentParser(
        prog="fetch_clean_corpus.py",
        description="fetch and verify the pinned clean-CMS corpus the false-positive budget is "
                    "measured on (a maintainer tool: nothing here is shipped or committed)")
    ap.add_argument("--manifest", default=MANIFEST_DEFAULT,
                    help="the pinned list (default: tools/clean_corpus_manifest.json)")
    ap.add_argument("--cache", default=None, metavar="DIR",
                    help="where the archives and trees live (default: <data folder>/corpus)")
    ap.add_argument("--entry", action="append", default=[], metavar="NAME",
                    help="act on one entry only (repeatable)")
    ap.add_argument("--list", action="store_true", help="show what is pinned and what is cached")
    ap.add_argument("--fetch", action="store_true",
                    help="download what the cache lacks - the only action that touches the network")
    ap.add_argument("--verify", action="store_true",
                    help="recompute the digests and sizes of what the cache holds")
    ap.add_argument("--extract", action="store_true",
                    help="(re)unpack the cached archives into the trees")
    ap.add_argument("--refresh", action="store_true",
                    help="with --fetch: re-download even an archive that is already correct")
    ap.add_argument("--allow-in-repo", action="store_true",
                    help="let the cache point inside this checkout - a maintenance decision: the "
                         "corpus is GPL vendor code and must not reach git or a release")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not (args.list or args.fetch or args.verify or args.extract):
        args.list = True                                # a look, never a fetch

    try:
        entries = pick(load_manifest(args.manifest), args.entry)
        cache = corpus_dir(args.cache)
        if not args.allow_in_repo:
            refuse_inside_repo(cache)
        if args.list:
            report_list(entries, cache)
        if not (args.fetch or args.verify or args.extract):
            return EXIT_OK
        if not os.path.isdir(cache):
            os.makedirs(cache)
        states = []
        for e in entries:
            paths = entry_paths(cache, e)              # a bad name is a refusal, not a traceback
            if args.fetch:
                state = fetch_entry(e, paths, refresh=args.refresh)
            elif args.verify:
                state = verify_entry(e, paths)
            else:
                state = OK
            if state == OK and (args.fetch or args.extract):
                state = extract_entry(e, paths)
            states.append(state)
    except (CorpusError, OSError) as exc:
        sys.stderr.write("corpus: %s\n" % exc)
        return EXIT_USAGE

    if INTEGRITY in states:
        sys.stderr.write("corpus: at least one entry is present but is not the pinned one - "
                         "no measurement from this cache should be trusted\n")
        return EXIT_INTEGRITY
    if MISSING in states:
        sys.stderr.write("corpus: at least one entry could not be obtained\n")
        return EXIT_MISSING
    print("corpus: %d entr%s ready in %s"
          % (len(entries), "y" if len(entries) == 1 else "ies", cache))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
