#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The false-positive budget of TZ v2 §6.5, checked over the clean-CMS corpus.

    python3 tools/fetch_clean_corpus.py --fetch          # the corpus, once, outside the repo
    python3 tools/check_fp_budget.py                     # gate: within the recorded budget?
    python3 tools/check_fp_budget.py --record            # re-record it (a human reviews the diff)

Standard library only, Python 3.6+. A maintainer/CI tool - not part of the shipped bundle.

What the TZ promises (§6.5, and the acceptance line under it): on a clean-CMS corpus,
**zero new HIGH findings**, and the growth of MEDIUM/LOW inside a budget fixed in advance.
§5.1 p.4 adds the other half: fix the corpus and the baseline before designing the budget,
and do not treat every rise in the total as a regression without looking at severity and
composition. Both halves are implemented as three rules and nothing else:

  1. the files the scanner calls HIGH are exactly the recorded list - a new one is a
     failure even if the count stayed the same, because "5 HIGH" says nothing about which
     five, and a signature that swaps one honest file for another is the interesting case;
  2. MEDIUM and LOW may not exceed the recorded maxima in the budget file;
  3. the tree must still be the corpus the budget was recorded on: the archive digest is
     re-checked against tools/clean_corpus_manifest.json and the number of visited files
     against the recorded one. A corpus that moved makes the numbers meaningless, so it is
     reported as what it is instead of as a false-positive rise.

MEDIUM/LOW carry headroom (the budget file holds the numbers, +10 % of the recorded ones),
HIGH carries none. The asymmetry is the TZ's own: an extra MEDIUM on vendor code is noise
to read, a new HIGH is a claim about a file that ships in other people's servers. The census
of which signature fired how many times is recorded and printed as information - a new
signature appearing there is not a budget breach, it is the reason the file exists.

The scan runs with SBD_DATA_DIR pointed at a private temporary folder, so measuring the
corpus can neither read nor move the state of a real scan (the baseline caches, the log).

Exit codes: 0 within budget, 1 usage or a corpus that is not there to measure, 4 the
measurement does not match the budget (a new HIGH, a level over its maximum, or a corpus
that is not the pinned one).
"""
from __future__ import print_function

import argparse
import io
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "src"))

import fetch_clean_corpus as corpus              # noqa: E402
import fp_measure                                # noqa: E402
from version import VERSION as SCANNER_VERSION    # noqa: E402

BUDGET_DEFAULT = os.path.join(REPO, "tests", "golden", "fp_budget_clean_corpus.json")
HEADROOM = (11, 10)                               # +10 % on MEDIUM and LOW, in integers: see max_for
LEVELS = ("HIGH", "MEDIUM", "LOW")

EXIT_OK, EXIT_USAGE, EXIT_BUDGET = 0, 1, 4

COMMENT = (
    "False-positive budget for the clean-CMS corpus (TZ v2 6.5). Recorded by "
    "tools/check_fp_budget.py --record; the corpus itself is tools/clean_corpus_manifest.json "
    "and tools/fetch_clean_corpus.py. HIGH is a named list of files, not a count: a new file "
    "here means the scanner now calls unmodified vendor code high-confidence, which is a claim "
    "about software running on other people's servers, so there is no headroom on it. MEDIUM "
    "and LOW carry max_* recorded at +10 % of the measured value: 5 900 honest PHP files of "
    "vendor code produce hundreds of low-severity hits, and TZ 5.1 p.4 says not to call every "
    "rise a regression without reading severity and composition. Regenerate deliberately, and "
    "the diff is the whole regression report.")


def load_budget(path=BUDGET_DEFAULT):
    try:
        with io.open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise corpus.CorpusError("the FP budget file cannot be read (%s): %s" % (path, exc))
    corpora = doc.get("corpora") if isinstance(doc, dict) else None
    if not isinstance(corpora, list) or not corpora:
        raise corpus.CorpusError("%s: expected an object with a non-empty `corpora` list" % path)
    by_name = {}
    for c in corpora:
        if not isinstance(c, dict) or not c.get("name"):
            raise corpus.CorpusError("%s: a corpora entry is not an object with a name" % path)
        by_name[c["name"]] = c
    return doc, by_name


def rel_path(path, folder):
    """The report's `path` is already relative to the scanned folder (write_json keeps it
    that way); an absolute one is accepted too. Forward slashes always: the budget file is
    committed and read on three operating systems, and the machine that measured must not
    appear in it."""
    text = str(path)
    if os.path.isabs(text):
        text = os.path.relpath(text, folder)
    return text.replace("\\", "/")


def high_files(report, folder):
    """Every file the scanner gave a HIGH verdict, with the hits that carried it.

    Relative paths with forward slashes: the budget file is committed and read on three
    operating systems, so the machine that measured must not appear in it."""
    out = []
    for f in report.get("files", []):
        if (f.get("verdict") or "").upper() != "HIGH":
            continue
        critical = sorted(set(h["signature"] for h in f.get("hits", [])
                              if str(h.get("severity", "")).upper() in ("CRITICAL", "[CRITICAL]")))
        out.append({"path": rel_path(f["path"], folder), "score": f.get("score"),
                    "critical_hits": critical})
    return sorted(out, key=lambda row: row["path"])


def scan_tree(entry, folder, workers, say=print):
    """One corpus tree through the real scanner, in a data folder of its own, with the
    console report in a log instead of the terminal: 10 000 honest files produce hundreds of
    lines, and the number that matters is recomputed from the JSON anyway."""
    scratch = tempfile.mkdtemp(prefix="sbd-fp-budget-")
    was = os.environ.get("SBD_DATA_DIR")          # whatever a test suite had pointed there
    os.environ["SBD_DATA_DIR"] = scratch
    try:
        return fp_measure.scan_one(folder, workers, out=os.path.join(scratch, "scan.log"))
    except SystemExit:
        show_log(os.path.join(scratch, "scan.log"), folder, say)
        raise
    finally:
        if was is None:
            os.environ.pop("SBD_DATA_DIR", None)
        else:
            os.environ["SBD_DATA_DIR"] = was
        shutil.rmtree(scratch, ignore_errors=True)


def show_log(path, folder, say):
    """The scanner said nothing we could parse: show what it did say instead."""
    say("%s: the scanner wrote no report; its own output was:" % folder)
    try:
        with io.open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh.read().splitlines()[-40:]:
                say("    " + line)
    except OSError as exc:
        say("    (and its log could not be read either: %s)" % exc)


def measure_entry(entry, paths, workers, verify=True, say=print):
    """The measurement of one corpus entry: pinned bytes first, then the scan.

    Returns (record, None) or (None, why-we-cannot-measure). Integrity problems are not
    raised here: the caller collects them across all entries and decides the exit code."""
    if verify:
        state = corpus.verify_entry(entry, paths, say=say)
        if state == corpus.MISSING:
            return None, ("%s: %s is not in the cache - run tools/fetch_clean_corpus.py --fetch "
                          "first" % (entry["name"], entry["archive"]))
        if state != corpus.OK:
            return None, "%s: the archive in the cache is not the pinned one" % entry["name"]
    if not corpus.tree_is_there(entry, paths):
        return None, ("%s: %s is not unpacked - run tools/fetch_clean_corpus.py --fetch"
                      % (entry["name"], paths["tree"]))
    report = scan_tree(entry, paths["tree"], workers, say=say)
    got = fp_measure.summarise(report, entry["name"])
    got["version"] = entry["version"]
    got["sha256"] = entry["sha256"]
    got["high"] = high_files(report, paths["tree"])
    return got, None


def max_for(value):
    """The recorded value plus the headroom, rounded up, in integers: 380 * 1.1 in binary
    floating point is 418.0000000000001 and would ceil to 419, and a budget ceiling that
    depends on how the multiplication happened to land is not a number to argue with."""
    num, den = HEADROOM
    return (int(value) * num + den - 1) // den


def record(entries, measured, out_path, say=print):
    """Write the budget file from a measurement. The HIGH list is copied exactly; MEDIUM and
    LOW get the headroom, so the file states the ceiling rather than a measurement a check
    then re-derives."""
    corpora = []
    for entry in entries:
        got = measured[entry["name"]]
        corpora.append({
            "name": entry["name"],
            "version": entry["version"],
            "sha256": entry["sha256"],
            "license": entry["license"],
            "files_visited": got["files_visited"],
            "files_flagged": got["files_flagged"],
            "levels": {level: got["by_level"].get(level, 0) for level in LEVELS},
            "budget": {
                "high_files": [row["path"] for row in got["high"]],
                "max_medium": max_for(got["by_level"].get("MEDIUM", 0)),
                "max_low": max_for(got["by_level"].get("LOW", 0)),
            },
            "high_detail": got["high"],
            "by_signature": got["by_signature"],
        })
    doc = {"_comment": COMMENT,
           "scanner_version": SCANNER_VERSION,
           "corpora": corpora,
           "tolerance": {"medium_low": "+10 %", "high": "none, a named list"}}
    text = json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=False) + "\n"
    with io.open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    say("wrote %s (%d corpora)" % (out_path, len(corpora)))
    return EXIT_OK


def compare(entry, got, want, say=print):
    """The three rules, for one corpus entry. Returns a list of written-out failures."""
    problems = []
    name = entry["name"]
    if want.get("version") != entry["version"] or want.get("sha256") != entry["sha256"]:
        problems.append("%s: the budget was recorded on version %s, the manifest pins %s (%s...) "
                        "- the corpus moved, so these numbers are not comparable"
                        % (name, want.get("version"), entry["version"],
                           (entry["sha256"] or "")[:16]))
        return problems
    if want.get("files_visited") != got["files_visited"]:
        problems.append("%s: the scanner visited %d files, the budget was recorded on %d - the "
                        "tree is not the tree that produced this budget"
                        % (name, got["files_visited"], want["files_visited"]))
        return problems

    recorded_high = list(want.get("budget", {}).get("high_files") or [])
    now_high = [row["path"] for row in got["high"]]
    fresh = sorted(set(now_high) - set(recorded_high))
    gone = sorted(set(recorded_high) - set(now_high))
    for path in fresh:
        detail = next((r for r in got["high"] if r["path"] == path), {})
        problems.append("%s: NEW HIGH finding on clean vendor code: %s (score %s, %s)"
                        % (name, path, detail.get("score"),
                           ", ".join(detail.get("critical_hits") or []) or "no [CRITICAL] hit line"))
    for path in gone:
        say("  note: %s: %s is no longer HIGH - if that is intended, --record it"
            % (name, path))

    levels = want.get("levels") or {}
    budget = want.get("budget") or {}
    for level, cap_field in (("MEDIUM", "max_medium"), ("LOW", "max_low")):
        cap = budget.get(cap_field)
        now = got["by_level"].get(level, 0)
        if cap is None:
            problems.append("%s: the budget records no %s - re-record the file" % (name, cap_field))
        elif now > cap:
            problems.append("%s: %s is %d, the budget allows %d (recorded %d)"
                            % (name, level, now, cap, levels.get(level)))
    for level in LEVELS:
        cap_field = {"HIGH": "high_files", "MEDIUM": "max_medium", "LOW": "max_low"}[level]
        cap = budget.get(cap_field)
        shown = ("%d named" % len(cap)) if level == "HIGH" else cap
        say("  %-16s %-8s %5d  recorded %5d  ceiling %s"
            % (name, level, got["by_level"].get(level, 0), levels.get(level, 0), shown))
    new_sigs = sorted(set(got["by_signature"]) - set(want.get("by_signature") or {}))
    if new_sigs:
        say("  note: %s: %d signature(s) not in the recorded census: %s"
            % (name, len(new_sigs), ", ".join(new_sigs[:6]) + (" ..." if len(new_sigs) > 6 else "")))
    return problems


def build_parser():
    ap = argparse.ArgumentParser(
        prog="check_fp_budget.py",
        description="check the scanner's findings on the clean-CMS corpus against the recorded "
                    "false-positive budget (TZ v2 6.5)")
    ap.add_argument("--budget", default=BUDGET_DEFAULT,
                    help="the budget file (default: tests/golden/fp_budget_clean_corpus.json)")
    ap.add_argument("--manifest", default=corpus.MANIFEST_DEFAULT,
                    help="the pinned corpus list (default: tools/clean_corpus_manifest.json)")
    ap.add_argument("--cache", default=None, metavar="DIR",
                    help="the corpus cache (default: the one tools/fetch_clean_corpus.py uses)")
    ap.add_argument("--entry", action="append", default=[], metavar="NAME",
                    help="check one corpus entry only (repeatable)")
    ap.add_argument("--workers", default="1",
                    help="scanner workers (1 = deterministic, the only value a budget is recorded with)")
    ap.add_argument("--skip-verify", action="store_true",
                    help="do not re-hash the archives first (faster, and it trusts the cache)")
    ap.add_argument("--record", action="store_true",
                    help="measure and rewrite the budget file instead of checking it")
    ap.add_argument("--report", default=None, metavar="FILE",
                    help="also write this run's measurement as JSON (for a CI artifact)")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        entries = corpus.pick(corpus.load_manifest(args.manifest), args.entry)
        cache = corpus.corpus_dir(args.cache)
        budget = None
        if not args.record:
            _, budget = load_budget(args.budget)
    except corpus.CorpusError as exc:
        sys.stderr.write("fp budget: %s\n" % exc)
        return EXIT_USAGE

    measured, blocked = {}, []
    print("corpus cache: %s" % cache)
    for entry in entries:
        try:
            paths = corpus.entry_paths(cache, entry)
        except corpus.CorpusError as exc:               # a bad name is a refusal, not a traceback
            sys.stderr.write("fp budget: %s\n" % exc)
            blocked.append(entry["name"])
            continue
        got, why = measure_entry(entry, paths, args.workers,
                                 verify=not args.skip_verify, say=print)
        if why:
            sys.stderr.write("fp budget: %s\n" % why)
            blocked.append(entry["name"])
            continue
        measured[entry["name"]] = got

    if blocked:
        return EXIT_USAGE
    if args.report:
        with io.open(args.report, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"corpora": [measured[e["name"]] for e in entries]}, fh,
                      ensure_ascii=False, indent=1, sort_keys=False)
            fh.write("\n")
        print("wrote %s" % args.report)
    if args.record:
        return record(entries, measured, args.budget)

    failures = []
    for entry in entries:
        want = budget.get(entry["name"])
        if want is None:
            failures.append("%s: the budget file has no entry for it - re-record it" % entry["name"])
            continue
        failures.extend(compare(entry, measured[entry["name"]], want))
    for text in failures:
        sys.stderr.write("OVER BUDGET: %s\n" % text)
    if failures:
        return EXIT_BUDGET
    print("within budget: %d corpora, no new HIGH, MEDIUM/LOW at or under their caps"
          % len(entries))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
