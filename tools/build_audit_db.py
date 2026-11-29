#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Offline vulnerability-database builder (TZ v2, OPEN_QUESTIONS #16). A maintainer
tool - NOT part of the shipped bundle: it runs on the maintainer's machine, and the
file it writes is what ships afterwards. Standard library only, Python 3.6+.

Actions, each only when asked for:

    --fetch             pull into a workdir cache: the WPVulnerability bulk indexes
                        (/all/core|plugin|theme/<apikey>/ - the bulk key is PERSONAL
                        and the project issues it to its sponsors, verified 2026-11-29
                        against wpvulnerability.com/2022-10-04-api-update), every
                        component detail behind them, and the CISA
                        KEV catalog JSON. Resumable: an existing cache file is not
                        re-fetched (--refresh).
    --fetch-kev         the CISA KEV catalog alone (its own host, its own CC0 licence,
                        and the only source of this contour that needs neither the bulk
                        key nor money - which is why it has its own action: declining the
                        key must not silently cost the `kev` flag).
    --fetch-joomla      the Joomla VEL feed alone (its own host, its own licence
                        question). One GET, stored as data.
    --joomla-worksheet  the cached feed -> a tab-separated file for a human: the feed
                        never names the extension folder the inventory joins on, so
                        this tool writes the review file and keeps its hands off the
                        join key.
    --import-joomla     the answered file -> cached Joomla entries; a row whose join
                        key or version is not usable is refused out loud.
    --build             turn the cache into vulnerabilities.json (schema 3) - the
                        local database engines/vuln_engine.py reads - declaring in its
                        `covers` which (cms, kind) pairs the cache really holds, and run
                        the result through that same engine's loader before calling it
                        done.

    python3 tools/build_audit_db.py --workdir ../audit-cache --fetch
    python3 tools/build_audit_db.py --workdir ../audit-cache --fetch-joomla
    python3 tools/build_audit_db.py --workdir ../audit-cache --joomla-worksheet joomla.tsv
    # ... a human fills include/type/component in that file ...
    python3 tools/build_audit_db.py --workdir ../audit-cache --import-joomla joomla.tsv
    python3 tools/build_audit_db.py --workdir ../audit-cache --build --out audit-db.json

Licences (both dedicated to the public domain, verified 2026-11-29 - see
docs/OPEN_QUESTIONS.md #16): WPVulnerability data is CC0 1.0 (attribution
voluntary, the generated _readme carries it), CISA KEV is CC0 1.0. WPScan data is
NOT used anywhere: its terms forbid storing it (OPEN_QUESTIONS #16).

The api key is PERSONAL per WPVulnerability's terms: pass it in the environment
(WPV_APIKEY) or --apikey, and it is masked in every printed line. It only ever
appears in the URL path, and a cache file is written only after checking that the
answer itself does not carry the key back.

Honesty rules this tool keeps:
  * a failed fetch or an envelope with error=1 makes the build REFUSE unless
    --allow-partial: a database missing components silently looks like a safe web;
  * `fixed` is stated only where the service's operator says the range ENDS
    before that version (`max_operator: lt`); `le` becomes `last_affected`;
  * `introduced` is read inclusively even for a `gt`/`ge` min bound - the one
    boundary version can then be over-claimed, never under-claimed;
  * WordPress core has no ranges in the service (answers per version), so core
    becomes point ranges for exactly the versions the index named;
  * entries dedupe by (cms, type, component, cve) keeping the highest cvss.

Exit codes: 0 ok, 1 usage/build refusal, 3 fetch failures (--fetch) or a build
declared PARTIAL, 4 self-check failed (the file the engine would not accept).
"""

import argparse
import io
import json
import os
import re
import sys
import time
from urllib.parse import quote, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engines import cms_api, vuln_engine                      # noqa: E402
from engines.versions import best_cvss, parse_version         # noqa: E402

KEV_URL_DEFAULT = ("https://www.cisa.gov/sites/default/files/feeds/"
                   "known_exploited_vulnerabilities.json")
KEV_HOST = "www.cisa.gov"
# Joomla's own Vulnerable Extensions List. Probed live 2026-11-29: JSON, 463 items,
# its own `license` field says "GNU/GPL" (a code licence applied to data: read the
# note in OPEN_QUESTIONS #12 before publishing a database built from it), the feed's
# own `timestamp` was 2026-07-31, only 49 of 463 items carry a CVE, `vulnerable_version`
# is ONE version (never a range) and no field names the extension folder our
# inventory joins on. So this tool never turns the feed into entries by itself: it
# writes a worksheet, a human fills the join key, the importer refuses a blank one.
VEL_URL_DEFAULT = "https://extensions.joomla.org/index.php?option=com_vel&format=json"
VEL_HOST = "extensions.joomla.org"
# Probed the same day: this host's filter answers 403 (HTML) to any User-Agent
# containing "backdoor" - which is what our product name is - and 200 to a plain
# tool name ("sbd-audit-db/1.0", "curl/8.9.1", even no header at all). Naming the
# tool plainly is not pretending to be a browser; the scanner's own UA is unchanged.
VEL_UA = "sbd-audit-db/1.0"
APIKEY_ENV = "WPV_APIKEY"
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
CORE_VERSION_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,3}$")
KIND_DIRS = {"core": "core", "plugin": "plugins", "theme": "themes"}
README_NOTE = (
    "Vulnerabilities of CMS components, matched locally against the inventory. "
    "Generated by tools/build_audit_db.py from the WPVulnerability API (its data "
    "is CC0 1.0 - 'Vulnerability data from WPVulnerability') and the CISA KEV "
    "catalog (CC0 1.0) as the kev flag. `introduced` is read inclusively; `fixed` "
    "appears only where the service's operator ends the range before that version, "
    "otherwise `last_affected` carries the last known-bad one. WordPress core "
    "entries are point ranges for the versions the service's core index named - "
    "the service reports core per version, without ranges. Joomla entries come from "
    "a maintainer-curated file: the Joomla VEL feed states one reported version per "
    "advisory and never names the extension folder the inventory joins on, so the "
    "join key is a human decision here, and a Joomla entry with a reported version "
    "claims only that version. Entries here are data "
    "a human reviewed: the scanner repeats them as claims.")


class BuildError(Exception):
    """A refusal to write a database nobody can trust."""


# ---------------------------------------------------------------------------
# the cache layout
# ---------------------------------------------------------------------------

def cache_paths(workdir):
    out = {"workdir": workdir}
    for kind, sub in KIND_DIRS.items():
        out[kind] = os.path.join(workdir, sub)
    out["index"] = os.path.join(workdir, "index")
    out["kev"] = os.path.join(workdir, "kev.json")
    out["vel"] = os.path.join(workdir, "vel.json")
    out["joomla"] = os.path.join(workdir, "joomla")
    return out


def load_json(path):
    try:
        with io.open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def safe_component_name(name):
    """A slug/version is data from the network - it must never steer the file system."""
    name = str(name or "")
    if kind_version(name):
        return name
    if SAFE_NAME_RE.match(name):
        return name
    raise BuildError("not a safe component name from the index: %r" % name[:60])


def kind_version(name):
    return CORE_VERSION_RE.match(str(name or "")) is not None


def mask_url(url, apikey):
    """The bulk URL carries a PERSONAL key in the path - no printed line keeps it."""
    text = str(url)
    if apikey and apikey in text:
        text = text.replace(apikey, apikey[:3] + "***")
    return text


# ---------------------------------------------------------------------------
# fetch
# ---------------------------------------------------------------------------

def make_clients(cache_dir=None):
    """Two clients: the service (its own allowlist) and KEV (one extra host)."""
    wpv = cms_api.AuditClient(cache_dir=cache_dir, budget=None)
    kev = cms_api.AuditClient(cache_dir=cache_dir, budget=None,
                              allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {KEV_HOST})
    return wpv, kev


def fetch_kev(workdir, kev_url=KEV_URL_DEFAULT, refresh=False, clients=None,
              apikey="", say=print):
    """The CISA KEV catalog alone - the one source of this contour that asks for
    neither a key nor money.

    It has its own action (`--fetch-kev`) because the owner declined the WPVulnerability
    bulk key on 2026-11-29 (OPEN_QUESTIONS #16), and until then KEV could only be
    refreshed inside `--fetch`, which refuses to start without that key: a refusal to
    buy one thing had silently cut off a second thing that never asked for anything.
    """
    paths = cache_paths(workdir)
    if not os.path.isdir(workdir):
        os.makedirs(workdir)
    kev = (clients or make_clients())[1]
    failures = []
    fetched = skipped = 0
    try:
        if refresh or not os.path.isfile(paths["kev"]):
            payload = kev.get_json(kev_url, "CISA KEV")
            if apikey and apikey in json.dumps(payload, ensure_ascii=False):
                raise cms_api.AuditError("CISA KEV: the answer echoes the api key - "
                                         "refusing to write it to disk")
            tmp = paths["kev"] + ".part"
            with io.open(tmp, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, ensure_ascii=False)
            os.replace(tmp, paths["kev"])
            fetched += 1
        else:
            skipped += 1
    except cms_api.AuditError as exc:
        failures.append("kev: %s" % str(exc)[:200])
    return fetched, skipped, failures


def fetch_workdir(workdir, apikey, since=0, limit=0, sleep=0.15, refresh=False,
                  kev_url=KEV_URL_DEFAULT, clients=None, say=print):
    """Fill the cache; returns (fetched, skipped, failures). Never raises on a
    single source: the failures list is the PARTIAL report."""
    if not apikey:
        raise BuildError("--fetch needs the WPVulnerability bulk api key "
                         "(env %s or --apikey): the /all/ endpoints are keyed" % APIKEY_ENV)
    paths = cache_paths(workdir)
    for kind in ("core", "plugin", "theme"):
        if not os.path.isdir(paths[kind]):
            os.makedirs(paths[kind])
    if not os.path.isdir(paths["index"]):
        os.makedirs(paths["index"])
    wpv, kev = clients if clients else make_clients()
    fetched = skipped = 0
    failures = []

    def save(path, payload, what):
        """A cache file must never hold the personal key. Whether the service
        echoes it back is checked in the answer that arrived, not assumed from
        its documentation: an answer that does is refused, not sanitised."""
        if apikey and apikey in json.dumps(payload, ensure_ascii=False):
            raise cms_api.AuditError("%s: the answer echoes the api key - refusing to "
                                     "write it to disk" % what)
        tmp = path + ".part"
        with io.open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
        os.replace(tmp, path)

    for kind in ("core", "plugin", "theme"):
        index_path = os.path.join(paths["index"], "%s.json" % kind)
        url = "https://%s/all/%s/%s/%s" % (cms_api.WPVULN_HOSTS[0], kind, quote(apikey, safe=""),
                                           ("?since=%d" % since) if since else "")
        try:
            if refresh or not os.path.isfile(index_path):
                payload = wpv.get_json(url, "bulk index %s" % kind)
                save(index_path, payload, "index %s" % kind)
                fetched += 1
            else:
                payload = load_json(index_path)
                skipped += 1
                if payload is None:
                    raise cms_api.AuditError("the cached index is unreadable")
        except cms_api.AuditError as exc:
            failures.append("index %s: %s" % (kind, str(exc)[:200]))
            continue
        entries = (payload or {}).get("data") or []
        if not isinstance(entries, list):
            failures.append("index %s: data is not a list" % kind)
            continue
        wanted = entries[:limit or len(entries)]
        for item in wanted:
            if not isinstance(item, dict):
                continue
            ident = str(item.get("version") if kind == "core" else item.get("slug") or "")
            try:
                name = safe_component_name(ident)
            except BuildError as exc:
                failures.append(str(exc))
                continue
            dest = os.path.join(paths[kind], name + ".json")
            if os.path.isfile(dest) and not refresh:
                skipped += 1
                continue
            # the apiurl from the answer is a URL from the network: re-check it,
            # never fetch it as-is just because it arrived inside JSON
            apiurl = str(item.get("apiurl") or "")
            host = (urlsplit(apiurl).hostname or "").lower()
            if host not in cms_api.WPVULN_HOSTS:
                failures.append("%s %s: apiurl host %r is off the allowlist" % (kind, name, host))
                continue
            try:
                detail = wpv.get_json(apiurl, "%s %s" % (kind, name))
                save(dest, detail, "%s %s" % (kind, name))
                fetched += 1
            except cms_api.AuditError as exc:
                failures.append("%s %s: %s" % (kind, name, str(exc)[:200]))
            time.sleep(sleep)
    k_fetched, k_skipped, k_failures = fetch_kev(
        workdir, kev_url=kev_url, refresh=refresh, clients=(wpv, kev), apikey=apikey)
    fetched += k_fetched
    skipped += k_skipped
    failures.extend(k_failures)
    say("fetched %d, reused %d, failed %d" % (fetched, skipped, len(failures)))
    for line in failures[:20]:
        say("  FAILED: %s" % line)
    return fetched, skipped, failures


# ---------------------------------------------------------------------------
# Joomla: the VEL feed is review input, never a database
# ---------------------------------------------------------------------------

JOOMLA_KINDS = ("core", "component", "module", "plugin", "template")
WP_KINDS = ("core", "plugin", "theme")
FAMILIES = ("wordpress", "joomla")


def declared_coverage(families, paths, entries):
    """The `covers` claim this build can honestly make (schema 3).

    Not "every CVE of these CMSes" - nobody may say that. It names the (cms, kind) pairs
    the contour really filled: the WordPress kinds whose index and answers are in the cache,
    and for Joomla the kinds a human answered on the worksheet, because the VEL feed carries
    no folder name and no kind of its own. `engines/vuln_engine.py` reads this and can then
    say out loud that a kind the file does not name was never looked at.
    """
    cover = {}
    if "wordpress" in families:
        kinds = [kind for kind in WP_KINDS
                 if os.path.isdir(paths[kind]) and os.listdir(paths[kind])]
        if kinds:
            cover["wordpress"] = kinds
    if "joomla" in families:
        kinds = sorted({str(e.get("type") or "") for e in entries} - {""})
        kinds = [kind for kind in kinds if kind in JOOMLA_KINDS]
        if kinds:
            cover["joomla"] = kinds
    return cover


def picked_families(only, paths, say=print):
    """Which CMSes the cache was actually filled for.

    `--only` narrows the build deliberately. Without it every family with anything
    cached is built - and whatever is missing is said out loud here and written into
    the file's own `_readme`, because a database that judges nothing must not look
    like a database that found nothing."""
    declared = set(only or ())
    unknown = declared - set(FAMILIES)
    if unknown:
        raise BuildError("--only does not know %s (it knows %s)"
                         % (", ".join(sorted(unknown)), " and ".join(FAMILIES)))
    have = {"wordpress": any(os.path.isdir(paths[kind]) and os.listdir(paths[kind])
                             for kind in ("core", "plugin", "theme")),
            "joomla": os.path.isfile(os.path.join(paths["joomla"], "entries.json"))}
    present = set(name for name in FAMILIES if have[name])
    if declared:
        missing = declared - present
        if missing:
            raise BuildError("--only names %s, but the cache holds nothing for it"
                             % ", ".join(sorted(missing)))
        chosen = declared
    else:
        chosen = present
    if not chosen:
        raise BuildError("the cache holds no answers for anything: --fetch fills the "
                         "WordPress side, --fetch-joomla and --import-joomla the Joomla one")
    for name in sorted(set(FAMILIES) - chosen):
        say("COVERAGE: this database holds no %s data - a %s component gets no verdict "
            "here, which is not the same as a clean one" % (name, name))
    return chosen


WORKSHEET_COLUMNS = ["include", "cms", "type", "component", "identifier",
                     "introduced", "last_affected", "fixed", "cvss", "kev",
                     "vel_id", "status", "type_hint", "title", "review_note"]


def vel_items(payload):
    data = (payload or {}).get("data") or {}
    items = data.get("items")
    if not isinstance(items, list):
        raise BuildError("the cached VEL feed holds no list of items - re-run --fetch-joomla")
    return items, str(data.get("timestamp") or ""), str(data.get("license") or "")


def usable_version(text):
    """A version the engine can compare, or "" - "4.0.x" is a claim, not a bound."""
    text = str(text or "").strip()[:40]
    return text if text and parse_version(text) is not None else ""


def vel_identifier(item):
    """The identifier one advisory gets: its CVE, else the VEL id.

    The engine prints this where a CVE stands, so the `VEL-` prefix says out loud
    which source made the claim; a real CVE is preferred because it joins the KEV
    overlay."""
    cve = str(item.get("cve_id") or "").strip().upper()
    if vuln_engine.CVE_RE.match(cve):
        return cve
    return "VEL-%s" % str(item.get("id") or "").strip()[:60]


def joomla_fetch(workdir, client=None, vel_url=VEL_URL_DEFAULT, refresh=False, say=print):
    """One GET, one cache file. The feed arrives as hostile input: it is stored and
    read later, and its values never steer a request or a file name."""
    paths = cache_paths(workdir)
    if not os.path.isdir(paths["joomla"]):
        os.makedirs(paths["joomla"])
    if client is None:
        client = cms_api.AuditClient(allowed_hosts=set(cms_api.ALLOWED_HOSTS) | {VEL_HOST},
                                     budget=None, user_agent=VEL_UA)
    host = (urlsplit(vel_url).hostname or "").lower()
    if host not in set(client.allowed_hosts):
        raise BuildError("the VEL url points off the allowlist: %r" % host)
    if os.path.isfile(paths["vel"]) and not refresh:
        say("reused the cached VEL feed at %s" % paths["vel"])
        return 0, 1, []
    try:
        payload = client.get_json(vel_url, "Joomla VEL")
    except cms_api.AuditError as exc:
        return 0, 0, ["vel: %s" % str(exc)[:200]]
    tmp = paths["vel"] + ".part"
    with io.open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False)
    os.replace(tmp, paths["vel"])
    items, stamp, licence = vel_items(payload)
    say("VEL feed: %d item(s); its own timestamp %s; licence it claims: %s"
        % (len(items), stamp or "?", licence or "?"))
    say("  Joomla's feed states one reported version per advisory and never the "
        "extension folder the inventory joins on: --joomla-worksheet turns this into "
        "a review file, --import-joomla reads the answered file back.")
    return 1, 0, []


def _vel_sort_key(item):
    ident = str(item.get("id") or "")
    return int(ident) if ident.isdigit() else -1


def joomla_worksheet(workdir, out_path, say=print):
    """The cache -> a tab-separated review file. `include`/`type`/`component` are left
    EMPTY on purpose: naming the extension folder is the one thing the feed does not
    know, and a tool that filled it would be inventing the join key of the audit."""
    paths = cache_paths(workdir)
    payload = load_json(paths["vel"])
    if payload is None:
        raise BuildError("no cached VEL feed at %s - run --fetch-joomla first" % paths["vel"])
    items, stamp, _licence = vel_items(payload)
    rows, unusable = [], 0
    for item in items:
        if not isinstance(item, dict):
            continue
        reported = usable_version(item.get("vulnerable_version"))
        fixed = usable_version(item.get("patch_version"))
        introduced = usable_version(item.get("start_version"))
        notes = []
        for field in ("vulnerable_version", "patch_version", "start_version"):
            raw = str(item.get(field) or "").strip()
            if raw and not usable_version(raw):
                notes.append("unparseable %s=%r" % (field, raw[:20]))
        if not (reported or fixed or introduced):
            notes.append("no usable version: this row can never become an entry")
            unusable += 1
        title = _textable(item.get("title"), 120)
        hint = ""
        for kind in ("component", "module", "plugin", "template"):
            if kind in title.lower():
                hint = kind
                break
        rows.append({"include": "", "cms": "joomla", "type": "", "component": "",
                     "identifier": vel_identifier(item),
                     "introduced": introduced or reported,
                     "last_affected": reported, "fixed": fixed, "cvss": "",
                     "kev": "", "vel_id": str(item.get("id") or ""),
                     "status": str(item.get("statusText") or item.get("status") or ""),
                     "type_hint": hint, "title": title,
                     "review_note": "; ".join(notes)})
    rows.sort(key=lambda r: (-(_vel_sort_key({"id": r["vel_id"]})), r["identifier"]))
    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir)
    tmp = out_path + ".part"
    with io.open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\t".join(WORKSHEET_COLUMNS) + "\n")
        for row in rows:
            fh.write("\t".join(_textable(row.get(key), 200) for key in WORKSHEET_COLUMNS) + "\n")
    os.replace(tmp, out_path)
    with_cve = len([r for r in rows if r["identifier"].upper().startswith("CVE-")])
    say("wrote %s: %d row(s) from the feed stamped %s; %d carry a CVE; %d have no usable "
        "version at all" % (out_path, len(rows), stamp or "?", with_cve, unusable))
    say("  fill `include`=y plus `type` and `component` (the inventoried folder name, "
        "e.g. com_foo / mod_foo / plg_system_foo / tpl_foo); `type_hint` is the feed's "
        "own wording, which is a hint and never a decision.")
    return len(rows), unusable


def joomla_import(workdir, tsv_path, say=print):
    """The answered worksheet -> cached Joomla entries.

    Every row marked `include` is checked, and a row that cannot be honest is refused
    out loud: the join key is never guessed from a free-text title, and a version the
    engine cannot compare is not a bound."""
    paths = cache_paths(workdir)
    try:
        with io.open(tsv_path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise BuildError("cannot read the answered worksheet: %s" % type(exc).__name__)
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    if not lines:
        raise BuildError("%s holds nothing to import" % tsv_path)
    header = [cell.strip().lower() for cell in lines[0].split("\t")]
    wanted = ("include", "type", "component", "identifier", "introduced",
              "last_affected", "fixed", "cvss", "kev")
    missing = [name for name in wanted if name not in header]
    if missing:
        raise BuildError("%s is not a worksheet this tool wrote: no column(s) %s"
                         % (tsv_path, ", ".join(missing)))
    accepted, refused = [], []
    for number, line in enumerate(lines[1:], start=2):
        row = dict(zip(header, [cell.strip() for cell in line.split("\t")]))
        if row.get("include", "").lower() not in ("y", "yes", "1", "true"):
            continue
        ctype = row.get("type", "").lower()
        component = row.get("component", "")
        identifier = row.get("identifier", "").upper()
        problems = []
        if ctype not in JOOMLA_KINDS:
            problems.append("type %r is not one of %s" % (ctype, "/".join(JOOMLA_KINDS)))
        if not vuln_engine.COMPONENT_RE.match(component or ""):
            problems.append("component %r is not a name the inventory can match" % component)
        if not vuln_engine.CVE_RE.match(identifier or ""):
            problems.append("identifier %r is not usable" % identifier)
        bounds = {}
        for key in ("introduced", "last_affected", "fixed"):
            raw = row.get(key, "")
            value = usable_version(raw)
            if raw and not value:
                problems.append("%s %r is not a version the engine can compare" % (key, raw))
            if value:
                bounds[key] = value
        if not bounds:
            problems.append("no usable version bound")
        cvss = None
        if row.get("cvss"):
            try:
                cvss = float(row["cvss"])
            except ValueError:
                problems.append("cvss %r is not a number" % row["cvss"])
        if problems:
            refused.append("line %d (%s %s): %s"
                           % (number, ctype or "?", component or "?", "; ".join(problems)))
            continue
        accepted.append({"cve": identifier, "cms": "joomla", "type": ctype,
                         "component": component, "affected": [bounds], "cvss": cvss,
                         "cvss_vector": "",
                         "kev": row.get("kev", "").lower() in ("y", "yes", "1", "true"),
                         "source": "joomla-vel",
                         "summary": _textable(row.get("title") or "", 300)})
    folder = paths["joomla"]
    if not os.path.isdir(folder):
        os.makedirs(folder)
    out_path = os.path.join(folder, "entries.json")
    tmp = out_path + ".part"
    with io.open(tmp, "w", encoding="utf-8") as fh:
        json.dump(accepted, fh, indent=2, sort_keys=True, ensure_ascii=True)
        fh.write("\n")
    os.replace(tmp, out_path)
    say("imported %d Joomla entr(y/ies) from %s into %s" % (len(accepted), tsv_path, out_path))
    for line in refused[:20]:
        say("  REFUSED: %s" % line)
    if refused:
        say("  refused rows are NOT in the database: the build is smaller than the "
            "worksheet asked for (exit 3 unless that is what you meant)")
    return len(accepted), refused


# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------

def kev_cve_set(kev_payload):
    out = set()
    for vuln in (kev_payload or {}).get("vulnerabilities") or []:
        if isinstance(vuln, dict) and isinstance(vuln.get("cveID"), str):
            out.add(vuln["cveID"].strip().upper())
    return out


def cve_of(sources):
    """The one identifier an entry gets: the CVE when the service saw one."""
    ids = [s["id"] for s in sources or [] if isinstance(s, dict) and isinstance(s.get("id"), str)]
    for one in ids:
        if one.upper().startswith("CVE-"):
            return one
    return ids[0] if ids else ""


def summary_of(vuln):
    for src in vuln.get("source") or []:
        if isinstance(src, dict) and isinstance(src.get("description"), str) and src["description"].strip():
            return _textable(src["description"], 300)
    return _textable(str(vuln.get("name") or ""), 300)


def _textable(value, limit):
    keep = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in str(value))
    return " ".join(keep.split())[:limit]


def vector_of(impact):
    if not isinstance(impact, dict):
        return ""
    for key in ("cvss4", "cvss3", "cvss2", "cvss"):
        block = impact.get(key)
        if isinstance(block, dict) and isinstance(block.get("vector"), str):
            return block["vector"][:120]
    return ""


def affected_from_operator(operator, problems):
    """The service's version_compare bounds -> schema-2 ranges, or [] when the
    entry cannot be honest (an unparseable bound makes a range a lie)."""
    if not isinstance(operator, dict):
        problems.append("no operator block")
        return []
    ranges = []
    introduced = str(operator.get("min_version") or "").strip()[:40]
    max_version = str(operator.get("max_version") or "").strip()[:40]
    max_op = str(operator.get("max_operator") or "").strip().lower()
    if introduced and parse_version(introduced) is None:
        problems.append("unparseable introduced bound %r" % introduced)
        return []
    if max_version and parse_version(max_version) is None:
        problems.append("unparseable upper bound %r" % max_version)
        return []
    if max_version and max_op in ("gt", "ge"):
        # a max bound that opens UPWARDS makes no sense; treat as "no fix known"
        problems.append("odd max_operator %r treated as open-ended" % max_op)
        max_version = ""
    rng = {}
    if introduced:
        rng["introduced"] = introduced
    if max_version:
        if max_op == "lt":
            rng["fixed"] = max_version
        elif max_op == "eq":
            rng.setdefault("introduced", max_version)
            rng["last_affected"] = max_version
        else:                                   # "le", "" - the version itself is affected
            rng["last_affected"] = max_version
    if not rng:
        problems.append("neither bound usable")
        return []
    ranges.append(rng)
    return ranges


def build_database(workdir, out_path, generated=None, allow_partial=False, compact=False,
                   only=(), say=print):
    paths = cache_paths(workdir)
    families = picked_families(only, paths, say)
    kev = kev_cve_set(load_json(paths["kev"]) or {})
    entries = {}
    skipped, failures = [], []
    for kind in (("plugin", "theme") if "wordpress" in families else ()):
        folder = paths[kind]
        if not os.path.isdir(folder):
            failures.append("no cached %s answers at %s" % (kind, folder))
            continue
        for fname in sorted(os.listdir(folder)):
            if not fname.endswith(".json"):
                continue
            slug = fname[:-5]
            payload = load_json(os.path.join(folder, fname))
            try:
                vulns = cms_api.parse_wpvuln(payload)
            except cms_api.AuditError as exc:
                failures.append("%s %s: %s" % (kind, slug, str(exc)[:200]))
                continue
            for vuln in vulns:
                problems = []
                affected = affected_from_operator(vuln.get("operator"), problems)
                cve = cve_of(vuln.get("source"))
                if not affected:
                    skipped.append("%s %s %s: %s" % (kind, slug, cve or "?", "; ".join(problems)))
                    continue
                if not cve or len(cve) > 64:
                    skipped.append("%s %s: no usable identifier" % (kind, slug))
                    continue
                impact = vuln.get("impact")
                score = best_cvss(impact) if isinstance(impact, (dict, list)) else None
                kev_flag = bool(isinstance(impact, dict) and isinstance(impact.get("ssvc"), dict)
                                and impact["ssvc"].get("kev")) or cve.upper() in kev
                key = ("wordpress", kind, slug.lower(), cve.upper())
                entry = {"cve": cve, "cms": "wordpress", "type": kind, "component": slug,
                         "affected": affected, "cvss": score, "cvss_vector": vector_of(impact),
                         "kev": kev_flag, "source": "wpvulnerability",
                         "summary": summary_of(vuln)}
                keep = entries.get(key)
                if keep is None or (entry["cvss"] or 0) > (keep["cvss"] or 0):
                    entries[key] = entry
    core_folder = paths["core"]
    if "wordpress" in families and os.path.isdir(core_folder):
        for fname in sorted(os.listdir(core_folder)):
            if not fname.endswith(".json"):
                continue
            version = fname[:-5]
            if not kind_version(version):
                failures.append("cached core file with an unusable name: %r" % fname)
                continue
            payload = load_json(os.path.join(core_folder, fname))
            try:
                vulns = cms_api.parse_wpvuln(payload)
            except cms_api.AuditError as exc:
                failures.append("core %s: %s" % (version, str(exc)[:200]))
                continue
            for vuln in vulns:
                cve = cve_of(vuln.get("source"))
                if not cve or len(cve) > 64:
                    skipped.append("core %s: no usable identifier" % version)
                    continue
                impact = vuln.get("impact")
                score = best_cvss(impact) if isinstance(impact, (dict, list)) else None
                kev_flag = bool(isinstance(impact, dict) and isinstance(impact.get("ssvc"), dict)
                                and impact["ssvc"].get("kev")) or cve.upper() in kev
                key = ("wordpress", "core", "core", cve.upper())
                entry = {"cve": cve, "cms": "wordpress", "type": "core", "component": "core",
                         "affected": [{"introduced": version, "last_affected": version}],
                         "cvss": score, "cvss_vector": vector_of(impact),
                         "kev": kev_flag, "source": "wpvulnerability",
                         "summary": _textable(str(vuln.get("name") or ""), 300)}
                keep = entries.get(key)
                if keep is None or (entry["cvss"] or 0) > (keep["cvss"] or 0):
                    entries[key] = entry
    joomla_file = os.path.join(paths["joomla"], "entries.json")
    if "joomla" in families and os.path.isfile(joomla_file):
        rows = load_json(joomla_file)
        if not isinstance(rows, list):
            failures.append("the cached Joomla entries at %s are not a list" % joomla_file)
        for row in rows or []:
            if not isinstance(row, dict) or not row.get("component") or not row.get("cve"):
                failures.append("a cached Joomla entry has no component or identifier")
                continue
            cve = str(row["cve"]).upper()
            component = str(row["component"])
            key = ("joomla", row.get("type"), component.lower(), cve)
            impact_cve = cve if cve.startswith("CVE-") else ""
            entry = {"cve": cve, "cms": "joomla", "type": row.get("type"),
                     "component": component, "affected": row.get("affected") or [],
                     "cvss": row.get("cvss"), "cvss_vector": row.get("cvss_vector") or "",
                     "kev": bool(row.get("kev")) or (bool(impact_cve) and impact_cve in kev),
                     "source": row.get("source") or "joomla-vel",
                     "summary": _textable(row.get("summary"), 300)}
            keep = entries.get(key)
            if keep is None or (entry["cvss"] or 0) > (keep["cvss"] or 0):
                entries[key] = entry
    if failures and not allow_partial:
        for line in failures[:20]:
            say("FAILED SOURCE: %s" % line)
        raise BuildError("%d cache file(s) failed - a database missing components "
                         "silently looks like a safe web; re-run --fetch (resumable) "
                         "or pass --allow-partial deliberately" % len(failures))
    ordered = [entries[k] for k in sorted(entries)]
    if len(ordered) > vuln_engine.MAX_ENTRIES:
        raise BuildError("%d entries is more than the engine reads (%d): narrow the "
                         "build (--since/--limit) rather than let it truncate"
                         % (len(ordered), vuln_engine.MAX_ENTRIES))
    readme = README_NOTE
    uncovered = sorted(set(FAMILIES) - set(families))
    if uncovered:
        readme += (" This file covers %s only (its `covers` says the same where a program "
                   "reads it): %s was never fetched, so a %s component has no verdict here "
                   "rather than a clean one."
                   % ("/".join(sorted(families)), " and ".join(uncovered),
                      "/".join(uncovered)))
    cover = declared_coverage(families, paths, ordered)
    doc = {"schema": 3,
           "generated": generated or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "_readme": readme,
           "covers": cover,
           "entries": ordered}
    text = json.dumps(doc, indent=None if compact else 2, sort_keys=True, ensure_ascii=True)
    if len(text.encode("utf-8")) > vuln_engine.DB_MAX_BYTES:
        raise BuildError(
            "%d bytes is more than the engine accepts (%d): a database that big is a "
            "database the scanner refuses. --compact writes the same entries without "
            "indentation; beyond that the build has to be narrowed (--since/--limit) "
            "or the engine's limit raised on purpose, by its owner"
            % (len(text.encode("utf-8")), vuln_engine.DB_MAX_BYTES))
    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir and not os.path.isdir(out_dir):
        os.makedirs(out_dir)
    tmp = out_path + ".part"
    with io.open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
        fh.write("\n")
    os.replace(tmp, out_path)
    # the consumer's own loader is the judge: what it refuses, this tool must not ship
    accepted, problems = vuln_engine.load_database(out_path)
    real_problems = [p for p in problems if "days old" not in p]
    say("wrote %s: %d entry(s), %d byte(s) of the engine's %d allowed, "
        "loader accepted %d, skipped %d, failed sources %d"
        % (out_path, len(ordered), os.path.getsize(out_path), vuln_engine.DB_MAX_BYTES,
           len(accepted), len(skipped), len(failures)))
    say("covers: %s" % (", ".join("%s %s" % (cms, "/".join(cover[cms])) for cms in sorted(cover))
                        or "nothing - a family this file does not name is not judged"))
    for line in skipped[:10]:
        say("  skipped entry: %s" % line)
    for line in real_problems[:10]:
        say("  LOADER PROBLEM: %s" % line)
    if len(accepted) != len(ordered) or real_problems:
        raise BuildError("the engine's own loader does not accept the file it was "
                         "given: the build is refused, not shipped")
    return len(ordered), len(skipped), len(failures)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    ap = argparse.ArgumentParser(
        description="build the offline vulnerabilities database from WPVulnerability "
                    "(CC0) + CISA KEV (CC0) - maintainer tool, never part of the bundle")
    ap.add_argument("--workdir", required=True,
                    help="the fetch cache (indexes, per-component answers, kev.json)")
    ap.add_argument("--fetch", action="store_true",
                    help="do the network part: bulk indexes, every detail answer, KEV "
                         "(resumable - an existing cache file is reused)")
    ap.add_argument("--fetch-kev", action="store_true",
                    help="refresh ONLY the CISA KEV catalog: the one source of this "
                         "contour that needs neither the bulk key nor money, so "
                         "declining that key must not cost the `kev` flag")
    ap.add_argument("--fetch-joomla", action="store_true",
                    help="the other network action: Joomla's VEL feed alone (its own "
                         "host, its own licence question - see OPEN_QUESTIONS #12)")
    ap.add_argument("--joomla-worksheet", metavar="TSV", default="",
                    help="write the cached VEL feed as a review file a human answers "
                         "(no entry is created here)")
    ap.add_argument("--import-joomla", metavar="TSV", default="",
                    help="read an answered review file and cache its Joomla entries "
                         "(rows with a guessed join key are refused, not fixed up)")
    ap.add_argument("--build", action="store_true",
                    help="write the database from the cache (works offline)")
    ap.add_argument("--apikey", default="",
                    help="the WPVulnerability bulk key (personal!); default: env %s" % APIKEY_ENV)
    ap.add_argument("--since", type=int, default=0,
                    help="bulk indexes: only components updated after this unix time "
                         "(service-allowed window)")
    ap.add_argument("--limit", type=int, default=0,
                    help="fetch at most this many components per kind (test runs)")
    ap.add_argument("--sleep", type=float, default=0.15,
                    help="seconds between service requests (be a reasonable guest)")
    ap.add_argument("--refresh", action="store_true",
                    help="re-fetch even cached answers")
    ap.add_argument("--kev-url", default=KEV_URL_DEFAULT,
                    help="the CISA KEV catalog JSON (CC0; the default is the official feed)")
    ap.add_argument("--out", default="",
                    help="output database file (default: <workdir>/vulnerabilities.json)")
    ap.add_argument("--generated", default="",
                    help="stamp the database with this exact timestamp (deterministic rebuilds)")
    ap.add_argument("--allow-partial", action="store_true",
                    help="ship despite failed sources (loudly PARTIAL; exit 3) - by default "
                         "failed sources refuse the whole build")
    ap.add_argument("--compact", action="store_true",
                    help="write without indentation: the same entries, fewer bytes (the "
                         "engine caps the file at %d)" % vuln_engine.DB_MAX_BYTES)
    ap.add_argument("--only", default="",
                    help="build only these families (wordpress, joomla): a family whose "
                         "cache is empty is refused by name, never silently skipped")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    if not (args.fetch or args.fetch_kev or args.build or args.fetch_joomla
            or args.joomla_worksheet or args.import_joomla):
        print("Choose an action: --fetch, --fetch-kev, --fetch-joomla, "
              "--joomla-worksheet FILE, --import-joomla FILE, --build "
              "(or several, in that order).")
        return 1
    if not os.path.isdir(args.workdir):
        os.makedirs(args.workdir)
    out_path = args.out or os.path.join(args.workdir, "vulnerabilities.json")
    apikey = args.apikey or os.environ.get(APIKEY_ENV, "")
    part = 0
    try:
        if args.fetch:
            _f, _s, failures = fetch_workdir(
                args.workdir, apikey, since=args.since, limit=args.limit,
                sleep=args.sleep, refresh=args.refresh, kev_url=args.kev_url)
            if failures:
                part = 3
        if args.fetch_kev:
            k_fetched, k_skipped, k_failures = fetch_kev(
                args.workdir, kev_url=args.kev_url, refresh=args.refresh)
            print("kev: fetched %d, reused %d, failed %d"
                  % (k_fetched, k_skipped, len(k_failures)))
            for line in k_failures[:20]:
                print("  FAILED: %s" % line)
            if k_failures:
                part = 3
        if args.fetch_joomla:
            _f, _s, failures = joomla_fetch(args.workdir, refresh=args.refresh)
            if failures:
                part = 3
        if args.joomla_worksheet:
            joomla_worksheet(args.workdir, args.joomla_worksheet)
        if args.import_joomla:
            _n, refused = joomla_import(args.workdir, args.import_joomla)
            if refused:
                part = 3
        if args.build:
            n, skipped, failures = build_database(
                args.workdir, out_path, generated=args.generated or None,
                allow_partial=args.allow_partial, compact=args.compact,
                only=[name.strip().lower() for name in args.only.split(",") if name.strip()])
            if failures and args.allow_partial:
                part = 3
        return part
    except BuildError as exc:
        print("REFUSED: %s" % exc)
        return 1
    except cms_api.AuditError as exc:
        print("REFUSED: %s" % exc)
        return 4


if __name__ == "__main__":
    sys.exit(main())
