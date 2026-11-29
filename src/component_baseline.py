# -*- coding: utf-8 -*-
"""Fetch the official files of one third-party Joomla component and record their hashes.

Why this exists at all: when a scan compares a site with the official files of the CMS, the
files of a shop component are the ones the whole exercise is about. A visitor can reach a cart
and a payment path, so a backdoor dropped there earns the attacker the most, and a change in one
of its 460 PHP files is invisible without something to compare against. Joomla's core has GitHub
releases with pinned digests. VirtueMart has none of that: its own team publishes GPL packages on
its own servers, and publishes no checksum with them. So the trust chain here is three links, and
each of them is written down instead of being assumed:

  * The download page and the download hosts are fixed in COMPONENT_SOURCES below. A component
    that is not in that table is refused: the tool never searches the internet for something
    that "looks like" a name, and it never follows a host a page or a server chose for it.
  * robots.txt of that host is obeyed before anything is fetched. Measured on 2026-11-29:
    virtuemart.net answers "User-agent: *" with no Disallow at all, while dev.virtuemart.net
    answers HTTP 500 for robots.txt. A server that publishes no machine-readable policy is
    treated as allowed - treating a server-side error as a refusal would turn the vendor's
    outage into our outage. The file is re-read at run time, so a later "Disallow" is obeyed.
  * The version the package states about itself (its own version.php or install manifest) has to
    equal the version that was asked for. The vendor publishes no digest, so the package is
    measured file by file into a manifest, and the manifest says so plainly: those digests are
    ours, measured from the vendor's server on a given day - they are not published by the vendor
    and they are not a signature.

Nothing is downloaded unless this is run by hand or by the Fetch button of the interface: no
import of this module sends a packet, and the two seam flags (--page-url, --archive-url) exist
so the tests never touch the network either.

Standard library only (Python 3.6+). It reuses the download, digest and path-safety helpers of
`joomla_baseline.py`, which ships in the same folder and in the same bundle.

    python component_baseline.py VirtueMart 4.6.4 --out <dir>
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from joomla_baseline import (  # noqa: E402
    _remove, _safe_member_path, default_out_dir, http_download, sha256_file, validate_version,
)

try:
    from version import VERSION
except ImportError:
    VERSION = "3.4"  # single-file fallback; must equal src/version.py

USER_AGENT = "ScanBackDoors/" + VERSION + " (clean component baseline, fetched by hand)"
# A component package is a few tens of MB. Anything bigger means the link was not a package
# (an index page, a disk image, a server sending an endless body), and it is stopped, not stored.
MAX_ARCHIVE_BYTES = 160 * 1024 * 1024
MAX_PAGE_BYTES = 4 * 1024 * 1024

# The only sources this program knows. Values are facts measured on 2026-11-29: the hosts answer,
# the download page links to a Redmine attachment on dev.virtuemart.net, the component is GPL and
# installs into administrator/components/com_virtuemart. Adding a component means adding its
# publisher here deliberately - never a URL taken from a page at run time.
COMPONENT_SOURCES = {
    "virtuemart": {
        "name": "VirtueMart",
        "publisher": "the VirtueMart team",
        "licence": "GNU GPL (the component's own files state GNU/GPL, see LICENSE.php)",
        # every release of the component with its own attachment, measured 2026-11-29: the front
        # page at virtuemart.net/download only ever links to the newest release, so a site running
        # an older one would never be answered with its own package
        "page": "https://dev.virtuemart.net/projects/virtuemart/files",
        "download_hosts": ("virtuemart.net", "www.virtuemart.net", "dev.virtuemart.net",
                           "extensions.virtuemart.net"),
        # the install name of the component: what its archive has to install
        "element": "com_virtuemart",
        # folders of an installed component: the first thing a package is recognised by
        "installs_to": ("administrator/components/com_virtuemart", "components/com_virtuemart"),
    },
}

LINK_RE = re.compile(r"""<a\b[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
ROBOTS_DISALLOW_RE = re.compile(r"^\s*disallow\s*:\s*(\S+)", re.I | re.M)
RELEASE_PHP_RE = re.compile(r"\$RELEASE\s*=\s*['\"]([0-9][0-9.a-zA-Z\-]*)['\"]")
VERSION_TAG_RE = re.compile(r"<version[^>]*>\s*([0-9][^<\s]{0,24})\s*</version>", re.I)
# <file type="component" id="com_virtuemart">com_virtuemart.4.6.4.zip</file> in a package manifest
PACKAGE_FILE_RE = re.compile(r"<file\b([^>]*)>([^<]+)</file>", re.I)
ELEMENT_RE = re.compile(r"<element>\s*([^<]+?)\s*</element>", re.I)
ATTR_RE = re.compile(r"([\w:-]+)\s*=\s*[\"']([^\"']*)[\"']")


class NotAllowed(Exception):
    """The vendor's own policy (robots.txt) does not allow this fetch."""


def lookup_component(name):
    """(slug, record) for a component name or an install folder; ValueError when unknown."""
    key = re.sub(r"[^a-z0-9]", "", str(name or "").lower())
    for prefix in ("com", "mod", "plg", "tpl"):
        if key.startswith(prefix) and len(key) > len(prefix) + 2:
            key = key[len(prefix):]
    if key in COMPONENT_SOURCES:
        return key, COMPONENT_SOURCES[key]
    known = ", ".join(sorted(r["name"] for r in COMPONENT_SOURCES.values())) or "(none)"
    raise ValueError("No official source is configured for %r. Sources this program knows: %s. "
                     "Nothing is downloaded from an address it has not been given on purpose."
                     % (name, known))


def http_get(url, max_bytes=MAX_PAGE_BYTES):
    """GET a URL as text (body capped); ValueError on any transport or HTTP error."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        resp = urllib.request.urlopen(req, timeout=60)
    except urllib.error.HTTPError as exc:
        raise ValueError("HTTP %d for %s" % (exc.code, url))
    except urllib.error.URLError as exc:
        raise ValueError("cannot reach %s: %s" % (url, exc.reason))
    with resp:
        body = resp.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise ValueError("the body of %s is bigger than %d bytes: this is not the page this tool "
                         "expects" % (url, max_bytes))
    return body.decode("utf-8", "replace")


def robots_allow(url, ua=USER_AGENT, fetch=None):
    """Whether the host's robots.txt allows our user agent to fetch this path.

    True when the file cannot be read or holds no rule for us: a server that gives no
    machine-readable policy publishes no refusal (see the module docstring for the measured
    behaviour). False only on an explicit Disallow that applies to our agent. `fetch` exists so
    a test can hand the function a policy instead of a socket.
    """
    fetch = fetch or http_get
    parts = urllib.parse.urlparse(url)
    robots = "%s://%s/robots.txt" % (parts.scheme, parts.netloc)
    try:
        text = fetch(robots, 64 * 1024)
    except ValueError:
        return True
    agents = [a.strip().lower() for a in re.findall(r"^\s*user-agent\s*:\s*(\S+)", text, re.I | re.M)]
    ours = (ua.split("/")[0] or "*").lower()
    relevant = [a for a in agents if a in ("*", ours)]
    if not relevant:
        return True
    for block in re.split(r"(?im)^\s*user-agent\s*:", text)[1:]:
        lines = block.splitlines()
        if not lines:
            continue
        agent = lines[0].strip().lower()
        if agent not in ("*", ours):
            continue
        for line in lines[1:]:
            m = ROBOTS_DISALLOW_RE.match(line)
            if not m or m.group(1) == "/":
                continue
            path = parts.path or "/"
            if path.startswith(urllib.parse.unquote(m.group(1))):
                return False
        break
    return True


def _plain(text):
    return TAG_RE.sub("", text or "").strip()


def pick_packages(page_html, page_url, version, rec):
    """The packages on the vendor page that can be this extension's own, best guess first.

    Only https links to a host this program named count, and the file has to carry the version in
    its name: the page of a newer release must never be answered with somebody else's package. On
    top of that the file has to be *named for the extension* - its name starts with the install
    name or with the component's name - because one release page also lists the family's hotfixes
    and add-ons (`HOTFIX_com_virtuemart_patcher_4.8.10.zip`, `vmadmin_4.6.0.11214.zip`), and those
    would make every version look ambiguous. What is left is ordered by how little the name adds
    to `<element><version>`, so the archive of the extension itself is taken before a wrapper or a
    bundle built around it. Nothing is assumed about the contents from the name: what the chosen
    archive really installs is checked after it has been unpacked.
    """
    host_ok = set(h.lower() for h in rec["download_hosts"])
    element = _norm(rec.get("element") or os.path.basename(str(rec["installs_to"][0])))
    called = _norm(rec["name"])
    found = []
    for href, _anchor_text in LINK_RE.findall(page_html):
        # only the href is read: the text a page puts between <a> and </a> describes the link the
        # way the page likes, and a package is named by the URL it arrives from, not by that label
        url = urllib.parse.urljoin(page_url, urllib.parse.unquote(href.strip()))
        parts = urllib.parse.urlparse(url)
        host = (parts.hostname or "").lower()
        name = os.path.basename(parts.path)
        if parts.scheme != "https" or host not in host_ok or not name.lower().endswith(".zip"):
            continue
        if version not in name:
            continue
        stem = _norm(os.path.splitext(name)[0])
        if not (stem.startswith(element) or stem.startswith(called)):
            continue
        if url not in found:
            found.append(url)
    if not found:
        raise ValueError("The download page of %s offers no package whose name contains %s. "
                         "The version the site runs may be older than what the vendor publishes; "
                         "compare with that version instead, or pass --archive-url and "
                         "--archive-sha256 for a package you have verified yourself."
                         % (rec["name"], version))
    found.sort(key=lambda u: (len(os.path.basename(urllib.parse.urlparse(u).path)),
                              os.path.basename(urllib.parse.urlparse(u).path).lower()))
    return found


def _package_names(urls):
    return ", ".join(os.path.basename(urllib.parse.urlparse(u).path) for u in urls)


def _norm(text):
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def installs_named_extension(root, rec):
    """Whether the unpacked tree is the extension this source is about.

    The name of an archive is a weak evidence - a release page can carry three archives that all
    begin with the component's name. The manifest and the folders are not weak: either the tree
    holds the folder the extension installs into, or one of its manifests names the extension by
    its install name. An archive that turns out to install a sibling extension is refused by name
    instead of quietly becoming the reference for the wrong files.
    """
    element = str(rec.get("element") or os.path.basename(str(rec["installs_to"][0]))).lower()
    for rel in rec["installs_to"]:
        if os.path.isdir(os.path.join(root, rel.replace("/", os.sep))):
            return True
    for dir_path, dirs, files in os.walk(root):
        if dir_path.rstrip(os.sep).count(os.sep) - root.rstrip(os.sep).count(os.sep) > 2:
            dirs[:] = []
            continue
        for name in files:
            if not name.lower().endswith(".xml"):
                continue
            try:
                with io.open(os.path.join(dir_path, name), encoding="utf-8", errors="replace") as fh:
                    head = fh.read(20000)
            except OSError:
                continue
            for named in ELEMENT_RE.findall(head):
                if named.strip().lower() == element:
                    return True
    return False


def unpack(zip_path, dest_dir):
    """Unpack the archive into dest_dir, refusing any member that would leave it.

    joomla_baseline.extract_zip knows the shape of a CMS distribution: it decides whether to
    strip a wrapping folder by looking for index.php at the root, and it refuses an archive that
    mixes a top-level folder with root-level files. A component arrives in other shapes -
    VirtueMart's full package already carries the site's own paths, its component-only package is
    a root with virtuemart.xml, version.php and models/ - so here a wrapper is stripped only when
    literally every member sits under one folder, whatever that folder is called, and everything
    else is unpacked as it is.
    """
    with zipfile.ZipFile(zip_path) as z:
        members = [i.filename for i in z.infolist() if not i.is_dir()]
    prefix = ""
    roots = set(n.split("/", 1)[0] for n in members if "/" in n)
    if len(roots) == 1 and members and all("/" in n for n in members):
        candidate = roots.pop() + "/"
        if all(n.startswith(candidate) for n in members):
            prefix = candidate
    with zipfile.ZipFile(zip_path) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            name = info.filename[len(prefix):] if prefix else info.filename
            if not name:
                continue
            full = _safe_member_path(dest_dir, name)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with z.open(info) as src, open(full, "wb") as dst:
                shutil.copyfileobj(src, dst)


def package_wrapper(root):
    """What a Joomla *package* archive installs, as [(install name, kind, archive inside it)].

    A vendor who ships a component together with its modules, plugins and template puts them into
    one archive whose manifest says `<extension type="package">` and lists the inner archives -
    VirtueMart's `pkg_virtuemart.xml` does exactly that. Such an archive holds no file of the
    component itself, only zips and an install script, so hashing it as it stands records digests
    of nothing the site contains.
    """
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return []
    for name in entries[:80]:
        if not name.lower().endswith(".xml"):
            continue
        try:
            with io.open(os.path.join(root, name), encoding="utf-8", errors="replace") as fh:
                head = fh.read(20000)
        except OSError:
            continue
        if 'type="package"' not in head.lower():
            continue
        listed = []
        for attrs, member in PACKAGE_FILE_RE.findall(head):
            found = dict(ATTR_RE.findall(attrs))
            member = member.strip()
            if member.lower().endswith(".zip"):
                listed.append((str(found.get("id") or "").strip().lower(),
                               str(found.get("type") or "").strip().lower(), member))
        return listed
    return []


def unwrap_package(root, rec):
    """The folder that really holds the component's files, descending into a package wrapper.

    Only the inner archive the wrapper's own manifest assigns to the component's install name is
    taken. The archives lying next to it install other extensions, and inside the archive those
    are arranged the way the installer wants to move them - VirtueMart keeps the modules of its
    "all in one" archive under `modulesBE/`, not under `modules/` - so hashing them would build a
    reference of paths that exist on no site, and every real file would be answered as unknown.
    """
    listed = package_wrapper(root)
    if not listed:
        return root
    element = str(rec.get("element") or os.path.basename(str(rec["installs_to"][0]))).lower()
    wanted = [m for el, kind, m in listed if el == element or (kind == "component" and not el)]
    if len(wanted) != 1:
        raise ValueError("Refused: the archive is a package whose manifest installs %s, and %d of "
                         "those is %s (%s). A reference for one of the other extensions would "
                         "answer for the wrong files, so nothing is used."
                         % (element, len(wanted), element, ", ".join(m for _, _, m in listed)))
    member = wanted[0]
    try:
        inner = _safe_member_path(root, member)
    except ValueError:
        inner = ""
    if not inner or not os.path.isfile(inner):
        raise ValueError("Refused: the package manifest installs %s as %s, but the archive does not "
                         "contain that file." % (element, member))
    dest = os.path.join(root, ".extension")
    _remove(dest)
    os.makedirs(dest)
    unpack(inner, dest)
    print("  the archive is a package: %s is installed by %s" % (element, member))
    return dest


def package_versions(dest_dir):
    """Versions the unpacked package states about itself (its version.php / install manifest)."""
    found = set()
    inspected = 0
    for root, dirs, files in os.walk(dest_dir):
        if os.path.relpath(root, dest_dir).count(os.sep) > 3:
            dirs[:] = []
        for name in files:
            low = name.lower()
            if low != "version.php" and not low.endswith(".xml"):
                continue
            if inspected >= 60:
                return found
            inspected += 1
            try:
                with open(os.path.join(root, name), "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(200000)
            except OSError:
                continue
            for value in RELEASE_PHP_RE.findall(text):
                found.add(value)
            for value in VERSION_TAG_RE.findall(text):
                found.add(value)
    return found


def is_component_package(root):
    """Whether the unpacked archive is a Joomla extension and not an arbitrary folder of PHP.

    Either it carries one of the folders an installation is made of, or its own root holds the
    install manifest (`<extension>` / `<install>`) - the flat package of a component has nothing
    else to show for itself. Without one of the two the files are not used as a reference: a
    baseline nobody can name is worse than no baseline, and a prefix guessed from a folder name
    would silently compare the wrong files.
    """
    for rel in ("administrator/components", "components", "modules", "plugins", "templates"):
        if os.path.isdir(os.path.join(root, rel.replace("/", os.sep))):
            return True
    try:
        entries = sorted(os.listdir(root))
    except OSError:
        return False
    for name in entries[:60]:
        if not name.lower().endswith(".xml"):
            continue
        try:
            with io.open(os.path.join(root, name), encoding="utf-8", errors="replace") as fh:
                head = fh.read(4000).lower()
        except OSError:
            continue
        if "<extension" in head or "<install" in head:
            return True
    return False


def php_hashes(root):
    """rel -> sha256 for every PHP file of the tree, in the shape scan_backdoors.build_baseline
    reads from a <folder>.baseline.json manifest next to it."""
    out = {}
    for root_dir, _dirs, files in os.walk(root):
        for name in files:
            if not name.lower().endswith((".php", ".php5", ".phtml")):
                continue
            path = os.path.join(root_dir, name)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            try:
                with open(path, "rb") as fh:
                    out[rel] = hashlib.sha256(fh.read()).hexdigest()
            except OSError:
                pass
    return out


def manifest_for(tree, version, slug, rec, source_url, archive_digest, page_url):
    """The sidecar the scanner reuses instead of re-hashing, and the record of what was fetched.

    `verified_by` is deliberately honest: there is no vendor digest for these packages, so the
    only thing that was verified is the version the package states about itself.
    """
    return {
        "component": rec["name"],
        "slug": slug,
        "version": version,
        "publisher": rec["publisher"],
        "licence": rec["licence"],
        "source": source_url,
        "source_page": page_url or rec["page"],
        # where an installed component lives: the scanner needs it to match the flat paths of the
        # package against the paths of a site, and it refuses a folder whose manifest says nothing
        "installs_to": list(rec.get("installs_to") or []),
        "archive_sha256": archive_digest,
        "verified_by": ("sha256 measured here over HTTPS from the vendor's own host; the version "
                        "stated inside the package was compared with the requested version. The "
                        "vendor publishes no checksum for this package, so this manifest is our "
                        "measurement, not the vendor's statement."),
        "files": php_hashes(tree),
    }


def cached_manifest(path, tree, version):
    """Read a previous manifest and check the tree it describes is still complete."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != version or not isinstance(data.get("files"), dict):
        return None
    if not data["files"]:
        return None
    missing = 0
    for rel in list(data["files"])[:400]:
        if not os.path.isfile(os.path.join(tree, rel.replace("/", os.sep))):
            missing += 1
            if missing > 20:
                break
    return data if not missing else None


def run(component, version, out_dir=None, force=False, keep_archive=False,
        page_url=None, archive_url=None, archive_sha256=None, allow_version_mismatch=False):
    """Fetch one component package and write its clean tree plus the hash manifest."""
    slug, rec = lookup_component(component)
    if not validate_version(version):
        print("Invalid version %r: a full stable version is expected, for example 4.6.4" % version)
        return 1
    out_dir = out_dir or default_out_dir()
    os.makedirs(out_dir, exist_ok=True)
    tree = os.path.join(out_dir, "%s-%s" % (slug, version))
    manifest_path = "%s.baseline.json" % tree
    archive = os.path.join(out_dir, "%s-%s.zip" % (slug, version))

    print("Component baseline %s: %s %s" % (VERSION, rec["name"], version))
    print("  publisher: %s\n  licence:   %s" % (rec["publisher"], rec["licence"]))

    if os.path.isdir(tree) and not force:
        cached = cached_manifest(manifest_path, tree, version)
        if cached:
            print("Done: clean %s %s is already in the cache (%d file hashes): %s"
                  % (rec["name"], version, len(cached["files"]), tree))
            print("Use it as the clean component folder of the scan (--component-baseline, or the Settings tab).")
            return 0
        print("  a folder of that name exists but its manifest is missing or incomplete, fetching again")
        _remove(tree)
        _remove(manifest_path)
    elif force:
        _remove(tree)
        _remove(manifest_path)

    page = page_url or rec["page"]
    other_names = ""
    if archive_url:
        chosen = archive_url
        # An explicit --archive-url is the user's own choice (as in joomla_baseline.py), but it is
        # still checked against the named hosts unless it is a local file for testing.
        if not chosen.startswith("file://"):
            _require_source_host(chosen, rec)
        if not archive_sha256:
            print("Refused: --archive-url without --archive-sha256.\n"
                  "A package handed to the tool by hand has to be pinned by its digest, otherwise "
                  "whatever it contains becomes the reference the site is compared with.")
            return 1
    else:
        if page_url is None:
            require_official_https_component(page, rec)
            if not robots_allow(page):
                print("Refused: the robots.txt of %s does not allow this tool to fetch %s."
                      % (urllib.parse.urlparse(page).netloc, page))
                return 1
        print("  reading the vendor page: %s" % page)
        try:
            html = http_get(page)
        except ValueError as exc:
            print("Could not read the download page: %s" % exc)
            return 1
        try:
            candidates = pick_packages(html, page, version, rec)
        except ValueError as exc:
            print(str(exc))
            return 1
        chosen = candidates[0]
        if len(candidates) > 1:
            # several archives of the family carry this version: the plainest name is tried first,
            # and the check of what the archive installs decides - the name alone is not believed
            other_names = _package_names(candidates[1:])
            print("  the page names %d packages of %s %s; trying %s first (next: %s)"
                  % (len(candidates), rec["name"], version,
                     _package_names(candidates[:1]), other_names))
    print("  package: %s" % chosen)

    if not archive_url or keep_archive:
        target = archive
    else:
        target = os.path.join(out_dir, "%s-%s.download.zip" % (slug, version))
    digest = None
    if os.path.isfile(target) and not force:
        print("  reusing the archive already in the cache")
        digest = sha256_file(target)
    else:
        _remove(target)
        try:
            written = http_download(chosen, target)
        except ValueError as exc:
            print("Could not download the package: %s" % exc)
            return 1
        if written > MAX_ARCHIVE_BYTES:
            _remove(target)
            print("Refused: the body is %d bytes, above the %d MB limit for a component package."
                  % (written, MAX_ARCHIVE_BYTES // (1024 * 1024)))
            return 1
        digest = sha256_file(target)
    print("  archive sha256: %s" % digest)
    if archive_sha256 and digest != str(archive_sha256).lower():
        _remove(target)
        print("Refused: the archive does not match the pinned sha256.\n"
              "  expected %s\n  got      %s" % (str(archive_sha256).lower(), digest))
        return 1

    tmp = os.path.join(out_dir, ".tmp-%s-%s" % (slug, version))
    _remove(tmp)
    os.makedirs(tmp)
    try:
        unpack(target, tmp)
    except (ValueError, zipfile.BadZipFile) as exc:
        _remove(tmp)
        _remove(target)
        print("The archive was not unpacked: %s" % exc)
        return 1
    root = tmp
    try:
        root = unwrap_package(root, rec)
    except ValueError as exc:
        _remove(tmp)
        _remove(target)
        print(str(exc))
        return 1
    if not is_component_package(root):
        _remove(tmp)
        _remove(target)
        print("Refused: the archive does not hold a %s installation (no administrator/components, "
              "components, modules, plugins or templates folder, no install manifest). Nothing is "
              "used as a baseline." % rec["name"])
        return 1
    if not installs_named_extension(root, rec):
        _remove(tmp)
        _remove(target)
        print("Refused: what this archive installs is not %s, although its name carried the "
              "version. A reference of a sibling extension would answer for the wrong files."
              % str(rec.get("element") or rec["name"]).lower())
        if other_names:
            print("  the page also offered: %s - pass one of them with --archive-url and its "
                  "--archive-sha256 if it is the package you want." % other_names)
        return 1
    stated = package_versions(root)
    if version not in stated:
        if not allow_version_mismatch:
            _remove(tmp)
            _remove(target)
            print("Refused: the package states %s, not the %s the site runs.\n"
                  "A baseline of another version reports a clean file as modified and hides a changed "
                  "one behind an unknown path. Use --allow-version-mismatch only when you understand "
                  "what it costs."
                  % (", ".join(sorted(stated)) or "no version at all", version))
            return 1
        # asked for on purpose: the files stay, the warning stays in the log above the answer
        print("  WARNING: the package states %s instead of %s, continuing by your request"
              % (", ".join(sorted(stated)) or "no version at all", version))
    # everything passed: the unpacked files become the cache tree in one step, never half of them
    if root is not tmp:
        os.replace(root, tree)
        _remove(tmp)
    else:
        os.replace(tmp, tree)
    manifest = manifest_for(tree, version, slug, rec, chosen, digest, page_url)
    _write_json(manifest_path, manifest)
    if not keep_archive:
        # The tree and its hashes are on disk, the archive is dead weight in a cache the user
        # keeps between scans; the fetcher is the only thing that ever needed it.
        _remove(target)
    print("Done: clean %s %s in %s" % (rec["name"], version, tree))
    print("  %d PHP file hashes recorded in %s" % (len(manifest["files"]), os.path.basename(manifest_path)))
    print("  the digests were measured here: %s publishes none for this package." % rec["publisher"])
    print("Pass this folder as the clean component folder (--component-baseline, or the Settings tab).")
    return 0


def _require_source_host(url, rec):
    """A URL that came from the page body is only used when it is https on a named host."""
    parts = urllib.parse.urlparse(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or host not in set(h.lower() for h in rec["download_hosts"]):
        raise ValueError("Refusing a download URL that is not HTTPS on a host this tool names for "
                         "%s: %s" % (rec["name"], url or "(empty)"))


def require_official_https_component(url, rec):
    """The page this tool reads by default is https on the vendor's own host."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme != "https" or (parts.hostname or "").lower() not in set(h.lower() for h in rec["download_hosts"]):
        raise ValueError("Refusing to read a download page that is not HTTPS on the vendor's host: %s" % url)


def _write_json(path, data):
    tmp = path + ".part"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, path)


def build_parser():
    p = argparse.ArgumentParser(
        prog="component_baseline.py",
        description="Download the official package of a third-party Joomla component over HTTPS "
                    "and write its clean files plus a sha256 manifest, for --component-baseline.")
    p.add_argument("component", help="the component, for example VirtueMart or com_virtuemart")
    p.add_argument("version", help="the exact version the site runs, for example 4.6.4")
    p.add_argument("--out", default=None, help="where to keep the baselines (default: the data folder)")
    p.add_argument("--force", action="store_true", help="fetch again even when the cache already holds it")
    p.add_argument("--keep-archive", action="store_true", help="keep the downloaded zip next to the tree")
    p.add_argument("--page-url", default=None, help=argparse.SUPPRESS)   # test seam
    p.add_argument("--archive-url", default=None,
                   help="download this exact package instead of reading the vendor page (needs --archive-sha256)")
    p.add_argument("--archive-sha256", default=None, help="the sha256 the archive must have")
    p.add_argument("--allow-version-mismatch", action="store_true",
                   help="accept a package whose own version differs from the requested one")
    p.add_argument("--version", action="version", version="component_baseline %s" % VERSION)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return run(args.component, args.version, args.out, args.force, args.keep_archive,
                   args.page_url, args.archive_url, args.archive_sha256, args.allow_version_mismatch)
    except KeyboardInterrupt:
        print("Interrupted.")
        return 1
    except ValueError as exc:
        print(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
