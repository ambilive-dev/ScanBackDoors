# Changelog

All notable changes to this project are documented here. The bundle has one
version for all components; it is written once in `src/version.py` and a
release is a tag with that number.

## Unreleased
- **A shop on the site is now a thing the tool can name and check.** The Engines tab of a real
   Joomla 5.4.10 installation with VirtueMart 4.6.4 listed twelve entries and no VirtueMart in any of
   them, so the tab lied about what the site runs and nothing could ever offer its originals. Three
   separate things were wrong: the manifest reader only accepted a bare `<version>` tag while
   VirtueMart writes `<version status="MAJOR">4.6.4</version>`; the version files were read only for
   `define()`, while the component states its version as `class vmVersion { static $RELEASE; }`; and
   the list stopped at a hard cap of twelve engines, under a table that replaced an extension's own
   `<name>` with a guess. The reader takes attributes now, understands class statics and constants as
   well as `define()`, walks the eight folders a Joomla installation puts extensions in (Joomla 4/5
   keep modules, plugins and templates outside `administrator/`), has no cap, and names every entry
   by what its manifest says: 82 extensions on that site, `VIRTUEMART 4.6.4` among them. Joomla's own
   extensions are recognised without a list of their names — `<author>` equal to the core's own
   signature, a version in the core's series, or a folder present in the loaded core baseline — so
   `com_actionlogs` (which states 3.9.0 on a 5.4.10 site) is core and `akeebabackup` is not.
 - **`src/component_baseline.py` fetches the official files of one third-party component.** A clean
   Joomla folder proves nothing about `com_virtuemart`: it ships its own files, its own version, from
   its own server. The new tool looks the version the site reports up in the publisher's own list of
   releases over HTTPS (`dev.virtuemart.net`, whose `robots.txt` is read first and an explicit
   `Disallow` stops the fetch), takes only an https `.zip` link on a named host that carries that
   version in its file name *and is named for the extension itself* — the same list also carries
   `HOTFIX_com_virtuemart_patcher_4.8.10.zip` and `vmadmin_4.6.0.11214.zip`, and a rule that only
   asks which names contain the version finds every version ambiguous — trying the plainest of the
   remaining names first and reading the downloaded archive's manifest before hashing any of it, so
   an archive that turns out to install a sibling extension is refused rather than used, and unpacks it
    to `<data>/joomla-baselines/virtuemart-4.6.4/` with a manifest of
   PHP digests and the paths the extension installs to. VirtueMart ships a Joomla *package* — one
   archive holding six others, with no component file in it — so the wrapper is taken apart by its
   own manifest and the archive that installs `com_virtuemart` is kept: the sibling archives are
   arranged for the installer (`modulesBE/`), not for a site, and hashing them would record paths that
   exist nowhere. The version inside the package must be the requested one, and since the VirtueMart
   team publishes no digests, the manifest says the digests were measured here instead of posing as
   the vendor's. The folder reaches the scanner through a repeatable `--component-baseline`, where the
   component's files are hash-compared at their install paths: an identical file is skipped and
   counted (`Component files`), a different one is named as differing from the official file. On the
   copy of the live shop, 603 `com_virtuemart` files matched and were skipped, none wrongly reported
   as differing, and the report went from 2779 rows to 2747 — those files had been heuristics-only
   before, 42 of them reported. In the GUI it is a *Fetch* button on each listed component whose
   publisher is known, and the folder lands in the settings the next scan is built from.
 - **Wiring that had never been run through the interface, run through the interface.** The first
   live press of that button on the shop site finished the download and then reported "the baseline
   download finished with an error (code 0)", and nothing joined the settings: the interface had
   derived the cache folder's name from the site's install folder (`comvirtuemart-4.6.4`) while the
   fetcher names it after the publisher it knows (`virtuemart-4.6.4`). Two rows of the same list also
   claimed an original they had never been compared against, because "the slug contains it" matched
   the shop's component, its modules, and OSMap's plugin folder that happens to be called
   `com_virtuemart` — and the last of those was as clickable as the component itself, one slug for
   both. What identifies an extension is now where it is installed: the Fetch button is offered for
   components and keyed to the install folder, a reference is asked by its own manifest which folders
   it answers for, and a finished job reads that manifest to find what arrived instead of re-deriving
   a name. The cache folder, the settings line and the `--component-baseline` argument of the next
   scan were then checked against the live site, not against a stub.
 - **Changing the site folder no longer leaves the previous site on screen.** The Results tab, the AI
   verdicts and the audit panel all answer from one report file, and the default path of that file
   does not change with the site, so editing *Site folder* used to keep showing the findings of the
   site that was open before — and the next scan overwrote that report. Applying a different folder
   now drops the findings, the audit panel and the report offers of the old site (the files on disk
   are left alone), a report whose `Scanned folder` names another site is not loaded after a restart,
   and while a job runs the switch is only remembered: the report of a finished scan belongs to the
   folder it started on and is not shown under the new one.
 - **The READMEs name both CMSes.** The lede and a new *Which CMS it understands* table say plainly
   that Joomla and WordPress are both first-class targets and how each proves a file native: a folder
   for Joomla (plus the component's own package), `api.wordpress.org` checksums for WordPress core,
   and why the `hash_equals()`-against-request-data rule is switched off on WordPress, where that
   shape is the ordinary nonce check.

- **The READMEs show what a scan actually looks like.** `assets/gui-run-and-results.png` is a
   screenshot of the GUI on a real Joomla 4.4.14 site (core plus third-party components): 892
   findings, 0 HIGH, 0 MEDIUM, the details panel open on `layouts/joomla/form/field/calendar.php`
   with its SHA-256, the rule that fired and the line of code, and the AI column empty because that
   scan ran without AI review. It is published because the ordinary shape of a result is a long LOW
   tail on files that are mostly legitimate, and a README that only ever showed three red HIGH rows
   would sell the tool short. The image lives in `assets/` - the directory the release bundle takes
   wholesale - so the shipped README's link resolves offline, and both READMEs describe the picture
   in words, which is also what makes the section readable without loading 126 KB of PNG.
- **The corpus gate ran on a runner for the first time, and it found a bug in this repository, not
   in the scanner.** `tools/fetch_clean_corpus.py` listed `objects.githubusercontent.com` as the
   host github.com redirects a release asset to — a name from documentation. The live answer for
   the pinned Joomla archive is `release-assets.githubusercontent.com` (a maintainer's `HEAD` read
   the `Location`; a runner met the same redirect and exited 3), so the corpus job died refusing
   its own redirect. The host list is code and stayed code: the observed name was added, the
   documented one kept with a comment recording that no live redirect named it that day, and the
   rule that the *first* URL must be on the list still runs before any request — because what is
   trusted is the pinned SHA-256, not a CDN name. While there, the three archives were checked for
   names a case-insensitive or space-trimming filesystem would fold (3 783 / 218 / 9 826 entries,
   zero collisions, zero names either OS would trim), so the manifest's file counts mean the same
   thing on Linux and on Windows and the gate's "the corpus moved" refusal cannot fire on a
   filesystem accident. The job then ran green end to end (`ae32cc5`, run 46295901551), and the
   report from the Ubuntu runner matched the budget recorded on Windows field for field — same
   visited and flagged counts, same level totals, same signature buckets, same five HIGH files —
   so the gate checks the same corpus on a machine that never measured it. Reasoning in
   `docs/ACCEPTANCE_TZ_v2.md` §8.8.
- **The §7.4 hash channel exists, and it is a lookup, not a feed.** `tools/fetch_malwarebazaar.py`
   asks abuse.ch MalwareBazaar about SHA-256 digests the scanner already found: one
   `query=get_info&hash=…` POST per digest to the one allowlisted host, answers kept in
   `<data>/malwarebazaar` for a week, `--offline` reads them back with zero sockets,
   `--hashes-file` takes a list, `--max-lookups` refuses the run before the first request. The
   shape is the abuse.ch Terms of Use, read in full this time (authenticated users only; free
   "for not-for-profit purposes" with Query/Export volume limits; CC0 declared for Feodo Tracker,
   SSL Blacklist and YARAify only; no harvesting; no training a model on their data), so there is
   deliberately no `get_recent`, no sample download, no batch import — and no CI job, which a
   test in `tests/test_ci_and_bench.py` now refuses, because a shared runner has no business
   holding a personal key. The key comes from `MB_AUTH_KEY`, is masked in every printed line, and
   an answer that echoes it back is refused before anything is stored (the rule
   `build_audit_db.py` already applies to its api key); a cache or a `--out` report inside the
   checkout is refused without `--allow-in-repo`; and nothing is shipped — `make_release.py
   --list` carries neither the tool nor its answers, because their data is not ours to
   redistribute. "Known malware" is asserted only when the returned record's own `sha256_hash`
   equals the digest asked about, never on a status word — a tool that reported "not known"
   because it failed to recognise a success marker would be the dangerous direction — and an
   unrecognisable shape exits 4 instead of guessing. What is openly *not* verified: a successful
   answer has never been fetched here (it needs an operator's own key), so the fixtures are
   written from the service's API documentation and say so. 44 tests in
   `tests/test_malwarebazaar.py`, zero sockets; reasoning in `docs/ACCEPTANCE_TZ_v2.md` §8.9.
- **The clean-CMS corpus exists, and TZ §6.5's false-positive budget is now a gate.** Until
   now the only FP measurement in the repository was `tools/fp_measure.py` over a synthetic
   fixture, so "0 new HIGH on clean software, MEDIUM/LOW within budget" was a sentence with
   nothing behind it. `tools/clean_corpus_manifest.json` pins three unmodified releases -
   WordPress core 7.1.5 (3 783 files), Contact Form 7 6.2.6 (218), Joomla core 6.2.1 (9 826):
   URL, version, size, SHA-256, licence, file counts. `tools/fetch_clean_corpus.py` fetches
   them (the only action that touches the network; the host allowlist is code, not manifest
   data; the cache lives outside the checkout and a cache inside it is refused) and unpacks
   them **with the updater's own zip guards** - `safe_extract_zip` gained a `keep` predicate
   and `download` a `ua` parameter, rather than the corpus growing a second copy of the
   security-relevant paths. `tools/check_fp_budget.py` is the gate: HIGH findings are a
   *named list with no tolerance* ("5 HIGH" does not distinguish the same five from five
   different files), MEDIUM/LOW carry +10 % ceilings, and a corpus whose digest, version or
   file count moved is refused as "the corpus moved" rather than reported as a rise in false
   positives. What the corpus showed, recorded rather than buried: on **unmodified WordPress
   core** the scanner reports 5 HIGH verdicts - `wp-includes/user.php` (`wp_authenticate()`
   reading `$_POST['pwd']`), `wp-admin/setup-config.php` (the installer writing
   `wp-config.php`), `wp-admin/includes/file.php` and `wp-includes/functions.php` (the core
   file API), `Text/Diff/Engine/shell.php` (named that, and calls `shell_exec`) - each named
   in `high_detail` with the signature that produced it; both READMEs now tell a user what a
   HIGH on a core file means. CI gained an `fp-corpus` job, deliberately `workflow_dispatch`
   only: 73 MB of GPL vendor code from two CMS vendors belongs in a run a person starts, and
   this repository has no cron by decision. Only the manifest is committed - the archives are
   GPL-2.0-or-later, and the plugin entry states honestly that no upstream integrity anchor
   exists for it (api.wordpress.org answers 404 for plugin checksums) so the pinned digest is
   ours. 45 tests in `tests/test_clean_corpus.py` (zero sockets), plus the manifest↔budget
   contract and the job's shape in `tests/test_ci_and_bench.py`.
- **A signature channel can now survive a key rotation: `minisign_pubs`.** A source pinned
   exactly one minisign key, so replacing it meant every install re-pinning *before* the first
   package signed with the new key appeared - a rotation with a blackout rather than a ritual.
   `sources.json` also accepts a list now (`minisign_pubs`, or `minisign_pub_files` for `.pub`
   files): the signature's key id must be one of the pinned keys, and the bytes are verified
   with the key that actually signed. Rotation becomes two entries in the list, packages
   signed with the new key, and then deleting the old entry - which is also the revocation; a
   refusal names the rejected id together with the trusted ones, so the message is readable
   after the fact. What deliberately did **not** happen: no key ever enters the list from the
   network - neither an "auto-update" nor a rotation record signed by the old key - because an
   anchor that a downloaded file can replace is not an anchor. `MAX_PINNED_KEYS = 8` (a
   rotation is two keys, nine is a collection), a bare string where a list belongs is refused
   with a pointer to `minisign_pub`, the same key pinned twice is one key, and an empty list
   means "no key" to `--require-signature`. Single-key configs behave exactly as before: not
   one existing signature test needed editing. 8 tests in `KeyRotationTest`.
- **The Joomla VEL licence question is answered "we take it" (documentation; no code
   changed).** The feed states its own licence inside its body as "GNU/GPL" - a code licence
   applied to a list of facts - and that open question is why the Joomla contour had been
   left half-finished. Decided 2026-11-29: a `vulnerabilities.json` built from an answered
   review sheet may be published, as long as every entry keeps its `source: "joomla-vel"`
   (the field is part of the record the reports and the GUI carry, so the source travels with
   the data) and whoever publishes it names the feed. What we never do is mirror the feed,
   commit the cache or ship a dump - the same line that removed WPScan from this project.
   What GPL means for a factual list stays openly unsettled: `THIRD_PARTY_LICENSES.md` and
   `docs/ACCEPTANCE_TZ_v2.md` §8.7 say that instead of inventing a position.
- **The `meta` schema in the specification was struck, not implemented (documentation
   only, no behaviour change).** TZ v2 §6.3 promised six mandatory `meta` fields on every
   rule, a linter (`tools/check_rules.py`) to demand them, and the rule "confidence below
   `medium` cannot exceed MEDIUM". The engine has always read only `severity` and `score`
   from `meta`; and `confidence` in this project is a property of a *verdict* (did the
   version get read?), so promoting it to a property of a *rule* would move the weight of a
   finding from the signature into a questionnaire attached to it. The owner chose to strike
   the section rather than pick a half-version (`docs/ACCEPTANCE_TZ_v2.md` §8.5–§8.6): the
   linter is not written, the six fields stay optional metadata the engine does not read,
   and no rule that compiles today became illegal. A maintainer who wants their own pack
   disciplined may hang a linter on it; the public contract no longer promises one.
- **The local vulnerability database grew a `covers` field: schema 2 → 3.** A database
   that never held Joomla and a Joomla site that happens to be clean used to print the
   same thing, because "which CMSes does this file judge?" lived only in the file's own
   `_readme` - prose the engine never reads. Schema 3 answers it as data: `covers` names
   the (cms, kind) pairs the build really filled (for WordPress the kinds whose cache is
   full, for Joomla exactly the kinds a human answered in the review sheet - VEL declares
   no kinds of its own, so anything wider would be invented here). The scanner now
   connects that claim to the inventory it is auditing and says the gap out loud -
   `joomla/component (2 component(s)) and joomla/core (1 component(s)) get no verdict from
   it, and no verdict is not the same as a clean one` - in the same notes the GUI shows.
   **Schema 2 files still load**: a file written before the field cannot be asked for a
   promise it never made, so an entry-carrying schema-2 database gets one honest line
   saying it cannot say. A `covers` that cannot be parsed is read as "no declaration" and
   named in the problems rather than quietly reinterpreted. Seven tests in
   `CoverageTest` plus the two build assertions in `tests/test_build_audit_db.py`.
- **`--fetch-kev`: the free source stopped paying for the expensive one's absence.**
   The CISA KEV catalog is CC0, needs no key and costs nothing, but it could only be
   refreshed inside `--fetch`, which refuses to start without the WPVulnerability bulk
   key - so the decision to decline that key had silently cut off a second source that
   never asked for anything. KEV now has its own action: one file in the cache, resumable,
   exit 3 when the feed fails, and the WPV path still pulls KEV along so the familiar
   one-command build is unchanged. Four tests (`KevOnlyTest`): the refresh works with no
   key in the environment at all, it sends exactly one request and that request is to
   cisa.gov, a cached catalog is reused until `--refresh`, a refused feed writes no
   half-file, and the action never reads `WPV_APIKEY`.
- **A second benchmark record, on Linux: `benchmarks/reference/py311-wsl2-docker-php10k.json`.**
   Until now the +30 % of TZ §9.3 rested on one file from one Windows desktop. The new
   record scanned the *same* corpus (seed 20261128, 10 000 files, 192 224 177 bytes),
   with the same six-rule package and the default budget, on Python 3.11.18 / glibc 2.41 /
   kernel `6.6.114.1-microsoft-standard-WSL2` inside a `python:3.11-slim` container under
   Docker Desktop with 2 vCPU and ~4 GB: baseline 32.93 s, cold 29.09 s, warm 31.62 s, so
   `cold/baseline = 0.8834` and `warm/baseline = 0.9602`, both inside the budget - and
   `peak_rss_source: proc_tree`, which means the `/proc` branch of the memory sampler
   (VmHWM/RssAnon, where the Windows record can only say `psapi_tree`) is now backed by
   numbers instead of by reading the code. Stated as plainly as measured: this is a second
   *operating system*, not a second *machine* - same cores, two of them - so the two
   records' `files/s` are not comparable and nothing in the repository reads "Linux is
   faster" out of them; a run on a real Linux box stays desirable and blocks nothing.
   `benchmarks/README.md` gained the recipe (`docker run`, the CI rule package, the manylinux
   wheel) and the sentence about why the corpus must live inside the Linux machine rather
   than in a mounted Windows folder, where one would measure Docker's file sharing.
- **The offline audit database stays self-service, as a decision rather than a gap.**
   The owner declined to buy the WPVulnerability bulk key (sponsor-issued, from
   1,200 €/year), so this repository ships the generator and no database, and holds no
   key. What that promises, stated instead of left implied: an offline CVE audit reports
   `0 entries` and says so; `--online` is the working path and needs no key, because the
   service's per-component endpoints are open; no `--update-audit` channel is built, since
   there would be nothing to deliver. Recorded in `docs/OPEN_QUESTIONS.md` #16 together
   with one consequence of the refusal that is easy to miss: the CISA KEV overlay - the
   only source in this contour that asks for neither money nor a key - cannot be
   refreshed today, because `--fetch` demands the bulk key before it reaches the KEV
   catalog. Giving KEV its own step is a separate small decision.
- **A fact about WPVulnerability's bulk key, corrected against the source.** The
   repository said the `/all/` key is free. It is not: the service's own announcement of
   2022-10-04 states the key "will be offered to those who sponsor the project", and its
   sponsorship page prices the package "Variable / Voluntary. From 1,200.00 € / annual".
   There is no registration form anywhere (checked: the FAQ, the service's OpenAPI
   document, and a content search of the site itself).
   So a full `--fetch` of the offline audit database is a purchase decision, not a
   setting - and README, `docs/README_RU.md`, `docs/OPEN_QUESTIONS.md` #16 and the
   tool's own docstring now say that instead of implying a signup page exists. The public
   per-component endpoints (`/plugin/{slug}/`, `/theme/`, `/core/`, infrastructure) need
   no key at all: `--online` audits are unaffected, and a bogus key answers `403` with
   `error: 1` (verified 2026-11-29).
- **The release ritual became a command: `tools/make_release.py`.** Up to v3.4 the
   bundle zip and its `sha256sums.txt` were assembled by hand, which is exactly how a
   file README promises can lag the release it belongs to. The tool builds from a
   **ref** (`git archive`), not from a working tree: the same tag gives the same bytes
   whenever anyone checks them, one timestamp for every entry, and the sums file is
   written in the format every release of this project carried - one line,
   `<sha256><two spaces><name>`, LF. A path the tag does not contain **refuses the
   build** instead of shipping a quietly thinner bundle, `--verify` re-checks a built
   zip against its sums, and `--upload TAG` (calling `gh release upload`) is the only
   step that touches the network. The release itself - title, notes - stays a human
   act. Tests: byte-for-byte reproducibility, the sums-line format, the refusal, the
   changed byte that must not verify, and that the tool imports nothing third-party
   and no HTTP client at all. The first run of these tests taught the repository's own
   lesson again: the `python:3.6-slim` / `3.8-slim` containers of the floor jobs mount
   the checkout but ship no `git`, so asking that probe must answer "skip" instead of
   raising out of a class decorator - and the two properties that need no git (allowed
   imports, the declared file list) now run on every leg rather than hiding behind the
   skip.
- **`.github/dependabot.yml`: the project's own supply chain gets a policy (TZ v2
   §9.2, the open point the acceptance act left as item 8).** Everything CI touches is
   pinned - actions by 40-character commit with the version in a comment, the floor
   images by digest - and a pin nobody maintains rots quietly (one comment already
   lied: `# v7.0.1` beside the v7.0.2 commit). Dependabot now opens one small PR per
   bump for `github-actions`, `docker` and `pip` **scoped to `requirements-dev.txt`**.
   `requirements-optional.txt` is deliberately not handed to a bot: it holds the lowest
   versions promised to a user, and moving those is a decision, not an update. Grouped
   updates and `ignore:` blocks are refused by test, because reviewing one of these PRs
   is checking that the SHA and its `# vN` comment moved together.
- **Tests for both** (13 new): the bundle carries `engines/` and the five tools and
   leaves out `tests/`, `benchmarks/` and `.github/`; the dependabot file names exactly
   the three ecosystems, caps each queue, schedules each one weekly, and keeps its hands
   off the promised floors.
 - **`tests/harness.py` stopped leaving GUI servers behind.** `Gui.start()` waits for
   `/api/ping` on the port the test *asked for*, so a server that had to move elsewhere made it
   raise after its 40-second wait - and because the raise happens inside `__enter__`,
   `with h.Gui(home) as gui:` never ran `__exit__`. Windows reserves wide port ranges on one
   operator's machine (the GUI's own default 8765 cannot be bound there at all), so this is not
   hypothetical: one run ended with 34 orphaned servers, each holding a port for the rest of the
   session, and the next run fails for reasons that have nothing to do with what it tests.
   `start()` now ends the child it could not reach and names the port the server really served;
   `stop()` posts `/api/shutdown` to the port the banner reported instead of the one that was
   requested, since asking the requested one could only reach another test's GUI; the kill step
   ends the whole tree, so a scan job that was still running goes with its GUI instead of
   becoming the next orphan; `_reap_guis()` clears whatever is still alive at interpreter exit.
   The same leak - `communicate(timeout=…)` raising without killing - is closed in
   `test_gui_port.GuiProc.run_once`, in `test_gui_doctor.run_doctor`, and in the two long runs of
   `test_ci_and_bench.py`, one of which waits 1800 seconds for a benchmark. Test:
   `AbandonedStartupTest` - a GUI that never answers the requested port is not left running.
 - **The first version of that test was wrong, and only Linux said so** (run 46317600923: 3.6, 3.8
   and the coverage job all reported `RuntimeError not raised`). Its fixture held the requested
   port with a socket that was bound but never `listen()`ed on: on Windows the GUI's bind there
   is refused, while on Linux two `SO_REUSEADDR` sockets may share an address while neither
   listens - so the GUI took the port, answered the ping, and the test proved nothing on the
   platform it most needed to prove it. The fixture is now a real listener that closes every
   incoming connection at once: no takeover is possible anywhere, and the harness's ping fails
   immediately instead of sitting out its own 60-second timeout.

## v3.4 — 2026-11-29
- **The Russian reference stopped lagging the English one, and CI now watches it.**
   `docs/README_RU.md` had never described starting the GUI at all, so
   `--port`, `--no-browser` and `--self-test` existed in English only, and
   `--sarif` had been missing since the day it was added. The file gains a
   "Графическая версия: запуск и параметры" section (fixed port 8765 and the
   100-port fallback, exit codes 1 and 2, the excluded-range command on Windows,
   what `--self-test` looks at) and the SARIF row in the report table. The
   release test that asks "is every flag documented" now reads **both** files -
   the Russian one is a reference, not a summary, and that is now enforced.
- **Three small defects found by the acceptance review, and the tests that were
   missing around them.**
  * `csv_safe()` looked only at the first character of a cell, so ` =cmd|...` -
    a formula with a space or a tab in front of it - reached the CSV report
    unquoted. Excel and LibreOffice strip that whitespace before deciding what a
    cell is, so it is the same attack; the check now looks at the first character
    that is not a blank, a tab or a control character (CWE-1236, TZ v2 §10).
  * A symbolic link with a `.yar` extension was compiled like any other rule
    file, so the rules that ran could be files nobody had put in the rules
    folder. Symbolic links are now never compiled - neither as the `--yara-rules`
    path nor as an entry of it - and every file not taken is printed, because
    this scanner does not drop inputs silently (TZ v2 §6.4 asked for the test).
  * The "manifest larger than N bytes" refusal in the inventory was unreachable
    code: the reader truncates to the limit, so an oversized Joomla manifest was
    reported as "XML is not parseable" and sent the reader hunting for broken XML
    instead of a big one. The reason is now the truth.
  * `actions/upload-artifact` was pinned once as `# v7.0.2` and once as
    `# v7.0.1` for the same SHA; the tag is v7.0.2 (checked against the
    repository's tag list). The whole point of pinning is that the comment is
    true.
- **The test gaps the acceptance review listed under TZ v2 §6.4, §7.7 and §8.6
   are closed (20 tests).** The updater's partial-update exit code 3 is now
   asserted through `main()` with argv, not only in-process (v1 always exited 0,
   which is the failure TZ v2 §7.6 exists to prevent); the rule-file limits
   (256 files, 8 MiB) have tests; a worker with `--workers 2` is proven to build
   its own YARA engine; a baseline match is proven to answer before the content
   engines are asked, with the contrast case so the test cannot pass for the
   wrong reason; the `.yarac` key is proven to change when a rule is removed and
   when `yara-python` is a different build; an engine that throws costs one file
   and not the run; an audit finding now has a SARIF test (`ruleId` = CVE-ID, a
   site-relative `uri`, never an absolute path); and CSV/XLSX formula injection is
   tested through a real report, including that the XLSX never emits a formula
   cell.
- **Joomla's own core is now audited as a component.** `--audit-cve` injected a `core`
   component for WordPress only, so a local entry about Joomla itself could never be
   reached by the join key `(cms, type, component)` no matter what the database held:
   every Joomla site had a blind spot named Joomla. The inventoried Joomla version is
   now carried into the audit as `core`/`core` (reported path `libraries/`), and it
   appears only when a version was actually read — there is no verified online source
   for Joomla (OPEN_QUESTIONS #12), so unlike WordPress it is never asked of a service,
   and a row that could only say "version unknown" would be noise. A version file an
   attacker modified downgrades these verdicts to `medium`, as it does everywhere else.
- **The offline database builder learned the Joomla contour (OPEN_QUESTIONS #12, #16).**
   `--fetch-joomla` reads Joomla's VEL feed, `--joomla-worksheet` writes it as a
   tab-separated review file, `--import-joomla` caches the answered rows. The feed is
   deliberately not an importer: probed 2026-11-29 it gives one reported version per
   advisory, a CVE for 49 of 463 items, and never the extension folder the inventory
   joins on — so `include`/`type`/`component` are left EMPTY for a human to fill, and
   the importer refuses out loud (exit 3) any row whose folder name or version is not
   usable. A reported version becomes a point range, so a Joomla entry claims the
   version named and not everything older. `--only wordpress,joomla` narrows a build by
   name and refuses a family whose cache is empty, and a one-sided database prints
   `COVERAGE:` and says in its own `_readme` what it does not judge, because a database
   that checks nothing looks exactly like one that found nothing. One quirk recorded for
   whoever automates this: `extensions.joomla.org` answers 403 to any `User-Agent`
   containing "backdoor", so the builder names itself plainly to that host alone
   (`AuditClient` grew an optional `user_agent`; the scanner's UA is unchanged).
- **Offline vulnerability-database builder: `tools/build_audit_db.py` (OPEN_QUESTIONS #16).**
   `--audit-cve` has had a format and no way to fill it. The builder is a maintainer tool
   (never part of the bundle) with the two sources whose terms allow it: the **WPVulnerability**
   API, whose vulnerability data is CC0 1.0, and the **CISA KEV** catalog, also CC0 1.0, used
   only as the `kev` flag. WPScan's database is used nowhere — its terms forbid storing it.
   `--fetch` (the only network action, resumable) pulls the `/all/` indexes, the answer behind
   every component and the KEV catalog into a cache; `--build` works offline from that cache and
   translates the service's `version_compare` bounds into schema-2 ranges exactly as stated
   (`max_operator: lt` → `fixed`, `le` → `last_affected`; an unparseable bound skips the entry
   with a reason instead of guessing). A failed fetch or an `error: 1` answer refuses the whole
   build — a database missing components silently looks like a safe web — unless `--allow-partial`
   says so knowingly (exit 3). Every build ends by handing its own file to `vuln_engine`'s loader
   and by checking it against that engine's own size and entry caps, and the same cache plus
   `--generated` yields the same bytes. The `/all/` key is personal per the service's terms:
   it lives in the environment, is masked in output, and a test proves no cache file or built
   database contains it. The database itself is still not shipped: filling it takes the owner's
   key, and an empty one says so.
- **The updater's host allowlist did not know GitHub's current release-asset CDN.**
   GitHub answers `github.com/…/releases/download/…` with a 302 to
   `release-assets.githubusercontent.com`; `StrictRedirect` refused the hop — exactly
   what it must do for any host it does not recognise — and the FIRST real download of
   the project's own signed package (#13) came back as a refusal. The redirect target
   was probed the same day and added to `ALLOWED_HOSTS`; a test pins the real hop
   (a look-alike host stays refused). `objects.githubusercontent.com` remains allowed:
   it is the older asset CDN name and both spellings still appear in the wild.
- **Rule-package publication tooling: `tools/publish_rules.py` (OPEN_QUESTIONS #13).**
   The project's own signed channel gets its publisher side: identical rules always pack
   into a byte-identical zip (sorted members, fixed timestamps), so a published sha256
   depends on the rule content alone and not on when the package was packed; the zip
   layout is what `updater.py` unpacks, and a test installs a freshly built package
   through the updater's own bundle channel so the two ends of the channel cannot drift
   apart. The tool never sees key material: signing shells out to the real `minisign`
   (which asks for the key password itself), and uploading shells out to
   `gh release upload` — the only network step, and only when `--upload TAG` names an
   existing release. An unsigned upload is refused by default, and rebuilding over
   DIFFERENT bytes drops the stale `.minisig` so a signature can never accidentally ride
   along with bytes it does not cover. The printed `sources.json` entry is a template:
   the key stays a trust anchor a human pins by hand. The key ceremony, the first
   signed release and the remaining channel decisions stay with the owner (#13).
- **SARIF reports are now actually SARIF.** `--sarif` documented itself as SARIF 2.1.0
   while two of the properties it wrote do not exist in that format: a run announced its
   scanned folder as an `originalUriBaseInfos` list instead of the `originalUriBaseIds`
   mapping, and each `artifact` carried `uri`/`uriBaseId` directly rather than inside its
   `location`. GitHub's code-scanning ingest was the first validator to read the file and
   said so, precisely, when the upload step (below) ran for the first time. The emitted
   document now validates against the Oasis JSON schema - checked locally against two
   sample reports, one clean and one planted with findings - and the report tests assert
   the contract the validator enforces: a base declared in the mapping for every
   `uriBaseId` a location or artifact references.
- **CI: the self-scan's code report now reaches the repository's Security tab.** The
   code gate's SARIF is uploaded by `github/codeql-action/upload-sarif` (commit-pinned,
   category `scan-backdoors-self-scan`); `security-events: write` belongs to the self-scan
   job alone, and a meta-test keeps it to that one job. A schedule remains deliberately
   off with `workflow_dispatch` as the named substitute - OPEN_QUESTIONS #17 and #18 are
   recorded as decisions, not defaults.
- **GUI: the legacy data migration now follows the settings even when the machine spells
   paths in Windows' short form.** On startup the browser GUI moves what older versions
   left next to the scanner (`whitelist.txt`, `joomla-baselines`) into the data folder and
   re-points `whitelist_path`/`baseline_dir` at the new place. The re-pointing compared
   strings: the settings value was run through `os.path.abspath`, which keeps a path exactly
   as it was typed - short 8.3 token for the profile folder and all (GitHub's Windows
   runners spell TEMP that way) - while the moved-from
   folder had been computed with `Path.resolve()`, which expands the short form. On such a
   machine the files moved and the settings were left pointing at paths that no longer
   exist: the whitelist and the baseline quietly stopped applying. Both sides of the
   comparison are resolved now, and a `relative_to` replaces the string prefix test. This
   was the first CI failure that was a bug in the shipped code rather than in the suite -
   and the third run's failure message, carrying the served settings and both path
   spellings side by side, is what named it.
- **The first CI run reported, and the report was read** (follow-up to Sprint 4, run #17 of
   2026-11-28). GitHub executed the workflow for the first time: the self-scan job was green,
   the coverage gate measured 77.3 % / engines 91.0 % / scanner 80.7 % on the runner - and
   five failures appeared that no local machine could produce, all in the suite and the
   benchmark tool, none in the shipped code:
   * `test_data_paths.GuiMigrationTest` compared `os.listdir` output as an ordered list -
     ext4 and NTFS answer in different orders; both sides are sorted now. The same test's
     settings assertion looked like a race and was first treated as one (poll with a
     deadline) - the third run proved it was never timing but the short-path bug described
     above, which only a Windows runner's environment exposes.
   * `test_compat` classifies imports against `sys.stdlib_module_names`, which only exists
     on 3.10+: on the 3.8 floor image the module-level guard failed `cms_api.py` for
     `import hashlib`. It now degrades on older interpreters exactly as its sibling test
     already did.
   * `test_release` crashed at import inside `python:3.x-slim` (a `.git` folder is mounted
     in, but the image has no git binary); the helper now reports "not a checkout" when git
     cannot be started, and the `.gitignore` test skips when it truly needs git.
   * `test_gui_ai` built its fake AI server on `http.server.ThreadingHTTPServer`, a 3.7
     name, in a suite that must also run on the 3.6 image - written out as
     `ThreadingMixIn + HTTPServer` (which is what that class is) with `daemon_threads`.
   * `benchmarks/bench_scan.py` runs its scans with a scratch folder as cwd, so the
     workflow's relative `--yara-rules bench-rules` pointed at a folder that no longer
     existed from the child's seat. Paths the operator typed are now resolved to absolute
     in `main()`, where the operator's cwd is still the right one to resolve them against.
   The CI counts also gained an explanation rather than a fix: without `yara-python` the
   suite collects 30 fewer tests because `test_updater`'s real-compilation cases are defined
   only when the engine is importable - which is exactly why the job prints which optional
   engines the suite can see before it runs.
   The first CI did not go green in one go and the trail is in this changelog on purpose:
   runs #17-#19 failed, each failure naming the next bug (five in the suite and the
   benchmark tool, one in the shipped GUI - the short-path migration above), and run #20
   of 2026-11-28 was the first fully green pass of all eleven jobs: the two floor images,
   six matrix legs, lint + bandit + the coverage gate measured on the runner (77.3 % total,
   91.0 % engines, 80.7 % scanner), the benchmark and the repository self-scan.
- **Development, CI and measurement** (TZ v2 Sprint 4). Nothing in this entry changes what
   the tools do: no command-line flag, report format, exit code, GUI setting or quarantine
   behaviour is touched, and a default scan is byte-for-byte the run it was before.
   * `.github/workflows/ci.yml` rewritten. The suite runs on Linux and Windows on Python
     3.11 and 3.13, **with and without `yara-python` installed** — the leg with nothing
     installed is where the project's central promise is actually checked. The whole suite
     then runs again inside the real `python:3.6` and `python:3.8` images, pinned by
     digest, because "3.6+" is a claim about an interpreter a newer runner cannot emulate.
     A quality job runs `ruff`, `bandit` and the coverage gate; a self-scan job runs the
     scanner over this repository itself and publishes the SARIF (the gate is over the
     code: our own changelog quotes the markers the scanner hunts for, so scanning the docs
     would be a report, not a gate); a benchmark job exercises `benchmarks/bench_scan.py`.
     Actions are pinned to commit SHAs (each read from that action's own repository on
     2026-11-28 — `actions/checkout` v7.0.1, `actions/setup-python` v7.1.0,
     `actions/upload-artifact` v7.0.2), the workflow asks for `contents: read` only, uses no
     secrets, and has no `schedule:` trigger (see `docs/OPEN_QUESTIONS.md`).
   * `ruff.toml` is the lint policy for `src engines tests tools benchmarks`: the selected
     rule families are the ones that found something, every exception carries a written
     reason, and the Python 3.6 floor stays `tests/test_compat.py`'s job rather than the
     linter's. Bringing the tree clean found real defects, now fixed: unused locals and
     imports in `engines/inventory.py`, `engines/vuln_engine.py` (a `item = worst`
     assignment that fed nothing), `engines/versions.py` (a `math.isnan` guard that could
     never be reached), `engines/yara_engine.py`, `src/updater.py`, `src/scan_backdoors.py`;
     closures over a loop variable in the restore path of `src/clean_malware.py` (the files
     a manifest rollback touches) now bind the value they were written for.
   * `tools/coverage_run.py` measures coverage over the whole family of processes the tests
     spawn. The usual `coverage run -m unittest` recipe traces the parent only, and this
     suite launches the CLI, the GUI, the cleaner and the updater as separate processes: the
     same tests measured 43.9 % one way and 77.3 % the other, with `src/clean_malware.py`
     and `src/scan_backdoors_gui.py` reading exactly 0 % while their end-to-end tests pass.
     The CI gate is per module — `engines/` (90.8 %) and `src/scan_backdoors.py` (80.4 %)
     each at 70 % as TZ §9.1 asks, plus the total (77.3 %) — rather than one average a
     well-tested corner could pay for. `docs/ARCHITECTURE.md` explains both traps.
   * `benchmarks/bench_scan.py` (with `benchmarks/README.md` and `benchmarks/reference/`)
     puts the +30 % budget of TZ §9.3 on an exit code: it scans the same generated tree
     without and with a rule package, cold and warm for the `.yarac` cache, reports
     files/second and the peak RSS of the *whole process tree* under the name of the
     facility that produced it, and refuses to read a ratio between runs that scanned
     different numbers of files. First reference record (10 000 PHP files, 183 MB, Python
     3.11 on Windows): the rule engine cost 0.91 of the baseline wall clock both cold and
     warm — the engine is not what makes a scan slow.
   * `requirements-dev.txt` pins the three development tools (coverage 7.17.5, ruff 0.17.6,
     bandit 1.9.4) and records each package's own `requires_python`, which is stricter than
     the shipped code's floor; `THIRD_PARTY_LICENSES.md` records what is not ours and where
     each licence fact was read (yara-python Apache-2.0; cryptography Apache-2.0 OR
     BSD-3-Clause; the minisign fixtures cross-checked against `jedisct1/go-minisign`, MIT)
     — nothing third-party is vendored here, so there is no redistribution to licence;
     `docs/ARCHITECTURE.md` describes the pipeline as the code runs it, the trust
     boundaries, the process model and what the coverage number does not see.
   * Tests: `tests/test_yara_check.py` (the rule linter's contract — one JSON object on
     stdout, one exit code per outcome, a folder with a broken rule must not look like a
     folder with no rules, `include` refused, and without the library it exits 2 rather than
     reporting a clean pass), `tests/test_pipeline_core.py` (the report writers, the exit
     codes and the startup refusals asserted in-process, where a failure can be read),
     `tests/test_ci_and_bench.py` (the workflow as data: SHA pins rather than tags, digest
     images, `contents: read`, no secrets, every directory that holds code inside the gate —
     plus the benchmark's record format, its budget verdict and its refusal to compare unlike
     runs).
- **CMS audit** (TZ v2 Sprint 3): three new passes over *what is installed* instead of what is
   inside a file, all off by default so an ordinary scan is byte-for-byte what it was.
   `--inventory` lists the CMS and its components (WordPress core/plugins/mu-plugins/themes,
   Joomla version/extensions) with only the version each component *declares*; a component
   without one is reported as unauditable, never as clean. `--check-integrity` compares WordPress
   core files with the official checksums from `api.wordpress.org` and turns a modified core file
   or a PHP file the release does not ship into an ordinary `[CRITICAL]` finding on that file
   (a missing file is reported in the integrity section - there is nothing to quarantine;
   `readme.html`/`license.txt`/`wp-config-sample.php` are translated by distributors and never
   suspicious; plugins and themes have no upstream checksums, so they have no reference file).
   `--audit-cve` reports the known vulnerabilities of the inventoried components from a local
   database (`--vuln-db`, JSON schema 2, shipped empty on purpose) and - with `--online` - from
   `api.wpvulnerability.com`; they are a section of their own in every format (JSON
   `vulnerabilities`, `Vulnerabilities` sheet in XLSX, a separate `<report>-vulnerabilities.csv`
   next to the findings CSV - never a block inside it, because that file is parsed by the GUI and
   by other tools as findings, SARIF results with `ruleId` = CVE)
   and are never offered for quarantine or delete. `--online` is what opens the door: it says
   before the first request that the WordPress version and the component slugs/versions leave the
   machine, works over HTTPS to two pinned hosts with a redirect re-check, a per-run request
   budget and a 24-hour cache in the data folder, so the next run of the same site is offline;
   without it the report states what could not be checked. A CVE changes the exit code only with
   `--fail-on {critical,high,medium}` (code `4`), and never when the verdict was undecidable.
   If the integrity pass flags the file the CMS version was read from, all verdicts in that run
   drop to low confidence - a hacked site can lie about its version. In the GUI the audit is four
   ticks in a new *5. CMS audit* card (all off by default; the network is a separate tick) and the
   answers go to a fourth bottom panel tab **Vulnerabilities** - component, version, CVE, CVSS,
   severity, KEV, fixed-in, confidence, source, sortable and KEV-filterable - where no file action
   is offered at all: the verdicts have no checkbox and Quarantine/Delete/Mass cleanup do not reach
   them. Hostile manifests are parsed
   under size caps with `DOCTYPE`/`ENTITY` refused, no site PHP is executed, symlinks are not
   followed and nothing is written into the site. New engines: `engines/versions.py`
   (PHP-style version comparison, no false "not affected"), `engines/inventory.py`,
   `engines/cms_api.py`, `engines/integrity_wp.py`, `engines/vuln_engine.py`; tests:
   `tests/test_versions.py`, `test_inventory.py`, `test_cms_api.py`, `test_integrity_wp.py`,
   `test_vuln_engine.py`, `test_audit_cli.py` (which traps `socket` to prove a default run and an
   audit without `--online` never reach the network) and `test_gui_audit.py`.
- Signature updates can now be verified by **who published the package**, not only by
  "the bytes did not change": `updater.py` checks the [minisign](https://github.com/jedisct1/minisign)
  format (Ed25519) against a public key pinned in `sources.json` (`package_source.minisign_pub`,
  or `minisign_pub_file` / per-upstream `minisign_pub`), looking for `<url>.minisig` next to the
  package or at `signature_url`. Both of minisign's algorithms are understood (`Ed` signs the
  file, `ED` signs its BLAKE2b-512), the signature's key id must be the pinned one, and both the
  file signature and the global signature have to verify - a signature that is present and wrong
  is a refusal, never a downgrade to the hash. `--signature FILE` brings the same property to an
  offline `--update-from-bundle` install. Checking uses the optional `cryptography` package
  (`requirements-optional.txt`), imported inside one function and only when a source pins a key:
  without it the updater keeps working by pinned sha256 and says so - `Signature NOT checked: …`
  in the output, `"signature": "not-checked"` in the manifest - while `--require-signature`
  refuses instead of falling back. `--status` reports `signature`, `key_id` and
  `signature_library`; the GUI's Engines card shows "signed by minisign key …" or warns that the
  pinned signature went unchecked. The `minisign` binary is never executed; the format handling
  is tested against signatures the real `minisign` produced (fixtures from its author's reference
  port, jedisct1/go-minisign). Key generation and publication remain the owner's decision
  (OPEN_QUESTIONS #13) - `minisign -G` / `minisign -S`, recipe in the README.
- One data folder (OPEN_QUESTIONS #3): everything the tools keep between runs now lives in
   `$SBD_DATA_DIR` (or `~/.scan_backdoors`) - the `.yarac` rule cache (`<data>/yarac`),
   the whitelist the GUI appends to (`<data>/whitelist.txt`), the Joomla baseline cache
   (`<data>/joomla-baselines/`) and the installed signature releases. Nothing is written
   next to the code or inside a scanned site any more. What older versions kept there is
   moved into the data folder once, and nothing is merged or deleted while doing it: the
   GUI moves `whitelist.txt` and `joomla-baselines/` on startup and updates its own
   `whitelist_path`/`baseline_dir` settings, the scanner moves a rule cache left in the
   temp folder before its first YARA scan, `joomla_baseline.py` a cache left next to
   itself; when the destination already exists the old copy simply stays where it is (a
   missing baseline is downloaded again, a missing cache is rebuilt). `--yara-cache` and
   `--out` keep their meaning and still override the location - no flag changed shape.
   Tests: `tests/test_data_paths.py`.
- Signature updates (TZ v2 Sprint 2): a new shipped tool, `src/updater.py`, installs
  YARA rule packages for the optional engine and nothing else. Trust model: a rule set
  becomes active only as a whole and only after checks - download (HTTPS only, host
  allowlist, every redirect re-checked, streamed with a hard size cap) → the pinned
  archive sha256 → safe unpacking (only `.yar`/`.yara`/license files, no `extractall`,
  zip-slip / absolute-path / symlink / compression-bomb guards, nothing written outside
  the staging folder, which lives on the same filesystem as the target) → every rule
  file compiled in a separate `engines/yara_check.py` subprocess with its own timeout →
  the release directory moved into place with one `os.replace` → the `ACTIVE` pointer
  switched and the manifest rewritten atomically (tmp + fsync + `os.replace`). Nothing
  that is downloaded is executed. Channels: `--update-signatures` (the project's own
  package, URL+sha256 pinned in `sources.json`), `--update-from-bundle FILE` (offline,
  same checks, the package manifest must declare every rule file), `--update-from-upstream`
  (only sources pinned to a full 40-hex commit SHA **and** a pinned archive sha256 - a
  branch is refused before any request; one merged release from all sources, a failing
  source carries over the rules it contributed instead of erasing them, exit `3`
  PARTIAL), `--rollback-signatures`, `--status`, `--rules-path`. A package nothing can
  verify is refused unless `--allow-unverified` is passed, and is then recorded
  `"verified": false`; signature schemes (minisign/cosign) are not implemented yet.
  Data lives in `$SBD_DATA_DIR` (or `~/.scan_backdoors`): `signatures/{releases,ACTIVE,
  manifest.json,sources.json}` plus a rotating `logs/updater.log` with secrets masked
  and external strings sanitized (no log injection). Exit codes: `0` / `1` config /
  `3` partial / `4` verification-or-network failure (the previous release stays
  active). GUI: `GET /api/signatures/status`, `POST /api/signatures/update`,
  `POST /api/signatures/rollback` (no client-supplied paths or URLs - the sources are
  updater's own config; the work runs as a background job like the baseline fetch), the
  Engines tab shows the active package with *Update signatures* / *Roll back*, and a
  scan automatically receives `--yara-rules` for the active release when the installed
  scanner understands the flag. Tests: `tests/test_updater.py` (URL policy, strict
  redirects, log masking/sanitization, safe unpacking attacks, download limits, the CLI
  contract, upstream sync against a fake downloader - no test opens a socket) and
  `SignaturesTest` in `tests/test_gui.py`; `tests/harness.py` gained `have_yara()`.
- Scanner (TZ v2 Sprint 1): an optional YARA rules engine behind a new first-party
  `engines/` package (`base_engine.py`: ScanCtx + BaseEngine returning
  `(hits, gap_reasons)`; `yara_engine.py`: optional yara-python, imported lazily).
  `--yara-rules FILE_OR_DIR` compiles rule files per file (a broken file is reported
  and skipped, the rest keep working), refuses `include` directives, binds the
  externals `file_name`/`extension`/`path`/`folder`/`file_size`/`cms`/`wp_root`/
  `joomla_root`/`rule_language` per file at match time, and caches the compiled set
  as a content-keyed `.yarac` (`--yara-cache`, `--no-yara-cache`). A rule hit is a
  signature `YARA: <file>.<rule>`; meta `severity`/`score` map to severities and
  weights, a rule without meta is never more than `[WARNING]`. A file that runs up
  to `--yara-timeout` (yara-python returns incomplete matches silently) becomes a
  visible scan gap: a `[WARNING]` hit plus `YARA: files scanned / scan gaps` in the
  statistics - never a silent pass. `--no-yara` force-disables the engine; without
  yara-python installed the scanner says so and behaves exactly as before (the
  detection golden master is byte-identical with the engine off). New flags are
  documented in README (EN/RU); `requirements-optional.txt` lists the optional
  dependency. The GUI does not pass the new flags yet (settings schema unchanged).
  Tests: `tests/test_yara_engine.py` (contract sync, wiring, isolation, externals,
  cache self-heal, CLI degradation/end-to-end); `tests/test_compat.py` now holds
  `engines/` to the same Python 3.6/stdlib-only floor and allows only lazy imports
  of third-party modules.
- Tests/tools (TZ v2 Sprint 0, no behavior change): a characterization golden master
  (`tests/test_golden_scan.py` + `tests/golden/planted_scan.json`, re-recorded by
  `tools/record_golden.py`) pins the current detection result of the planted fixture
  (files, scores/verdicts, signatures, lines, sizes, sha256), the exit codes, the
  clean-fixture floor of zero findings, and the invariant that a scan never writes
  into the scanned tree. `tools/fp_measure.py` + `tests/golden/fp_baseline_synthetic.json`
  record the false-positive profile of the clean synthetic corpus (28 files, 0 flagged).
  `docs/RECON.md` maps thresholds/scoring/report fields/whitelist precedence and the
  complete inventory of disk-write locations of all four tools; `docs/OPEN_QUESTIONS.md`
  carries every unverified assumption of the plan.
- Browser GUI: a *Fetch baseline* button next to the *Clean Joomla (optional)* setting. It detects the site's exact Joomla version from its own files (`libraries/src/Version.php`, or `libraries/cms/version/version.php` on 3.x), asks `Download the clean Joomla x.y.z baseline?`, then runs `joomla_baseline.py` as a job - the official Full_Package from the `joomla/joomla-cms` GitHub releases over HTTPS, sha256/version verified, cached under `joomla-baselines` next to the scanner - with the download progress in the Log tab, and fills the setting with the unpacked folder automatically. The GUI itself still performs no downloads: the network work stays inside the standalone tool and runs only after the confirmation. Tests in `tests/test_gui.py` (detection, refusal without a site, the fetch job filling the setting - against a stub fetcher, no network).
- Browser GUI: a baseline check before every scan. Start compares the site's detected Joomla version with the version inside the loaded *Clean Joomla* folder; on a mismatch (or with no baseline at all) a dialog offers *Fetch Joomla x.y.z first* (the scan resumes automatically when the download completes), *Scan without baseline* (explicit consent; the Log states that core files are judged by heuristics only) or *Cancel*. The footer now shows the detected engines of the site - the Joomla core version plus third-party extensions that publish their version (install-manifest `<version>` or a `VERSION` define, e.g. VirtueMart) - the originals one can download freely; bundled core extensions are filtered out. The same information gets a third tab, **Engines**, in the Details/Log panel: every detected engine with its version and an original-loaded mark for the Joomla core (✓ loaded / ✗ the folder holds another version / not downloaded, with the folder path) and a *Fetch baseline* shortcut; the marks stay current as the settings or the fetched baseline change. Tests in `tests/test_gui.py` (modes ok/mismatch/no_baseline/no_engine, engines list, baseline mark in `/api/state`).
- Scanner: `--baseline-dir` pointing at a folder downloaded by `joomla_baseline.py` reuses the sha256 manifest written next to it at download time (`Joomla_<v>.baseline.json`) instead of re-hashing thousands of files; files present in the tree but missing from the manifest are hashed as before, so a hand-edited baseline can never make a modified core file look clean. Tests in `tests/test_baseline_fetch.py`.
- Browser GUI: full visual redesign to match the v3.3.1 dashboard mockup (cyber-dark by design). Self-contained hand-written CSS (no external fonts, no CDN - the strict CSP is unchanged), the user's embedded logo kept in the header, and both themes (dark default / light) persisted per browser with prefers-color-scheme honoured. Header: the Settings / Run-and-results tabs carry line icons (gear, chart), the connection badge is a bordered pill with a pulsing dot, the theme control is a round sun/moon pill (white+amber sun on light, blue moon on dark), the Quit button turns rose on hover. Run tab: a run row (Start scan with a play triangle, Stop with a square that arms rose when a job runs, a 8 px gradient progress bar blue→indigo→cyan with a hairline track, the AI cluster with a flask Candidates button and a rose count badge) and a two-row toolbar (live level chips - active chip solid blue, counts colored per level; a search box with an inset icon and a blue focus ring; an AI select; Reset; a mono right-aligned 'Showing X of Y · hidden as handled: N' counter; and the actions row Show file / Quarantine / Delete from disk (rose-tinted) / Mass cleanup / Select all, each with its mockup line icon). The results table: proportional fixed columns with the signature column absorbing the slack (no min-width, no horizontal scroll at the tab width), a non-uppercase 11 px semibold header with a blue ▼ sort arrow, solid level badges (rose HIGH, amber MEDIUM, slate LOW), mono score (light text) and mono muted line/size, 11 px mono dates, and an AI column rendered as colored text with a leading mark (⚠ threat, ✓ false positive, ? uncertain, ⚠ error, —) instead of filled cells. The details/log panel: below the table on narrow screens (230 px, a 6 px gutter handle with a blue hover glow), in a right column (one third, resizable by the gutter) on wide screens (at least 1100 px), table taking two thirds there. The details pane: full file path with a Copy chip, SHA-256 digest and signature rule cards (mono, signature amber), an AI heuristic verdict box tinted by the verdict (rose/emerald/amber/orange), and a scrollable source-snippet panel; the AI badge in the drawer header is the same colored text. Settings tab: a centered 896 px two-column grid of four cards - 1. Scan scope & targets, 2. Heuristic scoring & flags, 3. Mass cleanup, 4. AI review (local model) - with blue/amber/emerald/indigo uppercase legends, labels above monospace 12 px inputs and a blue 'Go to run →' button. The Reports popup, the context menu (208 px, flat hover rows) and the modal footer follow the mockup; toasts moved to the bottom-right above the footer. Results table: a leading checkbox column like the mockup (a per-row checkbox, a header select-all checkbox with an indeterminate state, all synced with the existing click/Ctrl/Shift selection, the Select all button and the 'N selected' counter). AI review honours the selection: with rows selected it reviews exactly the files behind them - all of them, without the 100-file cap; with no selection it reviews the whole report as before, still capped at the 100 most critical files for the sake of local models. Everything about behaviour is otherwise unchanged: same tab/JS IDs, same persistence, same endpoints, localhost-only AI, same widths and clamps (the narrow-mode gutter stays a row-resize with the fold button; only its handle was slimmed to the mockup's 6 px).
- Browser GUI: the AI cluster in the run row now keeps the review alive afterwards. A threats/errors counter appears right of the AI review button (\🤖 threats: N · ⚠ errors: M\ - real threats and errored files, both shown even when one is 0) once a review has produced verdicts; the **Candidates (K)** button shows how many signature groups the review offers (the real-threat files grouped by signature); and a separate **Remove false positives (M)** button is available at any time - not only right after the review - with the same persistence as the post-review flow (rows stay in the CSV, marked \AI Handled=false_positive\, hidden from the table). While a job runs or when the AI is disabled, the counter is hidden and the buttons are greyed out.
- Browser GUI: a wide-screen layout. At window widths of 1100 px or more the results table takes two thirds of the tab and the Details/Log panel moves into the right column (one third, resizable by dragging the gutter; the fold button is hidden there). Narrower screens keep the classic stacked layout (table on top, panel below). In wide mode the gutter drag resizes the panel by width instead of height.
- Browser GUI: a post-AI-review flow. Right after the AI review finishes, the GUI asks whether to remove the false positives from the threat list (the rows stay in the CSV, marked `AI Handled=false_positive`, and are hidden from the table; never deleted, never whitelisted) and, when real threats were found, offers to add AI-prepared signatures to the scanner's library. The proposals come from the AI itself (bounded evidence, same discipline as the review), are shown before anything is written, and are only written on your confirmation - never automatically; invalid entries are reported and skipped. The accepted library is `%USERPROFILE%\.scan_backdoors_user_signatures.json`, and the GUI passes `--user-signatures` to the scanner when the file exists and is not empty.
- Scanner: `--user-signatures FILE` loads extra signatures from a JSON library (one array, or an object with a `signatures` array). Entries are validated (label 2-200 chars, valid regex pattern 2-400 chars that does not match `""` or `" "`, severity `critical`|`obfuscated`|`warning`, kinds from `php`/`js`/`html`/`htaccess`/`ini`/`text`, optional integer weight 1-30, `flags` `i`/`none`); malformed entries are reported by number and skipped, never silently swallowed; a missing file stops the run. Scanner output: a finding line for each user-signature hit (the signature label and the line number). Regression tests in `tests/test_gui_ai.py`.
- Browser GUI: a full redesign of the Run and results tab, built around the results table as the main element of the tab. Slim top bar (logo, tabs, connection badge, a segmented dark/light sun/moon pill with the active segment filled in the same tone as the selected table rows - dark by default, persisted per browser with `prefers-color-scheme` honoured - and the Quit server button); a single run row (Start/Stop, progress bar, status line with files done, elapsed, ETA and the file currently processed, AI review, Candidates and a *Reports* dropdown menu with Open folder / Open reports / Download anchors); level chips with live per-level counts (All / High / Medium / Low, computed by the backend from the query + AI-filtered base); a search box (press `/`), an AI verdict filter and a Reset button; an actions row (Show file / Quarantine / Delete from disk / Mass cleanup); a table in its own scroll region with a sticky header, 9 fixed columns, sortable headers (Score descending by default, `▲`/`▼` arrows) and a compact AI badge column; and a resizable bottom panel with Details/Log tabs (drag the gutter to resize, double-click the gutter or the fold button to collapse, Copy log button). The AI filter offers: all / malicious (`real_threat`) / clean (`false_positive`) / not reviewed (no verdict) / hide false positives. The details pane shows the finding in a key/value grid (file, level, size, date, signature, SHA-256) plus the snippet and the AI badge/comment, and handles multi-selection. The table API now returns per-level `counts` (All / High / Medium / Low) alongside the usual totals. The Settings tab is unchanged.

- Browser GUI: an optional AI review. A new Settings section (*AI review (local model)*) enables the feature, picks the local OpenAI-compatible endpoint and the model to request (when empty, the model the gateway has loaded is discovered via its `/v1/models` endpoint and used). After the scan, the **Run and results** tab offers one button: **AI review** (the robot icon) sends each suspicious file - one request per unique path, with the finding's metadata, snippets and a bounded context, never the whole file - to the configured localhost endpoint and stores a verdict per file. The verdicts are written to new CSV columns **AI Verdict** / **AI Comment** (never overwriting the scanner's own `Verdict` column, and the `Delete` mark stays untouched), shown in the table as an AI badge, and filterable (all / malicious / clean / not reviewed / hide false positives). A second button (the test-tube icon) composes, from the real-threat verdicts, the grouped signatures with their evidence as candidates for the signature library - presented as evidence and labels, never as fabricated regexes. Only localhost endpoints are allowed (validated before any request), the review runs in-process with the same stop machinery as the other jobs, and the results persist in the CSV across restarts. Regression tests in `tests/test_gui_ai.py` (prompt contract, CSV persistence, false-positive filtering, candidates, localhost validation, error handling, dry run).
- Docs: README gains the AI review section (settings, buttons, CSV columns) and the CSV report column table documents the two new columns.

## v3.3.1 — 2026-11-28

- Browser GUI: the startup port fallback now walks a 100-port range (8765-8864 by default) instead of only 20 ports, so a port excluded by the operating system no longer makes the server die on startup. When every port in the range refuses to bind, the console says which reason was seen - EACCES (the port is excluded on Windows, or below 1024 elsewhere) with the `netsh int ipv4 show excludedportrange protocol=tcp` hint, or EADDRINUSE (the port is busy) with the actual bind errors - and exits with code 1. `--port` is validated up front (1-65535) and an invalid value exits with code 2.
- Docs: README port section explains the fallback range, the excluded-range diagnosis and how to pick a `--port` outside it. Regression tests in `tests/test_gui_port.py` (fallback, busy-port NOTE, already-running detection, invalid `--port`, all-ports-busy failure path).

## v3.3 — 2026-11-27

External code review of v3.2: findings verified against the code, fixes and
regression tests added (the reviewer's tests are adapted to the test harness).

**False negatives closed (missed backdoors):**

- Scanner: a `//` or `#` line comment no longer swallows the rest of the line
  when the line contains a closing tag: PHP ends a line comment at `?>`, so
  `<?php // note ?><?php system($_GET['c']); ?>` is masked only up to `?>` and
  the live code after it is scanned. Previously the whole line was blanked and
  the shell went unreported.
- Scanner: on detected WordPress the webshell-name exemption is now the single
  legitimate core file `wp-includes/Text/Diff/Engine/shell.php` (exact path)
  instead of the whole `wp-includes/` + `wp-admin/` folders, which also hid a
  dropped `wp-admin/c99.php`.
- Scanner: one planted `wp-load.php` no longer flips a Joomla site to "WordPress"
  (which would have switched off the Joomla-specific checks for the whole site):
  WordPress now needs a marker file *and* both core folders, and conflicting
  evidence yields `ambiguous` - CMS-specific suppressions stay off.
- Scanner: a symlink to a directory inside the web root is now reported
  ("symlink inside web root"). `os.walk` lists such links but never enters or
  reports them; a directory link is a classic place to hide a shell folder.
- Scanner and cleaner: a whitelist mask never spans folders -
  `components/com_k2/*.php` matches `components/com_k2/x.php` but no longer
  `components/com_k2/sub/x.php` (fnmatch's `*` crosses `/`). **Behaviour
  change**: existing `*`-style entries in user whitelist files cover less;
  use the trailing-slash folder form for a whole folder.
- Cleaner: `--restore` no longer trusts the manifest blindly. A file is
  restored only inside the site folder recorded in the manifest, and only if
  the quarantined copy still matches its recorded SHA-256 (the manifest lives
  next to the quarantine, where a compromised account can write); a violation
  is `[REFUSED]` with exit code 2.

**Robustness:**

- Scanner: on Python 3.6 + Windows (`--workers > 1`) the pool workers were never
  initialised (the pool `initializer` argument is 3.7+), so every file silently
  counted as an error and the scan reported nothing. The configuration now
  travels with the batch on 3.6, and an uninitialised worker fails loudly
  (`RuntimeError`) instead of returning "error" per file.
- Scanner: "PHP tag inside a None file" for unknown extensions is now "PHP tag
  inside a non-PHP file".
- Cleaner: the same no-folder-spanning mask rule as the scanner.
- Baseline: a download shorter than its `Content-Length` is refused (it used to
  be kept as the final archive), a truncated/corrupt zip is an explained error
  instead of a `BadZipFile` traceback, a download URL taken from the release
  API must be HTTPS on GitHub's own hosts (the docstring promised this, the
  code did not check), and a sha256-verified release is still cross-checked
  against the version the distribution reports.

**New options:**

- Scanner: `--audit-whitelisted` - scan files matched by a path/folder/mask
  whitelist entry and report `[CRITICAL]` hits only (off by default).
- Scanner: `--strict` - exit code 3 (instead of 0) when there are no critical
  findings but some files could not be read, i.e. the scan is incomplete.
  The summary gains a separate "Whitelisted by path (content NOT scanned)"
  counter and an INCOMPLETE warning when files could not be processed.

## v3.2 — 2026-11-27

- Scanner: webshell detection no longer requires the request array to be written
  into the sink directly. New signatures follow the value: a superglobal read
  (optionally through `base64_decode`/`urldecode`/`rawurldecode`/`strrev`)
  assigned to a local variable that later reaches `system`/`exec`/`shell_exec`/
  `passthru`/`popen`/`proc_open`/`eval`/`assert`/`include`/`require` is
  CRITICAL ("exec sink fed by a variable from request data"), and the same taint
  into a file function (`fopen`/`opendir`/`readfile`/`file`/`file_get_contents`/
  `copy`/`rename`/`unlink`/…) is OBFUSCATED. This is how the July-2026
  wp2shell campaign web shell (`$cmd = $_GET['c']; system($cmd);`) evades
  one-line greps.
- Scanner: a file path taken from the request is now flagged whether the file is
  opened or written: `copy(…, $_POST['remotefile'])` and its siblings
  (`rename`/`move_uploaded_file`/`link`/`symlink`/`touch`/`unlink`/`chmod`/
  `mkdir`/`rmdir`) are CRITICAL, and `opendir`/`fopen`/`readfile`/
  `file_get_contents`/`file` straight from `$_GET`/`$_POST` are CRITICAL - the
  classic uploader and LFI shells.
- Scanner: the July-2026 campaign tells. A plugin folder named
  `<name>-<6 hex digits>` under `wp-content/plugins/` or `mu-plugins/`
  (real plugin slugs end in a version, never in a bare hex id) is OBFUSCATED,
  as is a plugin header claiming `Author: WordPress.org Community`
  (impersonation). `hash_equals()` against request data is OBFUSCATED on
  non-WordPress sites (the classic `?t=<hash>` webshell gate) and switched off
  on detected WordPress, where it is the ordinary nonce verification - on
  WordPress the campaign shell is still caught by the taint, name and folder
  signatures.
- Scanner: the webshell-name check now knows the classic shell families with
  version suffixes: a stem that *starts* with `c99`, `r57` or `b374k`
  (`c99_madnet.php`, `r57shell.php`) is a typical webshell filename, not only
  the bare family name. Cross-checked against a published 772-name backdoor
  list: only the unambiguous prefixes were added, because bulk-adding the rest
  would flag legitimate files (`client.php`, `config.inc.php`).
- Tests: four new sealed payloads pin the new signatures - the campaign web
  shell (taint + folder + header), a taint LFI in `/tmp/`, an uploader with a
  request-driven destination, and a prefixed shell name.
- README: a "How does it compare to other tools?" section (wp2shell-scan,
  wp-guard, LMD, public signature lists), including what a file scanner
  deliberately does not cover (the database side, runtime protection).
- `--self-test` on all three scripts: a built-in liveness check, no network and no
  real site needed. The scanner unseals four embedded test payloads into a throwaway
  folder under `%TEMP%/sbd-fixtures` and each must be detected; the cleaner does the
  same with one sample per family (htaccess / backdoor / filemanager); the GUI runs
  a doctor (11 checks: the settings file, the scanner, its version, the cleaner next
  to it, and the path settings). Exit 0 iff all checks pass.
- The whitelist loader (`--whitelist`, scanner and cleaner) now reports every
  malformed line by line number - a hex string of another length, binary garbage -
  and skips it; the scan goes on instead of silently losing the suppression.
- The GUI validates all path settings at boot (a bad field is named in the log) and
  refuses a scan or cleanup job that would run on bad settings; the silent
  `scanner_path` reset is gone. `--self-test` checks the same things without a server.
- Release assets now include `sha256sums.txt` with the zip's SHA-256 (retro-attached
  to v3.1.1 and v3.1); GitHub issue templates added (false positive first).
- Scanner: CMS detection. The scanner now tells a WordPress site from a Joomla one
  by its root files (`wp-config.php`/`wp-load.php` vs `configuration.php`/`administrator/`)
  and prints which it decided. Joomla-specific heuristics are switched off on
  WordPress: the credential-harvester pattern, the "wp-*.php in Joomla" filename
  check, and the file-manager feature check plus the webshell-filename check inside
  `wp-includes/` and `wp-admin/` (core files, e.g. the legitimate diff engine
  `wp-includes/Text/Diff/Engine/shell.php`).
- Scanner: PHP comments no longer count as code. A comment mask (state machine for
  `//`, `#`, `/* */`, strings and `<?php` boundaries) is applied before the pattern
  search for files of pure PHP kind, so a `$_POST` mentioned in a docblock is not a
  "backticks with request data" or "dynamic variable" anymore. Applied only to
  `.php` files: in `.htaccess`/`.js`/`.html` with embedded PHP the `#` comments are
  not PHP comments and must stay visible.
- Scanner: the credential harvester no longer reads an assignment as a read
  (`$_POST['passwd'] = ''` is a field reset, not an exfiltration; a comparison with
  `==` still is), and the "response-header leak" fires only on custom `X-*` headers
  (`header('HTTP/1.1 403')` is not a leak).
- Scanner: the exec family is graded by its argument. `shell_exec`/`passthru`/
  `pcntl_exec` with a literal argument is OBFUSCATED, not CRITICAL (the getID3
  player and the Symfony console do that legitimately); but a request-driven
  argument is still CRITICAL, and a new pattern catches the concatenation forms:
  `shell_exec('cat ' . $_GET['f'])` and `system('...' . $_REQUEST[...])` were
  invisible before.
- Scanner: variable-variables `${$var}` are OBFUSCATED, not CRITICAL (legitimate
  code in every framework), but a request superglobal in the braces — `${$_POST[...`
  — is a new CRITICAL.
- Scanner: a hidden iframe is counted only when its `src`/`srcdoc` looks like a
  payload (a URL, a path, a variable, `data:`, `<?`); the `src="javascript:"` and
  the JS-built `iframe.src = 'about:blank'` of legitimate libraries no longer are.
- Scanner: filename heuristics trimmed. `filemanager` is out of the webshell-name
  list (two legitimate plugins use it; `tinyfilemanager`/`fm`/`filesman` stay), and
  `moderation.php`, `system_log.php`, `inputs.php` are out of the malware-name list
  (they collide with WordPress core files in `wp-admin/`).
- Scanner: small false-positive trims - mtime backdating counts only when the
  backdating expression is an argument of the `touch()` call itself; `autoload*.php`
  in a cache folder is not a "hidden PHP file"; `.phpt` test files and
  `#!/usr/bin/env php` scripts are not "PHP tag inside a file"; `.pem`/`.crt`/
  `.cer`/`.asc`/`.base64` data blobs are not "high-entropy content"; and ten
  standard `X-*` headers (`X-Frame-Options`, `X-Content-Type-Options`, `X-Sendfile`,
  `X-UA-Compatible`, ...) are whitelisted from the exfiltration pattern.
- On a clean WordPress reference site this batch takes the false CRITICALs from 82
  to 0 (and the false HIGH files to 0); on a compromised Joomla reference the true
  positives are untouched: the backdoored `.htaccess` template and its allow-list
  entries and the web shell in `/tmp/` are still reported.
- New tool (`tools/build_allowlist.py`): point it at a site you consider clean and
  it writes a known-clean allowlist in the exact format `--whitelist` reads - one
  line per file, the file's SHA-256 (the default, so a later modification re-arms
  the file) or its path (`--format paths`), with a header carrying the scanner
  version, the source folder, the date and the counters. `--skip-matching` keeps
  only files without findings, `--min-score N` keeps only files below N, `--out`
  writes a file (default: standard output). It warns loudly if any file it
  whitelists still carries findings.
- Scanner: `--sarif PATH` writes the report as SARIF 2.1.0, so the findings can be
  imported into code-scanning UIs (GitHub code scanning, Azure DevOps, CodeQL CLI
  `sarif` upload). One result per finding: the rule is the signature, the level is
  the severity (CRITICAL -> `error`, OBFUSCATED -> `warning`, WARNING -> `note`),
  the location is the file with the line of the finding.

## v3.1.1 — 2026-11-26

- Hardening (cleaner): the hash check of a freshly written file - the quarantine
  copy after `--apply`, the replaced file after `--replace-core` - now retries
  briefly when the read is locked. Real-time antivirus keeps a short lock on
  freshly written files while it scans them, and a collision used to fail the
  file with a raw `PermissionError` in the middle of `--apply`. With no lock the
  behavior is unchanged; when a lock outlives the retry the cleaner gives up with
  a message that names the cause instead of a traceback.
- New tool (`joomla_baseline.py`): given a version, downloads the official
  Joomla Full_Package from the `joomla/joomla-cms` GitHub releases, verifies it
  (the API sha256 digest when the API provides one, otherwise the version of the
  unpacked distribution must match the request), unpacks it into a local cache
  and writes a sha256 manifest for every file. The result is passed as
  `--baseline-dir` to the scanner or the cleaner; a re-run verifies the cached
  baseline offline and re-downloads only if a file changed.
- Bug fix (cleaner): the Joomla version is now detected for 3.7 and earlier in
  the `--replace-core` baseline check (the real files use `const RELEASE` /
  `const DEV_LEVEL`, which the old pattern could not match); such versions were
  reported as "undetermined" and the replacement was refused.

## v3.1 — 2026-11-26

- One version for the bundle: `src/version.py` is the only place the number is
  written, the scanner, the GUI and the cleaner import it. They keep the same
  value as a fallback literal so that a lone `scan_backdoors.py` uploaded to a
  server still starts; a test compares the fallbacks with `version.py`.
- `scan_backdoors_gui.py --version` exists (`scan_backdoors_gui 3.1`), like the
  other two scripts. `python start.bat` and the browser page show the same number.
- The scanner and the cleaner, which used to carry `2.1` and `1.0`, now report the
  bundle version too. The version mismatch between the tag of 2026-10-14 ("v2.1.1")
  and `VERSION = "2.1"` in the file is gone with this.
- Test suite in `tests/`, stdlib `unittest` only: synthetic clean and infected
  sites, the signature and severity each planted sample must produce, "a dry run
  changes nothing" and the plan → apply → restore cycle of the cleaner, exit codes
  and report formats, the allowlist dataset, the GUI over its HTTP API, and
  release hygiene (one version, documented flags, nothing private in the tree).
  Malicious samples live in `tests/payloads/*.b64` and are unsealed only into a
  temporary fixture folder.
- `.github/workflows/ci.yml`: the suite on Linux and Windows on Python 3.8/3.11/3.13.
- Bug fix (scanner): the "code after class JConfig" signature looked for the end
  of the class at the LAST `}` of the file. An appended backdoor carries braces
  of its own, so the signature could never fire on exactly the injections it was
  written for. The class end is now found by counting braces from the class
  opening brace (braces inside string literals and comments are ignored).
- Bug fix (cleaner): the "the quarantine must not be inside the site" check
  compared a resolved path against an absolute one. On machines where the two
  spellings differ (8.3 short names, junctions, reparse points) the check was
  silently disabled and a quarantine could end up in the web root. Both sides
  are now normalized the same way, and when the containment cannot be
  established the cleaner refuses instead of running (fail closed).
- CI: the Linux leg is pinned to `ubuntu-24.04` (newer images no longer ship
  Python 3.8), `actions/checkout` and `actions/setup-python` are on v7.

## v3.0 — 2026-10-19

- Browser GUI front end (`src/scan_backdoors_gui.py`): a local web server on
  127.0.0.1 plus one page — scan, findings table, show file, quarantine, delete,
  add to whitelist, mass cleanup with a plan-and-confirm step, reports in
  CSV/XLSX/JSON. Replaces the earlier `tkinter` desktop front end.
- Scanner and cleaner unchanged in this release.

## v2.1 — 2026-10-14

First commits in this repository; the drafts before this date (07–11 October,
including the `tkinter` versions) were never committed.

- `src/scan_backdoors.py` 2.1: signature scan of PHP/JS/HTML and images for
  embedded code, multi-processing, `--baseline-dir` diff against a clean Joomla
  distribution, `--whitelist`, `--since`, severity scores, CSV/JSON/XLSX reports,
  exit codes `0`/`1`/`2`.
- `src/clean_malware.py` 1.0: mass cleanup of known malware families with
  quarantine, `manifest.json` rollback (`--restore`), and core-file restore from
  a clean distribution of the same version (`--replace-core`) guarded by version
  and modified-percentage checks.
- `start.bat` Windows launcher.
