# Benchmarks

`bench_scan.py` measures what a scan of a real-looking site costs, and - the part
that matters for a release decision - **what a new engine costs compared to the scan
without it**. Absolute throughput on a machine nobody owns is not a fact anyone can
reuse; "the YARA engine added 11 % to the wall time of the same tree on the same
machine, in this run, next to the run without it" is.

The acceptance budget the project works to (from the technical specification):
**the full scan of the reference tree must stay within +30 % of the same scan with
the optional engine switched off**, and the peak worker memory must be written down
rather than assumed.

## Run it

```bash
python3 benchmarks/bench_scan.py                       # 10 000 PHP files, both variants
python3 benchmarks/bench_scan.py --files 3000          # a quick local run
python3 benchmarks/bench_scan.py --yara-rules "$(python3 src/updater.py --rules-path)"
python3 benchmarks/bench_scan.py --corpus /srv/sites/joomla-shop   # your own tree
python3 benchmarks/bench_scan.py --compare previous-bench.json
```

Nothing here is installed and nothing is required: `bench_scan.py` is standard
library and calls `src/scan_backdoors.py` as a subprocess, exactly the way a user
does. The interpreter that runs the benchmark is the interpreter that runs the scan.

## What it does

1. **Builds the corpus** (or uses `--corpus`). The generated tree is deterministic
   for a given `--seed` and `--files`: Joomla- and WordPress-shaped folders, file
   sizes from 0.5 KB to 150 KB, and a controlled density of strings that the
   heuristics react to (`eval`, `base64_decode`, `$_GET`, `@include`). A corpus of
   10 000 empty `<?php` files would measure process startup, not scanning.
   The tree is written under the system temporary folder, never into a site.
2. **Runs the scan twice** over the *same* tree with identical options - once
   without `--yara-rules`, once with - each preceded by a cold start (the `.yarac`
   cache emptied) and followed by a warm start (the cache kept). Both are reported:
   compiling a rule package costs real time, and a scanner that ships a cache
   should be measured using it.
3. **Measures** wall time, the scanner's own `Time, s`, files/second, the exit code,
   the number of files the scanner actually scanned (a run that skipped half the
   tree is not a comparable run - the benchmark refuses to compare such runs), and
   the **peak RSS of the whole process tree**, sampled from outside the child.
4. **Decides** against the +30 % budget and writes a JSON record that a later run
   can `--compare` against.

## What is deliberately *not* measured

- **Peak memory per worker.** The scanner parallelises with `multiprocessing`, so a
  single "worker RSS" is not a thing one process holds; the benchmark samples the
  launched child *and its children* and reports the peak of the tree. On Linux it
  reads `VmHWM`/`RssAnon` from `/proc`; on Windows `psapi`; on anything else it says
  `null` and the JSON records that the number is missing. No number is invented on
  a platform the sampler cannot read.
- **A machine-wide "files per second" target.** Throughput depends on disk cache,
  CPU, and on how much of the tree the baseline matched. Only two runs on the same
  machine, one next to the other, are comparable; every JSON records the Python
  version, the platform and the machine so that a comparison across machines is
  visibly a comparison across machines.
- **Network.** Nothing in a benchmark may reach out: the scans run without
  `--online`, and the reference tree contains no real CMS.

## The reference numbers

`benchmarks/reference/` holds the records a `--compare` should be pointed at. Each one
is read against a run on the machine that made it, never against another record: they
are not a promise about your hardware, and comparing their `files/s` with each other
compares two different machines rather than two versions of the scanner. Regenerate
them rather than editing them by hand — and keep the paths out of them by letting the
tool write the file (it records the command with `<CORPUS>`/`<RULE-PACKAGE>` tokens
instead of the folders of the machine).

The first record, `py311-win32-php10k.json` (Python 3.11.9 on Windows 10, 16 CPUs,
10 000 generated PHP files / 183 MB, a 6-rule package, `--workers 0` — 4 workers):

| run | wall | files/s | peak RSS of the tree |
|---|---|---|---|
| baseline (no rule package) | 46.5 s | 215 | 144 MB |
| rules, cold `.yarac` cache | 42.3 s | 237 | 152 MB |
| rules, warm cache | 42.3 s | 236 | 151 MB |

`cold / baseline = 0.91`, `warm / baseline = 0.91` — inside the +30 % budget, with room
to spare: on this corpus the rule engine is not what makes a scan slow, and the 8 MB of
extra resident memory is the compiled rules sitting in each worker.

The second, `py311-wsl2-docker-php10k.json` — the **same corpus** (same seed and
density, the same 192 224 177 bytes over the same 10 000 files) on Linux: Python 3.11.18,
glibc 2.41, kernel `6.6.114.1-microsoft-standard-WSL2`, inside a `python:3.11-slim`
container under Docker Desktop with **2 vCPU and ~4 GB**. `--workers 0` therefore means
2 workers, and the memory numbers come from `/proc` — `peak_rss_source: proc_tree`,
where the Windows record says `psapi_tree`:

| run | wall | files/s | peak RSS of the tree |
|---|---|---|---|
| baseline (no rule package) | 32.9 s | 304 | 88 MB |
| rules, cold `.yarac` cache | 29.1 s | 344 | 132 MB |
| rules, warm cache | 31.6 s | 316 | 87 MB |

`cold / baseline = 0.88`, `warm / baseline = 0.96`.

What this record is allowed to say, and what it is not. It is allowed to say that on a
second machine, with a different memory sampler and half the workers, the rule package
again costs nothing measurable on this corpus, and that the Linux branch of the sampler
— `VmHWM`/`RssAnon` out of `/proc` rather than `psapi` — produces real numbers and not a
`null`. It is not allowed to say "Linux is faster than Windows": 304 files/s in a 2-core
container against 215 on a 16-core desktop is a comparison of containers with desktops,
and the honest gap between 0.88 and 0.96 is 8 % of wall time on two busy cores, which is
noise, not a cache effect. A Linux-vs-Windows statement needs a record from a real Linux
box; nobody should make one from these two files.

How the Linux record was produced, so that anyone with Docker can produce one on a
bigger machine (nothing here is installed on the host, and the corpus stays inside the
container):

```bash
docker pull python:3.11-slim            # 189 MB; `docker run` would pull it anyway
mkdir -p ../sbd-bench-out/bench-rules
docker run --rm -v "$PWD:/work" -v "$PWD/../sbd-bench-out:/out" -w /work python:3.11-slim bash -lc '
  cd /out/bench-rules
  for i in 1 2 3 4 5 6; do
    printf "rule SbCiBench%s {\n  strings:\n    \$a = \"SBD_CI_MARKER_%s\" ascii wide\n  condition:\n    \$a\n}\n" "$i" "$i" > "ci$i.yar"
  done
  pip install --no-cache-dir yara-python==4.5.4      # manylinux wheel: no compiler needed
  python benchmarks/bench_scan.py --files 10000 --yara-rules /out/bench-rules --out /out/record.json'
```

Two mounts: the repository read-write, and one folder outside it for the output - on the
machine that made this record both were Windows paths and Docker Desktop translated them.

The six rules are the ones CI generates: what matters is the count and that they never
match the generated corpus, not their content. `--workers 0` and the default
`--budget 1.30` are deliberate — a record is worth having only if it was judged by the
budget it declares. And keep `--corpus` pointed at a path inside the Linux machine: the
corpus above was built in `/tmp` of the container, while a `-v`-mounted Windows folder
would have measured Docker's file sharing instead of the scanner.

A future release that makes the ratio move is the reason these files exist.

## CI

`.github/workflows/ci.yml` runs this on a small corpus (800 files) with a generated
six-rule package and `--budget 2.5`. That is a **smoke test of the benchmark itself** — it
proves the script runs, produces a parseable record and does not error — not the
performance gate: 800 files measure mostly startup, and a shared runner is not a machine
whose timings mean anything. The budget is widened there on purpose so that a catastrophic
regression (a quadratic walk, a re-compile per file) fails CI while noise does not; the
+30 % of the specification is decided by a human reading a run on fixed hardware against
`benchmarks/reference/`, which is the only place the number means anything.
