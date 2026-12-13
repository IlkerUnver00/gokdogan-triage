# Where gokdogan stands and what is next

Status of 2026-12-13. Working rules are in [AGENTS.md](AGENTS.md); how
things are measured is in [BENCHMARK.md](BENCHMARK.md).

## In short

- **Released:** 0.7.0 (PyPI, exe, installer). Held-out detection 71.3%
  (107/150; 63.6-78.0%), benign held-out flagged 1.7% (46/2,674).
- **On `main`, unreleased:** everything under `[Unreleased]` in
  [CHANGELOG.md](CHANGELOG.md), mainly the Go stage, fewer YARA false
  alarms, signal IDs and the rate card. Engine code `20b2078dd01a`. No open
  pull request, no unmerged work.
- **Goal:** release 0.8.0 with the rate card filled in and a detection rate
  measured on malware first seen after the rules were frozen. After that the
  project moves to maintenance.

The rate card is the answer to "why gokdogan?": next to every score line it
shows how often that rule fired on labelled malware and on benign software,
with counts and 95% intervals. The code is finished; the card is empty,
because its malware side needs lab runs.

## Steps to 0.8.0

| # | Step | Who | State |
|---|---|---|---|
| 1 | Lab run r1b: corpus r1 again with today's engine | maintainer | **next** |
| 2 | Trial of the second benign population (Windows Sandbox) | maintainer | **next** |
| 3 | Scoring fixes, from the tuning part only | agent | needs 1 |
| 4 | Freeze 0.8.0, then benign sweeps here and in the sandbox | both | needs 2, 3 |
| 5 | Final lab session: r1c, and r3 from days after the freeze | maintainer | needs 4 |
| 6 | Build the card, test it on r3, release | agent, with approval | needs 5 |

Steps 1 and 2 do not depend on each other.

### 1. Lab run r1b

Why: older rows lack the fields step 3 needs (signal IDs, matched YARA
string names, command strings, Go details).

In the lab VM (setup, data disk and checkpoint: BENCHMARK.md, "Lab rules"
to "A data disk for the corpus"):

```bash
source ~/gkd-venv/bin/activate && cd ~/gokdogan && git pull
bash scripts/lab_session.sh --name r1b \
    --days 2026-09-25 2026-06-10 2026-01-15 2025-09-20 \
    --manifest benchmarks/malwarebazaar-r1/manifest.csv
```

The script says when to cut and restore the network, deletes the samples
and ends by serving the results. Copy them out on the Windows host, from
the repository, with the address it prints:

```powershell
$vm = "VM-ADDRESS"; $name = "r1b"; $dest = "sweep_results\recall_$name"
if (Test-Path $dest) { throw "$dest exists" }
New-Item -ItemType Directory $dest | Out-Null
foreach ($f in "results.jsonl", "summary.json", "summary.md", "engine.json", "manifest.csv", "lab_session.txt") {
    Invoke-WebRequest "http://${vm}:8000/$name/$f" -OutFile "$dest\$f" -UseBasicParsing
}
```

Check that `engine.json` gives the code hash of the benign runs `tune_N` and
`holdout_N` (`20b2078dd01a`). If `gokdogan/` changed in between, run both
benign sweeps again with the commit the lab used.

### 2. Second benign population, trial

Why: nearly all unsigned benign programs on the first machine come from
three products, so a benign rate there says little about other software.

Turn on Windows Sandbox (Settings > System > Optional features > More
Windows features) and restart. Then, from the repository:

```powershell
.\scripts\sandbox\run_benign_sandbox.ps1 -Out C:\Users\YOU\gkd-sandbox\trial -First 5
```

It accepts the listed packages' licenses through winget, so the maintainer
runs it. The scripts have been parsed but **never run inside a sandbox**:
expect to fix something. Good signs are a `DONE` file, `installs.csv` with
exit codes of 0, and rows in `sweep\results.jsonl`. The full run waits for
step 4.

### 3. Scoring fixes

Decide from the tuning part only: `split == "tune"` of r1b against
`tune_N`. Measure each change on both, and keep the detection guard tests
passing. The findings to act on are listed below.

### 4. Freeze

1. Set 0.8.0 in `pyproject.toml`, `gokdogan/__init__.py` and
   `packaging/gokdogan.iss`, and date the CHANGELOG section. The version is
   part of the engine hash, so this comes **before** the sweeps. Merge it.
   From here on, no `.py` or `.yar` file under `gokdogan/` may change until
   the release.
2. Before any r3 data exists, commit the script and the pass rule that will
   compare the card with r3 (step 6). Deciding afterwards would prove
   nothing.
3. Benign sweeps on this machine (about 15 minutes each):

   ```powershell
   python scripts/benign_sweep.py --engine . --paths-from sweep_results/baseline/results.jsonl --out sweep_results/tune_080
   python scripts/benign_sweep.py --engine . --paths-from sweep_results/holdout_D/results.jsonl --exclude-results sweep_results/baseline/results.jsonl --out sweep_results/holdout_080
   ```

4. The full sandbox run, without `-First`, from a clean checkout of the
   frozen commit. Copy its output folder into `sweep_results/sandbox_080`.

### 5. Final lab session

Two runs in one sitting, both with the frozen engine (`git pull` first):

- `--name r1c`, with the same days and manifest as r1b: the card's malware
  side.
- `--name r3 --build-manifest --also-ref v0.7.0`, with three or four days
  **after the freeze date**: the card's test, and the detection rate on new
  malware. It needs the abuse.ch key in `~/.mb_key` in the VM. A day's
  batch appears the next day, and that day must also be in the CSV export.

Copy out `r1c`, `r3` and `r3-v0.7.0` as in step 1.

### 6. Card, test, release

```powershell
python scripts/rate_card.py --malware sweep_results/recall_r1c --manifest benchmarks/malwarebazaar-r1/manifest.csv --malware-label "MalwareBazaar daily batches 2025-09-20, 2026-01-15, 2026-06-10, 2026-09-25" --benign sweep_results/tune_080 sweep_results/holdout_080 sweep_results/sandbox_080/sweep --benign-label "installed software on one Windows 11 machine, and about 140 winget programs in Windows Sandbox" --built YYYY-MM-DD --out gokdogan/data/ratecard.json
```

- Compare the card with r3, rule by rule, with the test fixed in step 4.
  Both sides are samples, so compare them with an interval for the
  difference: a new rate falls outside the card's own 95% interval more
  often than 5% of the time even when nothing changed.
- r3 is out of sample as a whole. Quote its full rate, not a held-out part.
- Publish the result either way, in README and BENCHMARK.md. Commit the r3
  manifest (malware hashes only) under `benchmarks/`, as for r1.
- Release: merge, push an annotated tag `v0.8.0` (`release.yml` builds the
  exe and installer and checks that the exe loads the card), then, **after
  the maintainer approves**, `gh workflow run publish.yml --ref main` for
  PyPI. Check the PyPI package in a clean environment.

## Findings for step 3

Tuning part of r2 (295 malware samples) against `tune_K` (2,845 benign
files), both with the 0.7.0 scoring. Unsigned and signed files are kept
apart, for the reason given in BENCHMARK.md, "The rate card".

| Rule (points) | Files | Malware | Benign | Reading |
|---|---|---|---|---|
| No import table (6) | signed | 0/68 | 212/1,360 | Backwards: resource-only DLLs. Unsigned files support it (13/227 vs 5/644) |
| Zero raw size, any section (6) | unsigned | 41/227 | 131/644 | No use as it is |
| Same, without `.bss` (6) | unsigned | 29/227 | 2/644 | Strong once compilers' empty data sections are left out; new rows split it as `section-zero-raw-exec` and `-data` |
| Packer detected (15) | signed | 2/68 | 54/1,360 | Mostly the structural heuristic, now its own signal. Unsigned: 13/227 vs 2/644 |
| `regsvr32-loadable` (2) | signed | 2/68 | 68/1,360 | Weak |
| TLS callbacks (2), programs only | unsigned | 44/212 | 23/78 | Weak or backwards |
| Network strings (1-5) | unsigned | 122/227 | 317/644 | Hardly separates |
| High-entropy overlay (6 or 10) | unsigned | 32/227 | 1/644 | Strong; could weigh more |
| High-entropy overlay (6 or 10) | signed | 12/68 | 2/1,360 | Strong |
| `reflective-loading` (18) | unsigned | 23/227 | 0/644 | Strong |
| `download-execute` (18), .NET | all | 20/66 | 0/896 | Strong |
| `download-execute` (18), native | all | 4/229 | 3/1,949 | Thin evidence for 18 points |

Small counts: 68 signed malware samples, and some rules are carried by one
family (BlackMatter in the unreadable-program floor, Vidar in signed files
with a zero timestamp). Check the families behind a rule before raising it.

Questions r1b should answer:

- **Go.** A structural proxy marked 46 of the 445 samples as Go-like, and
  0.7.0 missed 35 of them, over a quarter of all misses. r1b rows say
  which really are Go (`go`, `features.go`). Plan: rules on what the
  author's code links, and no points for what the Go runtime itself causes,
  only where `go.confirmed` is true. Benign side so far: 38 Go programs on
  one machine, 3 of them flagged (7.9%); the sandbox run adds more.
- **`PowerShell_EncodedCommand`.** Seven malware samples matched, and two
  would drop below 30 without it (`8ed757f4...`, `557d08df...`). See which
  strings matched (`yara_strings`) before touching the rule.
- **`bcdedit`.** Sample `49902b86...` scored on `anti-recovery` and four
  command strings before the rule was narrowed. Check that it is still
  flagged (`features.commands`).

## Open bugs and questions

- **`--baseline` misses a stuffed certificate table.** The genuine
  `kernel32.dll` and a copy with 4 KB of data hidden in its certificate
  table (as in the 3CX attack) compare as "identical": the authentihash
  skips that table, and `BaselineDiff` ignores the padding the engine does
  report (`overlay.cert_padding`). `identical` should be false when the
  padding or the signer differs, and `cli.py` should verify the reference's
  signature. The fix touches `gokdogan/`, so make it before the freeze.
- **Microsoft platform code and the severity-3 floor.** A validly signed
  file with a severity-3 capability is held at `SUSPICIOUS`. That flags some
  Windows components and .NET framework DLLs. Exempting them is the
  maintainer's decision, not made yet.
- The card shows the bundled YARA rules' rates even when `--rules` loads
  others.
- Files over 12 MB are missing from the benign sweeps, so installers and
  most Go programs are under-measured.
- Padding the import table past 200 real functions earns a malicious file
  the cap on common capabilities.
- One full test run on 2026-11-30 had a single failure that three more runs
  did not repeat. The wall-clock limits in `tests/test_golang.py` are the
  likely cause.

## After 0.8.0

Ideas that were weighed and left for later:

- `gokdogan calibrate`: measure the false-positive rate on the user's own
  machines, offline, and read verdicts against it.
- Signature forensics on any platform: read an abused remote-access tool's
  server address out of its signature, and check the Authenticode digest
  without Windows. Useful, but a matter of months.
- An add-on for an existing pipeline, such as Assemblyline or CAPE.

## What is not in this repository

- **`sweep_results/`** (git-ignored, about 83 MB) is on the maintainer's
  Windows machine only, because its rows list that machine's software.
  Needed from now on: `baseline` and `holdout_D` (the file lists of every
  benign sweep since), `tune_N` and `holdout_N` (today's engine), and
  `recall_r2` with `tune_K` (the table above). `recall_r1` and `go_benign`
  are worth keeping. The rest is history.
- **The lab VM**, its checkpoints and the abuse.ch key.
- **Malware samples.** They are deleted at the end of each session. Anyone
  with an abuse.ch key can rebuild the corpus from the committed manifest.
