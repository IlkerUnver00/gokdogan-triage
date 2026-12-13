# Measuring gokdogan

A triage verdict is only as useful as two numbers: how often it flags clean
software (false positives) and how often it flags malware (detection, or
recall). gokdogan ships a script for each half. Neither runs a sample.

| Half | Script | Where it runs | Measured so far |
|---|---|---|---|
| False positives | [`scripts/benign_sweep.py`](scripts/benign_sweep.py) | any machine, over installed software | 2.2% of 2,694 held-out benign files flagged (0.6.0, one Windows 11 machine); 1.7% of the 2,674 still on disk with the [0.7.0](CHANGELOG.md) scoring |
| Detection | [`scripts/recall_sweep.py`](scripts/recall_sweep.py) | an isolated analysis VM only | 71.3% of 150 held-out malware samples flagged with the [0.7.0](CHANGELOG.md) scoring, 55.3% before it (four MalwareBazaar daily batches, 445 EXE/DLL samples of 75 families; [runs](benchmarks/malwarebazaar-r1/README.md)) |

## False positives

```bash
python scripts/benign_sweep.py --limit 3000 --out sweep_results/tune
# the same files, scored by another engine (a worktree of a release)
python scripts/benign_sweep.py --paths-from sweep_results/tune/results.jsonl \
    --engine ../gokdogan-v0.5.2 --out sweep_results/tune_old
# a held-out sample: files (and byte-identical copies) of the tuning run left out
python scripts/benign_sweep.py --limit 3000 --seed 2 \
    --exclude-results sweep_results/tune/results.jsonl --out sweep_results/holdout
```

Every file is assumed benign because it is installed software. Results go
to `sweep_results/` (git-ignored: the paths describe your machine). Compare
engines only on the same file list (`--paths-from`): a seed picks a
different sample as soon as one file on disk changes. `--per-product N`
keeps at most N files of each product folder (`C:\Program Files\<vendor>`,
a per-user program, a winget package), so one large toolchain cannot make
up the population.

### A second benign population

One machine's software is one population: on the first one, nearly all
unsigned programs came from three products. `scripts/sandbox/` sweeps
another in Windows Sandbox, from the programs listed in
[`benchmarks/benign-sandbox/packages.txt`](benchmarks/benign-sandbox/packages.txt)
(about 140 from as many vendors, many of them unsigned open-source tools):

```powershell
.\scripts\sandbox\run_benign_sandbox.ps1 -Out C:\Users\<you>\gkd-sandbox\trial -First 5   # a trial
.\scripts\sandbox\run_benign_sandbox.ps1 -Out C:\Users\<you>\gkd-sandbox\run1
```

The sandbox installs winget, Python, this checkout of gokdogan and the
listed programs, then runs `benign_sweep.py --per-product 40` over them.
It sees the files of the current commit only, and only the `-Out` folder is
writable, so nothing but the results (`sweep\`, the install log `installs.csv`, the
installed versions `installed.json`, `settings.json` with the commit)
reaches the host; closing the sandbox discards the rest. Running it accepts
the listed packages' license agreements through winget, so read the list
first. It needs Windows Sandbox (Settings > System > Optional features >
More Windows features), and takes an hour or more. Copy `-Out` into
`sweep_results/` and give its `sweep` folder to `rate_card.py --benign`
with the other benign runs: files with the same bytes count once.

## Detection

### Lab rules

- **Isolated VM only.** No shared folders, no clipboard sharing, no network
  while samples are inside, and a snapshot to revert to. Never the analyst's
  everyday machine. A Linux VM is the safer choice: a Windows sample cannot
  run there. A Hyper-V enhanced session (and any RDP client) shares the
  clipboard and can share drives: turn both off under Show Options → Local
  Resources before connecting. As a safety net the script refuses a corpus
  on a network share or mapped remote drive, on a host folder mounted into
  a Linux VM (SMB or NFS, Hyper-V and WSL 9p, virtiofs, VirtualBox or VMware
  shared folders, xrdp drive redirection), or under a OneDrive (including
  synced SharePoint libraries), Dropbox, Google Drive or iCloud folder; it
  cannot check the rest of these rules for you.
- **Samples stay zipped.** Keep them in password-protected ZIPs (password
  `infected`). `recall_sweep.py` reads each member into memory, never more
  than `--max-mb` of it whatever the archive claims, and triages it there
  with `triage_bytes()`: nothing is extracted, written or run. Members
  compressed with bzip2 or LZMA are skipped, since their output cannot be
  bounded. MalwareBazaar's AES ZIPs need `pyzipper`.
- **An antivirus inside the VM** may quarantine or upload what it can scan.
  Zipped samples on an offline VM give it nothing to act on.
- **Only results leave the lab.** `results.jsonl`, `summary.json`,
  `summary.md`, `engine.json` and the copied `manifest.csv` hold hashes,
  verdicts and score reasons (which can quote short names from a sample,
  such as a resource name), never sample bytes.
- Follow the terms of the source you draw samples from, and local law.

### Building a corpus

- **Windows PE files only** (EXE and DLL), a few hundred to a few thousand.
- **Many families, capped.** At most about 20 samples per family, so a few
  prolific families do not decide the number. The summary also reports a
  family-balanced held-out rate: the mean of per-family rates, leaving
  unlabelled samples out.
- **Recent, with some history.** Mostly samples first seen in the last one
  or two years, plus older ones to show drift.
- **The mix analysts see:** native and .NET, packed and not, EXE and DLL.
  The summary breaks the rate down along each of these.
- **A manifest CSV** with a `sha256` column and, where known, `family`,
  `first_seen` (any format containing the year) and `source`:

  ```csv
  sha256,family,first_seen,source
  <64 hex digits>,AgentTesla,2025-03-14,MalwareBazaar
  ```

  Family labels come from the source's tags and are noisy; say so when you
  report. The manifest holds hashes only, so it can be committed or shared:
  anyone with access to the same source can rebuild the corpus.
- **From MalwareBazaar.** It publishes one password-protected ZIP of each
  day's new samples (a *daily batch*, every sample first seen that day,
  UTC, of every file type) and a CSV export of every sample's hash,
  first-seen time, file type and family. Put the batches of a few days,
  spread over a year or two, in the corpus folder as they are, and build
  the manifest for those days from an export made after the last of them
  ended: EXE and DLL only, at most 20 per family and at most 100 without a
  family. Which samples a cap keeps depends on their hashes (the same
  export always gives the same manifest) but not in the way the held-out
  split does, so capped families land in both parts:

  ```bash
  python scripts/bazaar_manifest.py --csv full.csv.zip \
      --days 2026-09-25 2026-06-10 2026-01-15 2025-09-20 --out ~/corpus/manifest.csv
  ```

  The sweep triages every member of the batches but counts only the
  manifest's samples; the rest show up as "not in manifest". The batches
  are ZipCrypto archives, decrypted in pure Python at a few MB/s per
  worker, and a few of their PE files are larger than 64 MB: run the sweep
  with `--max-mb 128`. Downloads need a free abuse.ch Auth-Key; follow
  abuse.ch's fair-use terms.

### Running

The scripts live in the repository, not in the PyPI package.

1. With the VM still online and holding no samples, copy in a checkout,
   install it with `pip install -e ".[dev]" pyzipper` from the repository
   root (the `dev` extra brings YARA and pytest) and check the install with
   `python -m pytest -q`: tests that need Windows system files skip, none
   should fail, and one runs a real PE (pip's launcher stub) through the
   recall script, with YARA when yara-python is installed. On Ubuntu (the
   build tools matter only where yara-python has no ready-made wheel, such
   as Python 3.14):

   ```bash
   sudo apt update && sudo apt install -y python3-venv python3-dev build-essential git wget unzip
   git clone https://github.com/IlkerUnver00/gokdogan-triage.git ~/gokdogan
   python3 -m venv ~/gkd-venv && source ~/gkd-venv/bin/activate
   cd ~/gokdogan && pip install -e ".[dev]" pyzipper && python -m pytest -q
   python -c "import yara, pyzipper; print('YARA', yara.__version__)"
   ```

   Take a snapshot.
2. Cut the network. Put the corpus on the VM's own disk (a folder, or a
   disk attached read-only for it) and run the sweep from the checkout,
   with the virtual environment active (a new terminal needs
   `source ~/gkd-venv/bin/activate && cd ~/gokdogan` again):

   ```bash
   python scripts/recall_sweep.py --corpus ~/corpus --manifest ~/corpus/manifest.csv \
       --jobs 2 --max-mb 128 --out recall_results
   ```

   A large sample can take a few hundred MB in its worker: on a VM with
   8 GB of memory, keep `--jobs` at 2 or 3. It stops before triaging
   anything if the manifest has no `sha256` column, the engine is older
   than 0.6.0, or AES archives are present without `pyzipper`; it warns if
   YARA did not run.
3. Copy `recall_results/` out, then revert the VM to the snapshot.
4. Outside, add a benign sweep of the same engine code for the threshold
   table. The run's split and its copy of the manifest are reused:

   ```bash
   python scripts/recall_sweep.py --report recall_results/results.jsonl \
       --benign sweep_results/holdout/results.jsonl --out recall_results
   ```

A run never overwrites an earlier one: `recall_sweep.py` refuses an `--out`
folder that already holds a `results.jsonl`, since the samples behind it
are gone by then. That guard lives in the VM, and a revert empties it: when
copying results out, give each run a folder of its own outside too.

#### A guided session

`scripts/lab_session.sh` runs steps 2 and 3 with the checks between them,
so a session is one command and two clicks in Hyper-V Manager:

```bash
source ~/gkd-venv/bin/activate && cd ~/gokdogan
bash scripts/lab_session.sh --name r3 --days 2026-10-05 2026-10-06 \
    --build-manifest --also-ref v0.7.0
```

Before anything is downloaded it checks the arguments (each day a real,
past day, shown with its weekday for you to confirm, and covered by the
manifest), that the virtual environment imports this checkout, that no host
folder is shared into the VM, that the output folders do not exist yet and
that the lab folder has room (1.5 GB a day), and it asks whether the
clipboard is off. While the VM is online it downloads the batches (and,
with `--build-manifest`, the CSV export, with the Auth-Key saved in
`~/.mb_key`; the key never appears in a command line or a message) and
makes sure each `--also-ref` engine loads. It then waits until the network
is cut: no route out, and neither ping nor HTTPS answers (or, if the link
stays up, your word that Hyper-V shows the switch as Not connected). It
sweeps with this checkout and with each `--also-ref` (a git worktree of
that tag, for comparing engines on the same samples), checks the network is
still cut after each sweep, deletes every sample, has you delete any crash
report written meanwhile, waits until the network is back and serves the
results for copying out.

Output goes to `<lab>/results/<name>[-<ref>]`, with a `lab_session.txt`
recording the checkout, the days and when the VM was offline. Whatever
stops the script (an error, a failed download, Ctrl+C), it deletes the
samples on the way out. `--manifest FILE` reuses a committed manifest
instead of building one, and `--dry-run --yes` walks through the whole
session without a network or a sample (`--yes` is refused without
`--dry-run`).

#### A data disk for the corpus

A 12 GB VM disk holds the system and little else, and a daily batch can
take up to about 1.5 GB. A second virtual disk keeps the corpus off the
system disk and is reset by every revert:

1. With the VM off, in Hyper-V Manager: VM **Settings** > **SCSI
   Controller** > **Hard Drive** > **Add** > **New**: a dynamically
   expanding VHDX of 40 GB. Keep Hyper-V's own folder for it, never one a
   cloud service (OneDrive, Dropbox) syncs.
2. Start the VM and find the new disk: `lsblk -o NAME,SIZE,TYPE,FSTYPE`
   lists it as a 40G disk with no partitions and no FSTYPE, usually `sdb`.
   Format that disk only (`mkfs` erases whatever it is given), and mount it:

   ```bash
   sudo mkfs.ext4 -L labdata /dev/sdb
   sudo mkdir -p /mnt/lab
   echo 'LABEL=labdata /mnt/lab ext4 defaults,nofail 0 2' | sudo tee -a /etc/fstab
   sudo mount /mnt/lab && sudo chown "$USER" /mnt/lab
   ```

3. Take a new checkpoint with a name of its own (say `clean-with-disk`) and
   revert to that one from now on, with **Apply**. A checkpoint also holds
   the VM's configuration: applying one taken before the disk was added
   detaches the disk, while applying this one resets the disk to its state
   at the checkpoint, formatted and empty.

`lab_session.sh` uses `/mnt/lab` when it is mounted, and `~/lab` otherwise.

### Reading the results

- **Tuning vs held-out.** Every sample is assigned to a tuning part or a
  held-out part (30%) by its hash, the same way on every run. Quote the
  held-out row. Every table below it (kinds, families, years, scores,
  signals, lowest-scoring misses) comes from the tuning part only, so
  deciding what to change from them does not touch the held-out part. If
  rules change after held-out misses have been studied anyway, measure on a
  new corpus or a later time slice.
- **Samples in both parts can share a family.** The held-out rate is recall
  on the corpus's own distribution. For new families or builds, measure a
  corpus first seen after the rules were frozen, where the whole corpus is
  out of sample.
- **Unscored PEs.** A PE the engine could not score (the parser rejected it,
  it crashed or timed out) is a sample the triage failed to flag. The
  headline rate covers scored samples; the next column counts those
  failures as misses too. Files without an MZ header are not PE samples and
  are counted apart.
- **Signatures.** `triage_bytes()` cannot verify Authenticode (that needs a
  file on disk), so every signature scores as "unverified", which is 0
  points, and the file counts as one nobody vouches for. Real verification
  could move a sample either way: a valid signature takes 15 points off and
  lifts the rules for unvouched programs (the import-less packing entry, the
  unreadable-image floor, the 12/10 weights); a revoked one adds 15 and a
  tampered one 30 (less the 12/10 extras it no longer gets). The lab worker
  scores every signed sample a second time as if its signature were valid
  (`score_if_valid` in `results.jsonl`, with its reasons in
  `breakdown_if_valid`), and the summary reports the rate had every
  signature been valid from that. The reasons let signed malware be set
  against validly signed benign files rule by rule.
- **Threshold table.** With `--benign`, the summary shows detection against
  the benign flag rate at each score threshold. It warns when the two runs
  used different engine code or when YARA ran on one side and not the other.
  The code hash ignores line endings, so a Linux lab checkout and a Windows
  checkout of the same commit match.
- **What the rate means.** It is the share of malware PE files a triage
  pre-filter would send for a closer look (`SUSPICIOUS` or worse). Packed
  samples top out at `SUSPICIOUS` by design, and .NET samples are read from
  metadata only (see README, "What gokdogan does not do"), so expect those
  strata to differ.

### Trying a scoring change

The samples are gone after a run, so a change is first tried on the recorded
rows, tuning part only:

```bash
python scripts/tune_report.py --malware sweep_results/recall_r1b \
    --manifest benchmarks/malwarebazaar-r1/manifest.csv --benign sweep_results/tune_N \
    --set anomaly.section-zero-raw-data=0 --set anomaly.no-import-table@signed=0
```

It changes the points of the named signals (signals.py), applies the
scorer's caps, floors and zero clamp again, and prints the flagged share of
both sides before and after. It starts by recomputing every row unchanged
and stops unless each gives its recorded score.

### Reporting a number

Give the held-out rate with its 95% interval and counts, the rate counting
unscored PEs as misses, the family-balanced held-out rate, the corpus
(source, first-seen range, number of families, native/.NET share), and the
engine version and code hash from `engine.json`.

## The rate card

A recall run and a benign sweep of the same engine code also say how often
each scoring rule fired on either side. `scripts/rate_card.py` turns them
into the rate card that reports show next to every score line
(`gokdogan/data/ratecard.json`, read by `gokdogan/ratecard.py`):

```bash
python scripts/rate_card.py --malware recall_results --manifest ~/corpus/manifest.csv \
    --malware-label "MalwareBazaar daily batches ..." \
    --benign sweep_results/tune sweep_results/holdout \
    --benign-label "installed software on one Windows 11 machine" \
    --built 2026-11-02 --out gokdogan/data/ratecard.json
```

- **One engine, finished runs.** Every run must have finished
  (`summary.json`) and share one engine code hash, and every row must carry
  signal IDs (`signals`); older rows are refused rather than mapped from
  their reason text. A report run by other engine code still shows the
  card, saying the rates are approximate. Since the version string is part
  of that code, bump it before the sweeps the card is built from. A frozen
  exe cannot hash its own modules, so `packaging/build_exe.ps1` stamps the
  digest into the bundle.
- **Strata.** Rates are kept apart for files the scorer treats alike:
  unsigned; signed with a valid signature that earns its credit
  (`signed-vouched`); signed but not verified, or valid over a padded
  certificate table (`signed-unvouched`: every signed sample in the lab,
  and every signed file off Windows); and catalog-signed (benign only).
  The lab cannot check a signature and this machine's software is nearly
  all validly signed, so each side is scored a second time for the stratum
  it lacks: a signed malware sample as if its signature were valid
  (`signals_if_valid`), a validly signed benign file as if it could not be
  checked (`signals_if_unverified`, written by `benign_sweep.py`). Lines
  that state what the signature check found get no rate, since the second
  scoring decides them. A program is compared with programs when every
  side the stratum holds measured at least `--min-n` of them; otherwise
  the line says it fell back to all files.
- **What a rate rests on.** Each cell gives k/n with a 95% interval, and how
  many families (malware) or product folders (benign) its hits come from
  and the largest one's share. A cell under `--min-n` is shown as too few
  measured, with its interval, and raises no flag. A rule is flagged when
  most of its hits are one family or product beyond the population's own
  concentration, when they come from three or fewer, and, for a line that
  adds points, when it fires more often on benign files with the two
  intervals apart. A rule this engine never saw fire reads 0 of the
  stratum's n. The card names no file, path or product.
- **Not a probability.** A rate says how often a rule fired on one corpus
  and one machine. How likely a file is to be malicious also depends on how
  common malware is where it came from, which the card cannot know, so no
  report turns the rates into one. Reports run with `--rules` still show
  the card's rates for YARA lines, which describe the bundled rules.
