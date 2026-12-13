#!/usr/bin/env python3
"""Try a change of points on recorded sweep rows, tuning data only.

    python scripts/tune_report.py --malware sweep_results/recall_r1b \\
        --manifest benchmarks/malwarebazaar-r1/manifest.csv --benign sweep_results/tune_N \\
        --set anomaly.section-zero-raw-data=0 --set anomaly.no-import-table@signed=0

The lab's samples are deleted after a run, so a scoring idea cannot be tried
by sweeping them again: it is tried on the rows, by changing the points of
signals and re-applying the scorer's caps, floors and zero clamp. Before
anything else the script recomputes every row without a change and stops
unless each one gives its recorded score, so a drift between this file and
gokdogan/verdict.py cannot pass unnoticed.

--set SIGNAL=POINTS changes a signal wherever it fired; SIGNAL@signed,
@unsigned, @dll or @program limits it to those files (signed: an embedded
signature is present). For anything a list of points cannot say, import this
module and give compare() a function of your own.

Only the malware rows of the tuning part are read (recall_sweep.split_of).
Give the benign tuning run, never a held-out one. A change that looks good
here is confirmed by a real benign sweep and by malware first seen after the
rules were frozen. The list of newly flagged benign files names software on
the machine that was swept: do not paste it anywhere public.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from rate_card import _is_program, _rows, unique_benign  # noqa: E402
from recall_sweep import fmt, load_manifest, rate, samples  # noqa: E402

from gokdogan.entropy import HIGH_ENTROPY_FILE  # noqa: E402
from gokdogan.verdict import (  # noqa: E402
    _CAP_POINTS_BY_NAME,
    _COMMON_CAP,
    _LARGE_IMPORT_TABLE,
    _PACKING_CAP,
    _STRUCTURAL_SOURCES,
    SUSPICIOUS_THRESHOLD,
)

_RULES = Path(__file__).resolve().parents[1] / "gokdogan" / "rules"
PACKER_RULES = {f"yara.{name}" for f in _RULES.glob("*.yar")
                for name in re.findall(r"^rule\s+(\w+)\s*:[^{\n]*\bpacker\b", f.read_text(encoding="utf-8"), re.M)}
FEW_IMPORTS = ("anomaly.no-import-table", "anomaly.few-imports")
_PACKING = ("packing.", "anomaly.section-", "anomaly.entry-outside-sections", "anomaly.entry-last-section",
            *FEW_IMPORTS)


def is_packing(signal: str) -> bool:
    """In the group verdict.py caps at _PACKING_CAP (loader.is_packing_anomaly)."""
    return signal.startswith(_PACKING) or signal in PACKER_RULES


def _common_capability(signal: str, recorded: int) -> bool:
    """A severity 1-2 tag read from imports, exports or .NET references."""
    if not signal.startswith("capability."):
        return False
    name, _, origins = signal.removeprefix("capability.").rpartition(".")
    return recorded < 18 and name not in _CAP_POINTS_BY_NAME and set(origins.split("+")) <= _STRUCTURAL_SOURCES


def rescore(row: dict, points=lambda signal, recorded, row: recorded) -> int:
    """The row's score had points(signal, recorded points, row) been the rule.

    What follows from other lines is worked out again: the import-less
    packing entry, both caps, the floors and the clamp at 0. The credit for
    a YARA match on evidence a capability already counted is not: changing
    that capability's points leaves the match at its recorded points."""
    lines = [(s, recorded, points(s, recorded, row))
             for (recorded, _reason), s in zip(row["breakdown"], row["signals"], strict=True)
             if not s.startswith(("cap.", "floor."))]
    few = next((p for s, _r, p in lines if s in FEW_IMPORTS), None)
    if few is not None:
        lines = [(s, r, _PACKING_CAP - few if s == "packing.import-less-program" and p == r else p)
                 for s, r, p in lines]
    total = sum(p for _s, _r, p in lines)

    packed = sum(p for s, _r, p in lines if is_packing(s))
    total -= max(0, packed - _PACKING_CAP)
    common = sum(p for s, r, p in lines if _common_capability(s, r))
    if (row["features"].get("import_count") or 0) >= _LARGE_IMPORT_TABLE:
        total -= max(0, common - _COMMON_CAP)

    score = max(0, total)
    valid = row.get("signature") == "valid"
    severe = any(s.startswith("capability.") and (r == 18 or s.split(".")[1] in _CAP_POINTS_BY_NAME)
                 for s, r, _p in lines)
    before_credit = total - sum(p for s, _r, p in lines if s == "signature.valid")
    if valid and severe and before_credit >= SUSPICIOUS_THRESHOLD > score:
        score = SUSPICIOUS_THRESHOLD
    credited = valid and "signature.valid-padded" not in row["signals"]
    if (_is_program(row) and not credited and score < SUSPICIOUS_THRESHOLD
            and (row["features"].get("image_entropy") or 0) >= HIGH_ENTROPY_FILE):
        score = SUSPICIOUS_THRESHOLD
    return score


def check_recompute(rows: list[dict], what: str) -> None:
    """Every row must give its recorded score when nothing changes."""
    if any(r.get("signals") is None for r in rows):
        raise SystemExit(f"{what}: rows without signal IDs; sweep again with a newer engine")
    wrong = [(r["sha256"][:12], r["score"], rescore(r)) for r in rows if rescore(r) != r["score"]]
    if wrong:
        raise SystemExit(f"{what}: {len(wrong)} of {len(rows)} rows do not recompute to their recorded score "
                         f"(sha256, recorded, recomputed): {wrong[:5]}. rescore() no longer matches "
                         "gokdogan/verdict.py, or the rows come from other engine code")


_WHERE = {"signed": lambda r: r["signed"], "unsigned": lambda r: not r["signed"],
          "dll": lambda r: r["is_dll"], "program": _is_program}


def parse_changes(items: list[str]):
    """The points() function of a list of SIGNAL[@WHERE]=POINTS."""
    changes = []
    for item in items:
        match = re.fullmatch(r"([\w.+-]+)(?:@(\w+))?=(-?\d+)", item)
        if not match or (match[2] and match[2] not in _WHERE):
            raise SystemExit(f"not a change: {item} (SIGNAL=POINTS or SIGNAL@{'|'.join(_WHERE)}=POINTS)")
        if match[1].startswith(("cap.", "floor.")):
            raise SystemExit(f"{match[1]} follows from the other lines: change it in verdict.py and rescore()")
        changes.append((match[1], _WHERE.get(match[2]), int(match[3])))

    def points(signal: str, recorded: int, row: dict) -> int:
        for name, where, value in changes:
            if signal == name and (where is None or where(row)):
                return value
        return recorded
    return points, {name for name, _where, _value in changes}


def compare(malware: list[dict], benign: list[dict], points) -> dict:
    """Flagged (SUSPICIOUS or worse) before and after, with what moved."""
    out = {}
    for side, rows in (("malware", malware), ("benign", benign)):
        after = {id(r): rescore(r, points) for r in rows}
        flagged = [r for r in rows if after[id(r)] >= SUSPICIOUS_THRESHOLD]
        out[side] = {
            "before": rate(sum(r["score"] >= SUSPICIOUS_THRESHOLD for r in rows), len(rows)),
            "after": rate(len(flagged), len(rows)),
            "gained": [(r, after[id(r)]) for r in flagged if r["score"] < SUSPICIOUS_THRESHOLD],
            "lost": [(r, after[id(r)]) for r in rows
                     if r["score"] >= SUSPICIOUS_THRESHOLD > after[id(r)]],
        }
    return out


def _families(moved: list[tuple[dict, int]]) -> str:
    counts = Counter(r.get("family") or "unknown" for r, _score in moved)
    return ", ".join(f"{name} {n}" for name, n in counts.most_common()) or "none"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--malware", required=True, type=Path, help="a recall_sweep run folder")
    ap.add_argument("--manifest", required=True, help="the corpus manifest that run used")
    ap.add_argument("--benign", required=True, type=Path, help="the benign tuning run (not a held-out one)")
    ap.add_argument("--set", action="append", default=[], metavar="SIGNAL[@WHERE]=POINTS",
                    help="repeatable; WHERE is signed, unsigned, dll or program")
    ap.add_argument("--show", type=int, default=15, help="how many moved benign files to list")
    args = ap.parse_args(argv)

    malware = [s for s in samples(_rows(args.malware), load_manifest(args.manifest), 0.3)["samples"]
               if s["split"] == "tune"]
    benign = unique_benign(_rows(args.benign))
    check_recompute(malware, str(args.malware))
    check_recompute(benign, str(args.benign))
    print(f"recompute check: all {len(malware)} malware and {len(benign)} benign rows give their recorded score")

    points, named = parse_changes(args.set)
    fired = {s for r in [*malware, *benign] for s in r["signals"]}
    for name in sorted(named - fired):
        print(f"warning: {name} fired on no row here", file=sys.stderr)
    result = compare(malware, benign, points)
    for side in ("malware", "benign"):
        r = result[side]
        print(f"{side:8} {fmt(r['before'])} -> {fmt(r['after'])}; "
              f"newly flagged {len(r['gained'])}, no longer flagged {len(r['lost'])}")
    print(f"malware newly flagged, by family: {_families(result['malware']['gained'])}")
    print(f"malware lost, by family:          {_families(result['malware']['lost'])}")
    for title, key in (("newly flagged", "gained"), ("no longer flagged", "lost")):
        for r, score in sorted(result["benign"][key], key=lambda e: (-e[1], e[0].get("path", "")))[:args.show]:
            print(f"  benign {title}: {r['score']:>3} -> {score:>3}  {r.get('signature') or '-':<9} {r.get('path', '')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
