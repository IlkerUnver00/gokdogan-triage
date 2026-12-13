"""Scoring changes tried on recorded rows must follow the scorer exactly."""

import copy
import sys
from pathlib import Path

import pytest
from archetypes import ARCHETYPES

from gokdogan.models import Capability, SignatureInfo
from gokdogan.verdict import score_report

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import benign_sweep  # noqa: E402
import tune_report as tr  # noqa: E402


def _row(report) -> dict:
    score_report(report)
    return benign_sweep.report_fields(report, use_yara=False)


def _archetype(name):
    return ARCHETYPES[name][0]()


@pytest.mark.parametrize("name", sorted(ARCHETYPES))
@pytest.mark.parametrize("status", ["as is", "valid", "unverified"])
def test_every_shape_recomputes_to_its_own_score(name, status):
    report = _archetype(name)
    if status != "as is":
        report.file.is_signed = True
        report.signature = SignatureInfo(status=status, present=True, verified=status == "valid")
    row = _row(report)
    assert tr.rescore(row) == row["score"], list(zip(row["breakdown"], row["signals"], strict=True))


def test_caps_and_floors_are_applied_again():
    # a large program's common tags share one cap
    large = _archetype("stealer")
    large.import_count = 400
    large.capabilities = [Capability(name=n, description="", severity=2)
                          for n in ("network", "crypto", "screen-capture", "persistence-service")]
    row = _row(large)
    assert "cap.common-capabilities" in row["signals"]
    assert tr.rescore(row) == row["score"]
    cheaper = tr.rescore(row, lambda s, p, r: 0 if s != "capability.network.imports" else p)
    assert cheaper == 8                                  # one tag is under the cap again

    # an unreadable program nobody vouches for is held at SUSPICIOUS whatever its lines say
    opaque = _archetype("small_rat")
    opaque.capabilities, opaque.anomalies, opaque.image_entropy = [], [], 7.9
    row = _row(opaque)
    assert "floor.unreadable-program" in row["signals"]
    assert tr.rescore(row) == row["score"] == 30
    assert tr.rescore(row, lambda s, p, r: 0) == 30


def test_the_import_less_entry_follows_its_anomaly():
    report = _archetype("small_rat")
    report.capabilities, report.anomalies = [], ["no import table"]
    row = _row(report)
    assert "packing.import-less-program" in row["signals"] and row["score"] >= 30
    # the pair is topped up to the packing cap, so moving the anomaly alone changes nothing
    points, _named = tr.parse_changes(["anomaly.no-import-table=0"])
    assert tr.rescore(row, points) == row["score"]


def test_a_change_can_be_limited_to_signed_files():
    points, named = tr.parse_changes(["anomaly.no-import-table@signed=0", "anomaly.tls-callbacks=5"])
    assert named == {"anomaly.no-import-table", "anomaly.tls-callbacks"}
    assert points("anomaly.no-import-table", 6, {"signed": True}) == 0
    assert points("anomaly.no-import-table", 6, {"signed": False}) == 6
    assert points("anomaly.tls-callbacks", 2, {"signed": False}) == 5


@pytest.mark.parametrize("bad", ["anomaly.x", "anomaly.x@nowhere=3", "anomaly.x=lots", "cap.packing=0",
                                 "floor.unreadable-program=0"])
def test_what_cannot_be_changed_this_way_is_refused(bad):
    with pytest.raises(SystemExit):
        tr.parse_changes([bad])


def test_rows_that_do_not_recompute_stop_the_comparison():
    row = _row(_archetype("stealer"))
    tr.check_recompute([row], "ok")
    drifted = dict(copy.deepcopy(row), score=row["score"] + 1)
    with pytest.raises(SystemExit, match="do not recompute"):
        tr.check_recompute([drifted], "drifted")
    with pytest.raises(SystemExit, match="without signal IDs"):
        tr.check_recompute([dict(row, signals=None)], "old")


def test_before_and_after_count_what_moved():
    rows = [_row(_archetype("small_rat"))]
    lighter = tr.compare(rows, rows, lambda s, p, r: 0)
    assert lighter["malware"]["before"]["k"] == 1 and lighter["malware"]["after"]["k"] == 0
    assert len(lighter["benign"]["lost"]) == 1 and not lighter["benign"]["gained"]


def test_packer_rules_are_read_from_their_tags():
    assert "yara.UPX_Packed" in tr.PACKER_RULES
    assert "yara.Ransom_Note_Language" not in tr.PACKER_RULES


# --- what the sweeps record and refuse ------------------------------------------------------

def test_a_benign_sweep_never_overwrites_an_earlier_one(tmp_path):
    (tmp_path / "results.jsonl").write_text("", encoding="utf-8")
    with pytest.raises(SystemExit):
        benign_sweep.main(["--roots", str(tmp_path), "--out", str(tmp_path)])


def test_runs_record_the_parsers_they_used():
    env = benign_sweep.environment()
    assert env["pefile"] and env["dnfile"] and env["python"].count(".") == 2


def test_winget_packages_for_all_users_are_separate_products():
    root = "C:\\Program Files\\WinGet\\Packages\\"
    assert benign_sweep.product_folder(root + "sharkdp.fd_x\\fd.exe") == \
        "c:\\program files\\winget\\packages\\sharkdp.fd_x"
    assert benign_sweep.product_folder(root + "sharkdp.bat_x\\bat.exe") != \
        benign_sweep.product_folder(root + "sharkdp.fd_x\\fd.exe")
