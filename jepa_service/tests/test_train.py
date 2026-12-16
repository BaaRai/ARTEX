"""Trainer tests. Reading, capping and splitting the archive need numpy only;
the end to end run needs PyTorch and is skipped without it."""

import json
import math
import os
import re
import stat
from collections import Counter

import numpy as np
import pytest

from jepa_service import train
from jepa_service.features import ACT_DIM, OBS_DIM


def write_archive(directory, transitions, name="transitions-20260101.jsonl", extra=()):
    directory.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(t) for t in transitions] + list(extra)
    (directory / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_read_archive_skips_bad_lines_and_other_files(tmp_path, make_transitions):
    data = tmp_path / "jepa"
    good = make_transitions(cells=2, steps=3)
    bad_value = json.dumps(dict(good[0], blocked=1))
    bad_obs = json.dumps(dict(good[0], obs=dict(good[0]["obs"], status=True)))
    write_archive(data, good, extra=["{not json", "[]", bad_value, bad_obs, '{"v": NaN}'])
    write_archive(data, good, name="other-20260101.jsonl")
    write_archive(data, good, name="transitions-20260102.jsonl.tmp")
    (data / "transitions-dir.jsonl").mkdir()
    if hasattr(os, "symlink") and os.name != "nt":
        os.symlink(data / "transitions-20260101.jsonl", data / "transitions-20260103.jsonl")
    records, files, skipped = train.read_archive(str(data))
    assert files == 1
    assert len(records) == len(good)
    assert skipped == 5


def test_per_host_cap(make_transitions):
    records = make_transitions(hosts=("big.test",), cells=20, steps=10) + make_transitions(hosts=("small.test",), cells=2)
    capped = train.cap_per_host(records, 50, np.random.default_rng(7))
    per_host = Counter(t["host"] for t in capped)
    assert per_host == {"big.test": 50, "small.test": 12}
    positions = [records.index(t) for t in capped]
    assert positions == sorted(positions)
    again = train.cap_per_host(records, 50, np.random.default_rng(7))
    assert again == capped
    other = train.cap_per_host(records, 50, np.random.default_rng(8))
    assert other != capped


def test_split_is_reproducible_and_by_cell(make_transitions):
    records = make_transitions()
    train_a, val_a = train.split(train.cap_per_host(records, 10**6, np.random.default_rng(3)))
    train_b, val_b = train.split(train.cap_per_host(records, 10**6, np.random.default_rng(3)))
    assert train_a == train_b and val_a == val_b
    assert len(train_a) >= train.MIN_TRAIN and len(val_a) >= train.MIN_VAL
    assert not {train.cell_of(t) for t in train_a} & {train.cell_of(t) for t in val_a}
    assert len(train_a) + len(val_a) == len(records)


def test_chain_links(make_transitions):
    data = train.to_arrays(make_transitions(hosts=("one.test",), cells=3, steps=4))
    assert data["obs"].shape == (12, OBS_DIM) and data["act"].shape == (12, ACT_DIM)
    # Each cell is a chain of 4 transitions, so 3 links in each of the 3 cells.
    assert data["link"].tolist() == [True, True, True, False] * 2 + [True, True, True]


def test_too_few_transitions_exit_2(tmp_path, make_transitions):
    data = tmp_path / "jepa"
    write_archive(data, make_transitions(cells=2, steps=2))
    out = tmp_path / "model.safetensors"
    assert train.main(["--data", str(data), "--out", str(out)]) == 2
    assert not out.exists()
    assert train.main(["--data", str(tmp_path / "missing"), "--out", str(out)]) == 2


def test_auroc():
    assert train.auroc([0.1, 0.2, 0.8, 0.9], [0, 0, 1, 1]) == 1.0
    assert train.auroc([0.9, 0.8, 0.2, 0.1], [0, 0, 1, 1]) == 0.0
    assert train.auroc([0.5, 0.5, 0.5, 0.5], [0, 1, 0, 1]) == 0.5
    assert train.auroc([0.1, 0.4, 0.35, 0.8], [0, 0, 1, 1]) == 0.75
    assert train.auroc([0.1, 0.2], [1, 1]) is None
    assert train.auroc([0.1, 0.2], [0, 0]) is None


def test_ema_schedule():
    assert train.ema_momentum(0, 100) == pytest.approx(train.EMA_START)
    assert train.ema_momentum(100, 100) == pytest.approx(1.0)
    assert train.ema_momentum(30, 100) < train.ema_momentum(60, 100)


def test_end_to_end(tmp_path, make_transitions, capsys, serve_on, wire):
    pytest.importorskip("torch")
    safe_open = pytest.importorskip("safetensors").safe_open
    from jepa_service.model import CHECKPOINT_META, CHECKPOINT_VERSION

    data = tmp_path / "jepa"
    write_archive(data, make_transitions(), extra=["{broken"])
    out = tmp_path / "model.safetensors"
    args = ["--data", str(data), "--out", str(out), "--epochs", "40", "--batch-size", "64", "--seed", "3"]
    assert train.main(args) == 0
    metrics = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert metrics["skipped_lines"] == 1
    assert metrics["min_dim_std"] >= train.COLLAPSE_STD
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp")]

    with safe_open(str(out), framework="pt") as f:
        ck = json.loads(f.metadata()[CHECKPOINT_META])
    assert ck["v"] == CHECKPOINT_VERSION and ck["obs_dim"] == OBS_DIM and ck["act_dim"] == ACT_DIM
    assert re.fullmatch(r"ck-\d{8}-[0-9a-f]{8}", ck["model_id"])
    assert ck["model_id"] == metrics["model_id"]
    assert all(ck["calib"][k] > 0 for k in ("shift_p50", "uncertainty_p50", "surprise_p95"))

    call = serve_on(out)
    status, health = call("GET", "/v1/health")
    assert status == 200 and health["trained"] is True and health["model"] == ck["model_id"]
    req = wire("observe_request.json")
    req["items"] = req["items"] * 4
    status, body = call("POST", "/v1/observe", req)
    assert status == 200 and body["trained"] is True and len(body["results"]) == 4
    for r in body["results"]:
        assert all(math.isfinite(v) and v >= 0 for v in r.values())
        assert r["p_block"] <= 1 and r["p_noop"] <= 1
    status, body = call("POST", "/v1/score_batch", wire("score_request.json"))
    assert status == 200 and len(body["scores"]) == 1

    # Resume on the same archive, then reload: the service answers with the new checkpoint.
    assert train.main(args + ["--resume", str(out), "--epochs", "2"]) == 0
    new_id = json.loads(capsys.readouterr().out.strip().splitlines()[-1])["model_id"]
    assert call("POST", "/v1/reload", b"{}") == (200, {"v": 1, "model": new_id, "trained": True})

    # A checkpoint that does not load leaves the previous model in place.
    out.write_bytes(b"not a checkpoint")
    assert call("POST", "/v1/reload", b"") == (500, {"error": "reload_failed"})
    assert call("GET", "/v1/health")[1]["model"] == new_id


def test_auto_device_trains_on_the_one_it_picked(tmp_path, make_transitions, capsys, monkeypatch):
    pytest.importorskip("torch")
    pytest.importorskip("safetensors")
    from jepa_service import model

    data = tmp_path / "jepa"
    write_archive(data, make_transitions())
    out = tmp_path / "model.safetensors"
    args = ["--data", str(data), "--out", str(out), "--epochs", "1", "--batch-size", "64", "--allow-collapsed"]
    assert train._parser().parse_args(args + ["--device", "mps"]).device == "mps"
    # The selection is replaced, not what torch says of the machine: torch reads
    # those functions too, the first time it builds an optimizer.
    monkeypatch.setattr(model, "pick_device", {"auto": "cpu"}.__getitem__)
    assert train.main(args + ["--device", "auto"]) == 0
    assert json.loads(capsys.readouterr().out.strip().splitlines()[-1])["device"] == "cpu"
