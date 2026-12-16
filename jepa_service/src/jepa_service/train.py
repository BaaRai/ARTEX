"""Offline trainer: reads the transition archive of the panel, writes a checkpoint.

Run as: python -m jepa_service.train --data DIR --out PATH [options]

Reading and splitting the archive need numpy only; PyTorch is imported once
there is enough data to train on.
"""

import argparse
import contextlib
import fnmatch
import hashlib
import json
import math
import os
import secrets
import stat
import sys
from datetime import datetime, timezone

import numpy as np

from .features import ACT_DIM, OBS_DIM, encode_act, encode_obs, parse_json, validate_act, validate_obs

ARCHIVE_PATTERN = "transitions-*.jsonl"
VAL_BUCKETS = 10  # one cell in ten is held out for validation
MIN_TRAIN = 32
MIN_VAL = 8
COLLAPSE_STD = 0.01
CALIB_EPS = 1e-6
EMA_START = 0.996
BOOTSTRAP_KEEP = 0.7  # share of the transitions each head trains on
VAR_WEIGHT = 1.0
COV_WEIGHT = 0.04
ROLLOUT_WEIGHT = 0.5
EVAL_CHUNK = 4096


def _parse_line(line):
    """The transition of one archive line, or None if it does not parse or validate."""
    try:
        t = parse_json(line)
        if (
            type(t) is not dict
            or type(t["v"]) is not int or t["v"] != 1
            or type(t["ts"]) is not int
            or type(t["task_id"]) is not int
            or type(t["host"]) is not str
            or type(t["blocked"]) is not bool
            or type(t["noop"]) is not bool
        ):
            return None
        validate_obs(t["obs"])
        validate_act(t["act"])
        validate_obs(t["next"])
    except (ValueError, KeyError, RecursionError):
        return None
    return t


def read_archive(data_dir):
    """Transitions of the regular transitions-*.jsonl files directly in data_dir.

    Returns (transitions in file order, files read, lines skipped).
    """
    with os.scandir(data_dir) as it:
        entries = sorted(it, key=lambda e: e.name)
    records, files, skipped = [], 0, 0
    for entry in entries:
        if not fnmatch.fnmatchcase(entry.name, ARCHIVE_PATTERN) or not entry.is_file(follow_symlinks=False):
            continue
        try:
            fd = os.open(entry.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            continue  # gone, or replaced by a link since the listing
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                continue
            files += 1
            for line in f:
                t = _parse_line(line)
                if t is None:
                    skipped += 1
                else:
                    records.append(t)
    return records, files, skipped


def cap_per_host(records, cap, rng):
    """At most cap transitions per host by reservoir sampling, in their original order."""
    kept, seen = {}, {}
    for i, t in enumerate(records):
        host = t["host"]
        n = seen.get(host, 0)
        seen[host] = n + 1
        slot = kept.setdefault(host, [])
        if n < cap:
            slot.append(i)
        else:
            j = int(rng.integers(0, n + 1))
            if j < cap:
                slot[j] = i
    return [records[i] for i in sorted(i for slot in kept.values() for i in slot)]


def cell_of(t):
    o = t["obs"]
    return (t["task_id"], o["asset_id"], o["actor"], o["endpoint"])


def is_validation(cell):
    digest = hashlib.sha256(json.dumps(cell).encode()).digest()
    return int.from_bytes(digest[:8], "big") % VAL_BUCKETS == 0


def split(records):
    """(train, validation) by a stable hash of the cell, independent of the seed."""
    train, val = [], []
    for t in records:
        (val if is_validation(cell_of(t)) else train).append(t)
    return train, val


def to_arrays(records):
    """Feature arrays with the transitions of each cell in a row, ordered by ts then input order.

    link[i] is true when row i+1 continues row i: same cell, and its obs is the
    next of row i.
    """
    order = sorted(range(len(records)), key=lambda i: (cell_of(records[i]), records[i]["ts"], i))
    rows = [records[i] for i in order]
    cell_ids = {}
    cells = np.array([cell_ids.setdefault(cell_of(t), len(cell_ids)) for t in rows])
    obs = np.stack([encode_obs(t["obs"]) for t in rows])
    nxt = np.stack([encode_obs(t["next"]) for t in rows])
    return {
        "obs": obs,
        "act": np.stack([encode_act(t["act"]) for t in rows]),
        "next": nxt,
        "blocked": np.array([t["blocked"] for t in rows], np.float32),
        "noop": np.array([t["noop"] for t in rows], np.float32),
        "link": (cells[:-1] == cells[1:]) & np.all(nxt[:-1] == obs[1:], axis=1),
    }


def auroc(scores, labels):
    """Rank-based area under the ROC curve, None when a class is absent."""
    scores = np.asarray(scores, np.float64)
    labels = np.asarray(labels).astype(bool)
    n_pos = int(labels.sum())
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return None
    order = np.argsort(scores, kind="mergesort")
    _, first, counts = np.unique(scores[order], return_index=True, return_counts=True)
    ranks = np.empty(len(scores))
    ranks[order] = np.repeat(first + (counts + 1) / 2.0, counts)  # 1-based, ties averaged
    return float((ranks[labels].sum() - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def ema_momentum(step, total):
    """Cosine schedule from EMA_START to 1."""
    return 1.0 - (1.0 - EMA_START) * (1.0 + math.cos(math.pi * step / total)) / 2.0


def latent_loss(preds, target, weight=None):
    """Smooth-L1 plus cosine distance of each head's prediction to the target latent."""
    import torch.nn.functional as F

    target = target.expand_as(preds)
    per = F.smooth_l1_loss(preds, target, reduction="none").mean(-1) + 1.0 - F.cosine_similarity(preds, target, dim=-1)
    if weight is None:
        return per.mean()
    return (per * weight).sum() / weight.sum().clamp_min(1.0)


def vicreg(z):
    """Variance and covariance terms on a batch of online latents."""
    import torch
    import torch.nn.functional as F

    z = z - z.mean(0)
    std = torch.sqrt(z.var(0) + 1e-4)
    cov = (z.T @ z) / (len(z) - 1)
    off = cov - torch.diag(torch.diag(cov))
    return VAR_WEIGHT * F.relu(1.0 - std).mean() + COV_WEIGHT * off.pow(2).sum() / z.shape[1]


def rollout_loss(net, t, start, k):
    """Latent loss after k steps fed with the model's own predicted latent."""
    z = net.online(t["obs"][start])
    for j in range(k):
        preds, _ = net.step(z, t["act"][start + j])
        z = preds.mean(0)
    return latent_loss(z.unsqueeze(0), net.encode_target(t["next"][start + k - 1]))


def fit(net, data, epochs, batch_size, lr, rng, device):
    import torch
    import torch.nn.functional as F

    from .model import HEADS

    t = {k: torch.from_numpy(data[k]).to(device) for k in ("obs", "act", "next", "blocked", "noop")}
    n = len(data["obs"])
    link = data["link"]
    starts = {2: np.flatnonzero(link), 3: np.flatnonzero(link[:-1] & link[1:])}
    boot = torch.from_numpy(rng.random((HEADS, n)) < BOOTSTRAP_KEEP).float().to(device)
    opt = torch.optim.AdamW([p for p in net.parameters() if p.requires_grad], lr=lr, weight_decay=1e-4)
    steps_per_epoch = max(1, n // batch_size)
    total, step = epochs * steps_per_epoch, 0
    net.train()
    for _ in range(epochs):
        perm = rng.permutation(n)
        for b in range(steps_per_epoch):
            idx = torch.from_numpy(perm[b * batch_size:(b + 1) * batch_size]).to(device)
            z, preds, logits = net(t["obs"][idx], t["act"][idx])
            labels = torch.stack([t["blocked"][idx], t["noop"][idx]], dim=1)
            loss = (
                latent_loss(preds, net.encode_target(t["next"][idx]), boot[:, idx])
                + vicreg(z)
                + F.binary_cross_entropy_with_logits(logits, labels)
            )
            for k, s in starts.items():
                if len(s):
                    start = torch.from_numpy(rng.choice(s, size=min(batch_size, len(s)), replace=False)).to(device)
                    loss = loss + ROLLOUT_WEIGHT * rollout_loss(net, t, start, k)
            opt.zero_grad(set_to_none=True)
            loss.backward()
            opt.step()
            step += 1
            net.ema_update(ema_momentum(step, total))


def _floor(x):
    return x if x > CALIB_EPS else CALIB_EPS  # also maps NaN to the floor


def evaluate(net, data, device):
    """Diagnostics and calibration constants on a split."""
    import torch

    n = len(data["obs"])
    zs, loss_sum = [], 0.0
    raw = {k: [] for k in ("shift", "uncertainty", "p_block", "p_noop", "surprise")}
    net.eval()
    with torch.no_grad():
        for s in range(0, n, EVAL_CHUNK):
            obs, act, nxt = (torch.from_numpy(data[k][s:s + EVAL_CHUNK]).to(device) for k in ("obs", "act", "next"))
            z, preds, _ = net(obs, act)
            zs.append(z.cpu())
            loss_sum += float(latent_loss(preds, net.encode_target(nxt))) * len(obs)
            for k, v in net.raw_scores(obs, act, nxt).items():
                raw[k].append(v.cpu().numpy())
    net.train()
    raw = {k: np.concatenate(v).astype(np.float64) for k, v in raw.items()}
    return {
        "min_dim_std": float(torch.cat(zs).std(0).min()),
        "val_latent_loss": loss_sum / n,
        "auroc_block": auroc(raw["p_block"], data["blocked"]),
        "auroc_noop": auroc(raw["p_noop"], data["noop"]),
        "shift_p50": _floor(float(np.median(raw["shift"]))),
        "uncertainty_p50": _floor(float(np.median(raw["uncertainty"]))),
        "surprise_p95": _floor(float(np.quantile(raw["surprise"], 0.95))),
    }


def checkpoint_of(net, metrics):
    from .model import CALIB_KEYS, CHECKPOINT_VERSION

    state = {k: v.detach().cpu() for k, v in net.state_dict().items()}
    h = hashlib.sha256()
    for k in sorted(state):
        h.update(k.encode())
        h.update(state[k].numpy().tobytes())
    return {
        "v": CHECKPOINT_VERSION,
        "model_id": f"ck-{datetime.now(timezone.utc):%Y%m%d}-{h.hexdigest()[:8]}",
        "obs_dim": OBS_DIM,
        "act_dim": ACT_DIM,
        "state": state,
        "calib": {k: metrics[k] for k in CALIB_KEYS},
        # Diagnostics only. A run kept with --allow-collapsed can hold NaN, which JSON has no word for.
        "metrics": {k: v for k, v in metrics.items() if v is not None and (type(v) is not float or math.isfinite(v))},
    }


def write_checkpoint(path, payload):
    """Writes payload to path atomically as safetensors, readable by its owner only.

    The weights go in as raw tensors and everything else as one JSON string in
    the metadata: the file holds no pickle.
    """
    from safetensors.torch import save

    from .model import CHECKPOINT_META

    info = {k: v for k, v in payload.items() if k != "state"}
    data = save(payload["state"], metadata={CHECKPOINT_META: json.dumps(info, allow_nan=False)})
    tmp = os.path.join(os.path.dirname(os.path.abspath(path)), f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


def _parser():
    p = argparse.ArgumentParser(prog="python -m jepa_service.train", description=__doc__.splitlines()[0])
    p.add_argument("--data", required=True, help="directory holding transitions-*.jsonl")
    p.add_argument("--out", required=True, help="checkpoint to write")
    p.add_argument("--resume", help="checkpoint to start from")
    p.add_argument("--epochs", type=int, default=30)
    p.add_argument("--batch-size", type=int, default=256)
    p.add_argument("--lr", type=float, default=1e-3)
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--per-host-cap", type=int, default=20000)
    p.add_argument("--device", choices=("auto", "cpu", "cuda", "mps"), default="cpu", help="auto is cuda, else mps, else cpu")
    p.add_argument("--allow-collapsed", action="store_true", help="write the checkpoint even if the latents collapsed")
    return p


def _fail(message):
    print("artex-jepa train: " + message, file=sys.stderr)


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    if args.epochs < 1 or args.batch_size < 2 or args.per_host_cap < 1 or not args.lr > 0:
        parser.error("--epochs and --per-host-cap must be at least 1, --batch-size at least 2, --lr positive")
    rng = np.random.default_rng(args.seed)
    try:
        records, files, skipped = read_archive(args.data)
    except OSError:
        _fail("cannot read the data directory")
        return 2
    records = cap_per_host(records, args.per_host_cap, rng)
    train_recs, val_recs = split(records)
    if len(train_recs) < MIN_TRAIN or len(val_recs) < MIN_VAL:
        _fail(
            f"too few transitions to split: {len(train_recs)} for training and {len(val_recs)} "
            f"for validation, at least {MIN_TRAIN} and {MIN_VAL} are needed"
        )
        return 2

    import torch

    from .model import WorldModel, load_checkpoint, pick_device

    device = pick_device(args.device)
    torch.manual_seed(args.seed)
    if args.resume:
        net = load_checkpoint(args.resume, device)[0]
    else:
        net = WorldModel().to(device)
    train_data, val_data = to_arrays(train_recs), to_arrays(val_recs)
    fit(net, train_data, args.epochs, args.batch_size, args.lr, rng, device)
    metrics = evaluate(net, val_data, device)
    metrics.update(files=files, skipped_lines=skipped, train=len(train_recs), validation=len(val_recs))
    payload = checkpoint_of(net, metrics)
    print(json.dumps(dict(metrics, model_id=payload["model_id"], device=device), sort_keys=True), flush=True)
    if not metrics["min_dim_std"] >= COLLAPSE_STD and not args.allow_collapsed:
        _fail(f"the latent space collapsed (min_dim_std below {COLLAPSE_STD}), no checkpoint written")
        return 3
    write_checkpoint(args.out, payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
