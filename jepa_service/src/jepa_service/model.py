"""The world model: a JEPA-style latent predictor with an ensemble of heads."""

import math
import os
import re

import torch
from safetensors import safe_open
from torch import nn

from .features import ACT_DIM, OBS_DIM, parse_json

LATENT_DIM = 256
ACT_EMB_DIM = 64
HEADS = 4
CHECKPOINT_VERSION = 2
CALIB_KEYS = ("shift_p50", "uncertainty_p50", "surprise_p95")
# A checkpoint is a safetensors file: the weights as raw tensors, and one
# metadata entry holding the JSON description of the model. Nothing in it is
# ever unpickled, so a checkpoint from someone else cannot run code.
CHECKPOINT_META = "jepa"
LEGACY_CHECKPOINT_META = "artex_jepa"
MAX_CHECKPOINT_BYTES = 512 << 20
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _mlp(inp, hidden, out):
    return nn.Sequential(
        nn.Linear(inp, hidden), nn.LayerNorm(hidden), nn.GELU(),
        nn.Linear(hidden, hidden), nn.LayerNorm(hidden), nn.GELU(),
        nn.Linear(hidden, out),
    )


class StateEncoder(nn.Module):
    """Observation features to a latent in R^LATENT_DIM."""

    def __init__(self):
        super().__init__()
        self.net = _mlp(OBS_DIM, 512, LATENT_DIM)

    def forward(self, x):
        return self.net(x)


class TargetEncoder(StateEncoder):
    """Exponential moving average of the state encoder, never trained by gradient."""

    def __init__(self, online):
        super().__init__()
        self.load_state_dict(online.state_dict())
        self.requires_grad_(False)

    @torch.no_grad()
    def forward(self, x):
        return self.net(x)

    @torch.no_grad()
    def update(self, online, momentum):
        for t, o in zip(self.parameters(), online.parameters()):
            t.mul_(momentum).add_(o.detach(), alpha=1.0 - momentum)


class ActionEncoder(nn.Module):
    """Action features to an embedding in R^ACT_EMB_DIM."""

    def __init__(self):
        super().__init__()
        self.net = _mlp(ACT_DIM, 128, ACT_EMB_DIM)

    def forward(self, x):
        return self.net(x)


class EnsemblePredictor(nn.Module):
    """HEADS independently initialised heads predicting the next latent."""

    def __init__(self):
        super().__init__()
        self.heads = nn.ModuleList(_mlp(LATENT_DIM + ACT_EMB_DIM, 512, LATENT_DIM) for _ in range(HEADS))

    def forward(self, z, za):
        # Each head predicts the change of the latent. Shape (HEADS, batch, LATENT_DIM).
        return torch.stack([z + head(za) for head in self.heads])


class RiskHeads(nn.Module):
    """Two logits: the target refuses the request, nothing changes."""

    def __init__(self):
        super().__init__()
        self.net = _mlp(LATENT_DIM + ACT_EMB_DIM, 256, 2)

    def forward(self, za):
        return self.net(za)


class WorldModel(nn.Module):
    def __init__(self):
        super().__init__()
        self.online = StateEncoder()
        self.target = TargetEncoder(self.online)
        self.action = ActionEncoder()
        self.predictor = EnsemblePredictor()
        self.risk = RiskHeads()

    def step(self, z, act_x):
        """Predictions of every head and the risk logits from a latent and action features."""
        za = torch.cat([z, self.action(act_x)], dim=-1)
        return self.predictor(z, za), self.risk(za)

    def forward(self, obs_x, act_x):
        z = self.online(obs_x)
        preds, logits = self.step(z, act_x)
        return z, preds, logits

    def encode_target(self, x):
        return self.target(x)

    def ema_update(self, momentum):
        self.target.update(self.online, momentum)

    @torch.no_grad()
    def raw_scores(self, obs_x, act_x, next_x=None):
        """Uncalibrated numbers of a batch, each a tensor of shape (batch,)."""
        _, preds, logits = self(obs_x, act_x)
        mean = preds.mean(0)
        scale = math.sqrt(LATENT_DIM)
        out = {
            "shift": (mean - self.target(obs_x)).norm(dim=-1) / scale,
            "uncertainty": preds.std(0, correction=0).mean(-1),
            "p_block": torch.sigmoid(logits[:, 0]),
            "p_noop": torch.sigmoid(logits[:, 1]),
        }
        if next_x is not None:
            out["surprise"] = (mean - self.target(next_x)).norm(dim=-1) / scale
        return out


def _describe(meta):
    """Model id and calibration constants from the metadata of a checkpoint."""
    try:
        info = parse_json(meta[CHECKPOINT_META] if CHECKPOINT_META in meta else meta[LEGACY_CHECKPOINT_META])
        if (
            type(info["v"]) is not int or info["v"] != CHECKPOINT_VERSION
            or type(info["obs_dim"]) is not int or info["obs_dim"] != OBS_DIM
            or type(info["act_dim"]) is not int or info["act_dim"] != ACT_DIM
            or type(info["model_id"]) is not str or not MODEL_ID.fullmatch(info["model_id"])
        ):
            raise ValueError
        calib = {k: info["calib"][k] for k in CALIB_KEYS}
        if not all(type(v) in (int, float) and math.isfinite(v) and v > 0 for v in calib.values()):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise ValueError("checkpoint does not match this version of the model") from None
    return info["model_id"], {k: float(v) for k, v in calib.items()}


def pick_device(name):
    """The torch device of a device setting: "auto" is cuda, else mps, else cpu."""
    if name != "auto":
        return name
    if torch.cuda.is_available():
        return "cuda"
    return "mps" if torch.backends.mps.is_available() else "cpu"


def load_checkpoint(path, device="cpu"):
    """Model in eval mode, calibration constants and model id of a checkpoint.

    The file is read as safetensors and nothing else: a file in another
    format, a pickle included, is refused without being interpreted.
    """
    if os.path.getsize(path) > MAX_CHECKPOINT_BYTES:
        raise ValueError("checkpoint is too large")
    with safe_open(path, framework="pt", device=device) as f:
        model_id, calib = _describe(f.metadata())
        state = {k: f.get_tensor(k) for k in f.keys()}
    net = WorldModel().to(device)
    net.load_state_dict(state)
    net.eval()
    return net, calib, model_id
