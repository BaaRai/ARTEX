import numpy as np
import pytest

torch = pytest.importorskip("torch")

from jepa_service import train  # noqa: E402
from jepa_service.features import encode_act, encode_obs  # noqa: E402
from jepa_service.model import WorldModel, pick_device  # noqa: E402


@pytest.fixture(scope="module")
def fitted(make_transitions):
    torch.manual_seed(0)
    data = train.to_arrays(make_transitions(seed=1))
    net = WorldModel()
    # 360 transitions in batches of 64: 5 steps an epoch, 300 steps in all.
    train.fit(net, data, epochs=60, batch_size=64, lr=1e-3, rng=np.random.default_rng(0), device="cpu")
    net.eval()
    return net, data


def test_latents_do_not_collapse(fitted):
    net, data = fitted
    metrics = train.evaluate(net, data, "cpu")
    assert metrics["min_dim_std"] > train.COLLAPSE_STD
    assert metrics["auroc_block"] is not None and metrics["auroc_block"] > 0.5


def test_uncertainty_is_higher_out_of_distribution(fitted, make_transitions):
    net, data = fitted
    rng = np.random.default_rng(5)
    base = make_transitions(seed=1)[0]["obs"]
    odd_act = {"method": "OTHER", "content_type": "xml", "param_loc": "mixed", "payload": "cmdi",
               "param_count": 5000, "size_bucket": 4, "auth_tier": 2}
    odd_obs = [
        dict(base, status=999, body_kind="binary", block="unavailable", size_bucket=4, entropy_bucket=3,
             diff_ratio=1.0, visits=10**6, auth_tier=2, skeleton=f"odd{i}", header_fp=f"odd{i}",
             endpoint=f"odd{i}", sketch=(3.0 * rng.standard_normal(64)).tolist())
        for i in range(32)
    ]
    obs = torch.from_numpy(np.stack([encode_obs(o) for o in odd_obs]))
    act = torch.from_numpy(np.stack([encode_act(odd_act)] * len(odd_obs)))
    seen = net.raw_scores(torch.from_numpy(data["obs"]), torch.from_numpy(data["act"]))["uncertainty"].mean()
    unseen = net.raw_scores(obs, act)["uncertainty"].mean()
    assert unseen > seen


def test_target_encoder_gets_no_gradient(make_transitions):
    torch.manual_seed(0)
    data = train.to_arrays(make_transitions(seed=2, cells=4))
    net = WorldModel()
    obs, act, nxt = (torch.from_numpy(data[k]) for k in ("obs", "act", "next"))
    z, preds, logits = net(obs, act)
    loss = train.latent_loss(preds, net.encode_target(nxt)) + train.vicreg(z) + logits.sum()
    loss.backward()
    assert all(not p.requires_grad and p.grad is None for p in net.target.parameters())
    assert all(p.grad is not None for p in net.online.parameters())

    # The EMA moves the target toward the online encoder, and only that way.
    before = [p.detach().clone() for p in net.target.parameters()]
    with torch.no_grad():
        for p in net.online.parameters():
            p.add_(1.0)
    net.ema_update(0.5)
    for b, t, o in zip(before, net.target.parameters(), net.online.parameters()):
        assert torch.allclose(t, 0.5 * b + 0.5 * o)


@pytest.mark.parametrize("cuda, mps, want", [(True, True, "cuda"), (False, True, "mps"), (False, False, "cpu")])
def test_auto_device_is_cuda_then_mps_then_cpu(monkeypatch, cuda, mps, want):
    monkeypatch.setattr(torch.cuda, "is_available", lambda: cuda)
    monkeypatch.setattr(torch.backends.mps, "is_available", lambda: mps)
    assert pick_device("auto") == want
    # A named device is taken as given, whatever the machine has.
    assert [pick_device(name) for name in ("cpu", "cuda", "mps")] == ["cpu", "cuda", "mps"]

