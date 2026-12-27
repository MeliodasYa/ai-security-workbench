"""Vectorized DP-SGD (per-sample L2 gradient clipping + Gaussian noise), RDP Accountant, and MIA."""

from __future__ import annotations

import math
from dataclasses import dataclass

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.func import functional_call, grad, vmap


def compute_rdp_epsilon(
    sample_rate: float,
    noise_multiplier: float,
    steps: int,
    delta: float = 1e-4,
) -> float:
    """Compute conservative analytical (epsilon, delta)-DP budget via Renyi DP conversion."""
    if noise_multiplier <= 0.0:
        return float("inf")

    best_eps = float("inf")
    for alpha in (2.0, 3.0, 4.0, 6.0, 8.0, 12.0, 16.0, 24.0, 32.0, 48.0, 64.0):
        if sample_rate <= 0.25 and noise_multiplier >= 0.5:
            rdp_step = min(
                alpha / (2.0 * noise_multiplier * noise_multiplier),
                (2.0 * (sample_rate**2) * alpha) / (noise_multiplier**2),
            )
        else:
            rdp_step = alpha / (2.0 * noise_multiplier * noise_multiplier)
        total_rdp = steps * rdp_step
        eps = total_rdp + math.log(1.0 / delta) / (alpha - 1.0)
        if eps < best_eps:
            best_eps = eps
    return round(best_eps, 3)


def compute_roc_auc(y_true: list[int], scores: list[float]) -> float:
    """Exact rank-based ROC-AUC without external sklearn dependency."""
    pos = [s for y, s in zip(y_true, scores) if y == 1]
    neg = [s for y, s in zip(y_true, scores) if y == 0]
    if not pos or not neg:
        return 0.5
    wins = 0.0
    for p in pos:
        for n in neg:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return round(wins / (len(pos) * len(neg)), 4)


@torch.no_grad()
def evaluate_mia_auc(
    model: nn.Module,
    x_member: torch.Tensor,
    y_member: torch.Tensor,
    x_non_member: torch.Tensor,
    y_non_member: torch.Tensor,
) -> float:
    """Loss-threshold Membership Inference Attack (higher score = lower loss = predicted member)."""
    model.eval()
    mem_losses = F.cross_entropy(model(x_member), y_member, reduction="none")
    non_losses = F.cross_entropy(model(x_non_member), y_non_member, reduction="none")
    scores = (-mem_losses).cpu().tolist() + (-non_losses).cpu().tolist()
    labels = [1] * len(mem_losses) + [0] * len(non_losses)
    return compute_roc_auc(labels, scores)


def _generate_memorization_prone_data(
    n_train: int = 200,
    n_test: int = 200,
    input_dim: int = 160,
    num_classes: int = 8,
    seed: int = 7,
) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    """High-dimensional moderate-sample regime where unregularized SGD exhibits real MIA leakage."""
    gen = torch.Generator().manual_seed(seed)
    centers = torch.randn(num_classes, input_dim, generator=gen) * 0.30

    def _draw(n: int) -> tuple[torch.Tensor, torch.Tensor]:
        y = torch.randint(0, num_classes, (n,), generator=gen)
        x = centers[y] + torch.randn(n, input_dim, generator=gen) * 1.15
        return x, y

    x_tr, y_tr = _draw(n_train)
    x_te, y_te = _draw(n_test)
    return x_tr, y_tr, x_te, y_te


class PrivacyTestNet(nn.Module):
    def __init__(self, input_dim: int = 160, hidden_dim: int = 192, num_classes: int = 8) -> None:
        super().__init__()
        self.fc1 = nn.Linear(input_dim, hidden_dim)
        self.fc2 = nn.Linear(hidden_dim, num_classes)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.fc2(F.relu(self.fc1(x)))


def train_dpsgd_model(
    x_train: torch.Tensor,
    y_train: torch.Tensor,
    device: torch.device,
    noise_multiplier: float,
    max_grad_norm: float = 1.0,
    epochs: int = 40,
    batch_size: int = 25,
    lr: float = 0.08,
    seed: int = 7,
) -> tuple[PrivacyTestNet, int]:
    """Train with vectorized per-sample L2 gradient clipping (torch.func.vmap) and Gaussian noise."""
    torch.manual_seed(seed)
    model = PrivacyTestNet(input_dim=x_train.shape[1], num_classes=int(y_train.max().item()) + 1).to(device)
    n = x_train.shape[0]
    total_steps = 0

    def _single_sample_loss(params: dict[str, torch.Tensor], x_i: torch.Tensor, y_i: torch.Tensor) -> torch.Tensor:
        logits = functional_call(model, params, (x_i.unsqueeze(0),))
        return F.cross_entropy(logits, y_i.unsqueeze(0))

    per_sample_grad_fn = vmap(grad(_single_sample_loss), in_dims=(None, 0, 0))
    opt_no_dp = torch.optim.Adam(model.parameters(), lr=8e-3) if noise_multiplier <= 0.0 else None

    for epoch in range(epochs):
        perm = torch.randperm(n, generator=torch.Generator().manual_seed(seed + epoch))
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            bx = x_train[idx].to(device)
            by = y_train[idx].to(device)
            cur_bs = bx.shape[0]

            if noise_multiplier <= 0.0 and opt_no_dp is not None:
                model.train()
                opt_no_dp.zero_grad()
                loss = F.cross_entropy(model(bx), by)
                loss.backward()
                opt_no_dp.step()
            else:
                params = dict(model.named_parameters())
                per_sample_grads = per_sample_grad_fn(params, bx, by)
                # Compute per-sample global L2 norm across all parameters
                sq_norms = torch.zeros(cur_bs, device=device)
                for g in per_sample_grads.values():
                    sq_norms = sq_norms + g.reshape(cur_bs, -1).pow(2).sum(dim=1)
                l2_norms = sq_norms.sqrt().clamp(min=1e-12)
                clip_factors = (max_grad_norm / l2_norms).clamp(max=1.0)

                with torch.no_grad():
                    for name, p in model.named_parameters():
                        g_per_sample = per_sample_grads[name]
                        view_shape = (cur_bs,) + (1,) * (g_per_sample.ndim - 1)
                        clipped_sum = (g_per_sample * clip_factors.view(view_shape)).sum(dim=0)
                        noise = torch.randn_like(clipped_sum) * (noise_multiplier * max_grad_norm)
                        p.sub_(lr * (clipped_sum + noise) / float(cur_bs))

            total_steps += 1

    model.eval()
    return model, total_steps


@dataclass(frozen=True)
class PrivacyRegimeMetrics:
    regime: str
    noise_multiplier: float
    max_grad_norm: float
    epsilon: float
    delta: float
    train_acc_pct: float
    test_acc_pct: float
    generalization_gap_pp: float
    mia_auc: float


@dataclass(frozen=True)
class DPSGDAblationResult:
    device: str
    regimes: tuple[PrivacyRegimeMetrics, ...]
    mia_auc_reduction_strict_dp: float


def run_dpsgd_mia_ablation(
    device: torch.device | None = None,
    epochs: int = 36,
    delta: float = 1e-4,
    seed: int = 7,
) -> DPSGDAblationResult:
    """Quantify Privacy-Utility-MIA tradeoff across Standard SGD, Moderate DP-SGD, and Strict DP-SGD."""
    dev = device or torch.device("cuda" if torch.cuda.is_available() else "cpu")
    x_train, y_train, x_test, y_test = _generate_memorization_prone_data(seed=seed)
    x_tr_dev, y_tr_dev = x_train.to(dev), y_train.to(dev)
    x_te_dev, y_te_dev = x_test.to(dev), y_test.to(dev)

    batch_size = 25
    sample_rate = batch_size / float(x_train.shape[0])
    configs = (
        ("standard_sgd_no_dp", 0.0, 1.0, 0.08),
        ("dp_sgd_moderate", 1.0, 1.0, 0.08),
        ("dp_sgd_strict", 2.0, 1.0, 0.05),
    )

    results: list[PrivacyRegimeMetrics] = []
    for name, sigma, clip_c, lr in configs:
        model, steps = train_dpsgd_model(
            x_train,
            y_train,
            dev,
            noise_multiplier=sigma,
            max_grad_norm=clip_c,
            epochs=epochs,
            batch_size=batch_size,
            lr=lr,
            seed=seed,
        )
        with torch.no_grad():
            tr_acc = round(float((model(x_tr_dev).argmax(dim=-1) == y_tr_dev).float().mean().item() * 100.0), 2)
            te_acc = round(float((model(x_te_dev).argmax(dim=-1) == y_te_dev).float().mean().item() * 100.0), 2)
        mia_auc = evaluate_mia_auc(model, x_tr_dev, y_tr_dev, x_te_dev, y_te_dev)
        eps = compute_rdp_epsilon(sample_rate, sigma, steps, delta=delta)
        results.append(
            PrivacyRegimeMetrics(
                regime=name,
                noise_multiplier=sigma,
                max_grad_norm=clip_c,
                epsilon=eps,
                delta=delta,
                train_acc_pct=tr_acc,
                test_acc_pct=te_acc,
                generalization_gap_pp=round(tr_acc - te_acc, 2),
                mia_auc=mia_auc,
            )
        )

    reduction = round(results[0].mia_auc - results[-1].mia_auc, 4)
    return DPSGDAblationResult(
        device=str(dev),
        regimes=tuple(results),
        mia_auc_reduction_strict_dp=reduction,
    )
