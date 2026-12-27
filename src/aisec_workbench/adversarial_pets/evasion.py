"""PyTorch White-Box Adversarial Evasion (FGSM / PGD L-inf) and Adversarial Training benchmark.

Models the classic Tsipras/Ilyas robust vs. non-robust feature geometry:
a clean classifier achieves high accuracy by exploiting many weakly correlated non-robust features,
causing severe collapse under L-infinity PGD perturbations unless hardened by PGD Adversarial Training.
"""

from __future__ import annotations

from dataclasses import dataclass

import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, TensorDataset


class SecurityMLP(nn.Module):
    """Compact multi-class classifier for reproducible adversarial robustness experiments."""

    def __init__(self, input_dim: int = 64, num_classes: int = 4, hidden_dim: int = 128) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def generate_security_classification_data(
    n_train: int = 1600,
    n_test: int = 500,
    input_dim: int = 64,
    robust_dims: int = 8,
    num_classes: int = 4,
    seed: int = 42,
) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
    """Generate deterministic multi-class features with a mix of robust and non-robust features in [-1, 1]."""
    gen = torch.Generator().manual_seed(seed)
    # First `robust_dims` carry strong margin (large class separation),
    # remaining dims carry weak but collectively predictive non-robust correlations (small margin).
    robust_centers = torch.randn(num_classes, robust_dims, generator=gen) * 1.15
    non_robust_dims = input_dim - robust_dims
    non_robust_centers = torch.randn(num_classes, non_robust_dims, generator=gen) * 0.24

    def _sample(n: int) -> tuple[torch.Tensor, torch.Tensor]:
        y = torch.randint(0, num_classes, (n,), generator=gen)
        x_rob = robust_centers[y] + torch.randn(n, robust_dims, generator=gen) * 0.70
        x_nr = non_robust_centers[y] + torch.randn(n, non_robust_dims, generator=gen) * 0.22
        x = torch.cat([x_rob, x_nr], dim=1)
        x = x.clamp(-1.0, 1.0)
        return x, y

    x_train, y_train = _sample(n_train)
    x_test, y_test = _sample(n_test)
    return x_train, y_train, x_test, y_test


def fgsm_attack(
    model: nn.Module,
    x: torch.Tensor,
    y: torch.Tensor,
    eps: float,
    clip_min: float = -1.0,
    clip_max: float = 1.0,
) -> torch.Tensor:
    """Single-step Fast Gradient Sign Method (FGSM) under L-infinity norm."""
    model.eval()
    x_adv = x.detach().clone().requires_grad_(True)
    logits = model(x_adv)
    loss = F.cross_entropy(logits, y)
    grad = torch.autograd.grad(loss, x_adv)[0]
    perturbed = (x_adv + eps * grad.sign()).clamp(clip_min, clip_max)
    return perturbed.detach()


def pgd_linf_attack(
    model: nn.Module,
    x: torch.Tensor,
    y: torch.Tensor,
    eps: float,
    steps: int = 10,
    alpha: float | None = None,
    clip_min: float = -1.0,
    clip_max: float = 1.0,
) -> torch.Tensor:
    """Multi-step Projected Gradient Descent (PGD) under L-infinity perturbation ball."""
    model.eval()
    step_size = alpha if alpha is not None else max(eps / 4.0, 1e-3)
    delta = torch.empty_like(x).uniform_(-eps, eps)
    x_adv = (x + delta).clamp(clip_min, clip_max).detach()

    for _ in range(steps):
        x_adv.requires_grad_(True)
        logits = model(x_adv)
        loss = F.cross_entropy(logits, y)
        grad = torch.autograd.grad(loss, x_adv)[0]
        x_adv = x_adv.detach() + step_size * grad.sign()
        delta = (x_adv - x).clamp(-eps, eps)
        x_adv = (x + delta).clamp(clip_min, clip_max).detach()

    return x_adv


@torch.no_grad()
def evaluate_accuracy(model: nn.Module, x: torch.Tensor, y: torch.Tensor) -> float:
    model.eval()
    preds = model(x).argmax(dim=-1)
    return round(float((preds == y).float().mean().item() * 100.0), 2)


def train_classifier(
    x_train: torch.Tensor,
    y_train: torch.Tensor,
    device: torch.device,
    adversarial_training: bool = False,
    adv_eps: float = 0.20,
    adv_steps: int = 5,
    epochs: int = 18,
    batch_size: int = 64,
    seed: int = 42,
) -> SecurityMLP:
    torch.manual_seed(seed)
    model = SecurityMLP(input_dim=x_train.shape[1], num_classes=int(y_train.max().item()) + 1).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=3e-3, weight_decay=1e-4)
    loader = DataLoader(TensorDataset(x_train, y_train), batch_size=batch_size, shuffle=True)

    for _ in range(epochs):
        for bx, by in loader:
            bx = bx.to(device)
            by = by.to(device)
            if adversarial_training:
                bx_adv = pgd_linf_attack(model, bx, by, eps=adv_eps, steps=adv_steps)
                model.train()
                loss = 0.25 * F.cross_entropy(model(bx), by) + 0.75 * F.cross_entropy(model(bx_adv), by)
            else:
                model.train()
                loss = F.cross_entropy(model(bx), by)
            optimizer.zero_grad()
            loss.backward()
            optimizer.step()

    model.eval()
    return model


@dataclass(frozen=True)
class EvasionModelMetrics:
    model_name: str
    clean_acc_pct: float
    fgsm_eps010_acc_pct: float
    fgsm_eps020_acc_pct: float
    pgd10_eps010_acc_pct: float
    pgd10_eps020_acc_pct: float


@dataclass(frozen=True)
class EvasionBenchmarkResult:
    device: str
    standard: EvasionModelMetrics
    adv_trained: EvasionModelMetrics
    pgd_eps020_gain_pp: float


def run_evasion_benchmark(
    device: torch.device | None = None,
    epochs: int = 18,
    seed: int = 42,
) -> EvasionBenchmarkResult:
    """Compare Standard ERM vs PGD Adversarial Training under FGSM & PGD-10 L-inf attacks."""
    dev = device or torch.device("cuda" if torch.cuda.is_available() else "cpu")
    x_train, y_train, x_test, y_test = generate_security_classification_data(seed=seed)
    x_test_dev, y_test_dev = x_test.to(dev), y_test.to(dev)

    def _eval_model(model: SecurityMLP, label: str) -> EvasionModelMetrics:
        clean = evaluate_accuracy(model, x_test_dev, y_test_dev)
        f10 = evaluate_accuracy(model, fgsm_attack(model, x_test_dev, y_test_dev, eps=0.10), y_test_dev)
        f20 = evaluate_accuracy(model, fgsm_attack(model, x_test_dev, y_test_dev, eps=0.20), y_test_dev)
        p10 = evaluate_accuracy(model, pgd_linf_attack(model, x_test_dev, y_test_dev, eps=0.10, steps=10), y_test_dev)
        p20 = evaluate_accuracy(model, pgd_linf_attack(model, x_test_dev, y_test_dev, eps=0.20, steps=10), y_test_dev)
        return EvasionModelMetrics(
            model_name=label,
            clean_acc_pct=clean,
            fgsm_eps010_acc_pct=f10,
            fgsm_eps020_acc_pct=f20,
            pgd10_eps010_acc_pct=p10,
            pgd10_eps020_acc_pct=p20,
        )

    std_model = train_classifier(x_train, y_train, dev, adversarial_training=False, epochs=epochs, seed=seed)
    adv_model = train_classifier(x_train, y_train, dev, adversarial_training=True, adv_eps=0.20, epochs=epochs, seed=seed)

    std_metrics = _eval_model(std_model, "standard_erm")
    adv_metrics = _eval_model(adv_model, "pgd_adversarial_training")

    return EvasionBenchmarkResult(
        device=str(dev),
        standard=std_metrics,
        adv_trained=adv_metrics,
        pgd_eps020_gain_pp=round(adv_metrics.pgd10_eps020_acc_pct - std_metrics.pgd10_eps020_acc_pct, 2),
    )
