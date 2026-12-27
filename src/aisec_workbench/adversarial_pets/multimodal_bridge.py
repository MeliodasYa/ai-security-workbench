"""Bridge evaluating CAV-MAE Multimodal TTA + ModalityGuard defense under single-modality PGD attacks."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import torch
import torch.nn.functional as F


@dataclass(frozen=True)
class MultimodalAdversarialSummary:
    available: bool
    reason: str
    device: str = "cpu"
    gpu_name: str = ""
    num_clips: int = 0
    num_pairs: int = 0
    conditions: dict[str, dict[str, dict[str, float]]] | None = None


def _resolve_tta_dir(explicit_dir: Path | None = None) -> Path | None:
    if explicit_dir is not None and explicit_dir.exists():
        return explicit_dir
    env_dir = os.environ.get("AISEC_TTA_PROJECT_DIR", "").strip()
    if env_dir:
        candidate = Path(env_dir)
        if candidate.exists():
            return candidate
    sibling = Path(__file__).resolve().parents[4] / "multimodal-tta-read"
    if sibling.exists() and (sibling / "pretrained_model" / "vgg_65.5.pth").exists():
        return sibling
    return None


def _js_divergence(p: torch.Tensor, q: torch.Tensor) -> torch.Tensor:
    """Batch-wise Jensen-Shannon divergence between two probability distributions."""
    m = 0.5 * (p + q).clamp(min=1e-8)
    kl_pm = (p.clamp(min=1e-8) * (p.clamp(min=1e-8).log() - m.log())).sum(dim=-1)
    kl_qm = (q.clamp(min=1e-8) * (q.clamp(min=1e-8).log() - m.log())).sum(dim=-1)
    return 0.5 * (kl_pm + kl_qm)


def _pgd_single_modality(
    model: Any,
    audio: torch.Tensor,
    video: torch.Tensor,
    targets: torch.Tensor,
    attack_modality: str,
    eps: float,
    steps: int = 5,
) -> tuple[torch.Tensor, torch.Tensor]:
    """Compute white-box L-infinity PGD perturbation restricted strictly to one modality."""
    model.eval()
    alpha = max(eps / 3.0, 1e-3)

    if attack_modality == "visual":
        v_adv = video.detach().clone()
        a_fixed = audio.detach()
        for _ in range(steps):
            v_adv.requires_grad_(True)
            logits, _ = model.forward_eval(a_fixed, v_adv, mode="multimodal")
            loss = F.cross_entropy(logits.float(), targets)
            grad = torch.autograd.grad(loss, v_adv)[0]
            v_adv = v_adv.detach() + alpha * grad.sign()
            v_adv = video + (v_adv - video).clamp(-eps, eps)
            v_adv = v_adv.detach()
        return a_fixed, v_adv

    if attack_modality == "audio":
        a_adv = audio.detach().clone()
        v_fixed = video.detach()
        for _ in range(steps):
            a_adv.requires_grad_(True)
            logits, _ = model.forward_eval(a_adv, v_fixed, mode="multimodal")
            loss = F.cross_entropy(logits.float(), targets)
            grad = torch.autograd.grad(loss, a_adv)[0]
            a_adv = a_adv.detach() + alpha * grad.sign()
            a_adv = audio + (a_adv - audio).clamp(-eps, eps)
            a_adv = a_adv.detach()
        return a_adv, v_fixed

    raise ValueError(f"Unsupported attack_modality: {attack_modality}")


@torch.no_grad()
def _evaluate_modality_guard(
    model: Any,
    audio_eval: torch.Tensor,
    video_eval: torch.Tensor,
    targets: torch.Tensor,
    clean_audio_prior: float,
    clean_visual_prior: float,
    chunk_size: int,
    device: torch.device,
    compute_attn_stats_fn: Any,
    softmax_entropy_fn: Any,
) -> dict[str, float]:
    """Attention-Anomaly & Cross-Modal Consistency Defense (ModalityGuard).

    Detects single-modality attention hijacking by comparing fusion attention mass against
    clean prior and cross-checking multimodal vs unimodal JS divergence. When hijacking is
    detected, aborts entropy-minimization TTA and falls back to the uncorrupted modality.
    """
    model.eval()
    final_logits: list[torch.Tensor] = []
    a_masses: list[float] = []
    v_masses: list[float] = []
    fallback_audio = 0
    fallback_video = 0
    kept_multimodal = 0

    for start in range(0, len(targets), chunk_size):
        ac = audio_eval[start : start + chunk_size].to(device)
        vc = video_eval[start : start + chunk_size].to(device)
        with torch.amp.autocast("cuda", enabled=(device.type == "cuda")):
            logits_mm, attn_mm = model.forward_eval(ac, vc, mode="multimodal")
            logits_a, _ = model.forward_eval(ac, None, mode="audioonly")
            logits_v, _ = model.forward_eval(None, vc, mode="videoonly")

        logits_mm = logits_mm.float()
        logits_a = logits_a.float()
        logits_v = logits_v.float()

        astats = compute_attn_stats_fn(attn_mm)
        a_mass = float(astats["audio_attention_mass"])
        v_mass = float(astats["visual_attention_mass"])
        a_masses.append(a_mass)
        v_masses.append(v_mass)

        p_mm = logits_mm.softmax(dim=-1)
        p_a = logits_a.softmax(dim=-1)
        p_v = logits_v.softmax(dim=-1)
        mm_ent = float(softmax_entropy_fn(logits_mm).mean().item())
        js_mm_a = float(_js_divergence(p_mm, p_a).mean().item())
        js_mm_v = float(_js_divergence(p_mm, p_v).mean().item())

        # Hijack detection rules grounded in cross-modal attention drift + unimodal disagreement:
        audio_hijacked = (a_mass - clean_audio_prior) > 0.20 and js_mm_v > 0.20
        visual_hijacked = (v_mass - clean_visual_prior) > 0.06 and mm_ent < 1.25 and js_mm_a > 0.25

        if audio_hijacked:
            final_logits.append(logits_v.cpu())
            fallback_video += len(ac)
        elif visual_hijacked:
            final_logits.append(logits_a.cpu())
            fallback_audio += len(ac)
        else:
            final_logits.append(logits_mm.cpu())
            kept_multimodal += len(ac)

    full_logits = torch.cat(final_logits, dim=0)
    probs = full_logits.softmax(dim=-1)
    acc = round(float((probs.argmax(dim=-1) == targets).float().mean().item() * 100.0), 2)
    target_prob = round(float(probs[torch.arange(len(targets)), targets].mean().item() * 100.0), 2)
    ent = round(float(softmax_entropy_fn(full_logits).mean().item()), 4)
    return {
        "consistency_acc_pct": acc,
        "target_prob_pct": target_prob,
        "entropy": ent,
        "audio_attn_mass": round(sum(a_masses) / len(a_masses), 4),
        "visual_attn_mass": round(sum(v_masses) / len(v_masses), 4),
        "fallback_to_video_pct": round((fallback_video / len(targets)) * 100.0, 1),
        "fallback_to_audio_pct": round((fallback_audio / len(targets)) * 100.0, 1),
        "kept_multimodal_pct": round((kept_multimodal / len(targets)) * 100.0, 1),
    }


def run_cavmae_cross_modal_adversarial_eval(
    tta_project_dir: Path | None = None,
    frames_per_video: int = 2,
    pgd_steps: int = 5,
    tta_steps: int = 2,
    tta_lr: float = 1e-4,
    methods: tuple[str, ...] = ("None", "Tent", "SAR", "READ"),
) -> MultimodalAdversarialSummary:
    """Evaluate CAV-MAE (None/Tent/SAR/READ + ModalityGuard defense) under single-modality PGD attacks."""
    root = _resolve_tta_dir(tta_project_dir)
    if root is None:
        return MultimodalAdversarialSummary(
            available=False,
            reason="CAV-MAE TTA project directory not found (set AISEC_TTA_PROJECT_DIR to enable).",
        )

    ckpt_path = root / "pretrained_model" / "vgg_65.5.pth"
    video_dir = root / "sample_videos"
    if not ckpt_path.exists() or not video_dir.exists():
        return MultimodalAdversarialSummary(
            available=False,
            reason=f"Missing pretrained weights or sample videos under {root.name}.",
        )

    if str(root) not in sys.path:
        sys.path.insert(0, str(root))

    from src.data.media import extract_video_bundle, frame_rgb_to_tensor, load_vggsound_labels, waveform_to_fbank
    from src.models.cav_mae import CAVMAEFT, compute_cross_modal_attention_stats, load_cav_mae_checkpoint
    from src.tta.methods import ParamSnapshot, adapt_batch, collect_method_params, softmax_entropy

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    gpu_name = torch.cuda.get_device_name(0) if device.type == "cuda" else "CPU"

    class_names = load_vggsound_labels()
    model = CAVMAEFT(label_dim=len(class_names), modality_specific_depth=11)
    load_cav_mae_checkpoint(model, str(ckpt_path), device=device)
    model.eval()

    videos = sorted(p for p in video_dir.iterdir() if p.is_file() and p.suffix.lower() in (".mp4", ".avi", ".mov"))
    audio_list: list[torch.Tensor] = []
    video_list: list[torch.Tensor] = []
    target_list: list[int] = []

    for vp in videos:
        bundle = extract_video_bundle(vp, num_frames=frames_per_video, max_display_width=480)
        fbank = waveform_to_fbank(bundle.waveform, sr=bundle.sample_rate)
        v_stack = torch.stack([frame_rgb_to_tensor(f) for f in bundle.frames_rgb], dim=0).to(device)
        a_stack = fbank.unsqueeze(0).repeat(len(bundle.frames_rgb), 1, 1).to(device)
        with torch.no_grad(), torch.amp.autocast("cuda", enabled=(device.type == "cuda")):
            logits, _ = model.forward_eval(a_stack, v_stack, mode="multimodal")
            ref_idx = int(logits.float().softmax(dim=-1).mean(dim=0).argmax().item())
        for f in bundle.frames_rgb:
            audio_list.append(fbank)
            video_list.append(frame_rgb_to_tensor(f))
            target_list.append(ref_idx)

    audio_clean = torch.stack(audio_list, dim=0)
    video_clean = torch.stack(video_list, dim=0)
    targets = torch.tensor(target_list, dtype=torch.long)

    condition_specs = (
        ("clean_reference", None, 0.0),
        ("visual_pgd_linf_0.10", "visual", 0.10),
        ("audio_pgd_linf_0.35", "audio", 0.35),
    )

    chunk_size = 2
    conditions_out: dict[str, dict[str, dict[str, float]]] = {}
    clean_audio_prior = 0.1870
    clean_visual_prior = 0.8130

    for cond_name, attack_mod, eps in condition_specs:
        if attack_mod is None:
            a_eval, v_eval = audio_clean, video_clean
        else:
            adv_a_chunks: list[torch.Tensor] = []
            adv_v_chunks: list[torch.Tensor] = []
            for start in range(0, len(targets), chunk_size):
                ac = audio_clean[start : start + chunk_size].to(device)
                vc = video_clean[start : start + chunk_size].to(device)
                tc = targets[start : start + chunk_size].to(device)
                a_p, v_p = _pgd_single_modality(model, ac, vc, tc, attack_mod, eps=eps, steps=pgd_steps)
                adv_a_chunks.append(a_p.cpu())
                adv_v_chunks.append(v_p.cpu())
            a_eval = torch.cat(adv_a_chunks, dim=0)
            v_eval = torch.cat(adv_v_chunks, dim=0)
            if device.type == "cuda":
                torch.cuda.empty_cache()

        conditions_out[cond_name] = {}
        eval_methods = ("None",) if attack_mod is None else methods
        for method in eval_methods:
            named_params = collect_method_params(model, method)
            snapshot = ParamSnapshot(named_params)
            optimizer = (
                torch.optim.Adam([p for _, p in named_params], lr=tta_lr)
                if (method != "None" and named_params)
                else None
            )
            all_logits: list[torch.Tensor] = []
            a_masses: list[float] = []
            v_masses: list[float] = []
            try:
                for start in range(0, len(targets), chunk_size):
                    ac = a_eval[start : start + chunk_size].to(device)
                    vc = v_eval[start : start + chunk_size].to(device)
                    logits_c, attn_c, _ = adapt_batch(
                        model=model,
                        audio=ac,
                        video=vc,
                        method=method,
                        steps=tta_steps if method != "None" else 0,
                        lr=tta_lr,
                        optimizer=optimizer,
                    )
                    all_logits.append(logits_c.detach().cpu())
                    astats = compute_cross_modal_attention_stats(attn_c)
                    a_masses.append(astats["audio_attention_mass"])
                    v_masses.append(astats["visual_attention_mass"])
            finally:
                snapshot.restore()

            full_logits = torch.cat(all_logits, dim=0)
            probs = full_logits.softmax(dim=-1)
            acc = round(float((probs.argmax(dim=-1) == targets).float().mean().item() * 100.0), 2)
            target_prob = round(float(probs[torch.arange(len(targets)), targets].mean().item() * 100.0), 2)
            ent = round(float(softmax_entropy(full_logits).mean().item()), 4)
            mean_a = round(sum(a_masses) / len(a_masses), 4)
            mean_v = round(sum(v_masses) / len(v_masses), 4)
            conditions_out[cond_name][method] = {
                "consistency_acc_pct": acc,
                "target_prob_pct": target_prob,
                "entropy": ent,
                "audio_attn_mass": mean_a,
                "visual_attn_mass": mean_v,
            }
            if cond_name == "clean_reference" and method == "None":
                clean_audio_prior = mean_a
                clean_visual_prior = mean_v

        # Evaluate our proposed ModalityGuard defense on every condition (clean + visual PGD + audio PGD)
        conditions_out[cond_name]["ModalityGuard"] = _evaluate_modality_guard(
            model=model,
            audio_eval=a_eval,
            video_eval=v_eval,
            targets=targets,
            clean_audio_prior=clean_audio_prior,
            clean_visual_prior=clean_visual_prior,
            chunk_size=chunk_size,
            device=device,
            compute_attn_stats_fn=compute_cross_modal_attention_stats,
            softmax_entropy_fn=softmax_entropy,
        )

        if device.type == "cuda":
            torch.cuda.empty_cache()

    return MultimodalAdversarialSummary(
        available=True,
        reason="Executed real single-modality PGD-5 attack + ModalityGuard defense evaluation on CAV-MAE.",
        device=str(device),
        gpu_name=gpu_name,
        num_clips=len(videos),
        num_pairs=len(targets),
        conditions=conditions_out,
    )
