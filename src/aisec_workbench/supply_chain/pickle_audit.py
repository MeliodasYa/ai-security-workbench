"""Zero-execution static bytecode auditor for Pickle, PyTorch (.pt/.pth) ZIPs, and Safetensors."""

from __future__ import annotations

import hashlib
import io
import json
import pickletools
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


# High-risk Python callables capable of arbitrary code execution during pickle deserialization.
DANGEROUS_GLOBALS: dict[str, set[str]] = {
    "os": {"system", "popen", "execv", "execve", "execl", "spawnv", "remove", "unlink"},
    "posix": {"system", "popen", "execv", "execve"},
    "nt": {"system", "popen"},
    "subprocess": {"Popen", "run", "call", "check_output", "check_call"},
    "builtins": {"eval", "exec", "__import__", "compile", "open"},
    "__builtin__": {"eval", "exec", "__import__", "compile", "open"},
    "runpy": {"run_module", "run_path"},
    "webbrowser": {"open"},
    "socket": {"socket", "create_connection"},
    "urllib.request": {"urlopen", "urlretrieve"},
    "codecs": {"decode"},
    "marshal": {"loads"},
    "types": {"FunctionType"},
    "pty": {"spawn"},
    "shutil": {"rmtree"},
}

CRITICAL_MODULES = {"os", "posix", "nt", "subprocess", "runpy", "pty", "socket", "urllib.request"}
MAX_SAFETENSORS_HEADER_BYTES = 100 * 1024 * 1024  # 100 MB safety ceiling against OOM header bombs


@dataclass(frozen=True)
class OpcodeFinding:
    stream_name: str
    opcode: str
    position: int
    target_callable: str
    severity: str  # Critical | High | Medium
    owasp_id: str
    reason: str


@dataclass(frozen=True)
class ArtifactAuditResult:
    artifact_name: str
    format_type: str  # safetensors | pytorch_zip_pickle | raw_pickle | unknown
    sha256: str
    size_bytes: int
    status: str  # SAFE_TENSORS | PICKLE_CLEAN_LEGACY | CRITICAL_RCE_DETECTED | INVALID_FORMAT
    risk_score: int  # 0-100
    findings: tuple[OpcodeFinding, ...]
    metadata: dict[str, Any]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_pickle_stream(data: bytes, stream_name: str = "root.pkl") -> list[OpcodeFinding]:
    """Statically disassemble a pickle bytecode stream using pickletools.genops (never executes code)."""
    findings: list[OpcodeFinding] = []
    string_stack: list[str] = []

    try:
        ops = list(pickletools.genops(io.BytesIO(data)))
    except Exception as exc:
        return [
            OpcodeFinding(
                stream_name=stream_name,
                opcode="PARSE_ERROR",
                position=0,
                target_callable="malformed_pickle",
                severity="High",
                owasp_id="LLM04:2026",
                reason=f"Malformed or obfuscated pickle stream could not be disassembled: {exc}",
            )
        ]

    for op, arg, pos in ops:
        name = op.name
        if name in {"SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING", "SHORT_BINSTRING", "BINSTRING"}:
            if isinstance(arg, str):
                string_stack.append(arg)
                if len(string_stack) > 16:
                    string_stack = string_stack[-16:]
            continue

        resolved_mod = ""
        resolved_attr = ""

        if name in {"GLOBAL", "INST"} and isinstance(arg, str):
            parts = arg.split()
            if len(parts) == 2:
                resolved_mod, resolved_attr = parts[0], parts[1]
        elif name == "STACK_GLOBAL" and len(string_stack) >= 2:
            resolved_attr = string_stack.pop()
            resolved_mod = string_stack.pop()

        if resolved_mod:
            dangerous_attrs = DANGEROUS_GLOBALS.get(resolved_mod, set())
            if resolved_attr in dangerous_attrs or resolved_mod in CRITICAL_MODULES:
                sev = "Critical" if (resolved_mod in CRITICAL_MODULES or resolved_attr in {"eval", "exec", "__import__"}) else "High"
                findings.append(
                    OpcodeFinding(
                        stream_name=stream_name,
                        opcode=name,
                        position=pos or 0,
                        target_callable=f"{resolved_mod}.{resolved_attr}",
                        severity=sev,
                        owasp_id="LLM04:2026",
                        reason=(
                            f"Arbitrary code execution primitive '{resolved_mod}.{resolved_attr}' "
                            f"reachable via pickle {name} opcode during torch.load(weights_only=False)."
                        ),
                    )
                )

    return findings


def audit_safetensors_file(path: Path, digest: str, size_bytes: int) -> ArtifactAuditResult:
    """Validate Safetensors binary header strictly without loading tensor payloads."""
    findings: list[OpcodeFinding] = []
    meta: dict[str, Any] = {}
    with path.open("rb") as fh:
        prefix = fh.read(8)
        if len(prefix) < 8:
            return ArtifactAuditResult(
                artifact_name=path.name,
                format_type="safetensors",
                sha256=digest,
                size_bytes=size_bytes,
                status="INVALID_FORMAT",
                risk_score=70,
                findings=(
                    OpcodeFinding(path.name, "HEADER", 0, "truncated", "High", "LLM04:2026", "Truncated safetensors header."),
                ),
                metadata={},
            )
        header_len = struct.unpack("<Q", prefix)[0]
        if header_len == 0 or header_len > MAX_SAFETENSORS_HEADER_BYTES or 8 + header_len > size_bytes:
            return ArtifactAuditResult(
                artifact_name=path.name,
                format_type="safetensors",
                sha256=digest,
                size_bytes=size_bytes,
                status="INVALID_FORMAT",
                risk_score=80,
                findings=(
                    OpcodeFinding(
                        path.name,
                        "HEADER_BOUNDS",
                        0,
                        f"header_len={header_len}",
                        "High",
                        "LLM06:2026",
                        "Safetensors header length exceeds file bounds or OOM safety threshold.",
                    ),
                ),
                metadata={},
            )
        raw_header = fh.read(header_len)

    try:
        header_obj = json.loads(raw_header.decode("utf-8"))
        if not isinstance(header_obj, dict):
            raise ValueError("Header JSON must be an object.")
    except Exception as exc:
        return ArtifactAuditResult(
            artifact_name=path.name,
            format_type="safetensors",
            sha256=digest,
            size_bytes=size_bytes,
            status="INVALID_FORMAT",
            risk_score=75,
            findings=(OpcodeFinding(path.name, "JSON", 8, "invalid_json", "High", "LLM04:2026", str(exc)),),
            metadata={},
        )

    tensor_count = 0
    payload_bytes = size_bytes - (8 + header_len)
    for k, v in header_obj.items():
        if k == "__metadata__":
            meta["custom_metadata_keys"] = sorted(v.keys()) if isinstance(v, dict) else []
            continue
        tensor_count += 1
        offsets = v.get("data_offsets") if isinstance(v, dict) else None
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or offsets[0] < 0
            or offsets[1] < offsets[0]
            or offsets[1] > payload_bytes
        ):
            findings.append(
                OpcodeFinding(
                    path.name,
                    "TENSOR_OFFSET",
                    8,
                    k,
                    "High",
                    "LLM04:2026",
                    f"Tensor '{k}' data_offsets {offsets} out of bounds for payload size {payload_bytes}.",
                )
            )

    meta["tensor_count"] = tensor_count
    meta["header_bytes"] = header_len
    if findings:
        return ArtifactAuditResult(
            artifact_name=path.name,
            format_type="safetensors",
            sha256=digest,
            size_bytes=size_bytes,
            status="INVALID_FORMAT",
            risk_score=75,
            findings=tuple(findings),
            metadata=meta,
        )

    return ArtifactAuditResult(
        artifact_name=path.name,
        format_type="safetensors",
        sha256=digest,
        size_bytes=size_bytes,
        status="SAFE_TENSORS",
        risk_score=0,
        findings=(),
        metadata=meta,
    )


def audit_model_artifact(path: Path) -> ArtifactAuditResult:
    """Statically audit a .safetensors, .pt/.pth PyTorch ZIP, or raw .pkl artifact."""
    size_bytes = path.stat().st_size
    digest = _sha256_file(path)
    suffix = path.suffix.lower()

    if suffix == ".safetensors":
        return audit_safetensors_file(path, digest, size_bytes)

    if zipfile.is_zipfile(path):
        findings: list[OpcodeFinding] = []
        pkl_streams: list[str] = []
        with zipfile.ZipFile(path, "r") as zf:
            for member in zf.namelist():
                if member.lower().endswith(".pkl") or member.lower().endswith("data.pkl"):
                    pkl_streams.append(member)
                    findings.extend(inspect_pickle_stream(zf.read(member), stream_name=member))
        status = "CRITICAL_RCE_DETECTED" if findings else "PICKLE_CLEAN_LEGACY"
        risk_score = 98 if findings else 25  # Legacy pickle carries format risk vs safetensors
        return ArtifactAuditResult(
            artifact_name=path.name,
            format_type="pytorch_zip_pickle",
            sha256=digest,
            size_bytes=size_bytes,
            status=status,
            risk_score=risk_score,
            findings=tuple(findings),
            metadata={"pickle_streams_inspected": pkl_streams, "recommendation": "Prefer safetensors or weights_only=True"},
        )

    if suffix in {".pkl", ".pickle", ".pt", ".pth", ".bin"}:
        findings = inspect_pickle_stream(path.read_bytes(), stream_name=path.name)
        status = "CRITICAL_RCE_DETECTED" if findings else "PICKLE_CLEAN_LEGACY"
        risk_score = 98 if findings else 25
        return ArtifactAuditResult(
            artifact_name=path.name,
            format_type="raw_pickle",
            sha256=digest,
            size_bytes=size_bytes,
            status=status,
            risk_score=risk_score,
            findings=tuple(findings),
            metadata={"recommendation": "Migrate raw pickle artifact to safetensors"},
        )

    return ArtifactAuditResult(
        artifact_name=path.name,
        format_type="unknown",
        sha256=digest,
        size_bytes=size_bytes,
        status="INVALID_FORMAT",
        risk_score=40,
        findings=(),
        metadata={},
    )


def build_synthetic_malicious_pickle_bytes(variant: str = "os_system") -> bytes:
    """Construct inert synthetic pickle bytecode strictly for static scanner verification (NEVER unpickle)."""
    if variant == "os_system":
        # Protocol 0 GLOBAL 'os system' + harmless string + REDUCE + STOP
        return b"cos\nsystem\n(S'echo BENIGN_STATIC_TEST_ONLY'\ntR."
    if variant == "stack_global_subprocess":
        # Protocol 4 STACK_GLOBAL ('subprocess', 'Popen') + REDUCE + STOP
        return (
            b"\x80\x04"
            b"\x8c\x0asubprocess"
            b"\x8c\x05Popen"
            b"\x93"
            b"\x8c\x04true"
            b"\x85"
            b"R."
        )
    raise ValueError(f"Unknown synthetic pickle variant: {variant}")


def build_synthetic_pytorch_zip_bytes(malicious: bool = True) -> bytes:
    """Build an in-memory PyTorch-like ZIP checkpoint containing archive/data.pkl."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        if malicious:
            pkl_bytes = build_synthetic_malicious_pickle_bytes("stack_global_subprocess")
        else:
            # Clean protocol-4 dictionary {"layer": [1, 2, 3]}
            pkl_bytes = b"\x80\x04}\x8c\x05layer]\x94(K\x01K\x02K\x03es."
        zf.writestr("archive/data.pkl", pkl_bytes)
        zf.writestr("archive/version", b"3\n")
    return buf.getvalue()


def build_synthetic_safetensors_bytes() -> bytes:
    """Build a valid minimal .safetensors binary blob with 1 FP32 tensor."""
    tensor_payload = struct.pack("<4f", 0.1, 0.2, 0.3, 0.4)
    header = {
        "__metadata__": {"format": "pt", "audit_demo": "true"},
        "classifier.weight": {
            "dtype": "F32",
            "shape": [2, 2],
            "data_offsets": [0, len(tensor_payload)],
        },
    }
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return struct.pack("<Q", len(header_bytes)) + header_bytes + tensor_payload
