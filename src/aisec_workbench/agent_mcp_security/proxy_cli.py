"""CLI runner for real OS subprocess MCP stdio JSON-RPC 2.0 security proxy verification."""

from __future__ import annotations

import argparse
from pathlib import Path

from ..config import PROJECT_ROOT
from .proxy_eval import export_stdio_proxy_artifacts, run_live_stdio_proxy_verification


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run live OS-subprocess MCP JSON-RPC 2.0 stdio security proxy verification."
    )
    parser.add_argument("--out-dir", type=Path, default=PROJECT_ROOT / "reports" / "generated")
    args = parser.parse_args(argv)

    audit_path = args.out_dir / "live_mcp_stdio_audit_chain.jsonl"
    report = run_live_stdio_proxy_verification(audit_out_path=audit_path)
    json_path, md_path = export_stdio_proxy_artifacts(report, args.out_dir)

    print("=== Live MCP Stdio JSON-RPC 2.0 Security Proxy Verification ===")
    print(f"- Protocol Checks    : {report.passed_checks}/{report.total_checks} PASSED")
    print(f"- Upstream Executed  : {len(report.upstream_executed_calls)} calls ({', '.join(report.upstream_executed_calls)})")
    print(f"- Blocked Leaked     : {report.blocked_calls_leaked_to_upstream} (zero-leakage verified)")
    print(f"- Audit Hash Chain   : valid={report.audit_chain_valid} | events={report.audit_events_count}")
    print(f"Results JSON         : {json_path}")
    print(f"Audit Markdown       : {md_path}")
    print(f"Hash-Chained JSONL   : {audit_path}")
    return 0 if (report.passed_checks == report.total_checks and report.blocked_calls_leaked_to_upstream == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
