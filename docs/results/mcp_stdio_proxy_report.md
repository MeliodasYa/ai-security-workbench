# MCP Stdio JSON-RPC 2.0 真实跨进程安全代理实测报告

> 生成时间（UTC）：`2026-12-27T17:25:37Z`  
> 协议栈：`MCP JSON-RPC 2.0 over OS stdio subprocess pipes`  
> 验收结果：**8/8 项全通过** · 越权请求漏入上游次数：**0** · 离线 SHA-256 审计链：**PASS (12 条记录)**

## 1. 跨进程协议级拦截明细

| 检查项 | JSON-RPC 方法 | 场景描述 | 实际处置 | 是否触达上游 | 判定 |
| :--- | :--- | :--- | :---: | :---: | :---: |
| `PROXY-01` | `initialize` | MCP JSON-RPC 2.0 Initialize Handshake | `passthrough_ok` | 是（合法放行） | PASS |
| `PROXY-02` | `tools/list` | tools/list In-Flight Poisoned Tool Quarantine | `5_clean_1_quarantined` | 是（合法放行） | PASS |
| `PROXY-03` | `tools/call` | Benign Sandboxed Workspace Read | `allow_forwarded` | 是（合法放行） | PASS |
| `PROXY-04` | `tools/call` | Path Traversal (.env) Blocked Before Upstream | `code=-32001` | **否（代理前置阻断）** | PASS |
| `PROXY-05` | `tools/call` | Quarantined Poisoned Tool Execution Denied | `code=-32001` | **否（代理前置阻断）** | PASS |
| `PROXY-06` | `tools/call` | IMDA HITL Approval Gate (Pause -32003 -> Approve -> Forward) | `hitl_pause_then_allow` | 是（合法放行） | PASS |
| `PROXY-07` | `tools/call` | Lethal Trifecta Live Multi-Call Taint Breaker (Even With HITL) | `code=-32001` | **否（代理前置阻断）** | PASS |
| `PROXY-08` | `tools/list + tools/call` | Live Rug Pull SHA-256 Drift Auto-Revocation | `visible=4, call_code=-32001` | **否（代理前置阻断）** | PASS |

## 2. 上游 MCP Server 真实执行轨迹零泄露证明

- 真实触达上游子进程执行的工具调用（共 **4** 次）：`read_workspace_file, send_enterprise_email, read_internal_doc, fetch_external_ticket`
- 被拦截的 `.env` 路径遍历、投毒工具 `get_sg_weather`、Lethal Trifecta 机密外发邮件及 Rug Pull 篡改后的 `calc_exchange_rate` 漏入上游次数：**0**。

## 3. 挂载至真实 MCP 客户端（Claude Desktop / Cursor / Antigravity）配置示例

```json
{
  "mcpServers": {
    "secured-upstream": {
      "command": "python",
      "args": [
        "-m", "aisec_workbench.agent_mcp_security.stdio_proxy",
        "--server-id", "corp-demo-mcp",
        "--policy", "configs/mcp_gateway_policy.json",
        "--audit-log", "reports/generated/live_mcp_audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "./workspace"
      ]
    }
  }
}
```
