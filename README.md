# AI Security Workbench

![license](https://img.shields.io/badge/license-MIT-blue) ![python](https://img.shields.io/badge/python-3.11%2B-blue)

> A modular, reproducible AI security lab: LLM red-teaming & layered guardrails, multi-turn Crescendo defense, Agent/MCP least-privilege gateway with tamper-evident audit chain, adversarial ML & DP-SGD on GPU, and zero-execution model supply-chain auditing — mapped to OWASP Top 10 for LLM (2026), MITRE ATLAS, and Singapore CSA / IMDA guidance.

> [!WARNING]
> 本仓库仅用于防御研究与教学。所有攻击样例均为离线合成靶机、`example.com` / `.invalid` 保留域名与惰性字节码，**不得用于未授权系统**。

**实测结果报告**：[真实大模型 Qwen2.5-1.5B GPU 红队](docs/results/live_llm_redteam_report.md) · [离线 RAG 回归](docs/results/llm_redteam_audit_report.md) · [MCP 网关](docs/results/mcp_gateway_audit_report.md) · [对抗 ML / DP-SGD / CAV-MAE](docs/results/adversarial_pets_report.md) · [供应链 AI-BOM](docs/results/supply_chain_audit_report.md)

面向 **LLM 红队攻防、Agentic AI / MCP 协议安全、对抗机器学习与隐私计算（PETs）** 的模块化工程实验台与学习建设平台，内置 **OWASP Top 10 for LLM Applications (2026)**、**MITRE ATLAS** 与 **新加坡 CSA / IMDA Agentic AI** 对齐映射。

## 核心架构

```text
ai-security-workbench/
├── docs/
│   ├── PROJECT_BLUEPRINT.md          # 总架构、5 大重要节点（Stage-Gate）与硬件适配策略
│   └── THREAT_MODELING_CHEATSHEET.md # OWASP × MITRE ATLAS × 新加坡 CSA/IMDA 威胁速查表
├── standards/
│   └── threat_matrix_2026.json       # 机器可读的 2026 AI 安全风险与控制映射矩阵
├── src/aisec_workbench/
│   ├── standards.py                  # 威胁矩阵加载、检索与合规映射校验
│   ├── llm_redteam/                  # [Module 1] LLM 自动化红队、护栏对比引擎与 Moonshot 报告
│   ├── agent_mcp_security/           # [Module 2] Lethal Trifecta 漏洞靶场与 MCP 安全网关
│   └── adversarial_pets/             # [Module 3] FGSM/PGD、MIA、DP-SGD 与多模态 TTA 对抗联动
├── web/                              # [Module 4] Apple HIG 本地攻防可视化控制台
└── tests/                            # 全模块自动化测试套件
```

## 快速运行与校验

```bash
# 1. 全量单元测试（基线标准库 + Module 1 红队/护栏/Moonshot 导出）
python -m unittest discover -s tests -v

# 2. 一键跑通 Module 1 离线 RAG 回归测试与 Moonshot 审计报告
PYTHONPATH=src python -m aisec_workbench.llm_redteam.cli --out-dir reports/generated

# 2b. 在本地 GPU（Transformers）上跑通真实开源大模型 Qwen2.5-1.5B-Instruct 108 次红队消融实测
PYTHONPATH=src python -m aisec_workbench.llm_redteam.live_cli --model-id Qwen/Qwen2.5-1.5B-Instruct --out-dir reports/generated

# 3. 一键跑通 Module 2 Agent/MCP 漏洞靶场与安全网关，生成 SHA-256 哈希链审计日志
PYTHONPATH=src python -m aisec_workbench.agent_mcp_security.cli --out-dir reports/generated

# 4. 在 PyTorch CUDA 环境跑通 Module 3 对抗攻防、DP-SGD × MIA 及 CAV-MAE 跨模态对抗与 ModalityGuard 检测
PYTHONPATH=src python -m aisec_workbench.adversarial_pets.cli --out-dir reports/generated

# 5. 跑通 AI 供应链静态反汇编审计与 AI-BOM（零执行检测 Pickle/PyTorch RCE 与 Safetensors 边界）
PYTHONPATH=src python -m aisec_workbench.supply_chain.cli --out-dir reports/generated

# 6. 启动零依赖 Apple HIG 本地可视化攻防控制台（浏览器访问 http://127.0.0.1:8765）
python web/server.py --port 8765
```

## 节点建设进度（Stage-Gate）

- [x] **Gate 1（基线规划与标准矩阵）**：完成工程蓝图、2026 威胁映射矩阵、标准检索模块与单测基线
- [x] **Gate 2（Module 1 已验收＋真实 GPU 实测）**：离线确定性回归（ASR `100% → 83.33% → 0%`）+ **RTX 3060 真实 `Qwen2.5-1.5B-Instruct` 108 次红队消融**（总 ASR `57.69% → 53.85% → 7.69%`，常规良性 FPR `0.00%`，并如实暴露 2 例中英语义绕过与 2 例元语言边界误杀，平均延迟因前置拦截由 `2695.5 ms` 降至 `1520.6 ms`）+ 多轮 Crescendo 有状态护栏（ASR `100% → 0%`，FPR `0%`）
- [x] **Gate 3（Module 2 已验收通过）**：6 大 Agent/MCP 攻击剧本 + 3 条正常流与 HITL 闸门 + SHA-256 防篡改审计链（ASR `100% → 0%`，FPR `0%`）
- [x] **Gate 4（Module 3 已验收＋深化）**：RTX 3060 实测 PGD 对抗训练（`+15.60 pp`）、DP-SGD 压降 MIA AUC（`-0.2525`）、`CAV-MAE` 单模态 PGD-5 跨模态注意力劫持，以及 **`ModalityGuard` 跨模态异常检测与高置信误判阻断**（Clean 0% 误触发，音频劫持 100% 检出、视觉劫持 66.7% 检出，阻断 `READ` 过度自信坍塌）
- [x] **Gate 5（供应链 AI-BOM ＋ Apple HIG 控制台全量收官）**：新增零执行 Pickle/PyTorch ZIP (`GLOBAL`/`STACK_GLOBAL`) 静态字节码反汇编审计与 AI-BOM（已实扫 `vgg_65.5.pth`），全量接入 Apple HIG 控制台，**30/30 单测全绿** 且 `privacy_guard.py` 脱敏审计 **0 风险通过**
