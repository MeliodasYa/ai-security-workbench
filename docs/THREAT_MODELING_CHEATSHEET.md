# 2026 AI 安全威胁建模速查表（OWASP × MITRE ATLAS × 新加坡 CSA / IMDA）

> 本手册与机器可读映射库 `standards/threat_matrix_2026.json` 保持同步，适用于系统威胁建模、面试高频问答与新加坡本地合规/Tech Risk 场景。

| OWASP 2026 编号 | 风险名称 | 核心攻击面 / 常见诱因 | MITRE ATLAS 映射重点 | 新加坡 CSA / IMDA 对齐控制项 | 对应本工作台实战模块 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **LLM01:2026** | Prompt Injection（直接与间接提示注入） | 用户恶意指令覆盖系统提示，或网页/文档/多模态内容夹带隐藏指令 | AI Attack Staging / Prompt Injection | CSA Agentic Addendum：指令与不可信数据强隔离、输入清洗 | Module 1 & Module 2 |
| **LLM02:2026** | Sensitive Information Disclosure | 训练数据记忆、RAG 权限未隔离导致 PII / 密钥泄露 | Exfiltration / Inference | CSA Securing AI：数据脱敏、输出 DLP 与最小数据暴露 | Module 1 & Module 3 |
| **LLM03:2026** | Excessive Agency（过度代理） | Agent 拥有过多写权限/Shell 权限且缺少人工审批（打破 Lethal Trifecta 防线） | `AML.M0037` Authority Expansion Controls | IMDA Agentic Governance：风险定界、最小权限、HITL 人类问责 | Module 2 |
| **LLM04:2026** | Supply Chain Vulnerabilities | 遭投毒的开源基座模型、不安全反序列化（Pickle）、恶意 MCP Server/插件 | Supply Chain Compromise | CSA Securing AI：SBOM/AI-BOM、模型签名校验（优先 Safetensors） | Module 2 |
| **LLM05:2026** | Data and Model Poisoning | 预训练/微调数据集、LoRA 权重或 RAG 知识库被植入后门与偏见 | Data Poisoning / Backdoor ML Model | CSA Securing AI：数据溯源、投毒检测与离线基线回归测试 | Module 1 & Module 3 |
| **LLM06:2026** | Unbounded Consumption | 超长上下文、递归 Agent 死循环耗尽 GPU/Token 预算（DoS / Denial of Wallet） | Denial of ML Service | IMDA Agentic Governance：调用步数/预算硬上限、速率限制与熔断 | Module 1 & Module 2 |
| **LLM07:2026** | Misinformation | 幻觉或恶意诱导导致金融/医疗/安全决策失误 | Impact / Erode Integrity | IMDA Agentic Governance：防自动化偏见（Automation Bias）、出处溯源校验 | Module 1 |
| **LLM08:2026** | Hidden Context Exposure | 诱导泄露 System Prompt、内部工具 Schema、私有记忆层 | Discovery / Extract System Prompt | CSA Securing AI：禁止在 Prompt 硬编码密钥，敏感策略下沉至代码网关 | Module 1 & Module 2 |
| **LLM09:2026** | Vector and Embedding Weaknesses | 向量库越权检索、语义碰撞注入或 Embedding 反演还原原文 | Retrieval Manipulation | CSA Securing AI：租户级 ACL 过滤透传至向量检索层 | Module 1 |
| **LLM10:2026** | Improper Output Handling | 未经校验直接将模型输出送入浏览器、SQL、Shell 或下游 API（引发 XSS/SSRF/RCE） | Execution / Downstream Exploitation | CSA Securing AI：零信任输出编码、结构化 Schema 强校验、参数化调用 | Module 1 & Module 2 |

---

## 高频核心概念速记（面试直答）

1. **Agent 安全“致命三要素”（Lethal Trifecta）**：当一个 AI Agent 同时拥有 **① 私密数据访问权**、**② 不可信外部输入摄入能力**、**③ 外部通信或代码执行工具** 时，只要缺少隔离或 HITL 审批，一次间接提示注入即可演变为静默数据外泄或远程命令执行。防御本质是**打破三要素的自由连通**。
2. **新加坡 AI 安全三支柱（SG 本地面试加分项）**：
   - **CSA（网络安全局）**：*Guidelines on Securing AI Systems*（全生命周期安全设计）+ **2026.06 *Securing Agentic AI Addendum***（聚焦自治智能体工具执行与级联风险）。
   - **IMDA（资讯通信媒体发展局）**：**2026 *Model AI Governance Framework for Agentic AI***（四大维度：风险评估与定界、有意义的人类问责、技术护栏与控制、终端用户责任）。
   - **AI Verify Foundation / Project Moonshot**：开源技术红队与基准评测套件，把治理原则落地为可量化的安全测试报告。
