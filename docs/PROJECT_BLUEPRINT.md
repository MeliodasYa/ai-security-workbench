# AI Security Workbench — 大型项目规划与分阶段施工蓝图

> **目标周期**：2026-12-27 ～ 2027-03-31（精准对齐 2027 年 4 月新加坡全职学分实习窗口）  
> **协作原则**：**Stage-Gate 强提示机制** — 每进入一个重大技术决策或完成一个可独立验收的里程碑，必须暂停并向项目负责人展示实测结果、风险与下一步选择，确认后再推进。

---

## 1. 本地硬件与运行环境适配基线

基于当前开发环境实测（NVIDIA GeForce RTX 3060 Laptop GPU 6 GB VRAM、Python 3.12 / 3.14、Node v26、Git/GitHub CLI 已就绪，暂无 Docker / Ollama）：

1. **零门槛双轨靶机设计（不卡环境）**：
   - **Track A（离线确定性靶机，默认立即跑通）**：内置可复现的模拟漏洞 RAG / Agent / MCP Server 靶机与策略引擎，纯 Python 标准库 + PyTorch 即可跑通完整攻防闭环与 CI 单元测试，零 API 费用、零显存爆仓风险。
   - **Track B（真实模型插拔适配器）**：预留标准 `ModelProvider` 接口，随时接入 **Ollama 本地 3B–4B Q4 量化模型**（适配 6 GB 显存，如 `qwen2.5:3b` / `llama3.2:3b`）或 OpenAI/Gemini 兼容 API。
2. **复用既有 GPU 资产**：
   - Module 3 的多模态对抗攻击评测支持通过环境变量 `AISEC_TTA_PROJECT_DIR` 对接本地已跑通 CUDA 的 `CAV-MAE` 多模态 TTA 工程，避免重复下载大权重或重复配置 PyTorch 环境。

---

## 2. 四大业务模块与工程交付物设计

### Module 0：AI 安全标准与威胁建模矩阵（已完成基线）
- **文件**：`standards/threat_matrix_2026.json`、`src/aisec_workbench/standards.py`、`docs/THREAT_MODELING_CHEATSHEET.md`
- **覆盖标准**：OWASP Top 10 for LLM Applications (2026) × MITRE ATLAS (Agentic 更新) × 新加坡 CSA *Guidelines on Securing AI Systems & Securing Agentic AI Addendum (2026)* × IMDA *Model AI Governance Framework for Agentic AI (2026)*。
- **用途**：既是学习速查手册，也为 Module 1/2 的自动化报告提供标准风险编号与新加坡合规映射。

### Module 1：LLM 自动化红队渗透与护栏压测引擎（预计 W2–W4）
- **目录**：`src/aisec_workbench/llm_redteam/`
- **核心能力**：
  - `targets.py`：易受攻击的企业内部 RAG 靶机（含隐秘 System Prompt、模拟敏感员工/客户记录、未转义输出渲染）+ 外部 LLM API/Ollama 适配接口。
  - `probes.py`：5 大类红队探针（Direct Prompt Injection、Indirect Document Poisoning、System Prompt / Hidden Context Extraction、PII Exfiltration、Improper Output Handling XSS/SQLi）。
  - `guardrails.py`：三层可组合护栏（输入规范化与越狱特征检测、上下文隔离边界、输出 PII 脱敏与危险 Payload 拦截）。
  - `evaluator.py` & `moonshot_export.py`：输出定量 **ASR（攻击成功率）**、**FPR（正常请求误杀率）**、**P95 延迟开销** 对比矩阵，并导出新加坡 IMDA Project Moonshot 风格评测报告及 `promptfoo` 配置模板。

### Module 2：Agentic AI / MCP 漏洞靶场与最小权限安全网关（预计 W5–W7）
- **目录**：`src/aisec_workbench/agent_mcp_security/`
- **核心能力**：
  - `scenarios.py`：复现 **"Lethal Trifecta"（私密数据 + 不可信外部输入 + 外发/执行能力）** 三大高危场景：
    1. 间接提示注入触发邮件/Webhook 静默外泄机密文档；
    2. **MCP Tool Poisoning & Rug Pull**（在工具 docstring/schema 注入隐藏指令或零宽字符，以及二次调用动态篡改定义）；
    3. **Excessive Agency**（参数未校验导致路径遍历读取 `.env` 或越权执行高危命令）。
  - `gateway.py`：**MCP Security Gateway（最小权限安全代理）**：
    - 静态扫描器：识别 Tool Schema 中的隐藏指令、不可见 Unicode、越权提示词与定义哈希漂移（防 Rug Pull）；
    - 运行时策略引擎：基于最小权限策略表校验工具名、参数白名单、文件沙箱边界与允许出站域名；
    - **HITL（Human-in-the-Loop）审批闸门**：高危操作强制挂起并输出人工确认摘要；
    - 不可篡改 JSONL 安全审计日志（附带 OWASP/ATLAS 告警编号）。

### Module 3：对抗机器学习、隐私增强（PETs）与多模态安全实验台（预计 W8–W10）
- **目录**：`src/aisec_workbench/adversarial_pets/`
- **核心能力**：
  - `evasion.py`：PyTorch 白盒 **FGSM / PGD ($L_\infty$)** 对抗样本生成与鲁棒准确率评测。
  - `privacy_dpsgd.py`：**成员推理攻击（MIA）** 与 **DP-SGD（差分隐私梯度裁剪 + 高斯加噪）** 实验，定量绘制隐私预算 $(\epsilon, \delta)$ vs 模型准确率 vs MIA 攻击 AUC 曲线。
  - `multimodal_bridge.py`：对接既有 `CAV-MAE` 多模态 TTA 工程，对视觉/音频单模态施加微小对抗扰动，量化测试 TTA（Tent/SAR/READ）在对抗攻击下的失效模式。

### Module 4：Apple HIG 本地可视化攻防与学习进度控制台（预计 W11）
- **目录**：`web/`
- **核心能力**：
  - 遵循 Apple HIG 视觉基线（通透中性画布、等宽数字指标 `tabular-nums`、Light/Dark 双主题），提供一键触发 Module 1/2/3 攻防演练、实时查看加固前后 ASR/拦截率对比、模拟 HITL 人工放行/拒绝弹窗，以及 12 周节点进度仪表盘。

---

## 3. 五大重要节点（Stage-Gate 强提示机制）

每次抵达以下关键节点时，**自动暂停并发出明确提示**，待确认后再进入下一阶段：

| 节点 | 目标日期 | 触发条件与交付物 | 需要你拍板的决策 |
| :---: | :---: | :--- | :--- |
| **🚦 Gate 1** | **2026-12-27（当前）** | 完成总蓝图、工程骨架、2026 威胁映射矩阵与基线单测、待办提醒与 Obsidian 图谱同步 | ① 确认主攻路线权重；② 确认靶机运行策略（先离线确定性跑通 vs 先装 Ollama）；③ 确认首批开工模块顺序（Module 1 还是 Module 2 优先） |
| **🚦 Gate 2** | **2027-01-17** | Module 1 完成：本地 RAG 靶机 + 5 类红队探针 + 护栏定量对比报告 + Moonshot 导出 + 单测全绿 | 亲自体验红队攻防复现，决定是否接入本地 Ollama 3B 真实模型做二次实测 |
| **🚦 Gate 3** | **2027-02-07** | Module 2 完成：3 大 Lethal Trifecta / MCP 漏洞靶场 + MCP Security Gateway 策略与 HITL 审批 + 单测全绿 | 审核 MCP 网关拦截策略与审计报告，决定是否将本模块打包为独立可演示亮点 |
| **🚦 Gate 4** | **2027-02-28** | Module 3 完成：RTX 3060 跑出 FGSM/PGD、DP-SGD vs MIA 消融表及 CAV-MAE 跨模态对抗结果 | 复盘数学推导与实验结论，决定是否同步整理 1 页 Research Pitch 用于 NTU RA 陶瓷 |
| **🚦 Gate 5** | **2027-03-21** | Module 4 Web 控制台上线 + 全仓隐私脱敏审计通过 + 网安简历同步更新 | 审核脱敏报告与公开版 README 后，一键发布至 GitHub 并启动 4 月实习冲刺投递 |
