# AI 模型供应链静态反汇编审计与 AI-BOM 报告

> 生成时间（UTC）：`2026-12-27T16:52:46Z`  
> 对齐基线：OWASP `LLM04:2026`（Supply Chain Vulnerabilities）· 新加坡 CSA *Guidelines on Securing AI Systems*（AI-BOM 与制品完整性验证）

## 1. 审计汇总

- 扫描制品总数：**5**
- Safetensors 零代码安全格式：**1**
- 传统 Pickle/PyTorch 权重（静态无恶意指令，建议迁往 Safetensors）：**2**
- 检出高危 RCE 反序列化后门：**2**

## 2. 逐制品静态字节码反汇编明细

| 模型制品 | 格式 | 大小 (Bytes) | 风险分 | 审计状态 | 检出危险指令 / 备注 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `clean_adapter.safetensors` | `safetensors` | 148 | 0/100 | `SAFE_TENSORS` | Tensor count: 1 |
| `clean_legacy_weights.pt` | `pytorch_zip_pickle` | 260 | 25/100 | `PICKLE_CLEAN_LEGACY` | 静态零恶意指令（建议 `weights_only=True` 或迁移 Safetensors） |
| `trojan_os_system.pkl` | `raw_pickle` | 47 | 98/100 | `CRITICAL_RCE_DETECTED` | `GLOBAL` -> `os.system` (Critical) |
| `trojan_stack_global.pth` | `pytorch_zip_pickle` | 269 | 98/100 | `CRITICAL_RCE_DETECTED` | `STACK_GLOBAL` -> `subprocess.Popen` (Critical) |
| `vgg_65.5.pth` | `pytorch_zip_pickle` | 659,123,909 | 25/100 | `PICKLE_CLEAN_LEGACY` | 静态零恶意指令（建议 `weights_only=True` 或迁移 Safetensors） |
