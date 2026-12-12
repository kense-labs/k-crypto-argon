# 有限域契约验证

- 实现提交 `6fdefe4273d8518d73d03bd8e9e0040749a8c874`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按 https://www.rfc-editor.org/rfc/rfc9106 实现 Argon2 v19 的 d、i、id 三种密码校验。支持原始输入、可选密钥及附加数据，以及标准 m,t,p 顺序的 PHC 记录。按顺序计算各通道，调用者限制矩阵 KiB 和内存参数乘遍数。标签限 4–1024 字节，PHC 限 64 KiB。只返回状态，纯 K 实验后端未经独立审计，不保证物理擦除或恒定时序。
- [独立判据及枚举](model.k) 生成 180 个观察值，期望为真的有 36 个，为假的有 144 个。
- 输入边界为三种变体、1–3 通道、1–2 遍和两档含非整除内存，交叉正确标签、单字节修改、两种限额及零通道。以 argon2-cffi 25.1.0 的固定向量核对状态。另测 RFC 9106 第 5.3 节、PHC、1024 KiB 长标签、错误密码、版本及重放。测试参数不代表部署建议。
- 契约文件 SHA-256 为 `e98bb410bebd7e1ac1e806b8761df917caf9d5bb417827bd85c001e97c6c6b57`。

## 结果

```text
states: 359 generated, 180 distinct, 0 left on queue, depth 2
actions (times enabled): Done=179 Evaluate=179
VERDICT: PASS
states: 361 generated, 181 distinct, 0 left on queue, depth 2
actions (times enabled): Done=180 Evaluate=180
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `limits.kib < cfg.memory` 改为 `limits.kib <= cfg.memory` 后，第 0 号观察值出现反例。预期 1，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
