# k-crypto-argon

K0327 · 密码摘要封装 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按 https://www.rfc-editor.org/rfc/rfc9106 实现 Argon2 v19 的 d、i、id 三种密码校验。支持原始输入、可选密钥及附加数据，以及标准 m,t,p 顺序的 PHC 记录。按顺序计算各通道，调用者限制矩阵 KiB 和内存参数乘遍数。标签限 4–1024 字节，PHC 限 64 KiB。只返回状态，纯 K 实验后端未经独立审计，不保证物理擦除或恒定时序。

## 使用与验证

在消费项目运行 `k add kense-labs/k-crypto-argon` 和 `k lock`，然后在源码中使用 `import crypto_argon;`。

[实现](crypto_argon.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

三种变体、1–3 通道、1–2 遍和两档含非整除内存，交叉正确标签、单字节修改、两种限额及零通道。以 argon2-cffi 25.1.0 的固定向量核对状态。另测 RFC 9106 第 5.3 节、PHC、1024 KiB 长标签、错误密码、版本及重放。测试参数不代表部署建议。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
