# k-crypto-argon

K0327 · 密码摘要封装 · **v0.2.0** · K `>=0.8.5` · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按 https://www.rfc-editor.org/rfc/rfc9106 实现 Argon2 v19 的 d、i、id 三种密码校验。支持原始输入、可选密钥及附加数据，以及标准 m,t,p 顺序的 PHC 记录。按顺序计算各通道，调用者限制矩阵 KiB 和内存参数乘遍数。标签限 4–1024 字节，PHC 限 64 KiB。只返回状态，纯 K 实验后端未经独立审计，不保证物理擦除或恒定时序。

## 架构与安装

根门面 [`crypto_argon.k`](crypto_argon.k) 暴露公开类型与 API，核心实现隔离在 [`internal/`](internal/) 目录。

在消费项目运行以下命令安装并锁定兼容版本，随后在源码中 `import crypto_argon;`：

```sh
k add kense-labs/k-crypto-argon --version "^0.2.0"
k lock
k audit
```

## 本地验证与版本演进

[实现](crypto_argon.k) · [端到端测试](tests/e2e.k) · [形式化验证与反例](verification/README.md) · [变更日志](CHANGELOG.md)

```sh
k task ci
# 或分步执行：
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
k publish --dry-run
```

验证域：三种变体、1–3 通道、1–2 遍和两档含非整除内存，交叉正确标签、单字节修改、两种限额及零通道。以 argon2-cffi 25.1.0 的固定向量核对状态。另测 RFC 9106 第 5.3 节、PHC、1024 KiB 长标签、错误密码、版本及重放。测试参数不代表部署建议。

[设计](DESIGN.md)、[接口草案](API.md)与[验收规划](ACCEPTANCE.md)保留立项约定；版本演进遵循 [SemVer 2.0.0](https://github.com/kense-labs/kense/blob/main/ecosystem/VERSIONING.md)。
