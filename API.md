# 密码摘要封装接口草案

建议导入名为 `crypto_argon`。以下为讨论用伪签名，未承诺 K ABI。

```text
verify_password(input, options) -> Result
argon_diagnostic(error) -> Diagnostic
```

| 契约 | 含义 |
| --- | --- |
| 输入 | 后端句柄与请求，首个夹具使用「为密码摘要封装构造最小有效后端句柄与请求，调用 verify_password。对照组覆盖有效测试向量与替换单字节的样例」 |
| 成功 | 返回校验状态或资源句柄，可按[验收用例](ACCEPTANCE.md)复核 |
| 失败 | 保留错误分类和出错上下文。未通过验证时不交付受保护结果 |
| 生命周期 | 调用方持有输入。跨调用保存的数据须显式复制或转移所有权 |
