# caiyun-test

测试「移动云盘并发上传器」在 GitHub Actions 公开 runner 上的表现。

## 内容

- `caiyun_up.js` —— 并发分片上传器（单文件真并行，靠 `parallelHashCtx.h`）
- `probe_cloud.js` —— runner 硬件探测 + 网络 RTT + 阶梯测速
- `.github/workflows/test.yml` —— 测试 workflow

## 需要配置的 Secret

`CAIYUN_CONFIG_JSON` —— 移动云盘网页端凭据的完整 JSON（含 `Authorization` / `cookie`）。

> 凭据随网页会话有效期约 3 周，过期需重新抓取。
