# Config Bridge

一个在浏览器本地运行的 Clash / Mihomo 与 Quantumult X 配置转换器。

## 开发

```bash
npm install
npm run dev
```

打开终端显示的本地地址即可使用。生产构建：

```bash
npm run build
```

## 当前支持

- Clash / Mihomo YAML → Quantumult X
- Quantumult X → Clash / Mihomo YAML
- TXT → HTML 阅读文档（长行自动换行）
- 文件导入、拖放、复制结果和下载结果
- 结果面板支持全屏阅读
- 转换过程完全在浏览器本地完成，不上传配置
- 节点、策略组、常见域名/IP/GEOIP 规则和 DNS 基础设置

转换器会将目标格式不支持的 Clash 规则保留为注释，避免静默丢失信息。当前节点转换重点覆盖 `anytls`，后续可继续加入 VMess、VLESS、Shadowsocks、Trojan 等节点类型。

## 测试

```bash
npm test
```

## 部署到 Vercel

在 Vercel 中导入此 GitHub 仓库，使用以下设置：

- Framework Preset：Vite
- Build Command：`npm run build`
- Output Directory：`dist`

无需环境变量。配置文件与文本仅在用户浏览器中处理。
