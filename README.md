# 码上取（mashangqu）

按 [爱搜云盘](https://pan.ailxw.com) 的样子复刻的长期网盘，跑在 Cloudflare Pages + R2 + KV 上。

在线地址：https://mashangqu.pages.dev

## 功能

- 公开取件页：输入 5 位数字取件码即可下载文件，支持粘贴分享文案自动识别取件码
- 管理控制台（`/admin`）：密码登录后上传、管理文件与文件夹，删除文件
- 多空间：多个存储空间（每个空间对应一个 R2 前缀），控制台内切换
- 分享：给文件生成 5 位取件码，可设有效期（永久 / 1 小时 / 1 天 / 7 天 / 30 天）与限取次数
- 下载支持 Range 断点续传；取件码过期、取完、文件删除后自动失效
- 存储用量统计、改密码

## 一键部署说明

本项目没有一键部署按钮：部署走 GitHub Actions + 自定义 Python 脚本（Pages Direct Upload），不是 wrangler 项目，Cloudflare 的 Deploy 按钮不适用。

推代码即自动部署：

1. Fork 本仓库
2. 在自己 Cloudflare 帐号的 **R2** 里建一个存储桶（名字任意，默认 `aisou-pan`，改名需同步改 `pages_deploy_mashangqu.py` 里的 `BUCKET`），再建一个 **KV 命名空间**（改 `KV_ID`）
3. 在 Cloudflare 后台 **我的个人资料 → API 令牌** 创建一个自定义令牌：权限只加「Account → Cloudflare Pages → Edit」（Edit 已包含读），资源范围限定到自己的帐号；CI 部署用 `--no-seed` 不写 KV，所以不需要 KV 权限
4. 在仓库 **Settings → Secrets and variables → Actions** 里新建 Secret，名字 `CLOUDFLARE_API_TOKEN`，值填上一步的令牌；`CLOUDFLARE_ACCOUNT_ID` 已直接写在工作流文件里，如需换帐号请改 `.github/workflows/deploy.yml`
5. 往 `main` 分支推代码，就会自动部署到 Pages

首次部署后，要先往 KV 里写管理密码哈希与默认空间（只做一次，以后 CI 部署绝不会覆盖）：

```bash
python3 pages_deploy_mashangqu.py <管理密码的 SHA-256 十六进制>
```

也可以在 Cloudflare 后台 KV 里手工写 `config:admin`（`{"passwordHash": "<sha256>", "createdAt": 0}`）与 `config:spaces`（`[{"id": "default", "name": "默认空间", "prefix": "default/"}]`）。管理密码之后在控制台右上角改。

## 本地部署

```bash
pip install blake3
python3 pages_deploy_mashangqu.py <管理密码的 SHA-256 十六进制>
```

注意：传的是密码的 SHA-256，不是密码明文。

## 限制

- 经 Functions 上传单个文件上限 50MB
- 空间只支持新建与切换，不支持删除
- 管理密码哈希只在首次部署时写入，CI 部署用 `--no-seed` 跳过，绝不会覆盖线上密码
