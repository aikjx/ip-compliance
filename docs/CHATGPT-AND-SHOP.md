# IPGuard · ChatGPT 与独立报告站

## ChatGPT 免费版

免费版用用户主动提供的 IPGuard `report.json` 解读发布门槛、证据缺口、字体与依赖授权风险，并给出复核建议。自动扫描项目目录时可先使用独立的 IPGuard 本地扫描器。ChatGPT 包不包含支付、云端扫描服务或站外购买引导。

运行 `python scripts/package_public.py` 生成 `dist/ipguard-chatgpt-free-1.0.0.zip`。这是 Skills-only 投稿包，标识为 `ipguard-report-review`。经验证的开发者和具备应用管理写入权限的组织成员可在 OpenAI Platform 的 Plugins 页面上传 ZIP，完成审查后发布。现有本地 MCP 包继续通过对应的桌面插件流程提交。[OpenAI 投稿](https://developers.openai.com/plugins/deploy/submission) · [插件商业规则](https://developers.openai.com/plugins/plugin-guidelines)

| 投稿字段 | 内容 |
| --- | --- |
| 名称 | IPGuard Project IP Review |
| 描述 | 解读上传的 IPGuard 扫描报告，定位证据并列出发布整改优先级 |
| 起始问题 | 帮我整理这份 IPGuard 报告里阻挡发布的发现和复核动作 |
| 支持入口 | https://github.com/aikjx/ip-compliance/issues |

## 独立站 · 每份报告 USD 1.00

客户在独立站自行选择本地扫描产出的 JSON。系统先验证输入并生成 HTML，再创建单次 Stripe Checkout 订单。价格固定为服务端的 100 美分。一张订单交付一份报告，支付后七天内可重复下载。独立站接收最多 2 MiB 的扫描报告。支付卡信息由 Stripe Checkout 处理。独立站保存生成的 HTML 和交付所需的订单状态。

发布包为 `dist/ipguard-report-shop-1.0.0.zip`。解压后运行 `python report_shop.py`，默认地址为 `http://127.0.0.1:8788`。未配置支付时仍可查看界面，创建订单会提示支付未配置。

| 服务端变量 | 用途 |
| --- | --- |
| `IPGUARD_PUBLIC_ORIGIN` | 实际 HTTPS 源站，测试可用 HTTP 回环地址 |
| `IPGUARD_SHOP_DB` | 位于持久私有存储内的 SQLite 数据库路径 |
| `STRIPE_SECRET_KEY` | 从对应 Stripe 测试或正式账户注入 |
| `STRIPE_WEBHOOK_SECRET` | 同模式的 `/stripe/webhook` 签名密钥 |

将回调配置为接收 `checkout.session.completed` 和 `checkout.session.async_payment_succeeded`。浏览器返回仅用于触发查单，交付以服务端确认的会话、订单、币种、金额和支付状态为依据。[Stripe 交付指南](https://docs.stripe.com/checkout/fulfillment) · [Stripe 回调验签](https://docs.stripe.com/webhooks/signature)

本地入口使用开发服务器。公开部署可用生产 WSGI 服务器加载 `report_shop:from_environment()`，在反向代理终止 TLS。代理应对订单创建限流并限制请求体，同时避免在访问日志记录订单下载地址。七天后系统拒绝下载，创建新订单时会清理已到期记录；低流量部署可通过托管侧的维护任务清理数据库 `report_orders` 中 `expires` 已过去的行。

启用真实收款前，用测试模式从创建订单至下载验证一次，并发布由运营主体确认的隐私、售后与退款条款。退款和争议从商户后台处理。报告依据用户提交的扫描结果整理。实际授权和合同由相应负责人复核。

## English

**ChatGPT plugin.** IPGuard Project IP Review summarizes release gates, license findings, evidence gaps, and follow-up actions from a supplied `report.json`. Run `python scripts/package_public.py` and upload `ipguard-chatgpt-free-1.0.0.zip` as a skills-only plugin with a verified developer identity. [OpenAI submission guide](https://developers.openai.com/plugins/deploy/submission)

**Independent report site.** The customer uploads a local IPGuard `report.json` up to 2 MiB. The site validates the input and prepares a release review brief before opening a $1.00 USD Stripe Checkout session. Confirmed orders provide an HTML download for seven days. The standalone archive starts locally with `python report_shop.py`.

For public deployment, serve `report_shop:from_environment()` with a production WSGI server behind HTTPS. Configure the public origin, private persistent database, Stripe credentials, and signed webhook using the variables above. Apply upload and order rate limits at the proxy and omit private order links from access logs. Run a complete Stripe test-mode purchase before enabling live payments. [Stripe fulfillment guide](https://docs.stripe.com/checkout/fulfillment)
