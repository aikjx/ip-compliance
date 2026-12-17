# IPGuard 发布与 AI 插件平台指南

本文整理 IPGuard 可发布的全部 AI 插件平台、对应产物、自动化状态与人工提交步骤。版本号以 `plugin.json` 与 `ipguard/__init__.py` 为准，本文示例为 **v1.4.8**。

## 平台总览

| 平台 | 形态 | 产物 | 自动化 | 当前状态 |
| --- | --- | --- | --- | --- |
| GitHub Releases | 代码托管与资产分发 | 全部 ZIP + `SHA256SUMS` | 全自动 | 已由一键脚本发布 |
| Codex 自定义插件市场 `aikjx-tools` | Codex 插件目录（Git 源） | 仓库根目录 `.agents/plugins/marketplace.json`、`plugin.json` | 全自动 | 已发布到 GitHub；本机 `codex plugin marketplace add` 与 `codex plugin add` 验证通过 |
| OpenAI 插件目录 · ChatGPT 免费报告复核 | Skills-only 插件 | `ipguard-chatgpt-free-1.0.0.zip` | 人工后台 | 待提交，需已验证开发者身份 |
| OpenAI 插件目录 · Codex 本地 MCP 插件 | 本地 stdio MCP 插件 | `ip-compliance-codex-<version>.zip` | 人工后台 | 待提交，需 OpenAI 批准本地 MCP 投稿 |
| WorkBuddy 开放平台 · 技能市场 | 技能投稿 ZIP | `ip-compliance-workbuddy-market-<version>.zip` | 人工后台 | 待提交 |
| WorkBuddy 开放平台 · 配置专家 | 专家 ZIP | `ip-compliance-workbuddy-expert-<version>.zip` | 人工后台 | 待提交 |
| WorkBuddy 客户端 · 独立技能 | 技能包 | `ip-compliance-workbuddy-<version>.zip` | 本地客户端上传 | 产物已生成 |
| CodeBuddy / WorkBuddy 插件导入 | 插件包 | `ip-compliance-codebuddy-plugin-<version>.zip` | 本地客户端导入 | 产物已生成 |
| SkillHub 免费技能投稿 | 技能目录 | `aikjx-ip-compliance-<version>/` | 需支持 publish 的 CLI 或网页 | 本机 `skillhub` 为本地技能仓库 CLI，无 publish 子命令 |
| 独立报告站 | 独立收费 Web 服务（非插件） | `ipguard-report-shop-1.0.0.zip` | 需自行部署到公网 | 代码与测试已完成，未配置 Stripe 密钥与公网域名 |
| 独立本地工作台与 CLI | 离线分发 ZIP | `ip-compliance-local-<version>.zip` | 产物自动生成 | 可直接分发 |

> OpenAI、WorkBuddy 开放平台、SkillHub 目前没有公开的插件上传 API，无法用脚本直接完成后台提交；这些平台的产物、字段和入口已在下文列出，其余步骤在对应控制台完成。

## Skill 包目录约束

WorkBuddy 技能上传仅支持两级目录结构（根目录/二级目录/文件），因此技能包不保留嵌套的引擎目录：

- 独立技能包：`SKILL.md`、`LICENSE.md`、`engine/run.py`。
- 开放平台技能包：`audit-project-ip/SKILL.md`、`audit-project-ip/LICENSE.md`、`audit-project-ip/scripts/run.py`。
- 配置专家包内的技能同样只保留 `SKILL.md` 与 `scripts/run.py`。

离线引擎以单文件启动器内嵌，首次运行自动解包到系统临时目录的 `ipguard-skill-<hash>` 缓存，后续运行直接复用；示例扫描与全部 CLI 子命令行为不变。

许可证文件统一使用带扩展名的 `LICENSE.md`，避免平台校验拒绝无扩展名的 `LICENSE` 文件。代码按 MIT 许可开源，允许商业使用、修改、再分发与收费；随包保留 MIT 版权与许可声明即可，收费来自独立报告站服务与企业支持，不改变代码的开源授权。

## 一键发布

在仓库根目录执行：

~~~powershell
python scripts/release_all.py
~~~

脚本按以下顺序执行，任一步失败立即停止并返回非零退出码：

1. 版本一致性检查（`plugin.json`、`.codebuddy-plugin/plugin.json`、`ipguard/__init__.py`）与合并冲突标记扫描。
2. 全量单元测试：`python -m unittest discover -s tests`。
3. 构建全部渠道包：`scripts/package_channels.py` 与 `scripts/package_public.py`。
4. 产物校验：8 个 ZIP 的 CRC 与关键文件、示例扫描退出码与门禁、USD 1.00 计价常量。
5. 生成 `dist/SHA256SUMS` 与 `dist/SUBMISSION-CHECKLIST.md`。
6. 提交工作区改动，推送当前分支与 `v<version>` 标签。
7. 创建或更新 GitHub Release，并覆盖上传全部 ZIP 与 `SHA256SUMS`。
8. 输出各平台投稿清单路径。

常用参数：

| 参数 | 作用 |
| --- | --- |
| `--dry-run` | 只做本地测试、打包、校验，不提交、不推送、不上传 |
| `--skip-tests` | 跳过单元测试 |

GitHub 凭证通过 `git credential fill` 读取，不在脚本、日志或产物中落盘。推送或创建 Release 前需确保本机已有可用凭证（例如 `gh auth login` 或 `git credential`）。标签已存在但指向其他提交时脚本会拒绝发布，此时应提升版本号。

## USD 1.00 按次计价

独立报告站按每份报告 **USD 1.00（100 美分）** 单次结算：

- 服务端常量在 `report_shop.py`：`AMOUNT = 100`、`CURRENCY = "usd"`。
- 一张订单交付一份 HTML 报告，确认支付后 7 天内可重复下载。
- 支付由 Stripe Checkout 处理；服务端校验会话、订单、币种、金额和支付状态，并以签名 Webhook 确认交付。
- 插件与本地扫描工具保持免费；报告站作为独立收费服务运营，符合 OpenAI 插件目录对数字商品交易的限制。

部署报告站需要：解压 `ipguard-report-shop-1.0.0.zip`，用生产 WSGI 服务器加载 `report_shop:from_environment()`，在反向代理终止 TLS，并配置以下环境变量：

| 变量 | 用途 |
| --- | --- |
| `IPGUARD_PUBLIC_ORIGIN` | 实际 HTTPS 源站 |
| `IPGUARD_SHOP_DB` | 持久私有存储中的 SQLite 路径 |
| `STRIPE_SECRET_KEY` | Stripe 测试或正式密钥 |
| `STRIPE_WEBHOOK_SECRET` | `/stripe/webhook` 签名密钥 |

Webhook 订阅 `checkout.session.completed` 与 `checkout.session.async_payment_succeeded`。正式收款前需用 Stripe 测试模式走通下单、支付回调、下载、失败重试与退款流程，并准备运营主体的隐私、售后与退款条款。

## 各平台提交说明

### GitHub Releases（自动）

一键脚本推送标签后在 Release 上传全部资产。可从以下地址核对：

`https://github.com/aikjx/ip-compliance/releases/tag/v<version>`

### Codex 自定义插件市场（自动 + 本机验证）

仓库根目录提供 `.agents/plugins/marketplace.json`，市场名为 `aikjx-tools`。发布新版本只需推送新标签；用户在 Codex 中添加市场并安装插件：

~~~powershell
codex plugin marketplace add aikjx/ip-compliance --ref v<version>
codex plugin add ip-compliance@aikjx-tools
~~~

本机验证安装目录为 `%USERPROFILE%\.codex\plugins\cache\aikjx-tools\ip-compliance\<version>`，配置写入 `%USERPROFILE%\.codex\config.toml` 的 `[plugins."ip-compliance@aikjx-tools"]` 与 `[marketplaces.aikjx-tools]`。

### OpenAI ChatGPT 插件目录

- 提交文件：`dist/ipguard-chatgpt-free-1.0.0.zip`（Skills-only，插件标识 `ipguard-report-review`）。
- 入口：<https://developers.openai.com/plugins/deploy/submission>
- 提交前提：已验证的开发者身份，或具备应用管理写入权限的组织成员。
- 提交字段：

| 字段 | 内容 |
| --- | --- |
| 名称 | IPGuard Project IP Review |

> 统一展示名：中文 `IPGuard 项目知识产权预检`；英文 `IPGuard Project IP Review`。技术标识（`ip-compliance`、`audit-project-ip`、`aikjx-ip-compliance`、`aikjx-ipguard-expert`、`ipguard-report-review`）保持不变以兼容命令与包名。
| 描述 | 解读上传的 IPGuard 扫描报告，定位证据并列出发布整改优先级 |
| 起始问题 | 帮我整理这份 IPGuard 报告里阻挡发布的发现和复核动作 |
| 支持入口 | https://github.com/aikjx/ip-compliance/issues |

### OpenAI Codex 本地 MCP 插件

- 提交文件：`dist/ip-compliance-codex-<version>.zip`。
- 入口：<https://developers.openai.com/plugins/deploy/submission>
- 连接方式：本地 stdio MCP，入口 `mcp_server.py`，依赖本机 `python`（3.8 及以上）与已授权的扫描根目录。
- 注意：本地 MCP 插件的公开投稿需要 OpenAI 批准；未批准前可通过上面的 Codex 自定义市场分发。

### WorkBuddy 开放平台 · 技能市场

- 提交文件：`dist/ip-compliance-workbuddy-market-<version>.zip`。
- 入口：<https://open.workbuddy.cn/docs/skill>
- 包内 `SKILL.md` 已内嵌中英文 `display_name`、`display_name_en`、`description_zh`、`description_en`、`examples_zh`、`examples_en`、`version`、`author` 展示字段。
- 创建技能时上传 ZIP；提交后按平台审核流程跟进。

### WorkBuddy 开放平台 · 配置专家

- 提交文件：`dist/ip-compliance-workbuddy-expert-<version>.zip`。
- 入口：<https://open.workbuddy.cn/docs/expert>
- 压缩包根目录为 `.codebuddy-plugin/plugin.json`、`agents/`、`avatars/`、`skills/`；平台从根目录读取专家清单并解析专家资料。

### WorkBuddy 客户端与 CodeBuddy 插件导入

- WorkBuddy 独立技能：`dist/ip-compliance-workbuddy-<version>.zip`，在客户端「专家·技能·连接器 → 技能 → 添加技能 → 上传技能」导入。
- CodeBuddy / WorkBuddy 插件导入：`dist/ip-compliance-codebuddy-plugin-<version>.zip`，如入口要求目录，解压后选择直接包含 `.codebuddy-plugin/plugin.json` 的目录。
- 两个客户端当前均未提供可用的命令行投稿工具，本机安装的 CodeBuddy CN 5.0.0 仅提供 IDE 启动器。

### SkillHub 免费技能投稿

- 提交目录：`dist/aikjx-ip-compliance-<version>/`，带 SkillHub 发布元数据。
- 入口：<https://skillhub.cn/tutorials>
- 本机 `skillhub`（2026.3.18）是本地技能仓库 CLI，仅支持 `search`、`install`、`upgrade`、`list`、`self-upgrade`，不支持 `publish`。投稿需使用平台提供的发行版 CLI 或网页后台：

~~~powershell
skillhub publish .\dist\aikjx-ip-compliance-<version> --dry-run
skillhub publish .\dist\aikjx-ip-compliance-<version> --changelog "<本次更新说明>"
~~~

## 品牌图标与专家头像

企业级图标按如下定位设计并已接入全部渠道包：

- **设计语义**：现代公证印章造型，朱砂红圆角印面代表知识产权确权与权威认证；象牙白衬线 `IP` 字标代表知识产权本身；下方对勾代表通过合规门槛；`-5°` 轻微倾斜保留盖章动势，双层内描边形成印章压印层次。
- **配色体系**：宣纸象牙白底 `#FBF7EF → #E5D9C4`，朱砂红印面 `#F26A45 → #9F2415`，象牙白字标 `#FFF8EC`。浅底暖色系跳脱常见深色科技图标，在商店列表中辨识度更高，温暖但不廉价。
- **规格**：1024×1024 渲染后 LANCZOS 下采样为 512×512 PNG；主体位于中心安全区，适配圆形头像裁切；128px 小尺寸下 `IP` 与对勾仍清晰可辨。
- **使用位置**：
  - `channels/workbuddy-expert/avatars/expert.png`：WorkBuddy「配置专家」头像。
  - `channels/chatgpt/assets/ipguard.png`：ChatGPT 插件 logo 与 composerIcon。
- **打包校验**：发布脚本检查头像为 512×512 PNG、体积不超过 500 KB，并随专家包与 ChatGPT 包一并发布。

## 本机实测记录

- 单元测试：54 项全部通过。
- 产物校验：8 个 ZIP 的 CRC 与关键文件通过，SkillHub 目录完整，技能包目录层级符合两级结构限制。
- 示例扫描：`scanner_version` 与发布版本一致，`gate.blocked=true`，退出码 1。
- 计价校验：`AMOUNT=100`、`CURRENCY=usd`，页面展示 `$1.00`。
- GitHub Release：资产与本地 `SHA256SUMS` 的 SHA-256 逐项一致。
- Codex：`codex plugin marketplace add aikjx/ip-compliance --ref <version>` 与 `codex plugin add ip-compliance@aikjx-tools` 执行成功。
- 待补外部条件：OpenAI 开发者身份与投稿权限、WorkBuddy 开放平台登录、Stripe 密钥与公网部署环境。

## 常见问题

| 现象 | 处理 |
| --- | --- |
| 提示版本不一致 | 同步修改 `plugin.json`、`.codebuddy-plugin/plugin.json`、`ipguard/__init__.py` |
| 提示标签已指向其他提交 | 提升补丁或次版本号后重跑，不要强行移动已发布标签 |
| 读取 GitHub 凭证失败 | 执行 `gh auth login` 或配置 git credential 后重试 |
| Release 资产已存在 | 脚本会先删除同名资产再上传，可安全重跑 |
| SkillHub 提示无 publish 命令 | 当前 CLI 不支持发布；改用网页后台或平台发行版 CLI |
