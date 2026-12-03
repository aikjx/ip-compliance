# From first scan to 10,000 stars · 开源增长路线

## Product promise · 产品定位

**Get an evidence-linked release report from a repository or shipped artifact in minutes.** Keep the core offline and available without an account. Highlight a sample report and a one-command trial in both languages before asking users to install integrations.

对外演示同一个真实工作流。用合成示例展示找到风险、定位证据、替换资源、重新扫描，并在公开文档区标出人工复核边界。Syft 的仓库已达到约 1 万 Star，首页集中展示清单生成、安装方式和最小命令。IPGuard 可以采用类似的入门结构，把价值放在交付审查和整改证据上。 [Syft repository](https://github.com/anchore/syft)

| 时段 | Deliver / 交付 | Measure / 衡量 |
| --- | --- | --- |
| 0–30 days | Publish verified ZIPs and a synthetic sample report. Ask 10 independent developers to run the sample and one of their own projects. / 实测分发包和示例报告，找 10 名开发者跑示例和自有项目。 | First-scan completion, time, and repeated errors. Initial goal 8 of 10 finish without maintainer help. / 记录首扫完成率、耗时及共性错误，首轮目标 8 人可自行完成。 |
| 31–90 days | Publish reproducible Syft and ScanCode recipes, add CI examples and maintain bilingual issues. / 发布可复现工具组合、CI 示例和中英文问题入口。 | Collect 10 public CI usage examples or voluntary case studies. Count fixes delivered and returning contributors. / 收集 10 个公开 CI 使用案例或自愿案例，统计修复与回访贡献者。 |
| After validation | Publish coverage benchmarks, stable releases and community adapters for package ecosystems. / 公开覆盖基准、稳定发布及生态适配。 | Review unique repository visitors, downloads, stars and voluntary adoption evidence weekly. / 按周追踪独立访问、下载、Star 及自愿采用案例。 |

## Distribution and feedback · 分发与反馈

- **Owned channels / 自有渠道**. GitHub releases, a short demo, and pinned English and Chinese examples give users a repeatable entry point.
- **Community channels / 社区渠道**. Share reproducible findings with SBOM, Rust, Python, npm, and Chinese developer communities when relevant. Publish concrete results with sample data and exact commands.
- **Contributor loop / 贡献循环**. Label small fixtures and documentation improvements as good first issues. Publish accepted contributions in release notes and link users back to the exact rule or adapter they helped improve. [GitHub community guidance](https://blog.github.com/open-source/maintainers/healthy-and-sustainable-communities/)

## A measurable target · 目标与口径

At a hypothetical 5% visitor-to-star conversion, 10,000 stars would require roughly 200,000 qualified unique visitors. This is an illustrative calculation. Compare weekly net stars with unique repository visits as a directional estimate, since visits and stars cannot be attributed to the same people through repository insights. Record each week's public release, channel experiment, user feedback and observed metrics. [GitHub traffic documentation](https://docs.github.com/en/repositories/viewing-activity-and-data-for-your-repository/viewing-traffic-to-a-repository)

每周只调整一个主要变量，例如首页示例、安装步骤或推广渠道。优先修复让用户无法完成首扫的问题。用可复现的案例推动自然传播，避免用刷星、换星或伪造采用记录替代真实使用。
