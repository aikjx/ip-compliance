# Contributing · 贡献指南

Welcome contributions in English or Simplified Chinese. 欢迎使用英文或简体中文提交问题和改动。

1. Describe your operating system, Python version, workflow and expected result. / 写明系统、Python 版本、入口及期望结果。
2. Include a minimal synthetic fixture and the exact command. Remove private source, paths, credentials and contract details from any shared report. / 提供可复现的最小合成样本和命令，移除私有代码、路径、密钥与合同细节。
3. State the source and redistribution terms for new reference data. Add focused tests for changed behavior, then run the suite. / 为识别记录提供来源、再分发条款与回归验证。

~~~sh
python -m unittest discover -s tests -v
python scripts/package_channels.py
~~~

Good starting points include a bilingual example, a small licensed fixture with expected findings or a missing package manifest edge case. Review [coverage](docs/COVERAGE.md) before expanding a detector's claims. / 可从中英文示例、授权明确的检测夹具或依赖清单边界场景入手。
