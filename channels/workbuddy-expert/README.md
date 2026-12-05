# IPGuard · WorkBuddy Expert

## 简体中文

在 WorkBuddy 开放平台的「配置专家」页面上传完整 ZIP。压缩包根目录是 `.codebuddy-plugin/`、`agents/`、`avatars/` 和 `skills/`。上传后由平台解析并生成专家 ID。 [WorkBuddy 专家规范](https://open.workbuddy.cn/docs/expert)

专家可复核用户提供的 IPGuard `report.json`。客户端支持本机执行时，也可通过随包技能扫描用户授权的目录。离线扫描需要 Python 3.8 或更高版本。真实授权与目标市场的判断需要相应负责人复核。

## English

Upload the complete ZIP at the WorkBuddy Open Platform's Configure Expert step. WorkBuddy reads the root manifest and the referenced Agent, avatar, and skill files. [WorkBuddy Expert package reference](https://open.workbuddy.cn/en/docs/expert)

The expert reviews a supplied IPGuard `report.json` and can invoke the bundled offline scanner where local execution is available. Local scans require Python 3.8 or newer and an authorized project directory.
