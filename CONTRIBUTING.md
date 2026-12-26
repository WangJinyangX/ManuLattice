# 参与开发

开始工作前查看[源码启动](docs/deployment.md#源码启动)和[开发检查](docs/development.md#开发检查)，使用独立 Compose 项目和合成数据复现行为。

提交业务变更时，说明受影响流程以及已运行的检查。后端使用 Maven Wrapper 和真实 PostgreSQL 集成测试，前端使用 `npm ci`、`npm run build` 与 Playwright。涉及库存、状态审批或排产的改动应核对失败和并发场景。

修改 Agent 时，先按[开发检查](docs/development.md#开发检查)准备前端依赖和 Chromium，再从仓库根目录执行 Python 契约测试和模型替身回归。这些检查无需模型密钥。

```sh
docker build --build-context project_legal=. -t manulattice-agent:ci agent
docker run --rm --mount "type=bind,source=$PWD/agent/tests,target=/opt/tests,readonly" manulattice-agent:ci python -m unittest discover -s /opt/tests
node scripts/verify-source.mjs --agent-stub
```

涉及事实提取、证据引用或用量汇总时，再运行 `node scripts/verify-source.mjs --agent-eval`。获得模型调用和费用授权后，可按[双模型评测说明](docs/agent.md#agent-业务评测)复核模型选型。

修改岗位工作台、目录搜索或追溯时，使用不同岗位的合成账号验证端到端操作。覆盖越权访问、首屏之外的目录记录，以及追溯条件变化或查询失败后旧结果是否隐藏。车间页面改动应检查窄屏和工厂时区。推送后按提交 SHA 核对[后端、Agent 契约和源码浏览器检查](.github/workflows/checks.yml)。

公开贡献只包含源码、合成夹具和可分发说明。真实凭据、业务数据、内部运行日志和恢复集留在本机，Agent 密钥保存在 Git 忽略的 `.env`。

[常规检查](.github/workflows/checks.yml)覆盖所有 PR、主线推送和标签推送。普通工作分支推送后，创建 PR 即可验证合并预览。开 PR 前需要在 GitHub 验证时，可在 Actions 中选择该分支手动运行 ManuLattice checks。

需要验证新候选时，先确认精确来源提交及实际适用的验收范围，按授权运行 [候选元数据检查](.github/workflows/candidate-inspection.yml)。该工作流只有只读仓库权限，执行现有构建、合成业务回归和扫描，仅上传筛选后的包身份、来源、扫描/SBOM 摘要与校验 metadata，不上传原始扫描报告或原始 SBOM；不上传应用镜像，不创建正式版本，不能作为可推广制品。此检查不发布制品，也不代替完整候选与分发材料的独立验收。

当前 [v0.4.2 正式发行](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.2) 来自已验收的固定候选，实际[受控推广记录](https://github.com/WangJinyangX/ManuLattice/actions/runs/51528918128)保留于历史。它与历史直接推送、再建草稿发行的旧手动入口不是同一流程；旧入口已退役，不再是主线可调用的发布命令。未来版本须在独立审查后配置适用于该次精确候选的受控推广：先公开并实际取得完整项目源码、对应源与许可材料，再推广已验证的同一候选镜像，核对正式摘要和匿名获取；不得覆写历史版本。候选检查不构成发布授权或通用发布入口。
