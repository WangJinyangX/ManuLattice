# 参与开发

开始工作前查看[源码启动](README.md#源码启动)和[开发检查](README.md#开发检查)，使用独立 Compose 项目和合成数据复现行为。

提交业务变更时，说明受影响流程以及已运行的检查。后端使用 Maven Wrapper 和真实 PostgreSQL 集成测试，前端使用 `npm ci`、`npm run build` 与 Playwright。涉及库存、状态审批或排产的改动应核对失败和并发场景。

修改 Agent 时，先按[开发检查](README.md#开发检查)准备前端依赖和 Chromium，再从仓库根目录执行 Python 契约测试和模型替身回归。这些检查无需模型密钥。

```sh
docker build --build-context project_legal=. -t manulattice-agent:ci agent
docker run --rm --mount "type=bind,source=$PWD/agent/tests,target=/opt/tests,readonly" manulattice-agent:ci python -m unittest discover -s /opt/tests
node scripts/verify-source.mjs --agent-stub
```

涉及事实提取、证据引用或用量汇总时，再运行 `node scripts/verify-source.mjs --agent-eval`。获得模型调用和费用授权后，可按[双模型评测说明](README.md#agent-业务评测)复核模型选型。

修改岗位工作台、目录搜索或追溯时，使用不同岗位的合成账号验证端到端操作。覆盖越权访问、首屏之外的目录记录，以及追溯条件变化或查询失败后旧结果是否隐藏。车间页面改动应检查窄屏和工厂时区。推送后按提交 SHA 核对[后端、Agent 契约和源码浏览器检查](.github/workflows/checks.yml)。

公开贡献只包含源码、合成夹具和可分发说明。真实凭据、业务数据、内部运行日志和恢复集留在本机，Agent 密钥保存在 Git 忽略的 `.env`。

迁移期间先从精确 `main` 提交手动运行 [候选元数据检查](.github/workflows/candidate-inspection.yml)。该工作流只有只读仓库权限，执行现有构建、合成业务回归和扫描，仅上传筛选后的包身份、来源、扫描/SBOM 摘要与校验 metadata，不上传原始扫描报告或原始 SBOM；不上传应用镜像，不创建正式版本，不能作为可推广制品。完整对应源码材料、真实候选验收与独立推广门禁完善前，不运行旧发布入口。

历史维护流程是在发布提交上手动运行 [OCI 发布工作流](.github/workflows/release.yml)，指定版本号。工作流构建、验证并扫描 API、Web 和 Agent 镜像，推送镜像并创建 Release 草稿。从 GHCR 拉取并验收后，再给同一源码提交推送 Git 标签并公开 Release。发布页记录镜像摘要、SBOM 和许可证。
