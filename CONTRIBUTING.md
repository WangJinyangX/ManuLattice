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

## 候选推广

[正式推广](.github/workflows/promote-verified-candidate.yml) 仅接受经独立验收的同一主线提交。先在隔离环境完成安全扫描、业务和真实模型验证，核对对应源码、许可和 OCI 归档。将标签指向已审提交，发布预发行版并匿名核验源码、第三方源码及许可、校验清单。临时上传已审核的三镜像 OCI 归档，禁止包含私有材料。

按 [推广脚本](scripts/promote_verified_candidate.py) 的清单格式提供紧凑 JSON、该 JSON 的 UTF-8 SHA-256 和独立核实的 OCI SHA-256。清单绑定主线 CI、源码树、三个应用的配置和有序镜像层、发行附件及四份验收摘要。工作流从 main 手动触发，核验主线和标签、检查结果、匿名下载和归档，仅推广相同镜像。已有同名标签会停止推广。失败后先核查 Registry 实际结果，不能覆盖既有镜像。最后按摘要匿名拉取、核对实际运行和公开材料，退役临时归档，再将预发行版设为正式版。
