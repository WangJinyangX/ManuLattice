# 正式发布验收

这里按正式发行记录实际制品、适用 CI、合成业务、真实模型及原数据恢复的证据。历史版本的结论按原实际范围保留，不把后续结果倒填旧发行。

## v0.4.3

本版调整跨生产批次缺料计算、取消后的排程和调查验证。以[最新正式发行](https://github.com/WangJinyangX/ManuLattice/releases/latest)所列版本、提交、校验清单和实际验收结果为准。若发行标签尚未更新到本版，请使用对应旧标签的部署说明。

## v0.4.2

[v0.4.2](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.2) 固定[应用源码](https://github.com/WangJinyangX/ManuLattice/tree/62f22679489edef7c428bca9796433170d938bc0)，完成工程目录、模块职责与交付入口调整。[源码 CI](https://github.com/WangJinyangX/ManuLattice/actions/runs/51516575828) 与原候选检查通过；三张应用镜像由[受控推广](https://github.com/WangJinyangX/ManuLattice/actions/runs/51528918128) 发布同一已验候选，不重建发布制品。本版 PostgreSQL 18.7 由固定本地配方构建，以非 root 用户运行，原数据格式与 V6 迁移兼容；未发布第四张数据库镜像。

- 三应用原完整安全与 SBOM 检查成功；候选三条完整合成浏览器业务流程通过，涵盖身份权限、采购库存、生产交付与追溯。真实模型分别完成交期、质量两条代表性调查（`gpt-5.4-mini-2026-03-17`，合计 1,139 输入 / 322 输出 Token）；历史两模型 102 次比较未重复运行。
- 三永久源码/许可附件全量匿名下载校验，三个正式镜像由独立匿名配置 `docker pull` 并核对公开摘要与有序层（本机可能使用已有层缓存）。从匿名下载的源码归档独立解包，在无 Git 元数据目录按 README 构建本地数据库（宿主构建缓存可能命中）、扫描、启动、首次及重复引导，6/6 浏览器 smoke 检查通过；62 张表、6 条成功迁移、单一合成工厂与管理员均核对。新手安装未再次调用付费模型。
- 本机非生产 v0.4.1 → v0.4.2：停写冷复制，隔离非 root 物理恢复及独立逻辑恢复；62 张表的行数和内容摘要、迁移/列/约束/索引/序列/ACL/角色等共 69 项聚合全部相同。切换到验证恢复的新卷，既有角色初始化及迁移均正常退出；API、Web 健康且 Agent 本地监听、匿名首页 HTTP 200，启停后数据指纹仍一致。未登录真实账号、执行业务操作或调用外部模型，验收结束恢复原停止状态。

- 2026-12-24 完成日常部署清理后的实际直接启动、健康、匿名入口和数据复验，原日常数据库 69 项聚合保持一致，六容器恢复原停止状态。临时恢复副本和旧部署资源据实退役；下次升级前需重新建立并验证恢复条件，不将这次历史恢复视为当前可直接回退的备份。此项是同版非生产实证，不是新增模型调用或生产验收。

[发行记录](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.2) 提供准确镜像摘要与来源/许可材料。上述为合成测试及本机非生产升级，未证明真实工厂线上运行、ARM64 原生或 Windows 容器适用性。

## v0.4.1

[v0.4.1](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.1) 的三个应用镜像由[同一提交](https://github.com/WangJinyangX/ManuLattice/tree/095cf102966f939d9f96a82b7153cdfb0d0b7558)构建并通过[候选镜像检查](https://github.com/WangJinyangX/ManuLattice/actions/runs/49264497490)。本次维护更新了内嵌 Tomcat，业务流程、模型配置和数据库结构保持不变。

- 按摘要拉取 Linux amd64 正式镜像，在隔离的合成数据环境通过 3 项 Chromium 回归，以及数据库容器重建和冷启动后的数据读回。
- 使用 `gpt-5.4-mini-2026-03-17` 对交期风险和质量异常各完成 1 次真实模型调查。下方的[双模型评测](agent.md#agent-业务评测)沿用 v0.4.0 候选版本的结果，本次未重跑。
- 从 v0.4.0 升级时，对比停写备份、独立恢复库和升级后首次登录前的数据库，62 张表的行数与内容摘要均一致。原账号登录、工厂和成员查询、退出后会话失效均通过验证。

## v0.4.0

[v0.4.0](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.0) 的 API、Web 和 Agent 镜像均由[同一份源码](https://github.com/WangJinyangX/ManuLattice/tree/cd41738a5fb6c68373c5bc1db559389cc1ff3c2f)构建。[发布工作流](https://github.com/WangJinyangX/ManuLattice/actions/runs/49065999432)对候选镜像完成浏览器回归、运行时依赖与凭据扫描。

发布后，按摘要匿名拉取的 Linux amd64 镜像通过 3 项 Chromium 回归、数据库容器重建和冷启动读回。另用 13 个合成账号在 1440、768 和 390 像素下检查各岗位可见的入口、导航、表单和页面宽度。调查助手订单行另测 320 至 1440 像素的 9 种宽度。以上均为浏览器测试，现场手持终端和工厂系统对接需单独验收。

| 正式镜像调查 | 模型 | 输入 / 输出 Token | 端到端耗时（ms） |
| --- | --- | ---: | ---: |
| 交期风险 | gpt-5.4-mini-2026-03-17 | 494 / 127 | 2364 |
| 质量异常 | gpt-5.4-mini-2026-03-17 | 645 / 184 | 2525 |

升级演练将 v0.3.1 备份在独立卷恢复并迁移到 V6。该实例没有历史生产单据，62 张表中仅 Flyway 记录变化。含历史盘亏和维修领用的合成库另行验证了额度释放及库存流水不变。

[历史版本验收与模型对照](https://github.com/WangJinyangX/ManuLattice/blob/86448b14fa2a77d20f3cc8b76083e9c7228727c2/README.md#发布验收) · [全部发行版本](https://github.com/WangJinyangX/ManuLattice/releases)
