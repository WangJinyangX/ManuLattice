# 安全问题报告

请通过项目已启用的 [GitHub 私密报告入口](https://github.com/WangJinyangX/ManuLattice/security/advisories/new) 提交有关受支持版本的问题。报告应包含受影响版本、可观察影响和最小可复现条件，使用合成数据复现并提供必要日志。

ManuLattice 当前部署范围为非生产环境，维护[最新正式发布版本](https://github.com/WangJinyangX/ManuLattice/releases/latest)。通过 `main` 源码复现问题时，请提供提交 SHA。

数据库和初始管理员口令通过独立的受限文件注入。调查助手默认关闭。开启时将内部服务令牌和模型密钥保存到 Git 忽略的本地 `.env`，由 Compose 挂载为服务密钥。模型密钥只挂载到 Agent 容器。安全报告和运行日志请在共享前移除凭据和真实业务数据。[调查助手配置](docs/agent.md#只读调查助手)
