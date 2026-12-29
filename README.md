# ManuLattice · 制造运营与可追溯调查

[![Checks](https://github.com/WangJinyangX/ManuLattice/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/WangJinyangX/ManuLattice/actions/workflows/checks.yml)

ManuLattice 面向多工厂离散制造，把同一张客户订单从采购、备料、生产、质量检验到分批交付串联起来。计划员可以追查交期及缺料风险；质检员可以从实际发货反查原料批次、工序和设备，并定位需要隔离或召回的影响范围。

**正式发行：[最新版本](https://github.com/WangJinyangX/ManuLattice/releases/latest)** · [Packages](https://github.com/WangJinyangX/ManuLattice/packages) · [发布验收](docs/release-acceptance.md)

[快速开始](#运行发布版) · [核心功能](#核心功能) · [真实界面](#运行截图) · [架构](#架构与使用范围) · [调查助手](#只读调查助手) · [第一次体验](#合成订单样板)

## 运行截图

### 从交付风险查清缺料

**还差 40 件支架，能按期交货吗？** 这笔 100 件的订单已发出 60 件。计划员打开工作台，先核对待发数量和承诺日期，再查第二批原料为什么还不能投产。

![计划员工作台显示一笔交付风险和待预约执行批](docs/screenshots/pilot-workbench.png)

调查助手只读查询当前工厂授权范围内的订单和缺料记录。计划员可以沿引用核对 40 件缺口，再向采购确认到货时间。补料和排产仍由经办人决定。

![基于授权证据调查订单的交期风险](docs/screenshots/investigation.png)

### 从成品发货反追原料

后续 50 件钢坯到货，经独立质量审批放行 40 件、隔离 10 件。第二批完成交付后，质检员从发货记录逆向关联执行批、实际原料、设备和来料检验，并核对该原料批次影响的客户交付和隔离库存。

![第二笔发货关联执行批、实际原料和设备证据](docs/screenshots/shipment-trace.png)

<details>
<summary>更多真实合成演示界面</summary>

<img src="docs/screenshots/pilot-mobile-operation.png" alt="窄屏车间操作与工序卡片" width="320">

![客户订单分两次完成交付](docs/screenshots/sales-order.png)

![第二批来料检验放行与隔离结果](docs/screenshots/incoming-inspection.png)

</details>

以上截图取自 v0.4.0 正式镜像和实际合成数据演示，不代表真实工厂生产。

## 核心功能

| 业务区域 | 可完成的工作 |
| --- | --- |
| 销售与履约 | 客户订单、承诺日期、待发与短交结清；订单成品与其他库存用途隔离 |
| 采购和库存 | 需求、采购审批、到货、来料检验、分批放行、仓库及库位操作 |
| 计划与生产 | 物料清单、工艺路线、设备班次、工单和执行批、工序预约及报工 |
| 质量和追溯 | 来料、过程与终检审批、批次影响追溯、隔离、处置与召回协作 |
| 设备与运营 | 设备维护、角色工作台、厂级经营查询和审计 |
| 只读 AI 调查 | 在用户现有权限内核对交期与质量事实，提供引用和人工下一步；不直接写业务单据 |

通过角色及工厂边界隔离，采购提交与审批、质量检验与审批分别由独立账号处理。工作台支持按岗位查找实际需要执行的任务，包括移动端车间操作。

## 架构与使用范围

```mermaid
flowchart LR
    UI[Vue 岗位工作台] -->|同源请求| API[Spring Boot API]
    API -->|业务事务与审计| DB[(PostgreSQL)]
    API -. 授权事实与证据摘录 .-> Agent[FastAPI 调查助手]
    Agent -. 结构化请求 .-> Model[模型端点]
```

Java 服务拥有业务状态与事务：校验工厂和角色权限、库存、工序及审批，再一致地持久化业务记录。Python 调查助手不访问数据库或更改业务；仅根据 Java 提供的授权事实请求模型，Java 复核引用、事实版本及权限后向用户展示结果。

| 技术组件 | 职责 |
| --- | --- |
| [backend/](backend/) | Java 21 / Spring Boot 4.1.3 / Flyway：业务权限、订单库存、生产、质量和事务 |
| [web/](web/) | Vue 3 / TypeScript：岗位入口、工作台、单据和可追溯操作 |
| [agent/](agent/) | FastAPI：模型请求、结构化契约、证据引用检查；评测在独立目录 |
| [compose.yaml](compose.yaml) 与 [deploy/compose/](deploy/compose/) | 默认启动入口与源码、发布镜像和可选 Agent 的部署覆盖；PostgreSQL 18.7 使用[固定本地构建配方](deploy/docker/postgres/) |

## 运行发布版

本机体验无需模型密钥。准备 Git、Docker 和 Compose v2，使用与 v0.4.3 发行记录一致的 Linux amd64 镜像和配置。API/Web/可选 Agent 公开分发，数据库由同版固定源码配方单独构建，不存在另一个项目发布的数据库镜像。

1. 获取固定正式版源码（也可以在 [Release](https://github.com/WangJinyangX/ManuLattice/releases/latest) 下载同版源码归档并核验 SHA-256）。

   ```sh
   git clone --branch v0.4.3 https://github.com/WangJinyangX/ManuLattice.git
   cd ManuLattice
   ```

2. 按[安装配置](docs/deployment.md#配置)从 `.env.example` 准备 `.env`、仓库外四份受限口令以及同版公开镜像引用（优先使用发行记录的不可变摘要）。不要将密码写入仓库。已有实例先阅读[升级与回退](docs/deployment.md#升级与回退)。

3. 在独立 Compose 项目中构建数据库、拉取正式应用镜像并启动。

   ```sh
   docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml build db && \
   docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml pull api web && \
   docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml up -d --no-build --wait
   ```

4. 首次启动按照[初始化工厂](docs/deployment.md#首次使用)创建管理员与工厂，然后访问 [http://127.0.0.1:8085](http://127.0.0.1:8085)。端口可配置；停止时保留数据卷。

[完整安装与 Windows PowerShell 命令](docs/deployment.md#运行发布版) · [源码启动](docs/deployment.md#源码启动) · [排错](docs/deployment.md#常见问题)

## 合成订单样板

使用独立空库的合成资料演练：接单 100 件 → 采购 110 件钢坯 → 首批生产并发货 60 件 → 核对待发与缺料 → 第二批质检放行 40 件、隔离 10 件 → 完成订单并反查批次。此过程无需调用模型；如开启调查助手，还可以验证引用和人工下一步。

```mermaid
flowchart LR
    A[客户订单] --> B[采购与收货] --> C[来料检验]
    C -->|放行| D[备料与生产] --> E[过程及终检] --> F[分批发货] --> G[追溯与召回]
    C -->|隔离| H[质量处置]
```

[完整岗位步骤和浏览器业务测试](docs/demo-workflow.md#合成订单样板)

## 只读调查助手

默认关闭 Agent。经明确授权并配置模型后，计划员可以选中客户订单行调查交期；质检员可以选中原料父批调查影响范围。涉及数据外发与模型费用，须依据[配置和数据边界](docs/agent.md#只读调查助手)开启。系统支持结构化输出、证据引用校验、用量与费用估算，并在超时或未启用模型时保留正常业务入口。

本分支的交付调查由 Java 在同一授权快照中汇总订单行：未分配需求、每个开放非返工批次的消耗和专属可用量、以及只计一次的共享库存。未收采购单列，不视作现货。页面只展示有上限的引用；例如第 31 批没有备料，前 30 批的工序展示已满，也不能据此说整行没有缺料。模型只解释已核定事实，不算库存、不放行物料。

## 发布验收

[正式发行记录](https://github.com/WangJinyangX/ManuLattice/releases/latest)提供源码、第三方许可与对应源码、校验清单及镜像摘要。安装时核对标签与本页示例一致。尚未发布的提交请按[源码启动](docs/deployment.md#源码启动)运行。

- **部署核验**。检查三张应用镜像的摘要，并使用同版 PostgreSQL 配方在空卷完成初始化。已有实例先在独立卷验证恢复，再核对工厂、库存与交付记录。
- **业务核验**。使用合成订单核对跨批缺料、批次放行、分批交付和反向追溯。调查助手单独验证事实引用、无增益和失败后的业务数据一致性。

[历版验收记录](docs/release-acceptance.md)区分合成流程、真实模型调用与未验证场景。

目前仅验证 Linux amd64 容器和本机合成/非生产流程；真实工厂现场设备、ERP 对接、生产容量、ARM64 原生和 Windows 容器需独立验收。详见[版本验收记录](docs/release-acceptance.md)。

## 开发与更多文档

| 文档 | 内容 |
| --- | --- |
| [部署与升级](docs/deployment.md) | 正式镜像与源码启动、口令文件、恢复及排障 |
| [业务样板](docs/demo-workflow.md) | 各岗位实际操作与批次/质量断言 |
| [调查助手](docs/agent.md) | 模型设置、权限和证据、真实与离线评测方法 |
| [开发验证](docs/development.md) | Maven、前端、浏览器、精确数据库与安全扫描 |
| [发行验收](docs/release-acceptance.md) | 当前与历史正式版实证、制品和已知边界 |

参与方式见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全问题通过 [SECURITY.md](SECURITY.md) 说明的途径报告。原创代码采用 [MIT 许可证](LICENSE)，第三方许可及源码义务见 [THIRD_PARTY.md](THIRD_PARTY.md)；正式镜像关联材料由各发行版提供。
