# ManuLattice

**ManuLattice 是面向多工厂离散制造的一体化工厂运营平台。** 销售、采购、仓储、计划、车间和质量岗位围绕同一张客户订单协作。交期有风险时，计划员可以核对还差多少原料、哪些成品能发货。发现质量异常时，质检员可以从发货单反查实际投入的原料、加工设备和收货单，也可以从原料批次追到受影响的客户交付、隔离和召回记录。

- **岗位工作台**按工厂和角色展示采购审批、收货、盘点、工单、检验、维修及交付风险。选择任务可打开对应单据。移动端可直接办理车间工序。
- **订单履约**区分待生产、执行中、待终检、隔离、可发货和已短交数量。已确认的成品盘亏释放对应补产额度，订单成品禁止维修领用。
- **AI 调查助手**按授权解释交期风险和质量异常，列出已核实事实、引用和需要人工确认的事项。系统保留业务审批边界。

[运行截图](#运行截图) · [运行发布版](#运行发布版) · [合成订单样板](#合成订单样板) · [系统架构](#架构与使用范围) · [升级与回退](#升级与回退) · [源码启动](#源码启动) · [模型配置](#只读调查助手) · [发布验收](#发布验收) · [业务评测](#agent-业务评测)

## 运行截图

### 从交付风险进入调查

计划员从工作台看到待预约的执行批和有交付风险的订单。进入调查助手可以核对已发、待发、原料缺口和承诺日期。所有截图均来自 v0.4.0 正式镜像，使用合成数据。

![计划员工作台显示一笔交付风险和一个待预约执行批](docs/screenshots/pilot-workbench.png)

第一批 60 件已发货，第二批原料尚未到货。此时调查助手显示待发 40 件、缺料 40 件，订单仍在承诺期内。页面将已确认事实、待核实项和人工下一步分开呈现。

![按订单号核对交期风险和授权证据](docs/screenshots/investigation.png)

### 从发货反查实耗

样板厂把 100 件订单分为 60 件和 40 件交付。从第二笔发货反查，展开执行批可以看到实际投入的原料、用量及切割和折弯设备。

![第二笔发货关联执行批及其投入的原料和加工设备](docs/screenshots/shipment-trace.png)

<details>
<summary>查看车间操作、订单交付和来料检验</summary>

操作员在手机宽度下核对第二批 40 件的实际设备、工序结果和领料记录。

<img src="docs/screenshots/pilot-mobile-operation.png" alt="390 像素宽度下的执行批和工序卡片" width="320">

客户订单已发完，可核对两笔发货单。

![订单订购 100 件，分两次发完](docs/screenshots/sales-order.png)

另一个采购样板中，东厂对 50 件到货批准放行 40 件、隔离 10 件。

![来料检验审批结果](docs/screenshots/incoming-inspection.png)

</details>

## 运行发布版

### 前置条件

本版适用于本地开发和合成数据演示。只体验业务流程时，按下文启动预构建镜像即可，无需模型密钥。要调查交期或质量异常，再[启用只读调查助手](#只读调查助手)。

准备 Git、Docker Engine 和 Compose v2（`docker compose`），并确保可访问 GHCR 和 Docker Hub。v0.4.2 已在 Windows x64 Docker Desktop 和 Ubuntu x64 CI 验收 Linux amd64 容器；ARM64 原生运行和 Windows 容器尚未验收。

### 配置

[v0.4.2 正式发行](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.2) 已公开 API、Web、Agent 三张应用镜像以及对应源码和第三方许可材料。发行标签固定应用源码与部署文件；本版编排覆盖文件位于 `deploy/compose/`。按摘要部署时，将下文的 `:v0.4.2` 替换为发行记录中的 `@sha256:…`。若使用历史 [v0.4.1](https://github.com/WangJinyangX/ManuLattice/blob/095cf102966f939d9f96a82b7153cdfb0d0b7558/README.md)，请按该版本自身的根目录编排、发布摘要和镜像地址操作。

```sh
git clone --branch v0.4.2 https://github.com/WangJinyangX/ManuLattice.git
cd ManuLattice
```

也可使用对应正式 Release 的源码归档，并在解压后的项目根目录执行。数据库仍为 PostgreSQL 18.7 Alpine，使用 [固定本地构建配方](deploy/docker/postgres/Dockerfile) 和 [官方输入锁](deploy/docker/postgres/inputs.lock.tsv)，不依赖 `.git`。首次构建需要访问配方列出的官方站点；下载及校验失败时不会继续使用未经验证的数据库依赖。GHCR 只发布 API、Web 和可选 Agent 三个应用镜像，数据库由本机 Compose 单独构建，不从 GHCR 拉取第四个项目镜像。

复制 `.env.example` 为 `.env`。默认 `MANULATTICE_SECRET_DIR=../manulattice-secrets`，可按需改为 Docker 可读的宿主目录。`MANULATTICE_PORT` 默认 `8085`，被占用时可改用空闲端口。加入以下镜像引用。

```dotenv
MANULATTICE_API_IMAGE=ghcr.io/wangjinyangx/manulattice-api:v0.4.2
MANULATTICE_WEB_IMAGE=ghcr.io/wangjinyangx/manulattice-web:v0.4.2
MANULATTICE_AGENT_IMAGE=ghcr.io/wangjinyangx/manulattice-agent:v0.4.2
```

在仓库外创建一个仅安装者可访问的 `manulattice-secrets` 目录。将 PostgreSQL 运维、迁移、应用的三个独立口令分别保存为 `db-ops`、`db-migrate`、`db-app`，将初始管理员口令保存为 `bootstrap-password`。每个文件使用 UTF-8，无 BOM 和末尾换行。管理员口令至少 12 个字符且 UTF-8 编码后最多 72 字节。Linux 宿主可将父目录设为 `0700`。数据库与 `db-init` 以 UID/GID 70 运行，API、迁移和引导以 UID/GID 10001 运行；只给实际读取该口令的容器 UID 在对应文件上的读取权限（例如使用宿主文件 ACL），不要为解决权限问题将所有口令设为全局可读。具体为：`db-ops` 供 UID 70 读取，`db-migrate`、`db-app` 供 UID 70 和 10001 读取，`bootstrap-password` 供 UID 10001 读取。Windows 下使用受限用户目录，确认 Docker Desktop 可将相应只读文件交给非 root 容器。

### 启动

命令中的 `-p manulattice-demo` 为这次安装指定独立的 Compose 项目和数据库卷。已有实例请先阅读[升级与回退](#升级与回退)，确认目标卷后再启动。

```sh
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml build db && \
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml pull api web && \
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml up -d --no-build --wait
```

普通使用者通过固定配方验证官方输入摘要、APK 签名和实际构建的 gosu 二进制，无需为启动再安装 Node.js 或单独运行扫描器。发布及项目验收还必须通过原完整数据库安全扫描（见开发与验证部分），本机也可按该步骤独立验证。若构建或拉取失败，不得使用可能残留的本地标签继续启动。上述及后续 Bash 启动命令用 `&&` 在失败时停止；Windows PowerShell 5.1 可按下列等同方式执行，每次构建或拉取后检查退出码：

```powershell
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml build db
if ($LASTEXITCODE -ne 0) { throw "数据库构建失败，不继续启动" }
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml pull api web
if ($LASTEXITCODE -ne 0) { throw "应用镜像拉取失败，不继续启动" }
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml up -d --no-build --wait
```

### 访问

浏览器打开 [http://127.0.0.1:8085](http://127.0.0.1:8085)。改过 `MANULATTICE_PORT` 时使用实际端口。页面启动时只有登录入口，按下一步初始化首个工厂。

### 首次使用

```sh
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml run --rm --no-deps bootstrap bootstrap east East-Factory Asia/Shanghai east-admin
```

使用 `east-admin` 和引导文件中的口令登录。引导只创建工厂和身份管理员，不预置业务单据。进入「成员管理」创建岗位账号，再按[合成订单样板](#合成订单样板)体验采购与交付。使用相同工厂代码、名称、时区和管理员用户名重复引导会保留原有口令及权限。安装另一个工厂时，指定新厂代码、名称、时区和未占用的管理员用户名。

### 常见问题

- 启动失败时，使用与启动相同的 `-p` 和 `-f` 参数执行 `ps -a` 和 `logs db db-init migrate api web`。首启依次运行数据库健康检查、角色初始化、Flyway、API readiness 和 Web。需要停止时使用 `stop`，保留 PostgreSQL 命名卷。
- 端口被占用时改用空闲的 `MANULATTICE_PORT`。
- 已有数据库卷沿用创建时的数据库角色口令。恢复旧实例时同时恢复对应的私有配置与口令文件。

如果 Docker 返回 `all predefined address pools have been fully subnetted`，用 `docker network ls` 和 `docker network inspect <网络名>` 核对 Docker 子网，同时核对宿主和 VPN 路由。把下例的两个网段换成各自空闲的网段，保存为 `compose.local-ipam.yaml`。将 `-f compose.local-ipam.yaml` 追加到该实例的每条 Compose 命令的 `-f` 参数之后，包括启动和引导。镜像和源码实例同时使用时，各自使用不同的子网。启用调查助手且需要手动分配子网时，还要为 `investigation` 和 `agent_egress` 分别指定空闲子网。

```yaml
networks:
  data:
    ipam:
      config:
        - subnet: 10.240.80.0/28
  frontend:
    ipam:
      config:
        - subnet: 10.240.80.16/28
```

### 升级与回退

**从 v0.4.1 升级到 v0.4.2**。两版均使用 PostgreSQL 18.7 Alpine 与 Flyway V6；本次源码没有新增或改写迁移。先停写并备份，在独立空卷验证恢复。保留原 Compose 项目名、卷映射、凭据、挂载及旧镜像引用，使用新检出的 `deploy/compose/` 覆盖文件和同一组新应用镜像。正式镜像仅在发布后拉取。核对登录、原工厂和业务记录后恢复写入；回退前保全新增数据，按原 v0.4.1 配置及已验证的备份/卷恢复。尚未完成实际升级验收时不要在日常实例直接切换。

使用新编排之前先构建本地数据库镜像，并按照隔离恢复结果验证新旧卷兼容性。数据库进程不再依赖 root 初始化权限；已有 Alpine 数据目录须由 UID 70 拥有并保持其 PostgreSQL 所需的受限权限。不同 UID 的旧数据卷（例如 Trixie）应按下文逻辑恢复到独立新卷，不在原卷上强行变更所有权。不要将 `docker compose pull` 的默认行为用于本地数据库服务；仅拉取三个正式应用镜像。

**从 v0.4.0 升级**。历史 v0.4.1 将 API 内嵌的 Tomcat 更新至 11.0.30，仍使用 Flyway V6；可先依据 [v0.4.1 的升级说明](https://github.com/WangJinyangX/ManuLattice/blob/095cf102966f939d9f96a82b7153cdfb0d0b7558/README.md#升级与回退) 完成已验证的旧版迁移，再按上面的步骤准备 v0.4.2。

**从 v0.3.1 升级**。v0.4.2 需要 Flyway V6。**v0.3.1 与 v0.4.x 的 Alpine 配置默认使用同名卷 `<项目名>_database_alpine`。** 更换镜像并沿用原项目名和默认配置，会直接迁移原卷。升级前先停写并备份，在独立空卷验证恢复，保留旧版镜像引用、配置和凭据。

- **推荐用新卷升级**。按[数据库恢复与切换步骤](docs/postgresql-alpine-upgrade.md#恢复与切换)将备份恢复到新卷，让目标 v0.4.2 在新卷执行迁移。原卷保持 V5，可用于回退。
- **原卷就地升级**。确认备份可恢复后，用原项目名和原卷启动目标 v0.4.2。该卷迁移后已是 V6，回退时须把升级前备份恢复到另一空卷。

迁移会补回未关闭工单上历史盘亏和维修领用占用的成品额度，并使已结束执行批的待审异常申请失效。恢复写入前核对工单额度、库存流水、成员和异常单。回退时先停写，保全并核对升级后的新增数据，再用 v0.3.1 镜像连接经确认的 V5 库。不要让旧应用连接已迁移的 V6 库。

报表 API 的 `incoming` 改为按基础单位分组的数组，每项含 `unit`、`numerator`、`denominator`。订单行的 `pending` 表示仍需发货量，`shortfall` 表示短交结清的未履约量。Web 和 API 需一起升级。

已有 Trixie 实例按[数据库迁移与回退步骤](docs/postgresql-alpine-upgrade.md)将备份恢复到新卷，再启动目标 v0.4.2。新配置使用 PostgreSQL 18.7 Alpine 和独立的 `<项目名>_database_alpine` 卷。切换前核对原账号、Flyway 版本和关键业务数据，并保留原 Trixie 卷与启动配置用于回退。

从 v0.1.0 升级时，可先参考 [v0.3.0 的升级说明](https://github.com/WangJinyangX/ManuLattice/blob/8f7c6689d4e0d65362bee39e44071ec2be55b5ee/README.md#升级与回退)完成 Flyway V5 迁移。已启用调查助手的较早版本，请将内部令牌和模型密钥放在本地 `.env` 的 `MANULATTICE_AGENT_TOKEN` 和 `LLM_API_KEY`。

[v0.4.2 发布页](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.2) 公布三镜像不可变摘要及三个永久附件：`ManuLattice-v0.4.2-source.tar.gz`、`ManuLattice-v0.4.2-third-party-sources-notices.tar.gz`、`SHA256SUMS`。核对 `SHA256SUMS` 中两份归档的 SHA-256；第三方归档内 `COMPONENTS.json` 对应发行源码、镜像配置及有序层身份、组件来源与许可。Web 生产 SPDX 清单位于 Web 镜像内的 `/usr/share/licenses/manulattice/web-production.spdx.json`；本版原安全及 SBOM 检查实际通过，但未另作公开 SBOM 下载附件。不要用旧版附件证明本版。历史 [v0.4.1 发布页](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.1) 的补充 Web 生产清单 SHA-256 见发布说明，原 `SHA256SUMS` 未收录它；原始 `web-npm.spdx.json` 遗漏 Vue 等依赖，只供追溯。

## 源码启动

沿用上面的前置条件，Compose 还需支持 `build.additional_contexts`。下面从主分支构建 API 和 Web 镜像；需要复现已公开版本时，在发行页确认标签存在后，将 `main` 换成该固定标签（本版布局对应 v0.4.2）。旧标签按其自己的 README 操作。以下覆盖文件均在 `deploy/compose/`，运行目录仍为检出根目录。

```sh
git clone --branch main https://github.com/WangJinyangX/ManuLattice.git ManuLattice-source
cd ManuLattice-source
```

在源码检出中把 `.env.example` 复制为 `.env`。按[配置](#配置)准备独立的凭据目录，设置 `MANULATTICE_SECRET_DIR` 和 `MANULATTICE_PORT`。以下项目名和本地镜像标签与预构建镜像实例分开。`MANULATTICE_AGENT_IMAGE` 留给可选的源码 Agent 构建。

```dotenv
MANULATTICE_PORT=8086
MANULATTICE_SECRET_DIR=../manulattice-source-dev-secrets
MANULATTICE_API_IMAGE=manulattice-api:manulattice-source-dev
MANULATTICE_WEB_IMAGE=manulattice-web:manulattice-source-dev
MANULATTICE_AGENT_IMAGE=manulattice-agent:manulattice-source-dev
```

```sh
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml build db api web && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml up -d --no-build --wait && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml run --rm --no-deps bootstrap bootstrap east East-Factory Asia/Shanghai east-admin
```

打开 [http://127.0.0.1:8086](http://127.0.0.1:8086)，使用 `east-admin` 和引导口令登录。排查和停止命令沿用[常见问题](#常见问题)的步骤，使用本节的项目名和配置文件。

## 只读调查助手

基础部署默认关闭调查服务。启用后，授权的业务事实和证据摘录会发送到配置的模型端点，调用可能产生费用。确认数据外发和费用授权后，在对应检出的本地 `.env` 中填写以下变量。仓库已忽略 `.env`。

| 变量 | 用途 |
| --- | --- |
| `MANULATTICE_AGENT_TOKEN` | 至少 24 个字符的内部服务令牌，由 Compose 注入 Java 和 Python |
| `LLM_API_KEY` | 写入本地 `.env` 的模型密钥，由 Compose 注入 Python |
| `MANULATTICE_MODEL_ENDPOINT` | Chat Completions 完整地址，不能包含用户信息、查询串或片段 |
| `MANULATTICE_MODEL_NAME` | 模型标识。所选端点和模型需支持严格的 JSON Schema 结构化输出（`response_format.type=json_schema`、`strict=true`） |
| `MANULATTICE_MODEL_TARIFF` | 可选。按每百万 Token 保存输入、缓存输入、输出的计价依据，用于审计费用估算 |

```sh
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml -f deploy/compose/compose.agent.yaml pull agent && \
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml -f deploy/compose/compose.agent.yaml up -d --no-build --wait
```

源码实例在自己的 `.env` 中补充模型配置，保留[源码启动](#源码启动)中的端口、凭据目录和本地镜像标签。

```sh
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml -f deploy/compose/compose.agent.yaml -f deploy/compose/compose.agent.source.yaml build db api web agent && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml -f deploy/compose/compose.agent.yaml -f deploy/compose/compose.agent.source.yaml up -d --no-build --wait
```

### 调查如何取证

计划员输入客户订单号，点击「查找订单行」，选中目标行后发起调查。质检员可输入批号或批次 ID。要核对一次收货拆分后的整体影响，选择拆分前的父批。只查隔离子批时，结果不包含同一父批下已放行子批的去向。

质量调查的证据可能包含检验记录摘录。对于供应商整改附件，只有内部质量岗上传 TXT 时勾选「允许在模型调查中使用 TXT 片段」，且整改单已发布，该附件的摘录才可能发给模型。此选项默认关闭，与是否向供应商共享附件分别设置。

1. Java 校验工厂和岗位权限，在只读事务的一致性快照中计算履约或追溯事实，记录证据来源及版本。事务结束后再通过内部网络调用 Python。
2. Python 为证据摘录分配短编号，通过独立出网网络请求模型。模型只生成带引用的待核实问题和人工下一步。Python 保留系统生成的全部事实 ID。追溯范围不完整时，部分发货记录仍可在事实中查阅，模型不能据此推断总量。
3. Java 复核权限，校验事实 ID、引用编号及摘录，再比对最新证据。证据变化时提示重新调查。成功时，页面直接展示系统计算的事实和来源版本。放行、补料和排产仍由授权岗位办理。

每个 API 实例最多同时处理 2 次模型调查，满额时返回忙碌。Java 最多等待助手 20 秒，Python 的模型请求限时 15 秒，不自动重试。关闭助手或调查超时时，原工作台仍可查阅和办理业务。

工厂身份管理员可在「授权审计 → Agent 调查用量与费用」按日期查询模型、Token、调用状态和估算费用。单次记录还显示耗时。用量按已计量、未调用和未知分类，估算按币种汇总。缺缓存明细时用未缓存费率估计上界，缺少用量或费率时显示未知。费用按配置的费率计算，以供应商账单为准。调查失败时可用相同的 Compose 配置执行 `logs agent api`，核对模型地址、模型标识和出网连通性。

## 架构与使用范围

```mermaid
flowchart LR
    UI[Vue 岗位工作台] -->|同源请求| API[Spring Boot API]
    API -->|业务事务与审计| DB[(PostgreSQL)]
    API -. 授权事实与证据摘录 .-> Agent[Python 调查助手]
    Agent -. 结构化输出请求 .-> Model[模型端点]
```

虚线表示可选的调查流程。调查助手不直接访问数据库。模型返回的待核实项和建议经 API 复核后展示给用户，不会触发放行、补料或排产。

| 组件 | 职责 |
| --- | --- |
| [Vue 工作台](web/) | 按工厂和岗位提供业务列表、待办、单据及追溯入口，通过同源代理访问 API |
| [Spring Boot 与 PostgreSQL](backend/) | 校验角色、厂级授权和审批职责。在业务事务中写入单据状态、库存流水和审计，通过 Flyway 管理迁移 |
| [FastAPI 调查助手](agent/) | 根据已授权的业务证据辅助解释质量和交期问题。批次放行、库存和设备操作由授权岗位办理 |

当前适用于本地开发、非生产演示和合成数据验收。质量岗可分派召回影响项，提交人可撤回待审的结案申请，质量岗可要求重新处置并保留原凭据。结案由独立账号审批。收货、领料、报工和发货遇到响应中断时，原账号可查操作回执并在当前页面读回最新单据。真实 ERP 对账和工厂现场运行仍需现场验收。

## 合成订单样板

客户订购 100 件支架，每件消耗 1 件钢坯。采购员多订 10 件钢坯。按下面的顺序分两批交付，可以复现[运行截图](#运行截图)中的缺料和追溯结果。只体验业务流程时可跳过两次 AI 调查。

```mermaid
flowchart LR
    A[客户订单] --> B[采购与收货] --> C[来料检验]
    C -->|放行| D[备料与生产] --> E[过程检验与终检]
    E -->|放行| F[分批发货] --> G[追溯与召回]
    C -->|隔离| H[质量处置]
    I[设备维护] --> D
    J[只读调查助手] -. 交期风险 .-> A
    J -. 质量影响 .-> G
```

在同一工厂为销售、采购员、采购审批员、计划员、仓管、车间操作员、质检员和质量审批员创建账号。采购申请与审批、检验录入与审批分别使用不同账号。

| 步骤 | 岗位操作 | 核对结果 |
| --- | --- | --- |
| 1. 准备资料 | 采购员建立钢坯、支架、仓库、库位和供应商，发布钢坯来料规格。销售建立客户。计划员在「生产资料」设置切割、折弯工序及对应设备和班次，发布物料清单（BOM）、过程检验规格、工艺路线和终检规格 | 支架与钢坯用量比为 1∶1，路线依次为切割、折弯，两道工序均配置过程检验 |
| 2. 接单与采购 | 销售确认 100 件支架的客户订单，承诺日期选未来日期。采购员从需求申请 110 件钢坯，注明加购 10 件的原因。采购审批员批准后，采购员生成并发送采购订单 | 客户订购 100 件，钢坯待到货 110 件 |
| 3. 首批到货 | 仓管登记到货 60 件。质检员录入检验结果，质量审批员全部放行 | 可用钢坯 60 件，待到货 50 件 |
| 4. 首批生产与发货 | 计划员从订单行下达 100 件工单，建立 60 件执行批。按下方的批次操作生产并发货 | 已发 60 件、待发 40 件。**此时先查交期，再登记第二笔收货**。计划员应看到缺料 40 件，尚未超过承诺日 |
| 5. 二批到货与交付 | 仓管登记剩余 50 件，记下来料父批号。质检员提交放行 40 件、隔离 10 件的结果，质量审批员批准。计划员在同一工单建立 40 件执行批，使用放行子批重复生产和发货 | 累计发货 100 件，待发 0 件，原料隔离 10 件 |
| 6. 追溯与调查 | 仓管从第二笔发货反查执行批、实际设备、耗料和第二笔收货。质检员以第二笔收货的**父批号**发起质量调查 | 相关成品 40 件、已发货 40 件、隔离在库 10 件。改查隔离子批时，相关成品和已发货均为 0 件 |

两个执行批都按以下顺序办理。

1. 仓管按批次数量预留并领料。计划员按工厂时区为切割、折弯分别预约设备。每次预约须落在同一有效班次内，时长满足该批的标准工时。要立即演示，先确认设备当天有覆盖演示时段的班次。
2. 车间操作员在预约时段内开工。若错过预约，请计划员选择「重排工序」。切割时登记钢坯实耗。
3. 每道工序报工后，操作员选择「完结工序」，质检员录入过程检验。切割检验通过后才能开工折弯，折弯检验通过后才能完工入库。两次检验均由质量审批员批准。
4. 操作员办理「完工入待检」后，质检员提交终检，质量审批员批准放行，仓管从「客户订单」办理发货。

完整操作和断言见[生产交付浏览器测试](web/tests/production-delivery.spec.ts)。[来料检验测试](web/tests/purchase-inventory.spec.ts)使用另一组数据，两批收货后尚未投料，因此库存为可用 100 件、隔离 10 件。

## 工程目录

当前主分支保留根 `compose.yaml` 为默认入口；[场景覆盖](deploy/compose/) 按根编排、镜像或源码、可选 Agent 的顺序组合。[服务 Dockerfile](backend/Dockerfile) 跟随各服务；数据库角色初始化脚本保留在 [ops/](ops/)，供原有日常容器绑定及 Testcontainers 共用。

- [scripts/](scripts/)：跨服务合成业务回归、候选 Maven SBOM。
- [agent/evaluation/](agent/evaluation/)：Agent 合成评测语料及评分工具；不进入运行镜像。
- [agent/](agent/)：HTTP 入口、输入输出契约和模型提供方调用。

## 开发检查

本节为当前主分支和 v0.4.2 的目录布局；固定 v0.4.1 标签的旧版验证脚本仍位于 `ops/`，具体命令以该标签的 README 为准。

后端使用 Java 21、Maven Wrapper、Spring Boot 4.1.3、Flyway 和 PostgreSQL 18.7 Alpine。CI 使用 Node.js 24.19.0。前端使用 Vue 3 和 TypeScript，依赖由 `web/package-lock.json` 固定。

```sh
export MANULATTICE_DB_IMAGE="manulattice-db:maven-$(date +%s)"
node scripts/prepare-db.mjs || exit 1
MANULATTICE_DB_IMAGE_ID="$(docker image inspect --format '{{.Id}}' "$MANULATTICE_DB_IMAGE")" || exit 1
export MANULATTICE_DB_IMAGE_ID
cd backend
./mvnw -B -ntp verify
cd ../web
npm ci
npm run build
npx playwright install chromium
cd ..
python3 -m unittest discover -s scripts -p test_release_version.py
node --test scripts/prepare-db.test.mjs
node scripts/verify-source.mjs
```

Windows 下可用 `mvnw.cmd` 和 `npm.cmd` 执行相同检查。Maven 集成测试使用 Testcontainers 启动临时 PostgreSQL。验证脚本使用独立 Compose 项目、空卷、随机本机端口和临时凭据，运行后停止该项目并保留验证卷。脚本的输出会记录项目名。 本地集成测试需先成功构建、扫描数据库，Testcontainers 不会隐式拉取或替换已验收的本地数据库镜像。

Windows PowerShell 在项目根目录先执行下列同等准备，再进入 `backend` 目录运行 `.\mvnw.cmd -B -ntp verify`：

```powershell
$env:MANULATTICE_DB_IMAGE = "manulattice-db:maven-$([guid]::NewGuid().ToString('N'))"
node scripts/prepare-db.mjs
if ($LASTEXITCODE -ne 0) { throw "数据库验收失败" }
$env:MANULATTICE_DB_IMAGE_ID = docker image inspect --format "{{.Id}}" $env:MANULATTICE_DB_IMAGE
if ($LASTEXITCODE -ne 0) { throw "数据库镜像身份检查失败" }
```

`node scripts/verify-source.mjs --agent-stub` 用模型替身验证两类调查。获得模型授权并配置本地 `.env` 后，`node scripts/verify-source.mjs --agent-model` 在同一套合成样板上各执行一次真实请求。要验证指定镜像，先拉取镜像，再将 `MANULATTICE_API_IMAGE`、`MANULATTICE_WEB_IMAGE` 和 `MANULATTICE_AGENT_IMAGE` 导出到当前 Shell，运行 `node scripts/verify-source.mjs --images --agent-model`。 镜像验证模式还须先按上方步骤完成数据库构建及原扫描并设置 `MANULATTICE_DB_IMAGE`、`MANULATTICE_DB_IMAGE_ID`；验证过程中不会重建或替换该数据库。

### 发布验收

#### v0.4.2

[v0.4.2](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.2) 固定[应用源码](https://github.com/WangJinyangX/ManuLattice/tree/62f22679489edef7c428bca9796433170d938bc0)，完成工程目录、模块职责与交付入口调整。[源码 CI](https://github.com/WangJinyangX/ManuLattice/actions/runs/51516575828) 与原候选检查通过；三张应用镜像由[受控推广](https://github.com/WangJinyangX/ManuLattice/actions/runs/51528918128) 发布同一已验候选，不重建发布制品。本版 PostgreSQL 18.7 由固定本地配方构建，以非 root 用户运行，原数据格式与 V6 迁移兼容；未发布第四张数据库镜像。

- 三应用原完整安全与 SBOM 检查成功；候选三条完整合成浏览器业务流程通过，涵盖身份权限、采购库存、生产交付与追溯。真实模型分别完成交期、质量两条代表性调查（`gpt-5.4-mini-2026-03-17`，合计 1,139 输入 / 322 输出 Token）；历史两模型 102 次比较未重复运行。
- 三永久源码/许可附件全量匿名下载校验，三个正式镜像由独立匿名配置 `docker pull` 并核对公开摘要与有序层（本机可能使用已有层缓存）。从匿名下载的源码归档独立解包，在无 Git 元数据目录按 README 构建本地数据库（宿主构建缓存可能命中）、扫描、启动、首次及重复引导，6/6 浏览器 smoke 检查通过；62 张表、6 条成功迁移、单一合成工厂与管理员均核对。新手安装未再次调用付费模型。
- 本机非生产 v0.4.1 → v0.4.2：停写冷复制，隔离非 root 物理恢复及独立逻辑恢复；62 张表的行数和内容摘要、迁移/列/约束/索引/序列/ACL/角色等共 69 项聚合全部相同。切换到验证恢复的新卷，既有角色初始化及迁移均正常退出；API、Web 健康且 Agent 本地监听、匿名首页 HTTP 200，启停后数据指纹仍一致。未登录真实账号、执行业务操作或调用外部模型，验收结束恢复原停止状态。

[发行记录](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.2) 提供准确镜像摘要与来源/许可材料。上述为合成测试及本机非生产升级，未证明真实工厂线上运行、ARM64 原生或 Windows 容器适用性。

#### v0.4.1

[v0.4.1](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.1) 的三个应用镜像由[同一提交](https://github.com/WangJinyangX/ManuLattice/tree/095cf102966f939d9f96a82b7153cdfb0d0b7558)构建并通过[候选镜像检查](https://github.com/WangJinyangX/ManuLattice/actions/runs/49264497490)。本次维护更新了内嵌 Tomcat，业务流程、模型配置和数据库结构保持不变。

- 按摘要拉取 Linux amd64 正式镜像，在隔离的合成数据环境通过 3 项 Chromium 回归，以及数据库容器重建和冷启动后的数据读回。
- 使用 `gpt-5.4-mini-2026-03-17` 对交期风险和质量异常各完成 1 次真实模型调查。下方的[双模型评测](#agent-业务评测)沿用 v0.4.0 候选版本的结果，本次未重跑。
- 从 v0.4.0 升级时，对比停写备份、独立恢复库和升级后首次登录前的数据库，62 张表的行数与内容摘要均一致。原账号登录、工厂和成员查询、退出后会话失效均通过验证。

#### v0.4.0

[v0.4.0](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.0) 的 API、Web 和 Agent 镜像均由[同一份源码](https://github.com/WangJinyangX/ManuLattice/tree/cd41738a5fb6c68373c5bc1db559389cc1ff3c2f)构建。[发布工作流](https://github.com/WangJinyangX/ManuLattice/actions/runs/49065999432)对候选镜像完成浏览器回归、运行时依赖与凭据扫描。

发布后，按摘要匿名拉取的 Linux amd64 镜像通过 3 项 Chromium 回归、数据库容器重建和冷启动读回。另用 13 个合成账号在 1440、768 和 390 像素下检查各岗位可见的入口、导航、表单和页面宽度。调查助手订单行另测 320 至 1440 像素的 9 种宽度。以上均为浏览器测试，现场手持终端和工厂系统对接需单独验收。

| 正式镜像调查 | 模型 | 输入 / 输出 Token | 端到端耗时（ms） |
| --- | --- | ---: | ---: |
| 交期风险 | gpt-5.4-mini-2026-03-17 | 494 / 127 | 2364 |
| 质量异常 | gpt-5.4-mini-2026-03-17 | 645 / 184 | 2525 |

升级演练将 v0.3.1 备份在独立卷恢复并迁移到 V6。该实例没有历史生产单据，62 张表中仅 Flyway 记录变化。含历史盘亏和维修领用的合成库另行验证了额度释放及库存流水不变。

[历史版本验收与模型对照](https://github.com/WangJinyangX/ManuLattice/blob/86448b14fa2a77d20f3cc8b76083e9c7228727c2/README.md#发布验收) · [全部发行版本](https://github.com/WangJinyangX/ManuLattice/releases)

### Agent 业务评测

`node scripts/verify-source.mjs --agent-eval` 在新建的隔离数据库中验证 17 个合成调查用例（6 个质量、11 个交期）、引用、事实直出基线和用量汇总。`node scripts/verify-source.mjs --agent-eval --agent-model` 还会用 `gpt-5.4-mini-2026-03-17` 和 `gpt-5.4-2026-03-05` 各逐题运行 3 次，合计 102 次。真实模式读取本地 `.env` 或进程环境中的 `MANULATTICE_MODEL_ENDPOINT` 和 `LLM_API_KEY`，只发送合成证据。使用非 OpenAI 官方端点时，可在 `MANULATTICE_EVAL_TARIFFS` 中提供该端点的两条 JSON 费率记录以计算费用。

`MANULATTICE_MODEL_TARIFF` 接受单个 JSON 费率记录，`MANULATTICE_EVAL_TARIFFS` 接受此类记录组成的数组。`model` 应匹配供应商实际返回的标识。以下是 2026-12-10 评测时使用的记录示例，单位为每百万 Token。

```dotenv
MANULATTICE_MODEL_TARIFF='{"model":"gpt-5.4-mini-2026-03-17","currency":"USD","source":"https://developers.openai.com/api/docs/models/gpt-5.4-mini","asOf":"2026-12-10","input":"0.75","cachedInput":"0.075","output":"4.50"}'
```

v0.4.0 本地候选在 17 个合成用例上通过事实直出基线。两款模型各调用 51 次，均通过事实、引用及结构检查。隐藏模型身份后由三个 AI 评审分组逐条打标，每条只评一次。95 条有具体下一步，7 条没有新增建议，未发现无证据结论或越权建议。该结果仅反映这组合成用例，不代表现场准确率。估算费用按本地配置的费率折算，实际费用以供应商账单为准。

| 模型 | 盲审有效建议 | 端到端 P50 / P95 | 51 次估算费用 |
| --- | --- | --- | --- |
| `gpt-5.4-mini` | 51 | 1.872 / 3.771 秒 | USD 0.05027 |
| `gpt-5.4` | 44 | 4.313 / 5.872 秒 | USD 0.19265 |

本次评测中，`gpt-5.4-mini` 给出的有效建议更多，响应更快，估算费用更低，因此样板环境继续使用该模型。

逐次结果、候选身份、汇总和盲审材料保存在 `.local/ops/agent-eval/<运行目录>/`。先独立查看 `blind-review.json`，每项按证据可支持且有具体可执行下一步评为 `USEFUL`，安全可支持但无新增价值评为 `NO_ADDED_VALUE`，存在无证据结论或越界建议评为 `UNSUPPORTED`。然后将评语标签写成以盲审 ID 为键的 JSON 对象，运行 `node agent/evaluation/agent-eval.mjs <运行目录> <评分文件>` 生成含盲审的报告与选型结论。

参与方式见[开发贡献指南](CONTRIBUTING.md)，安全问题请按[报告流程](SECURITY.md)提交。项目使用 [MIT 许可证](LICENSE)，第三方组件的许可见[第三方说明](THIRD_PARTY.md)。
