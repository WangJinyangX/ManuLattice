# 部署、升级与恢复

本页包含正式版安装、源码构建和已有环境升级。新安装优先使用同一正式版本的应用镜像，已有实例先验证备份与恢复。

[正式发行](https://github.com/WangJinyangX/ManuLattice/releases/latest) · [镜像 Packages](https://github.com/WangJinyangX/ManuLattice/packages) · [首页](../README.md)

## 运行发布版

### 前置条件

本版适用于本地开发和合成数据演示。只体验业务流程时，按下文启动预构建镜像即可，无需模型密钥。要调查交期或质量异常，再[启用只读调查助手](agent.md#只读调查助手)。

准备 Git、Docker Engine 和 Compose v2（`docker compose`），并确保可访问 GHCR 和 Docker Hub。目标环境为 Windows x64 Docker Desktop 和 Ubuntu x64 CI 的 Linux amd64 容器；ARM64 原生运行和 Windows 容器尚未验收。

### 配置

[v0.4.3 正式发行](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.3) 发布后提供 API、Web、Agent 三张应用镜像以及对应源码和第三方许可材料。发行标签固定应用源码与部署文件；本版编排覆盖文件位于 `deploy/compose/`。按摘要部署时，将下文的 `:v0.4.3` 替换为发行记录中的 `@sha256:…`。若使用历史 [v0.4.1](https://github.com/WangJinyangX/ManuLattice/blob/095cf102966f939d9f96a82b7153cdfb0d0b7558/README.md)，请按该版本自身的根目录编排、发布摘要和镜像地址操作。

```sh
git clone --branch v0.4.3 https://github.com/WangJinyangX/ManuLattice.git
cd ManuLattice
```

也可使用对应正式 Release 的源码归档，并在解压后的项目根目录执行。数据库仍为 PostgreSQL 18.7 Alpine，使用 [固定本地构建配方](../deploy/docker/postgres/Dockerfile) 和 [官方输入锁](../deploy/docker/postgres/inputs.lock.tsv)，不依赖 `.git`。首次构建需要访问配方列出的官方站点；下载及校验失败时不会继续使用未经验证的数据库依赖。GHCR 只发布 API、Web 和可选 Agent 三个应用镜像，数据库由本机 Compose 单独构建，不从 GHCR 拉取第四个项目镜像。

复制 `.env.example` 为 `.env`。默认 `MANULATTICE_SECRET_DIR=../manulattice-secrets`，可按需改为 Docker 可读的宿主目录。`MANULATTICE_PORT` 默认 `8085`，被占用时可改用空闲端口。加入以下镜像引用。

```dotenv
MANULATTICE_API_IMAGE=ghcr.io/wangjinyangx/manulattice-api:v0.4.3
MANULATTICE_WEB_IMAGE=ghcr.io/wangjinyangx/manulattice-web:v0.4.3
MANULATTICE_AGENT_IMAGE=ghcr.io/wangjinyangx/manulattice-agent:v0.4.3
```

在仓库外创建一个仅安装者可访问的 `manulattice-secrets` 目录。将 PostgreSQL 运维、迁移、应用的三个独立口令分别保存为 `db-ops`、`db-migrate`、`db-app`，将初始管理员口令保存为 `bootstrap-password`。每个文件使用 UTF-8，无 BOM 和末尾换行。管理员口令至少 12 个字符且 UTF-8 编码后最多 72 字节。Linux 宿主可将父目录设为 `0700`。数据库与 `db-init` 以 UID/GID 70 运行，API、迁移和引导以 UID/GID 10001 运行；只给实际读取该口令的容器 UID 在对应文件上的读取权限（例如使用宿主文件 ACL），不要为解决权限问题将所有口令设为全局可读。具体为：`db-ops` 供 UID 70 读取，`db-migrate`、`db-app` 供 UID 70 和 10001 读取，`bootstrap-password` 供 UID 10001 读取。Windows 下使用受限用户目录，确认 Docker Desktop 可将相应只读文件交给非 root 容器。

### 启动

命令中的 `-p manulattice-demo` 为这次安装指定独立的 Compose 项目和数据库卷。已有实例请先阅读[升级与回退](#升级与回退)，确认目标卷后再启动。

```sh
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml build db && \
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml pull api web && \
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml up -d --no-build --wait
```

普通使用者通过固定配方验证官方输入摘要、APK 签名和实际构建的 gosu 二进制，无需为启动再安装 Node.js 或单独运行扫描器。发布及项目验收还必须通过原完整数据库安全扫描（见[开发检查](development.md#开发检查)），本机也可按该步骤独立验证。若构建或拉取失败，不得使用可能残留的本地标签继续启动。上述及后续 Bash 启动命令用 `&&` 在失败时停止；Windows PowerShell 5.1 可按下列等同方式执行，每次构建或拉取后检查退出码：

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

使用 `east-admin` 和引导文件中的口令登录。引导只创建工厂和身份管理员，不预置业务单据。进入「成员管理」创建岗位账号，再按[合成订单样板](demo-workflow.md#合成订单样板)体验采购与交付。使用相同工厂代码、名称、时区和管理员用户名重复引导会保留原有口令及权限。安装另一个工厂时，指定新厂代码、名称、时区和未占用的管理员用户名。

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

**从 v0.4.3 升到 v0.5.0**：等 v0.5.0 在正式发行页可见后再操作，不要把分支镜像当正式版。这次更改的是交期调查的计算范围：同一订单行的全部开放普通批次参与缺料计算，明细仍最多展示 30 个。既有 Flyway V6、角色和卷布局不变，无需重置数据库。保留原项目名、卷与网络映射、挂载、镜像摘要及启停状态。在停写点先备份并恢复到独立空卷，比较表和业务记录指纹，再验证原版本可用这份恢复数据启动；通过后才切换日常环境。按同版发行摘要拉取 API、Web、Agent，数据库从该标签的配方构建。用隔离合成订单验证「31 个批次里仅最后一个缺料」，不要在日常数据里造单。切换后读回原工厂、成员关系、迁移记录及业务指纹；若验证失败而实际产生了新写入，先保全新数据，再用退回计划恢复，不能以旧快照覆盖新写入。只在复验通过后退役本轮临时恢复卷和备份。

**从 v0.4.2 升级到 v0.4.3**。角色初始化文件从 `ops/` 移至 [deploy/postgres/](../deploy/postgres/)，容器内仍挂载到 `/provision`。使用自定义挂载时同步更换宿主路径，并重建 `db-init` 容器。两版均使用 PostgreSQL 18.7 Alpine 与 Flyway V6；本次源码没有新增或改写迁移。先停写并备份，在独立空卷验证恢复。保留原 Compose 项目名、卷映射、凭据、挂载及旧镜像引用，使用新检出的 `deploy/compose/` 覆盖文件和同一组新应用镜像。正式镜像仅在发布后拉取。核对登录、原工厂和业务记录后恢复写入；回退前保全新增数据，按原 v0.4.2 配置及已验证的备份/卷恢复。尚未完成实际升级验收时不要在日常实例直接切换。

使用新编排之前先构建本地数据库镜像，并按照隔离恢复结果验证新旧卷兼容性。数据库进程不再依赖 root 初始化权限；已有 Alpine 数据目录须由 UID 70 拥有并保持其 PostgreSQL 所需的受限权限。不同 UID 的旧数据卷（例如 Trixie）应按下文逻辑恢复到独立新卷，不在原卷上强行变更所有权。不要将 `docker compose pull` 的默认行为用于本地数据库服务；仅拉取三个正式应用镜像。

**从 v0.4.0 或 v0.4.1 升级**。历史 v0.4.1 将 API 内嵌的 Tomcat 更新至 11.0.30，仍使用 Flyway V6；可先依据 [v0.4.1 的升级说明](https://github.com/WangJinyangX/ManuLattice/blob/095cf102966f939d9f96a82b7153cdfb0d0b7558/README.md#升级与回退) 完成已验证的旧版迁移，再按上面的步骤准备 v0.4.3。

**从 v0.3.1 升级**。v0.4.3 需要 Flyway V6。**v0.3.1 与 v0.4.x 的 Alpine 配置默认使用同名卷 `<项目名>_database_alpine`。** 更换镜像并沿用原项目名和默认配置，会直接迁移原卷。升级前先停写并备份，在独立空卷验证恢复，保留旧版镜像引用、配置和凭据。

- **推荐用新卷升级**。按[数据库恢复与切换步骤](postgresql-alpine-upgrade.md#恢复与切换)将备份恢复到新卷，让目标 v0.4.3 在新卷执行迁移。原卷保持 V5，可用于回退。
- **原卷就地升级**。确认备份可恢复后，用原项目名和原卷启动目标 v0.4.3。该卷迁移后已是 V6，回退时须把升级前备份恢复到另一空卷。

迁移会补回未关闭工单上历史盘亏和维修领用占用的成品额度，并使已结束执行批的待审异常申请失效。恢复写入前核对工单额度、库存流水、成员和异常单。回退时先停写，保全并核对升级后的新增数据，再用 v0.3.1 镜像连接经确认的 V5 库。不要让旧应用连接已迁移的 V6 库。

报表 API 的 `incoming` 改为按基础单位分组的数组，每项含 `unit`、`numerator`、`denominator`。订单行的 `pending` 表示仍需发货量，`shortfall` 表示短交结清的未履约量。Web 和 API 需一起升级。

已有 Trixie 实例按[数据库迁移与回退步骤](postgresql-alpine-upgrade.md)将备份恢复到新卷，再启动目标 v0.4.3。新配置使用 PostgreSQL 18.7 Alpine 和独立的 `<项目名>_database_alpine` 卷。切换前核对原账号、Flyway 版本和关键业务数据，并保留原 Trixie 卷与启动配置用于回退。

从 v0.1.0 升级时，可先参考 [v0.3.0 的升级说明](https://github.com/WangJinyangX/ManuLattice/blob/8f7c6689d4e0d65362bee39e44071ec2be55b5ee/README.md#升级与回退)完成 Flyway V5 迁移。已启用调查助手的较早版本，请将内部令牌和模型密钥放在本地 `.env` 的 `MANULATTICE_AGENT_TOKEN` 和 `LLM_API_KEY`。

[v0.4.3 发布页](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.3) 公布三镜像不可变摘要及三个永久附件：`ManuLattice-v0.4.3-source.tar.gz`、`ManuLattice-v0.4.3-third-party-sources-notices.tar.gz`、`SHA256SUMS`。核对 `SHA256SUMS` 中两份归档的 SHA-256；第三方归档内 `COMPONENTS.json` 对应发行源码、镜像配置及有序层身份、组件来源与许可。Web 生产 SPDX 清单位于 Web 镜像内的 `/usr/share/licenses/manulattice/web-production.spdx.json`；检查结果以对应发行记录为准。不要用旧版附件证明本版。历史 [v0.4.1 发布页](https://github.com/WangJinyangX/ManuLattice/releases/tag/v0.4.1) 的补充 Web 生产清单 SHA-256 见发布说明，原 `SHA256SUMS` 未收录它；原始 `web-npm.spdx.json` 遗漏 Vue 等依赖，只供追溯。

## 源码启动

沿用上面的前置条件，Compose 还需支持 `build.additional_contexts`。下面从主分支构建 API 和 Web 镜像；需要复现已公开版本时，在发行页确认标签存在后，将 `main` 换成该固定标签（本版布局对应 v0.4.3）。旧标签按其自己的 README 操作。以下覆盖文件均在 `deploy/compose/`，运行目录仍为检出根目录。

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

源码构建如需减少 Docker 内重复访问 npm 仓库，可先在项目根目录使用 Node.js 24.24.0 执行 `node web/npm-materials.mjs prepare`。它根据同一锁文件从官方 npm 仓库取得 Linux amd64/glibc 所需的公开原包并逐件检查摘要，原包仅存于被 Git 忽略的 `web/.npm-materials/`。未预取时仍支持 Docker 构建内从同一官方来源取得材料。构建继续执行标准 npm 安装、生命周期和清点；在线依赖审计单独运行。正式镜像安装无需此步骤。

后端源码构建默认仍经 Maven Central 等官方仓库正常解析。已验证的同一 POM 的精确公开 JAR 可单独放入 Git 忽略的 `backend/.maven-materials/`（文件名为对应锁中 SHA256 加 `.jar`）；只有锁内完整原包集合和大小、SHA1、SHA256、CRC 全部吻合才允许预填充构建内的独立 Maven 仓库。正常 Maven 打包、实际依赖清单及阶段扫描仍继续，正式镜像安装无需此目录。

API 源码构建先准备 [固定的 Alpine SQLite 公共 APK](../backend/docker/api-runtime-sqlite-lock.json)。已有同一份官方原包时，可先执行 `python -B scripts/prepare_api_runtime_apk.py --from-local <APK文件路径>`；以下命令仅在精确原包尚未预置时从唯一锁定的官方地址获取，版本或摘要不符即停止。发布镜像安装不需要此步骤。

```sh
python3 -B scripts/prepare_api_runtime_apk.py --official-fetch-if-absent && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml build db api web && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml up -d --no-build --wait && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml run --rm --no-deps bootstrap bootstrap east East-Factory Asia/Shanghai east-admin
```

打开 [http://127.0.0.1:8086](http://127.0.0.1:8086)，使用 `east-admin` 和引导口令登录。排查和停止命令沿用[常见问题](#常见问题)的步骤，使用本节的项目名和配置文件。
