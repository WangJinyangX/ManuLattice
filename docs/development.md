# 开发与验证

使用独立环境、合成业务和实际通过安全验收的确切数据库镜像。项目贡献边界见 [CONTRIBUTING.md](../CONTRIBUTING.md)。

## 开发检查

本节对应主线检出。数据库运行时的角色初始化脚本在 `deploy/postgres/`，本地镜像配方在 `deploy/docker/postgres/`。

后端使用 Java 21、Maven Wrapper、Spring Boot 4.1.3、Flyway 和 PostgreSQL 18.7 Alpine。CI 使用 Node.js 24.24.0。前端使用 Vue 3 和 TypeScript，依赖由 `web/package-lock.json` 固定。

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
python3 -m unittest discover -s scripts -p 'test_*.py'
node --test scripts/*.test.mjs agent/evaluation/*.test.mjs
node scripts/verify-source.mjs
```

Web 健康检查同时验证静态首页和仅容器回环地址开放的 API 就绪代理。该探针调用已有只读数据库迁移就绪接口，不创建用户会话；公开入口仍拒绝 /internal/ready。[Compose 显式更新依赖](https://docs.docker.com/compose/how-tos/startup-order/) API 时会刷新 Web 代理进程，不改变容器自动重启策略。镜像验收的合成 Agent 路径会实测 API 停止时静态页面仍可达而动态健康失败，以及依赖更新后恢复。已有镜像只做这项免费复验时使用 `node scripts/verify-source.mjs --images --agent-stub --cold-start-readiness`，不重复已验收的浏览器或真实模型试验。

Windows 下可用 `mvnw.cmd` 和 `npm.cmd` 执行相同检查。Maven 集成测试使用 Testcontainers 启动临时 PostgreSQL。验证脚本使用独立 Compose 项目、空卷、随机本机端口和临时凭据，完成冷启动读回后移除本次容器、网络、测试卷和临时构建标签。脚本只接受项目独占卷和网络，保留外部传入的已验收镜像。失败或正常中断也执行清理。强制终止时按日志中的项目名、实际挂载和标签核对残留，再精确处理。禁止套用日常卷映射。

本地集成测试需先成功构建、扫描数据库，Testcontainers 不会隐式拉取或替换已验收的本地数据库镜像。

Windows PowerShell 在项目根目录先执行下列同等准备，再进入 `backend` 目录运行 `.\mvnw.cmd -B -ntp verify`：

```powershell
$env:MANULATTICE_DB_IMAGE = "manulattice-db:maven-$([guid]::NewGuid().ToString('N'))"
node scripts/prepare-db.mjs
if ($LASTEXITCODE -ne 0) { throw "数据库验收失败" }
$env:MANULATTICE_DB_IMAGE_ID = docker image inspect --format "{{.Id}}" $env:MANULATTICE_DB_IMAGE
if ($LASTEXITCODE -ne 0) { throw "数据库镜像身份检查失败" }
```

若从源码构建 Agent（而非 --images），先按 [Agent 源码启动](agent.md) 的准备命令取得并校验同一维护 wheel 和对应源码/NOTICE，并设置 MANULATTICE_MAINTAINED_NATIVE_CONTEXT。已校验的本地目录可直接复用；仅构建 API/Web 或验证已有镜像无需获取这两件输入。

`node scripts/verify-source.mjs --agent-stub` 用模型替身验证两类调查。获得模型授权并配置本地 `.env` 后，`node scripts/verify-source.mjs --agent-model` 在同一套合成样板上各执行一次真实请求。要验证指定镜像，先拉取镜像，再将 `MANULATTICE_API_IMAGE`、`MANULATTICE_WEB_IMAGE` 和 `MANULATTICE_AGENT_IMAGE` 导出到当前 Shell，运行 `node scripts/verify-source.mjs --images --agent-model`。 镜像验证模式还须先按上方步骤完成数据库构建及原扫描并设置 `MANULATTICE_DB_IMAGE`、`MANULATTICE_DB_IMAGE_ID`；验证过程中不会重建或替换该数据库。

### 构建阶段与交付输入的对应关系

候选构建将 API 的 Maven 发行版及实际插件依赖、Web 开发依赖与裁剪后依赖、Agent 安装结果、数据库抓取和编译阶段分别导出，并绑定同次 BuildKit 配置与有序层。运行镜像没有因为审查而装入 Maven 或前端开发工具。原始基镜与阶段分别扫描；最终镜像通过不能代替中间层通过。

当 Buildx 仅返回 OCI 索引时，采集器从本次本地导出的索引逐级验证 linux/amd64 清单、配置原始字节和有序文件系统层；不把 Docker 默认显示的索引 ID 当作配置摘要。 完整镜像扫描之外，Maven 构建阶段实际解析的 POM（含父 POM 和 BOM）亦逐文件留存坐标与 SHA-256，用同一份公告库补查；未识别坐标、缺报告或任何级别的未处理发现均不会被计作通过。

逐项核对从构建阶段实际复制的 JAR、健康探针、前端产物与许可、Python 安装树和数据库辅助程序的内容摘要。完整报告由候选持有人受控保存；CI 的公开摘要不能代替本地保管的候选原件。若发现真实告警或有必需报告缺失，候选不能推广。

远端 `candidate-inspection` 始终只做预检（`promotionAllowed: false`），公开摘要只包含各扫描文件的摘要，不充当正式本地候选的原件。实际本地候选持有人在同次构建与扫描完成后执行 `python scripts/seal_stage_reports.py .local/release/stages/<run> <完整源码SHA> v<版本>`，留存私有包和回执；该步骤从已封存的包重新读取每份报告并逐字节核验，不重新构建。第二轮独审核对应用配置及有序层与待晋级归档相同，并把本次私有包与阶段索引摘要计入正式安全回执；不能接收另一台机器重建镜像的报告替代。

隔离测试实际使用的 Testcontainers 回收器以及用于生成报告的 Trivy 容器也属于验收工具，不是日常服务。固定官方镜像索引、Linux/amd64 清单及配置摘要，核对有序层，并从两个实际 Go 可执行文件读取版本和依赖与扫描清单交叉核验；缺少任一辅助对象的原件同样不能认定本候选扫描完整。

Windows 本机如要用已安装的 Edge 运行相同的隔离浏览器用例，可设 `MANULATTICE_E2E_CHANNEL=msedge`；不指定时仍使用 Playwright 配套 Chromium，CI 默认不变。该选项不用于下载镜像或制品。
