# 开发与验证

使用独立环境、合成业务和实际通过安全验收的确切数据库镜像。项目贡献边界见 [CONTRIBUTING.md](../CONTRIBUTING.md)。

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
python3 -m unittest discover -s scripts -p test_candidate_metadata.py
python3 -m unittest discover -s scripts -p test_release_version.py
node --test scripts/verify-web-sbom.test.mjs scripts/prepare-db.test.mjs scripts/report-image-identity.test.mjs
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
