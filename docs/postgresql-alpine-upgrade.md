# ManuLattice 数据库备份、迁移与回退

以下步骤适用于将 v0.3.0 的 Trixie 数据库迁至 Alpine，也适用于从 v0.3.1 Alpine 升级到 v0.4.x 时保留原 V5 卷。新安装可直接按 [正式版安装](deployment.md#运行发布版) 启动。

| 来源 | 默认卷 | 切换时注意 |
| --- | --- | --- |
| v0.3.0 Trixie | `<项目名>_database` | 逻辑导出后恢复到新的 Alpine 卷，在目标系统重建索引 |
| v0.3.1 Alpine | `<项目名>_database_alpine` | 与 v0.4.x 同名。保留 V5 原卷时必须指定另一个目标卷 |
| v0.4.3 Alpine | 以现有 Compose 项目实际挂载为准 | 升级到 v0.5.0 时仍为 V6，无新迁移。仍需先在独立空卷验证恢复；不得删除日常卷 |

迁移期间保留旧卷、Compose 文件、镜像引用和私有配置。以下示例假设原项目名为 `manulattice`，演练项目名为 `manulattice-restore`。按实际安装替换，确认演练项目和目标卷未被使用。

## 导出

在旧版本的检出目录中操作，沿用原项目名、环境文件和 Compose 参数。停写期间关闭 Web、API、调查服务及其他写入方，只启动旧数据库服务。以下示例使用旧标签的基础镜像配置，按原部署附加已有的覆盖文件；若来源检出采用 v0.4.2 或当前主线布局，请把示例中的 `compose.images.yaml` 替换为实际的 `deploy/compose/compose.images.yaml`。

```sh
docker compose -p manulattice -f compose.yaml -f compose.images.yaml stop
docker compose -p manulattice -f compose.yaml -f compose.images.yaml up -d --no-deps --wait db
docker compose -p manulattice -f compose.yaml -f compose.images.yaml exec -T db pg_dump -U manulattice_ops -d manulattice -Fc -f /tmp/manulattice-upgrade.dump
docker compose -p manulattice -f compose.yaml -f compose.images.yaml cp db:/tmp/manulattice-upgrade.dump /secure/backup/manulattice-upgrade.dump
docker compose -p manulattice -f compose.yaml -f compose.images.yaml stop db
```

将 `/secure/backup` 换成有访问限制的宿主目录。核对备份摘要，保留旧实例的数据库凭据。

## 恢复与切换

下列目标恢复与切换示例采用当前主分支目录布局；使用旧标签作为目标时，按该标签的目录将 `deploy/compose/compose.images.yaml` 改回 `compose.images.yaml`。

先在目标版本的检出中使用独立 Compose 项目名、空数据库卷和空闲 Web 端口验证恢复。当前数据库与角色初始化容器使用 UID/GID 70；按 [口令文件说明](deployment.md#配置) 保证对应文件可读，不扩大访问权限。已有其他 UID 的旧数据目录必须逻辑恢复到新卷，不对原卷强行修改所有权。配置数据库口令和目标应用镜像后，只启动数据库并创建应用角色。导入完成后再启动整套服务。此时 Flyway 会执行尚未应用的迁移，直至 V6。

数据库构建成功才允许恢复后续步骤；若失败，不得用残留旧标签启动。PowerShell 中分行执行构建命令后立即检查 `$LASTEXITCODE`，非零时 `throw` 并停止。

```sh
docker compose -p manulattice-restore -f compose.yaml -f deploy/compose/compose.images.yaml build db && \
docker compose -p manulattice-restore -f compose.yaml -f deploy/compose/compose.images.yaml up -d --no-build --wait db
docker compose -p manulattice-restore -f compose.yaml -f deploy/compose/compose.images.yaml run --rm --no-deps db-init
python3 -c 'import subprocess,sys; subprocess.run(sys.argv[2:], stdin=open(sys.argv[1], "rb"), check=True)' /secure/backup/manulattice-upgrade.dump docker compose -p manulattice-restore -f compose.yaml -f deploy/compose/compose.images.yaml exec -T db pg_restore -U manulattice_ops -d manulattice --format=custom --clean --if-exists --single-transaction --exit-on-error
docker compose -p manulattice-restore -f compose.yaml -f deploy/compose/compose.images.yaml up -d --no-build --wait
```

使用 Python 3 将宿主受限备份以二进制标准输入传给容器的 `pg_restore`，避免复制成容器 root 拥有的文件或放宽原备份权限；Windows PowerShell 5.1 同样可以此方式执行（使用 `python` 并替换备份路径）。必须确认该恢复命令退出码为 0 才继续启动；非零时停止并排查。

`--clean` 用于替换初始化任务预建的空 `app` schema，以上恢复命令仅用于新建的目标数据库。核对 Flyway V6、原账号登录、关键业务记录、文本排序和搜索。用演练项目的相同参数执行 `stop`。若演练后恢复了业务写入，正式切换前必须再次停写并重新导出最新备份。

### 正式切换

沿用原项目名，在新检出中创建本地覆盖文件 `compose.upgrade.yaml`。将示例卷名替换为本次安装独有、尚未使用的名称。若已有其他覆盖文件指定卷名，将此文件放在最后。

```yaml
volumes:
  database_alpine:
    name: manulattice_database_v040_new
```

先用目标配置检查实际卷名。下面用 Python 3 从 Compose 解析结果中只取出卷名（Windows 可将 `python3` 换成 `python`）。第一条命令应显示新卷名，第二条应明确报告该卷不存在。若卷名不符、卷已存在或无法连接 Docker，先核实原因，勿执行恢复命令。

```sh
docker compose -p manulattice -f compose.yaml -f deploy/compose/compose.images.yaml -f compose.upgrade.yaml config --format json | python3 -c 'import json,sys; print(json.load(sys.stdin)["volumes"]["database_alpine"]["name"])'
docker volume inspect manulattice_database_v040_new
```

按上面的恢复命令依次操作，将 `-p manulattice-restore` 换成原项目名，并在每条命令的 Compose 文件列表末尾追加 `-f compose.upgrade.yaml`。使用正式端口和停写后的备份，按原部署附加可选 Agent 等配置。复核数据后再开放写入。**后续启动、停止和维护都要沿用新卷覆盖文件**，避免下次启动迁移了保留的原卷。

### 回退

先停写，备份 V6 库并核对切换后新增的记录，再停止新版服务。使用旧版检出、原镜像、原配置和未迁移的旧卷启动，移除本次切换新增的覆盖参数。若原卷已就地升级，使用旧版配置将升级前备份恢复到另一个空卷，核对版本再启动旧应用。旧卷和升级前备份均不包含切换后新增的记录。
