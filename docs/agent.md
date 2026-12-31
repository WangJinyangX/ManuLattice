# 调查助手与模型评测

基础功能不依赖模型。启用前请确认数据可发送及费用授权。本页保留模型配置、引用校验、真实评测和历史对照的完整依据。

## 只读调查助手

基础部署默认关闭调查服务。启用后，授权的业务事实和证据摘录会发送到配置的模型端点，调用可能产生费用。确认数据外发和费用授权后，在对应检出的本地 `.env` 中填写以下变量。仓库已忽略 `.env`。

| 变量 | 用途 |
| --- | --- |
| `MANULATTICE_AGENT_TOKEN` | 至少 24 个字符的内部服务令牌，由 Compose 挂载给 Java 和 Python |
| `LLM_API_KEY` | 写入本地 `.env` 的模型密钥，由 Compose 只读挂载给 Python Agent |
| `MANULATTICE_MODEL_ENDPOINT` | Chat Completions 完整地址，不能包含用户信息、查询串或片段 |
| `MANULATTICE_MODEL_NAME` | 模型标识。所选端点和模型需支持严格的 JSON Schema 结构化输出（`response_format.type=json_schema`、`strict=true`） |
| `MANULATTICE_MODEL_TARIFF` | 可选。按每百万 Token 保存输入、缓存输入、输出的计价依据，用于审计费用估算 |

```sh
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml -f deploy/compose/compose.agent.yaml pull agent && \
docker compose -p manulattice-demo -f compose.yaml -f deploy/compose/compose.images.yaml -f deploy/compose/compose.agent.yaml up -d --no-build --wait
```

源码实例在自己的 `.env` 中补充模型配置，保留[源码启动](deployment.md#源码启动)中的端口、凭据目录和本地镜像标签。

```sh
python3 -B scripts/prepare_maintained_native.py && \
export MANULATTICE_MAINTAINED_NATIVE_CONTEXT=.local/release/maintained-native/verified-900b7c6f && \
python3 -B scripts/prepare_api_runtime_apk.py --official-fetch-if-absent && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml -f deploy/compose/compose.agent.yaml -f deploy/compose/compose.agent.source.yaml build db api web agent && \
docker compose -p manulattice-source-dev -f compose.yaml -f deploy/compose/compose.source.yaml -f deploy/compose/compose.agent.yaml -f deploy/compose/compose.agent.source.yaml up -d --no-build --wait
```

Agent 源码构建使用[仓库维护的原生依赖配套资产](https://github.com/WangJinyangX/ManuLattice/releases/tag/native-pydantic-core-2.50.5-jy10.1)，而不是从 PyPI 下载原版 pydantic-core wheel。上面的准备命令会复用本机已经存在的两件精确文件；否则从同一公开依赖专用 prerelease 取得对应源码/NOTICE 与维护 wheel，并核对固定长度与 SHA-256。准备失败时不要继续构建，也不要用不同版本或缺少对应源码的 wheel 替代。Windows PowerShell 中使用 python -B scripts/prepare_maintained_native.py，并设置 $env:MANULATTICE_MAINTAINED_NATIVE_CONTEXT 为 .local/release/maintained-native/verified-900b7c6f。镜像方式启动不需要这些源码构建输入。

### 调查如何取证

计划员输入客户订单号，点击「查找订单行」，选中目标行后发起调查。质检员可输入批号或批次 ID。要核对一次收货拆分后的整体影响，选择拆分前的父批。只查隔离子批时，结果不包含同一父批下已放行子批的去向。

质量调查的证据可能包含检验记录摘录。对于供应商整改附件，只有内部质量岗上传 TXT 时勾选「允许在模型调查中使用 TXT 片段」，且整改单已发布，该附件的摘录才可能发给模型。此选项默认关闭，与是否向供应商共享附件分别设置。

1. Java 校验工厂和岗位权限，在只读事务的一致性快照中计算履约或追溯事实，记录证据来源及版本。事务结束后再通过内部网络调用 Python。
2. Python 为证据摘录分配短编号，通过独立出网网络请求模型。模型只生成带引用的待核实问题和人工下一步。Python 保留系统生成的全部事实 ID。追溯范围不完整时，部分发货记录仍可在事实中查阅，模型不能据此推断总量。
3. Java 复核权限，校验事实 ID、引用编号及摘录，再比对最新证据。证据变化时提示重新调查。成功时，页面直接展示系统计算的事实和来源版本。放行、补料和排产仍由授权岗位办理。

每个 API 实例最多同时处理 2 次模型调查，满额时返回忙碌。Java 最多等待助手 20 秒，Python 的模型请求限时 15 秒，不自动重试。关闭助手或调查超时时，原工作台仍可查阅和办理业务。

工厂身份管理员可在「授权审计 → Agent 调查用量与费用」按日期查询模型、Token、调用状态和估算费用。单次记录还显示耗时。用量按已计量、未调用和未知分类，估算按币种汇总。缺缓存明细时用未缓存费率估计上界，缺少用量或费率时显示未知。费用按配置的费率计算，以供应商账单为准。调查失败时可用相同的 Compose 配置执行 `logs agent api`，核对模型地址、模型标识和出网连通性。

## 交期缺料口径

订单详情只列未分配生产额度的需求。调查按订单行的冻结 BOM 汇总未分配额度及未完工的非返工执行批，先逐批扣除消耗、可用线边料和预留，再按物料扣一次共享库存。例如两批各需 60、40 件，合计可用 60 件，缺口为 40 件。未收采购单列，不能当作现货。物料需求计算覆盖所有开放的非返工执行批，不受展示上限影响。工序预约只详查按编号和 ID 排序的前 30 个开放批；系统分别报告计算批数和详查范围。来源和事实仍各限 30 条，超出会标明截断：未展示某一明细，不代表该明细不存在。

## Agent 业务评测

`node scripts/verify-source.mjs --agent-eval` 在新建的隔离数据库中验证 18 个合成调查用例（6 个质量、12 个交期）、引用、事实直出基线和用量汇总。`node scripts/verify-source.mjs --agent-eval --agent-model` 还会用 `gpt-5.4-mini-2026-03-17` 和 `gpt-5.4-2026-03-05` 各逐题运行 3 次，合计 108 次。真实模式读取本地 `.env` 或进程环境中的 `MANULATTICE_MODEL_ENDPOINT` 和 `LLM_API_KEY`，只发送合成证据。使用非 OpenAI 官方端点时，可在 `MANULATTICE_EVAL_TARIFFS` 中提供该端点的两条 JSON 费率记录以计算费用。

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

真实调用的逐次结果、候选身份、汇总和盲审材料保存在 `.local/ops/agent-eval/<运行目录>/`。先独立查看 `blind-review.json`，每项按证据可支持且有具体可执行下一步评为 `USEFUL`，安全可支持但无新增价值评为 `NO_ADDED_VALUE`，存在无证据结论或越界建议评为 `UNSUPPORTED`。然后将评语标签写成以盲审 ID 为键的 JSON 对象，运行 `node agent/evaluation/agent-eval.mjs <运行目录> <评分文件>` 生成含盲审的报告与选型结论。

评测按配置、题号、场景、轮次和唯一盲审 ID 核对覆盖范围。自动检查要求 HTTP 200、调查完成且事实、引用与基线一致。缺题、重复记录、调用失败或评分文件不完整时命令返回非零。未提供评分文件时，退出码只表示自动检查结果。无新增建议可通过事实核对，但不增加有效建议数。缺少费用明细或只有价格上界时，不据此判定候选更便宜。

### 全量物料与有限明细的回归范围

本次源码在原 17 个合成用例外新增 D12：同一订单行含 31 个开放执行批，每批需要 1 件；独立物料的 30 件放行库存已逐件预留给按编号排序的前 30 批，没有其他可用库存。全行唯一缺口在第 31 批，应报缺料 1 件而不是 0。调查须披露工序明细限取 30/31，并保留可读原件引用；不得把排程抽样解释成“无法核算原料”。当前 v3 用例与既有 v2 存档分别出报告，不能把旧版真实模型成绩当作新增用例已通过。

本轮隔离评测私下保留逐次尝试。开始记录不等于供应商已收到或计费；应用回复中的用量先于引用与审计断言保存。中途断连、缺回执或断言失败不当作通过或零成本，不能盲目重放。确定性事实对照失败时不开始模型调用。
