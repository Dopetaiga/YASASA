## ADDED Requirements

### Requirement: 评测对比的运行条件和用量来源
显式选择运行诊断时，系统 MUST 沿用 `runtime_diagnostics.json` 1.0 白名单与发布约定，以 `kind="eval"` 给出每条已执行基线的对比来源。独立记录不进入冻结的样本、指标、基线、评测或进化对象。以基线执行区间的差量统计，不将累计值相加，不修改评分、共享预算或离线锁。

#### Scenario: 基线记录完整往返
- **WHEN** 对未载入 benchmark manifest、零请求且无可用模型的基线严格往返下例 `comparisons[]` 元素
- **THEN** 所有键必填，`baseline` 沿用六种合法名称，`workload_hash`、`config_hash`、`routes_hash` 为规范化工作负载、有效公开配置与实际模型路由的 SHA-256 小写十六进制，缺失时才为 null。布局为 `legacy|stable`，复用与笔记为布尔，缓存初态为 `cold|warm|unknown`，来源沿用顶层四种值。其余为非负整数，只有无有效缓存实报时 `cached_tokens` 为 null。载入 manifest 后即使 `pure_yasa_default` 没有模型也必须填 `workload_hash`，仅缺少 manifest 时该值为 null

```json
{
  "baseline":"pure_yasa_default","workload_hash":null,"config_hash":null,
  "routes_hash":null,"layout":"legacy","reuse":false,"notes":false,
  "cache_state":"unknown","usage_status":"none","requests":0,"retries":0,
  "result_hits":0,"result_misses":0,"physical_reads":0,"bytes_read":0,
  "read_hits":0,"observation_hits":0,"known_cache_requests":0,"cached_tokens":null
}
```

#### Scenario: 基线区间独立计数
- **WHEN** 两条基线共享网关，首条发生一次失败重试和一次 schema 修复，第二条没有请求
- **THEN** `RunBudgetLedger` 按结算事件的 `is_retry` 与 `cached_tokens` 计算 `retries`、`known_cache_requests` 和缓存量差量，重试分别为 1、0。向 `AuditPipeline` 注入基线作用域计数回调，分别取 `physical_reads`、`bytes_read`、`read_hits`、`observation_hits` 差量，禁用复用也计实际读取。冻结 `RunTelemetry` 不变

#### Scenario: 缓存指标相互隔离
- **WHEN** 一条基线命中 1 次本地结果，实际读取 3 次，另外命中 2 次读取与 1 次观察，发送 2 次请求，其中仅一次实报缓存 0，下一基线不发请求
- **THEN** 第一条分别记录 1、3、2、1，缓存实报覆盖 1/2 且总值 0。第二条覆盖 0/0，总值 null。重试只统计实际传输重试笔数。用量总数仍仅取共享账本，禁止从附件重新计算账单

### Requirement: 优化默认值的固定负载门禁
系统 MUST 在相同有序样本、快照、配置、工具输入、预算与模拟响应下分别比较旧布局、稳定前缀、读取与观察复用、笔记。未经验证的选项保持关闭。缺失来源、记录被舍弃或实验条件不可比时不得宣称收益。

#### Scenario: 可重复的离线对比
- **WHEN** 以隔离空库启动各组并各自回放暖库，固定响应覆盖重复读取、变更快照、引用拒绝、预算耗尽和降级
- **THEN** 离线零真实网络，冷态各组结论、验真、拒绝历史和安全边界一致，`notes=False` 的 `legacy`、`stable`、`reuse` 组同输入且缓存有效的会话暖回放零新增请求。启用复用时重复负载的物理读取次数与字节数均下降。稳定前缀按相同配置下的公共字节数比较，禁止把字节增长或模拟用量当作供应商实测节省

#### Scenario: 笔记组逐条按暖跑实际输入验收
- **WHEN** `notes=True`（含组合）时冷跑条目 1 为条目 2 生成笔记，暖跑条目 1 命中并跳过工具
- **THEN** 暖跑笔记初始为空，禁止从缓存轨迹回填。条目 1 的 Agent 会话零请求，条目 2 仅笔记部分变为空，`prompt_params_hash` 改变。预筛独立计数。仅有冷跑记录时条目 2 必须 miss，按预算和离线锁执行。若新键另有有效记录则零请求复验，禁止沿用旧键
- **AND** 单列此组实际命中、未命中及请求，拒发计零请求。输入变化导致的正常 miss 不违反回放契约，新增请求仍计入实验成本，不得据此放宽默认启用门禁

#### Scenario: 负向结果或缺少实报
- **WHEN** 对比出现越权、幻觉漏拒、预算突破、调用增加、无目标指标收益或供应商不提供缓存用量
- **THEN** 安全或正确性退化立即阻断相关实验，未证明收益的选项保持关闭。缺少实报只能说明供应商收益未知，不影响第一阶段修复验收
