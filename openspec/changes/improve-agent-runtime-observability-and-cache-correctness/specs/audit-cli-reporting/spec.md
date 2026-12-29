## ADDED Requirements

### Requirement: 可选的独立运行诊断附件
`yasasa audit` 与 `yasasa eval` 仅在显式传入 `--runtime-diagnostics` 时 MUST 于本运行目录原子写入 `runtime_diagnostics.json`，独立版本 `1.0`，沿用报告目录校验、脱敏和顶层 JSON 最后发布规则。六份冻结 Schema 及嵌套记录保持原字节和字段。附件不作为账本、反馈、评分、渲染、披露或缓存输入。

#### Scenario: 默认发布和附件失败
- **WHEN** 省略开关、开启开关或在写出所选附件时遇到链接、脱敏残余、权限错误
- **THEN** 默认文件集不变。开启后在展示文件之后、顶层 JSON 之前发布附件。写出失败退出 5，不留本次新顶层 JSON，不覆盖旧文件。运行期脱敏失败仍立即中止。删除、损坏或孤立的附件不影响 `feedback`、`stats` 或主报告解析

#### Scenario: 报告导入隔离与附件脱敏
- **WHEN** 隔离进程禁止导入网关、流水线和工具，或执行层显式启用附件
- **THEN** 1.0 模型与序列化器位于仅依赖标准库、`pydantic`、`yasasa.security` 的叶模块。读取和渲染无需执行层。`write_reports()` 与 `write_eval_reports()` 仅在展示文件写完后调用可选构建回调，原子发布附件后再发布顶层 JSON
- **AND** 递归脱敏跳过 `Literal` 字段，严格复验并对最终 JSON 执行 `contains_unredacted_credential()`，残余阻止发布

#### Scenario: 零请求审计的完整往返
- **WHEN** 运行目录名为 `0123456789abcdef`，空审计的附件为下例
- **THEN** 严格读写保持相同对象。时间从执行入口到附件采样，阶段之和取同次报告，差值含阶段外时间与向下取整余量。终端另覆盖后续附件和最终 JSON 发布

```json
{
  "schema_version":"1.0","run_id":"0123456789abcdef","kind":"audit",
  "sampled_ms":105,"stage_sum_ms":100,"unattributed_ms":5,
  "dropped_records":0,"sessions":[],"locators":[],"observations":[],
  "requests":[],"cache_events":[],"comparisons":[]
}
```

#### Scenario: 输入限制和容量
- **WHEN** 版本未知、编号与目录不符、出现额外键、布尔冒充计数、负耗时、未知枚举、自由文本或超过 2 MiB 的输入
- **THEN** 独立读取拒绝该附件且不回显内容。采集端最多保留 4,096 条明细且最终 UTF-8 编码总长不超过 `2 * 1024 * 1024` 字节。计入空封套和分隔符，固定预留 128 字节供 `dropped_records`、`sampled_ms`、`stage_sum_ms`、`unattributed_ms` 位数增长。超限舍弃完整记录，更新 `dropped_records` 并复测最终字节数，不拆 JSON、不影响主流程，缺失明细不可视作零

### Requirement: 诊断 1.0 的字段白名单
系统 MUST 严格限制附件为上例全部必填键。`kind` 为 `audit|eval`，`run_id` 为 16 位小写十六进制。仅 eval 的 `stage_sum_ms`、`unattributed_ms` 为 null。审计的 `comparisons` 为空，评测条目由评测规格定义。以下各记录的键全部必填，`?` 表示仅在无相应对象或信息未知时允许 null。计数、毫秒和索引均为严格非负整数，标志为严格布尔。禁止原始提示、源码、工具参数、模型文本、路径、地址、凭据、异常正文和任意附加字典。

#### Scenario: 会话与非会话请求
- **WHEN** 条目分别走 Agent 调查、`single_shot`、`PRE_FILTER` 淘汰、`offline` 或预算跳过
- **THEN** 仅进入 Agent `investigate` 才建一条 `sessions[]`，含命中及进入后预算中止。其余路径含事前预算跳过均无会话。预筛和 `single_shot` 的实际请求以 `session_id=null` 记录，离线和拒发不生成请求

#### Scenario: 父子循环与交付记录
- **WHEN** 写出一次有子调用的审计或回放缓存
- **THEN** `sessions[]` 仅含 `session_id, finding_id, cache_hit, terminated_reason?, attempted_turns, verifier_rejected_once?, hallucination_rejected, status, verification_status, llm_ms, readonly_ms, verifier_ms`。会话号为运行内序号，条目号为 16 位小写十六进制。状态沿用报告枚举，终止沿用循环六种值。回放无本次终止，轮数为零，`had_hallucination_rejection` 为真时 `verifier_rejected_once=true`，为假时后者为 null
- **AND** `locators[]` 仅含 `session_id, locator_id, terminated_reason?, failure_class?, attempted_turns, requests, total_tokens, usage_status, elapsed_ms, degraded, used_fallback_or_mixed`。定位号为运行内序号，未启动时无终止，成功时无失败类别，用量来源沿用 `actual|estimated|mixed|none`
- **AND** `observations[]` 仅含 `session_id, locator_id?, turn, ordinal, tool_name, status_code, truncated, reasons, delivered_chars, elapsed_ms`，以所属循环和轮内序号定位，仅取已注册只读工具与内核状态码。原因是去重的 `LINE_LIMIT|CHAR_LIMIT|ENVELOPE_LIMIT|ITEM_LIMIT|TURN_LIMIT|RESOURCE_LIMIT` 数组。无裁剪为空。回放不生成历史调用明细

#### Scenario: 请求和缓存校验明细
- **WHEN** 同一次运行包含非循环请求、本地会话回放和网关异常
- **THEN** `requests[]` 每次真实发送一项，仅含 `session_id?, locator_id?, call_id, tier, retry_index, fallback_index, max_output_tokens, finish_reason?, failure_class?, prompt_tokens, total_tokens, usage_status, cached_tokens?`。非循环或非定位请求对应编号为 null。逻辑调用号为本地序号，档位为 `fast|strong`，重试按当前端点从零计，回退按实际切换从零计，上限为正整数。结束原因限 `stop|length|tool_calls|content_filter|function_call|other`，单笔来源限 `actual|estimated`，缓存值遵循网关实报规则
- **AND** 失败类别限 `NO_SAME_DOMAIN|INVALID_ARGUMENT|POLICY|TIMEOUT|CONNECTION|RATE_LIMIT|SERVER|EMPTY|LENGTH|PROTOCOL|MAX_STEPS|BUDGET|VERIFIER|OTHER`，成功为 null。所有标识均由内核分配，不接收上游自报文本
- **AND** `cache_events[]` 仅含 `session_id?, stage, event, error_class?`。阶段限 `PRE_FILTER|CRITIC|OTHER`，事件限 `MISS|HIT|STORED|EXCLUDED|READ_INVALID|WRITE_INVALID`，仅校验失败记录 `tuple_type|invalid_json|schema`。坏行只发 `READ_INVALID`，不再发 `MISS`。附件不包含任何缓存载荷或可反查的请求键
