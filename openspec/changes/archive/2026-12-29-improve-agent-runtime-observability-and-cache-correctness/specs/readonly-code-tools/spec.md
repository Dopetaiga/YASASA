## ADDED Requirements

### Requirement: 观察封套、交付量与轨迹一致
系统 MUST 在内容裁剪、脱敏、JSON 转义与封套限长后统一确定状态。诊断以实际交付的 JSON 字符数（Unicode 码点）计量，保留所有生效的裁剪原因。每条工具观察最多 4,000 字符，始终可解析，成功裁剪不得记录为 `OK`。

#### Scenario: 脱敏和转义改变长度
- **WHEN** `_exec_read_lines` 或 `_exec_read_symbol` 返回含控制字符、引号或需脱敏的内容
- **THEN** 先脱敏字段，按 JSON 转义后长度预算，禁止对已序列化 JSON 调用 `Redactor.text()`。每次缩短均重测完整封套，构造 `ToolTraceStep` 前将成功裁剪的 `status_code` 统一为 `TRUNCATED`，错误保留原码

#### Scenario: 仅封套超限
- **WHEN** 读取不足 120 行，正文在限内，但含引号、反斜杠和多字节字符，序列化后长 4,001 字符
- **THEN** 重新封装并复测转义后的长度，观察与轨迹均为 `TRUNCATED`、`truncated=true`，原因含 `ENVELOPE_LIMIT`，`delivered_chars` 等于最终字符串长度且不超过 4,000。恰好 4,000 且无裁剪时为 `OK`、false、空原因

#### Scenario: 行数、正文和资源限制
- **WHEN** 请求现存 121 行、单行正文过长、结果数量超限，或触发协作式超时
- **THEN** 前三者分别记 `LINE_LIMIT`、`CHAR_LIMIT`、`ITEM_LIMIT`，多重裁剪保留各原因。超时保留原错误或部分结果语义，未裁剪时不得伪造字符裁剪，禁止扩大读取范围或吞掉脱敏错误

### Requirement: 同次运行内的受限读取与观察复用
系统 MUST 默认关闭跨条目复用。实验只允许当前运行、当前物理 staging 快照、同一访问策略与信任域下复用已授权的确定性读取及完整脱敏观察。每次命中仍执行安全访问检查和逻辑资源计量。不得缓存模型生成结果、拒绝、部分结果和错误。定位现切与验真始终安全现读。

#### Scenario: 两个条目读取同一区间
- **WHEN** 开启复用，两个条目分别读取同一已授权文件的 3 至 7 行，期间文件身份与策略不变
- **THEN** 第二次允许复用，交付内容与冷读一致，使用本轮调用标识、耗时和配额。分别统计实际读次数与字节、读取命中和观察命中，禁止计为模型结果命中。同轮或同会话重复请求仍先按既有规则抑制

#### Scenario: 实际路由与文件身份
- **WHEN** 当前 `loop.active_trust_domain` 不同于 `routes[0]` 所在域，或相对路径有等价写法
- **THEN** 仅对 `read_file_lines` 使用实时域和不可变作用域键 `(run_id, snapshot_id, repo_fingerprint, language, trust_domain)`，另含 `normalized_rel_path`、白名单、策略版本、沙箱限额及设备、inode、大小、mtime_ns、ctime_ns。观察键另含工具与规范化参数，`truncated=True` 禁止复用
- **AND** 每次按原沙箱安全打开并复查。域未知或 `fstat` 的 `st_ino`、`st_mtime_ns`、`st_ctime_ns` 任一为零或不确定即旁路，读前后身份不同不入库。两类命中均按 `st.st_size` 检查并扣减适用的 `max_remaining_scan_bytes`，余额不足不得命中

#### Scenario: 权限变化、资源耗尽和生命周期
- **WHEN** 快照、文件身份、白名单、信任域、语言、工具版本或脱敏策略变化，文件被换成链接，或达到 2 MiB、500 文件、单文件 256 KiB、协作式 2 秒限制
- **THEN** 不得交付过期内容，按原沙箱拒绝或重新安全读取。内存条目合计最多 64 项、有效载荷最多 2 MiB，超限淘汰或旁路。`AuditPipeline` 在 `finally` 清空，不跨基线、样本、修复前后快照或运行，不写磁盘
