# 涂层工艺见证签发台

设备会把配方、阶段、检验和结批声明放进离线胶囊。收件台根据目录逐项核对原件范围和摘要。前段资料早于封口时可以被检索，仍要等完整胶囊才能用于放行。阶段台按配方顺序和时间检查设备记录。检验必须覆盖已完成的阶段，超过配方门槛或有明确的暂缓决定时整批留存。

## 操作

使用 Node.js 22。执行 `npm test` 检查产品行为，`npm run acceptance` 运行一组离线样例。构建后使用 `node dist/src/cli.js`。以下命令的清单是 JSON，例如 `{"capsules":[{"label":"LineA","file":"line-a.bin"}]}`。文件路径相对清单目录。

- `review <清单>` 查看胶囊和批次状态。
- `shift <清单>` 生成班次概览。用 `exceptions <清单>` 查看待补的检验阶段和异常来源。
- `issue <清单> <批号> <见证>` 保存放行见证。用 `reopen <清单> <见证>` 复算，用 `original <清单> <见证>` 查看原件。
- `inventory <清单> <库位> <盘点时点> <范围起点> <收件时点>` 输出库存目录。使用 `as-of <清单> <目录> <时点>` 复查早先的结果。
- `delta <旧清单> <新清单>` 查批次办理变化，`report <清单> <开始> <结束> <族号或*> <字节上限>` 输出阶段 CSV。
- `plan <清单> <计划配置>` 依站点容量和订单优先级分配。配置包含 `destinations` 和 `orders`。站点设 `name`、`families`、`capacity` 和 `perBatch`，订单给 `batch`、`destination` 和 `priority`。
- `handover <清单> <计划配置> <接收站> <交接时点> <交接单>` 批量交接。接收方用 `check-ticket <清单> <交接单> <接收站>` 复查。
- `pack-ticket <清单> <交接单> <字节上限> <包文件>` 便于接收方用 `open-bundle <包文件> <接收站>` 离线核查。
- `pack-grant <清单> <见证或交接单> <授权单> <字节上限> <包文件>` 按授权单只抽取指定工段与检验条目，生成单一授权交接件；接收方用 `open-grant <包文件> <接收站>` 仅凭包文件独立复查。`pack-authorization` / `open-authorization` 是同义命令，编程入口为 `src/dispatch/grant.ts` 的 `packGrant` / `openGrant`（并从 `src/dispatch/compact.ts` 与 `src/dispatch/authorization.ts` 再导出）。授权单是 JSON，例如 `{"site":"JointAudit","issuedAt":4800,"batch":23,"selectors":[{"label":"Shared","batch":23}]}`；选择器可用 `offset` 或 `digest` 精确坐标，也可用 `slot`、`edition`、`batch`、`phase`、`sequence`、`first`、`last` 过滤，多条选择器取并集。题目约定的授权复查预算为 48 KiB，即字节上限传 `49152`（默认值同为 `GRANT_BUDGET`）。
- `acknowledge <交接单> <签收记录>` 核对签收。记录包含 `version`（`coating-ack/1`）、`ticket` 摘要、`site`、`receivedAt` 和 `boxes`。每项声明批号、数量和见证摘要。

签发文件采用独占写入。一份胶囊中各条目的边界和摘要分开核对，重叠条目全部隔离。两种设备版次支持不同的阶段数值宽度。计算机读取的是虚构工艺记录，摘要用于判断资料是否完整一致。

## 授权交接（工段级选择性披露）

联合检验部门只获授权核查同一胶囊中的几个指定工段时，不能整卷交付（会泄露同卷未授权记录），也不能只发结论（无法核对引文与检验出处）。`pack-grant` 生成 `coating-grant-bundle/1` 交接件，在一个受字节上限约束的 JSON 包内同时携带：授权单 `coating-grant/1`（自带摘要）、签发见证 `coating-witness/1`（结论与全部引文坐标的签名根）、每个来源胶囊的完整目录坐标区（`count*32` 字节，只含槽位/版次/批号/偏移/长度/16 字节条目摘要，不含记录内容），以及授权条目自身的原始载荷（base64）。

复查时 `open-grant` 依次校验接收站点、授权单摘要、包索引摘要与见证签名；每个披露载荷必须满足条目指纹、目录行坐标与见证证据定位符三者一致并能按版次解码；若包内证据覆盖见证的全部证据，还会离线重放配方/工段/检验/结批并与见证事实（族号、工段数、总量、最高测量值、证据坐标）比对。未授权条目的载荷从不进入包内，因而对接收方不可读；同卷未选部分即使存在 `entry-content`、`footer` 或重叠坏条目，也只被目录核对隔离，授权条目仍可在 48 KiB 预算内复查。缺件、损坏、越权夹带或任何摘要不符都会在回执中按标签/坐标列出并使 `ok` 为 `false`，CLI 同时以退出码 1 报告。`npm run grant-demo` 运行一个整卷 54 KiB、未选组含坏条目、授权包约 3.5 KiB 的离线样例。
