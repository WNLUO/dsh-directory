<!-- 总控协议、令牌 / 推送令牌 / 实时活动令牌持久化、单实例部署约定。 -->
# dsh-directory

公用中转的**总控 / 地址目录**：知道「哪台设备现在挂在哪、能用哪些地址连它」，并代替所有中转
给手机发离线通知。

- 设备（插件宿主）用长连接把当前所有可用地址报到总控；
- APP 用长连接向总控查 / 订阅这些地址；
- 地址没变化时**一个字都不推**，链路保持静默；
- 在线地址与订阅只放内存；设备令牌独立落盘，重启后继续使用原令牌查询新上报的地址；
- 离线推送（APNs / 鸿蒙 Push Kit）也只在这里配凭据：APP 把推送令牌报上来，插件请求发通知；
  App 在窗口内还会报每张实时活动的 ActivityKit 令牌，任务收尾时总控直接用结束推送替它收尾。

这是本项目的后端。以后要做的管理前端放在同一目录的另一个子文件夹里（例如 `web/`），
和后端分开。

## 目录

```
dsh-directory/
  README.md
  rust/            # 后端（Rust + axum + tokio）
  deploy/          # systemd 单元 + nginx 反代片段
```

## 跑起来

```bash
cd rust
cargo run --release
# 默认监听 0.0.0.0:8787
```

环境变量：

| 变量 | 说明 | 默认 |
| --- | --- | --- |
| `BIND` | 监听地址 | `0.0.0.0:8787` |
| `TOKEN_STORE_PATH` | 设备令牌日志路径；目录须可写，现有文件读取失败则拒绝启动 | `data/tokens.jsonl` |
| `PUSH_STORE_PATH` | 推送令牌日志路径；同样写不了就拒绝启动 | `data/push-tokens.jsonl` |
| `PUSH_LIVE_ACTIVITY_PATH` | 实时活动令牌日志路径；打不开就拒绝启动 | `data/live-activity-tokens.jsonl` |
| `PUSH_QUEUE_PATH` | 推送持久队列；打不开就拒绝启动 | `data/push-queue.jsonl` |
| `PUSH_QUEUE_MAX` | 推送队列最多保留多少条未发项 | `10000` |
| `PUSH_QUEUE_TTL_SECS` | 未发项最长保留时间（秒） | `86400` |
| `MAX_DEVICES` | 设备记录总量上限 | `100000` |
| `MAX_TOKENS` | 设备令牌记录总量上限（超出按最久未注册淘汰） | `200000` |
| `MAX_PUSH_TOKENS` | 推送令牌记录总量上限（超出按最久未更新淘汰） | `200000` |
| `APNS_KEY` | 苹果 `.p8` 内容或文件路径（`~/` 可用）；不配就是推送关闭 | 空 |
| `APNS_KEY_ID` | `.p8` 对应的 Key ID（苹果后台 10 位） | 空 |
| `APNS_TEAM_ID` | 团队 ID（Membership 页面 10 位） | 空 |
| `APNS_TOPIC` | App 的 bundle id，即推送的 topic | `com.dsh.mobile` |
| `HMS_PROJECT_ID` | 鸿蒙 AGC 项目 ID，V3 发送路径用 | 空 |
| `HMS_SERVICE_ACCOUNT_FILE` | AGC 下载的服务账号 JSON 路径（支持 `~/`）；与 `HMS_PROJECT_ID` 缺一就是鸿蒙推送关闭 | 空 |
| `HMS_CATEGORY` | 鸿蒙通知自分类类目，必须与 AGC 实际申请并通过的 `category` **逐字一致**；本项目是否已申请 `WORK` 未确认 | `WORK` |
| `MAX_CONNS_PER_IP` | 单来源 IP 的并发连接上限 | `50` |
| `REG_RATE_PER_SEC` | 全局新注册速率（每秒） | `500` |
| `REG_RATE_BURST` | 全局注册突发上限 | `1000` |
| `REG_FAIL_BURST` | 单 IP 未授权注册的突发次数额度 | `5` |
| `REG_FAIL_REFILL_SECS` | 额度用尽后，单 IP 每隔多少秒恢复一次尝试机会 | `300` |

健康检查：`GET /healthz` →
`{"ok":true,"devices":N,"watchers":M,"push":true|false,"pushQueue":{"failed":false,"pending":N}}`；
`failed=true` 表示队列写失败后已停摆，得重启服务才能恢复接收。

## 身份、加密与令牌

两件事分开：**内容端到端加密**（总控看不到），**身份**用每设备一枚令牌（总控用来防冒充）。

- 设备用 `instanceId` 连 `/ws/device`。**首次注册**总控发一枚专属令牌；之后重连/覆盖必须带上
  同一枚，否则当冒充拒绝（插件把令牌落在 relay.json，重启也带得上）。
- 上报的**载荷是密文**：插件用「实例历史密钥 HK」把全部连接地址封成信封（AES-256-GCM），AAD 为
  `dsh-history-v1|control|<instanceId>`；总控只存这串密文、不持钥、解不开。
- 插件把令牌经「插件↔APP」已有链路交给 APP；APP 用同一把 HK 解开载荷。HK 只在配对时下发给这台
  设备的手机，总控永远拿不到。

令牌同时校验设备重连与 APP 查/订阅：拿不出已有令牌就不能覆盖设备地址或读取载荷。载荷内容
对总控不透明，APP 还需要自身的 HK 才能解开。

令牌及最近注册时间写入 `TOKEN_STORE_PATH`，注册成功前完成持久写入；总控重启后继续校验同一枚
令牌。设备在线地址、连接和订阅不落盘，重启后 APP 可用原令牌先订阅，等待插件重新上报新地址。
日志按容量保留令牌并定期压缩；令牌文件丢失会重新签发，损坏或不可写不会静默退回空令牌表。

首次从纯内存版本升级时，没有可导入的历史令牌文件；插件会按原流程收到新令牌并转交 APP。
升级后的后续重启只要保留令牌文件，就不再换令牌。

## 端到端加密（地址是盲的）

- 复用历史离线 blob 那套：HK（32 字节）+ AES-256-GCM，信封 `{v:1,z:0,n,c}`，两端逐字节一致
  （插件 `lib/mirror/history-blob.cjs`、APP `services/viewmodels/history-blob.ts`）。
- AAD 绑 `scope='control'` 与 `instanceId`：换设备、换用途都解不开，也防重放到别的实例。
- **取舍**：总控既然解不开，就不能在服务端按地址做“挑哪台公用中转 / 编址”这类事——需要读地址的
  逻辑只能放在插件 / APP 侧。总控在这里只当“保底查询”的盲存储。
- **例外是推送**：通知的标题与正文要给苹果，谁发推送谁就得看见它，所以总控看得到会话名、
  审批摘要、提问原文这几类文字。地址那份载荷仍然是密文。

## 协议（WebSocket + JSON）

### 设备侧 `/ws/device?instanceId=<id>[&token=<token>]`

连上后先发 `register`，之后载荷变化发 `update`（每次都是**整份**密文，不是增量）：

```json
{ "type": "register", "payload": "<加密信封 JSON 字符串>" }
{ "type": "update",   "payload": "<加密信封 JSON 字符串>" }
```

`payload` 是 HK 封出来的信封（解开的明文形如 `{ "addresses": [ { "kind": "relay", "url": "..." } ] }`）。
总控不解析它；单条上限 64KB。

总控回：`registered`（带 `token`）/ `updated` / `error`。连接断开 = 设备离线，订阅者收到离线事件。

### APP 侧 `/ws/app?instanceId=<id>&token=<token>`

令牌不对直接 401。连上后发 `query` / `watch` / `unwatch`。总控推给 APP：

```json
{ "type": "snapshot", "instanceId": "...", "online": true, "payload": "<密文或 null>" }
{ "type": "update",   "instanceId": "...", "payload": "<密文>" }
{ "type": "offline",  "instanceId": "..." }
```

APP 用 HK 解 `payload`。**静默规则**：只有在明文地址真变化时设备才会重发（插件侧比较），总控不在
服务端做去重；设备不发就没有推送。

### 自检（ask / answer）

手机连不上插件、又需要知道「到底是哪一边坏了」时，走这一条：手机问、总控转、设备答。
总控在这里只当一根线，**不知道谁问的，也不指定答案给谁** —— 答案只回到发问的那一条连接上。

```json
APP  → 总控   { "type": "ask" }
总控 → 设备   { "type": "ask" }
总控 → APP    { "type": "asked" }                 // 已经交到设备那条连接上
设备 → 总控   { "type": "answer", "payload": "<加密信封>" }
总控 → APP    { "type": "diagnosis", "instanceId": "...", "payload": "<密文>" }
```

- 设备此刻不在总控上，总控当场回 `{"type":"diagnosis_unavailable","reason":"device_offline"}`，
  不让人干等超时；等结果的过程中设备掉线，也会立刻收到同一条。
- `asked` 单独回一句是为了分开两种「没结果」：收到过 `asked` 再超时，问题在电脑那侧（插件版本
  太旧、还不认识这条消息）；连 `asked` 都没有，才是手机这侧连不上总控。
- 答案用 HK 封（AAD 的 scope 是 `diagnose`，与地址那份 `control` 分开），总控照样解不开。
- 同一台设备同一时刻只留一位等待者，后问的顶掉先问的；问话那条连接一断，等待位立刻摘掉。
- 设备不在总控上这件事本身就是结论：插件没跑、DSH 没开、电脑没出网，或用户关掉了自动上报。
  这个判断只在这里成立 —— 手机连不上插件，但插件在总控上活着，说明问题在地址 / 中转 / 防火墙那一侧。

## 离线推送（APNs / 鸿蒙）

推送只在这一层做：中转（含自建中转）既不用配推送凭据，也不用管令牌。两个入口，都用设备令牌
鉴权（`Authorization: Bearer <token>` + `X-Dsh-Instance`）：读口用读令牌，写口用写令牌。

| 入口 | 谁打 | 正文 |
| --- | --- | --- |
| `POST /push/token` | APP | `{deviceId, token, platform?, env?}`：这台手机在这台电脑上的推送令牌；`platform` 为 `ios`（缺省）或 `harmony` |
| `POST /push/live-activity/token` | APP | `{deviceId, activityId, sessionId, token, env?, startedAt?, brand?, style?, title?}`：这张实时活动自己的 ActivityKit 推送令牌与身份 |
| `POST /push/send` | 插件 | `{eventId?, title, body?, sessionId?, workspaceId?, kind?, category?, interaction?, deviceId?, endedAt?}`：一条要发的通知 |

- `/push/token` 只认**读令牌**（`verify_read_token`）。写令牌能改设备地址、能发通知，不拿来
  登记推送令牌；拿写令牌打这个口会 403。APP 会话里暂时只有写令牌时应当等心跳 / 重连把读令牌
  带上来再报，不要退回写令牌重试。
- 令牌按 `(instanceId, deviceId)` 存一份，**不随设备断线删除**；同一台电脑可以有多台手机。
- `POST /push/send` 推给该实例登记过的**全部**手机，触发点仍是宿主（任务收尾、审批 / 提问卡）。
  目标先写进持久队列再回 202（`{ok:true, targets, queued, duplicates, evicted}`），后台 worker
  按退避重试；每实例限一分钟 60 条、突发 20 条。没有目标时回 200。
- `POST /push/live-activity/token` 与 `/push/token` 同一套**读令牌**鉴权（写令牌 403），四格缺一
  回 400。按 `(instanceId, deviceId, activityId)` 存一份，同一活动后报的覆盖先报的；落盘
  （0600）后重启恢复。`startedAt`（Unix 毫秒）、`brand`、`style`（`DshLiveStyle` 序列化后的 JSON
  字符串）、`title` 是可选的活动身份，结束推送时原样带回；老记录缺这四格按空处理。
  12 小时没再上报的当死记录，全表最多两万条，超出按 `updatedAt` 最旧的淘汰。
- `/push/send` 收到 `kind=completed|failed` 时，按目标设备（`deviceId` 空 = 该实例全部）与
  `sessionId` 找这张会话的活动令牌，**异步**发 ActivityKit 结束推送；`kind=pending` 不发 ——
  运行中 / 等你处理的本地更新仍由 App 自己推给 ActivityKit，总控只在会话结束这一刻补一刀，
  防的是 App 被系统挂起、自己收不了尾。插件带 `endedAt`（Unix 毫秒）时只收起点不晚于
  `endedAt + 5s` 的活动：迟到的旧完成事件不会把同会话里新开的卡收掉；老插件 / 老记录缺任一端
  仍按原行为发。
- 结束推送的请求头：`apns-push-type: liveactivity`、`apns-topic: <APNS_TOPIC>.push-type.liveactivity`、
  `apns-priority: 10`、`apns-expiration`（5 分钟后丢弃）。载荷是 `aps.timestamp` + `aps.event=end` +
  `aps.dismissal-date`（5 分钟后卡片消失）+ `aps.content-state`，只填 App 那张 `ContentState` 必需的
  几格（`summary/status/brand/running/pending/runningCount/pendingCount/finished/elapsed/islandKind/
  islandWord/cardPrimary/islandPrimary/targetDevice/targetSession/targetTitle`，有样式时再加
  `style` 对象），每枚活动令牌按自己的登记单独组装：`targetDevice` 是手机设备记录 id（不是电脑
  实例号），标题 / 品牌 / 样式从活动登记回填，`elapsed` 从 `startedAt` 算到当前并定格成
  `m:ss` / `h:mm:ss`，没有起点写 `0:00`。不写 `startedAt` —— ActivityKit 的 `Date` 是 2001
  参考秒。缺的字段由客户端 `Codable` 默认值兜底；塞客户端不认识的字段会被当无效内容。
- 结束推送不落队列，尽力而为：环境与普通通知同一套（`BadDeviceToken` 换另一头再试一次，成功就改记
  这张活动的环境；`410 Unregistered` 直接摘令牌），抖动失败重发一次，仍失败只记一条带
  实例 / 设备 / 活动 / 会话 / 原因的日志，不影响 `/push/send` 的 202。
- `eventId` 是跨请求幂等键：同一事件对同一台手机只入队一次；没有 `eventId` 的老宿主保持
  “每条都入队”的旧行为。同一个 eventId 只代表同一份内容，卡片占位 approvalId → 真 id 必须换
  eventId。队列项默认 24 小时过期，超过条数上限时淘汰最老的并写日志。
- 平台分派：`ios` 走 APNs，`harmony` 走华为 Push Kit **V3**（`v3/{projectId}/messages:send`）；
  标题 / 正文 / 会话来自同一份内容。
- APNs 载荷与中转时代一致：`aps.alert` + `sound`，`category` 决定通知栏按钮，`interaction` 原样进
  顶层 `dshInteraction`；有 `eventId` 时顶层再带 `eventId`，`aps.thread-id` 按会话分组，
  `apns-collapse-id` 按事件槽折叠（同一轮 completed / failed、同一张卡的占位 → 真 id 共用一个
  槽），超过 64 字节用 16 字符短 id。普通提醒带 `apns-expiration`（15 分钟后丢弃），手机离线时
  苹果不会只试一次。超 3800 字节先丢交互数据、再丢类别、最后截正文。
- 环境：`env` 缺省按生产记。真发时苹果回 `BadDeviceToken` 就换另一个端点（沙盒 / 生产）再试一次，
  成功就改记这台设备的环境——开发者拿手机自测不用手工切。`410 Unregistered` 直接摘掉令牌。
- 鸿蒙用服务账号私钥签 PS256 JWT 作 Bearer，打 V3 接口；入口信息放在
  `payload.notification.clickAction.data.dsh_entry`（JSON 串，含
  `{to, device, session}`），点通知进对应会话。**不带标题**：点开后标题由 App 按会话 id 查
  本地会话表回填，不依赖载荷。华为确认令牌失效时摘登记。
- 鸿蒙载荷按华为上限收敛：通知标题 / 正文先按 1024 / 3072 字节（设备侧展示上限）截断，
  整条请求再压进 4096 字节预算（不含 push token，超了整条拒收，错误码 `80300008`）；
  `clickAction.data` 守 1024 字节。依据：Push Kit [使用约束](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/push-scenariozed-api-intro)
  与 [请求体参数说明](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/push-scenariozed-api-request-param)。
  `notification.category` 由 `HMS_CATEGORY` 配置（默认 `WORK`）；它必须与 AGC
  「推送服务 → 配置 → 自分类权益」里实际申请并通过的类目逐字一致，否则华为会归到资讯营销类，
  受单设备每日 2 / 5 条频控。**本项目 AGC 侧是否已申请 `WORK` 尚未确认。**
- 推送令牌与设备令牌一样落盘，重启后继续用；推送服务说令牌失效时才删。
- 发送失败按队列退避重排；永久失败 / 令牌失效才删并记日志。日志行带 `kind=`（`invalid-token` /
  `unregistered` / `throttled` / `server` / `network` / `auth` / `payload` / `params` / `rights` /
  `rejected`），按它聚合就是各原因的失败计数。

**苹果这把密钥是全项目唯一的苹果凭据**：`.p8` 不过期、能推该团队全部 App，别提交进仓库，放
`dsh-directory.env` 或服务器上的一个 600 文件里。鸿蒙的服务账号 JSON 同样只放服务器本地，
权限 600，路径写进 `HMS_SERVICE_ACCOUNT_FILE`。

## 防滥用与容量

注册没有额外口令，就靠「令牌绑定 + 容量上限 + 限速」把口子收住；令牌持久化，在线计数和限速驻内存：

- **令牌绑定防冒充**：一台设备首次注册拿到一枚令牌，之后重连/覆盖必须带同一枚；只知道
  `instanceId`、拿不出令牌的人改不动别人的地址、也查不了。
- **令牌表也有上限**：`MAX_TOKENS` 到线后淘汰「最久没来注册」的，挡住「不停换 instanceId
  把内存撑爆」；被淘汰的设备重连会拿一枚新令牌，插件自己更新、再转交 APP。
- **满载优先淘汰「没人查」的**：设备记录到 `MAX_DEVICES` 后，再来新设备时踢掉「最久没被 APP 查、
  且没有活跃订阅」的那条腾位置；全都在被订阅、实在挤不下就回 `server busy` 拒绝新注册，不硬扛。
- **全局注册限速**：新注册走令牌桶（`REG_RATE_PER_SEC` / `REG_RATE_BURST`），CC 洪峰时快速拒绝。
- **每 IP 并发上限**：单来源 IP 最多 `MAX_CONNS_PER_IP` 条连接，超了直接 429。真实 IP 从代理头
  （`X-Forwarded-For` / `X-Real-IP`）取；流量过 CDN，这一条只是粗挡。
- **未授权注册按 IP 限流**：只有「令牌不符 / 缺令牌」这类鉴权失败才计数，成功注册不扣。单 IP
  允许 `REG_FAIL_BURST` 次突发失败，用尽后每 `REG_FAIL_REFILL_SECS` 秒才恢复一次尝试机会；额度
  耗尽时该 IP 的设备握手在升级前直接 429（不发令牌、不建长连接）。用于压制单个 IP 反复猜令牌或
  重放已登记 instanceId 的刷量，正常设备几乎无感。同 IP 多设备共用出口（如运营商大内网）时这层
  只是粗挡，额度留有余量。

## 设计取舍

- **在线状态只放内存**：这一层是「设备 → 地址」的即时表，设备断线即失效，重启不恢复旧地址。
  只有鉴权令牌通过追加日志落盘，避免重启让 APP 失去兜底查询能力；当前为单实例，令牌文件不能由
  多个进程同时写入。
- **令牌不校验 APP 是不是真的那台设备**：只校验它拿到了那台设备的令牌。设备与 APP 的信任
  建立在它们自己那条链路上，总控不掺和。
- **不做流量代理**：数据面（APP 直连中转）不经过总控，总控只在「查地址」这一刻出现，
  不在关键链路上。

## 部署（当前线上）

- 服务器：`SHIYAN`（Rocky Linux 9，x86_64），与官网共用域名 `ai-hub.wnluo.com`。
- 后端：编译好的二进制放在 `/opt/dsh-directory/dsh-directory`，以 systemd 服务
  `dsh-directory` 常驻，只听 `127.0.0.1:8787`（不对公网暴露）。
- 配置：`/opt/dsh-directory/dsh-directory.env`（`BIND` 等环境覆盖，权限 600，不入库）。
- 令牌：systemd 单元通过 `StateDirectory` 创建 `/var/lib/dsh-directory`（服务用户可写、目录 700），
  `TOKEN_STORE_PATH=/var/lib/dsh-directory/tokens.jsonl`、`PUSH_STORE_PATH=/var/lib/dsh-directory/push-tokens.jsonl`、
  `PUSH_LIVE_ACTIVITY_PATH=/var/lib/dsh-directory/live-activity-tokens.jsonl`、
  `PUSH_QUEUE_PATH=/var/lib/dsh-directory/push-queue.jsonl`；
  新文件权限 600。更新二进制或重启服务须保留该目录，并纳入备份；不把令牌文件放进源码或发布包。
  容器部署须给该路径挂持久卷。
- 入口：宝塔站点伪静态里加一段反代，把 `https://ai-hub.wnluo.com/findme/` 转到本机后端，
  支持 WebSocket。片段见 `deploy/nginx-location.conf`，systemd 单元见 `deploy/dsh-directory.service`。
- 来源地址：站点前面有本机 WAF/CDN 时，nginx 看到的对端是 WAF 而不是用户，必须同时装上
  `deploy/nginx-client-ip.conf` 那组 http 级 map。少了它，总控会把全站连接都记成同一个来源
  IP，每 IP 并发上限（默认 50）变成全站共用一个池子，正常用户成片收到 429。

更新流程：本机 `cargo build --release` 或把源码传上去在服务器上编，替换 `/opt/dsh-directory/dsh-directory`，
再 `systemctl restart dsh-directory`。首次更新服务单元需执行 `systemctl daemon-reload`。改了 nginx
片段才需要 `nginx -t && nginx -s reload`。

定向验证：`cd rust && cargo test --locked state::tests && cargo test --locked token_store::tests`；
推送与实时活动：`cargo test --locked push`、`cargo test --locked live_activity`。测试使用
独立临时目录，不读取或写入部署令牌文件。

上线后校验：`curl https://ai-hub.wnluo.com/findme/healthz` 应返回 `{"ok":true,...}`；
设备/APP 的 WebSocket 走 `wss://ai-hub.wnluo.com/findme/ws/device` 与 `.../ws/app`。
