<!-- 总控的状态持久化边界、部署与集成约定。 -->
# 总控后端 · 备忘

> 这是「总控后端」的常驻笔记：术语、部署现状、已定/待定的设计。重要变化随手更新这里，
> 后面找东西先看这一页，不用再去扫代码。

## 术语

- **总控后端** = 本项目（仓库 `WNLUO/dsh-directory`，代码在 `rust/`）。它是一张「设备 → 连接地址」
  的地址目录：设备长连接上报地址，APP 长连接查询/订阅地址。不代理数据流量。

## 部署现状（线上）

- 服务器：`SHIYAN`（Rocky Linux 9，x86_64），与官网共用域名。
- 二进制：`/opt/dsh-directory/dsh-directory`，systemd 服务名 `dsh-directory`，只监听 `127.0.0.1:8787`。
- 配置：`/opt/dsh-directory/dsh-directory.env`（`BIND` 等覆盖）；服务单元指定令牌路径
  `/var/lib/dsh-directory/tokens.jsonl`，由 `StateDirectory` 创建服务用户可写的 700 目录。
- 公网入口：`https://ai-hub.wnluo.com/findme/`；WebSocket 走 `/findme/ws/device`、`/findme/ws/app`。
- 反代：宝塔伪静态 `html_ai-hub.wnluo.com.conf` 里追加的 `location /findme/`（片段见 `deploy/nginx-location.conf`）。
- 存储：**单实例**，在线设备的密文载荷、订阅和限速驻内存；只把设备令牌及最近注册时间写入追加
  日志，注册成功前完成持久写入。重启后沿用原令牌，在线地址等待插件重新上报。日志定期压缩，
  令牌文件需要持久卷/备份；不接 Redis。总控不持 HK，解不开地址载荷。
- 身份：每台设备一枚令牌。首次注册总控下发，之后重连/覆盖必须带同一枚（拿不出就拒绝，防冒充）；
  插件把令牌落在 relay.json 并在重连 URL 上带上，同时经状态心跳转交 APP。APP 拿它查询/订阅。
  总控只认可自己文件中保存的令牌，不采信未知实例自带的旧令牌；文件损坏则启动失败，写入失败不
  返回注册成功。首次升级前的内存令牌无法自动导入，升级后首次注册仍会签发并同步一次新令牌。

## 端到端加密（已实现）

- 复用历史离线 blob 的 HK 信封：AES-256-GCM，`{v:1,z:0,n,c}`，AAD `dsh-history-v1|control|<instanceId>`；
  插件 `lib/mirror/history-blob.cjs` 封、APP `services/viewmodels/history-blob.ts` 开，两端逐字节一致。
- 总控只存 `payload` 密文串，不解析、不持钥；HK 只在配对时下发给该设备的手机。
- 取舍：总控盲存，就不能在服务端按地址做公用中转编址/负载均衡，那类逻辑只能放在插件/APP 侧。

## 地址真相模型（定论）

- 这些地址都是**宿主的地址**，宿主是唯一真源。总控只是「宿主地址本」的加密公告板：**只有宿主写，APP 只读**。
- APP 改地址 = 给宿主下命令（先送达、宿主确认才生效），不是另一份并行的真相。
- 兜底查询：APP 拿到宿主公告的地址后**以它为准**，压过本地那条过期 / 没送达的编辑；本地没送达的改动不算数。
- 所以「谁先改、用哪个」不成立——永远以宿主公告为准，APP 没送达的改动不参与。

实现状态：插件上报全部地址（加密）已完成；APP 侧「以总控结果覆盖本地过期地址 + 临时没送达不当真相」已实现（在 APP，尚未提交：所在文件同时有另一条对话的改动）。

## 防滥用与容量（已实现）

注册没有额外口令，靠「令牌绑定 + 容量上限 + 限速」收口，默认值可用环境变量覆盖：

1. **令牌绑定防冒充**：首次注册发一枚令牌；之后重连/覆盖必须带同一枚，否则拒绝。只知道
   `instanceId`、拿不出令牌的人改不动别人地址、也查不了。
2. **令牌表也有上限**：`MAX_TOKENS`（默认 20 万）到线后淘汰「最久没来注册」的，挡住「不停换
   instanceId 撑爆内存」。被淘汰的设备重连拿新令牌，插件自行更新并转交 APP。
3. **满载优先淘汰「没人查」的**：`MAX_DEVICES`（默认 10 万）到线后，踢掉「最久没被 APP 查、且
   没有活跃订阅」的那条腾位；全都在用就快速拒绝（`server busy`）。
4. **CC 洪峰**：全局令牌桶（`REG_RATE_PER_SEC` 默认 500/s、`REG_RATE_BURST` 默认 1000）+ 每 IP
   并发上限（`MAX_CONNS_PER_IP` 默认 50，过 CDN 时真实 IP 从代理头取、精度有限）。
5. **未授权注册按 IP 限流**：只统计「令牌不符 / 缺令牌」的鉴权失败，成功注册不扣。单 IP 突发
   `REG_FAIL_BURST`（默认 5）次失败后，每 `REG_FAIL_REFILL_SECS`（默认 300 秒）才恢复一次尝试；
   额度耗尽时该 IP 的设备握手在升级前直接 429。压制单个 IP 猜令牌 / 重放已登记 instanceId 的刷量，
   长期无活动的额度桶由后台定时清理、不会随轮换 IP 涨内存。同 IP 多设备共用出口属粗挡。
6. 不再按「没人查就断开」做定时清理——那会和插件断线重连互相打架、造成连接风暴；闲置只靠上面的
   满载淘汰 + 限速来兜。

## 插件 / APP 集成（已接入，均为内置、用户无感）

- **内置常量**：总控地址（`https://ai-hub.wnluo.com/findme` 与对应 wss）内置在插件（`lib/relay/control.js`，
  可用 `DSH_CONTROL_URL` 覆盖联调）与 APP 侧；用户不配置。
- **插件**：把本机**全部连接地址**（中转含自建 / 局域网 / IPv6 / 直连）用 HK 封成密文上报；地址变化推
  update；令牌落 relay.json、重连带上，并经已鉴权的状态心跳交给 APP；断线退避重连。总控看不到内容。
- **APP**：心跳里的 `control` 落进会话；所有直接地址都探不通时（且不在「只走局域网 / 只走直连」两档），
  用令牌连 `/ws/app` 订阅一次拿回密文、用本机 HK 解开后并入会话（中转排队首、局域网/IPv6 进候选）
  作为又一条发现来源；刚判离线时主动催一次，带回 60s 节流、离线跳过、失败静默。
- 两侧测试：插件 `test/control-addresses.test.cjs`、`test/control-client.test.cjs`（含真 WebSocket 与加解密）；
  APP 侧 `tsc` 通过、相关守卫绿。后端定向测试覆盖令牌绑定/上限/限速/满载淘汰，以及令牌跨重启
  保留、在线记录不恢复、未知令牌不采信、持久写入失败、日志压缩与未完成尾记录恢复。

## 苹果离线推送（2026-11-26 从 Rust 中转搬过来）

推送从中转整块搬到总控：中转是「一人一台」（还有大量自建），苹果 `.p8` 密钥配在那儿等于每台
都得配一遍，而且纯转发节点上配了也不生效。现在密钥只在总控这一台，任何中转（含自建）的用户都
能收到通知。

- 入口两个，都用设备那枚实例令牌鉴权（`Authorization: Bearer` + `X-Dsh-Instance`）：
  APP 打 `POST /push/token` 报这台手机的 APNs 令牌；插件打 `POST /push/send` 请求发一条。
  插件走 HTTPS 直连总控，不再经隧道帧（`pushRegister` / `pushSend` 两条帧已在中转与插件两侧退役）。
- `/push/token` 只认**读令牌**，`/push/send` 与 `/push/token/delete` 只认**写令牌**；拿错口子
  一律 403。读口不放宽到接受写令牌：写令牌能改地址、能发通知，登记推送令牌不该有那个权力。
  APP 会话里暂时只有写令牌时（老配对、心跳还没把读令牌带上来）等心跳 / 重连补上再报，
  不要退回写令牌重试。
- 存储：`(instanceId, deviceId) → {token, platform, env, updatedAt, notificationPreferences}` 追加日志落盘
  （`PUSH_STORE_PATH`，默认 `data/push-tokens.jsonl`，权限 600），重放得到当前表，定期压缩；
  删除也记一条（苹果说令牌失效时），重启后不会把死令牌带回来。`MAX_PUSH_TOKENS` 到线后按最久
  未更新淘汰。
- 推送一律带声音：App 侧的按事件分级 / 单会话静音已整体下线，声音与静音交给系统通知设置；
  宿主不再按偏好拦；总控按每台手机随令牌上报的 `notificationPreferences` 逐设备过滤（会话 → 工作区
  → 全局继承，未覆盖放行）。通知栏按钮由 `category` 决定。
- 环境（沙盒 / 生产）：APP 不报环境时按生产记；真发时苹果回 `BadDeviceToken` 就换另一个端点
  再试一次，成功即改记该设备的环境。所以 Xcode 直接装的开发版和 TestFlight / 商店版可以同时用，
  不用手工切。`410 Unregistered` 直接摘令牌。
- 配置（`dsh-directory.env`，权限 600，不入库）：`APNS_KEY`（.p8 内容或文件路径）、`APNS_KEY_ID`、
  `APNS_TEAM_ID`、`APNS_TOPIC`（默认 `com.dsh.mobile`）。缺任何一样就是推送关闭：令牌照收、
  地址目录照常，只是不发通知。密钥不过期（证书才一年一换），一把能推该团队全部 App。
- 已知边界：令牌鉴权必须带 `apns-topic`（App 的 bundle id），换包名要一起改 `APNS_TOPIC`；
  推送只能真机验，模拟器收不到。
- **多服务器部署不用重建密钥**：`.p8` 是团队级凭据，一把钥匙可以同时在任意多台总控上给同一个
  App 发推送 —— 海外 / 国内各部署一台时，把同一份 `APNS_KEY` 内容、同一个 Key ID / Team ID /
  topic 配到每一台就行，不需要各申请一把。每台各自保存推送令牌（谁接到手机上报就存谁那儿），
  互不影响。苹果对同一团队的有效钥匙数量有限制，所以别随手重建：真丢了就在后台新建一把、
  撤掉旧的，然后只换服务器上的配置；本地留一份 `.p8` 的备份，换机器 / 迁移时靠它。

## 鸿蒙离线推送（2026-12-08，V3 / NEXT）

- APP 登记时带 `platform`（`ios` / `harmony`，缺省按 `ios`）。发送按平台分派：`ios` 走 APNs，
  `harmony` 走华为 Push Kit V3；不使用 V1 / V2。
- 配置：`HMS_PROJECT_ID` 与 `HMS_SERVICE_ACCOUNT_FILE`，缺任何一样只关鸿蒙推送，APNs 与地址
  目录照常。服务账号文件从 AGC「用户与访问 → API 密钥 → Connect API → 服务账号」创建并下载，
  取项目级凭据；文件含 `project_id`、`key_id`、`private_key`、`sub_account`。放服务器
  `/opt/dsh-directory/` 下、权限 600，环境文件里写绝对路径。
- 鉴权：用 `private_key` 签 **PS256** JWT，Header 为
  `{"alg":"PS256","typ":"JWT","kid": key_id}`，Claims 为
  `{"aud":"https://oauth-login.cloud.huawei.com/oauth2/v3/token","iss": sub_account,"iat": now,"exp": now+3600}`。
  按华为官方文档，服务账号 JWT **本身就是 Bearer 凭据**，直接放
  `Authorization: Bearer <jwt>`，不再换 OAuth access token；进程内缓存到到期前一分钟。
- 发送：`POST https://push-api.cloud.huawei.com/v3/{projectId}/messages:send`，请求头
  `push-type: 0`。V3 请求体是 `{payload: {notification}, target: {token: [...]}, pushOptions}`；
  通知必填 `category`（由 `HMS_CATEGORY` 配置，默认 `WORK`）和 `clickAction`。客户端 `EntryLinkStore` 只认
  `dsh_entry`，所以入口数据放 `notification.clickAction.data.dsh_entry`，值是
  `{"to":"recent","device":...,"session":...}` 的 JSON 串。入口不带标题：App 点开后按会话
  查本地会话表回填标题（`App.tsx` 的 `routeEntryRecent`），载荷里放一份只占 `data` 的 1024 字节额度。
- 载荷上限：整条请求（不含 push token）不超过 4096 字节，超了整条拒收（`80300008`）；
  `clickAction.data` 最大 1024 字节；标题 / 正文在设备侧按 1024 / 3072 字节截断展示。
  所以标题、正文、整包都在服务端先收敛（`fit_hms_message`），不指望华为替我们截。
- 响应：`80000000` 才算成功；令牌确认失效（`80300007`，或 `80100000` 的 `tokenFormatError`
  里包含这一枚）才摘登记，权益 / 项目 / 参数类错误不摘。V3 的 `80100001` 是请求参数错误，
  不能当令牌失效。
- `HMS_CATEGORY` 必须与 AGC「推送服务 → 配置 → 自分类权益」里实际申请并通过的类目逐字
  一致；对不上（或没申请）时华为把消息归为资讯营销类，受单设备每日 2 / 5 条频控，
  `push-type: 0` 的通知没有对应权益还会报 `noPushTypeRight`。**本项目 AGC 侧是否已申请
  `WORK` 尚未确认。**
