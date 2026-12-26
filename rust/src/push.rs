// 2026-12-26：完成 / 失败提醒后补发 iOS 静默推送（content-available），不落盘、不重试。
// 2026-12-26：结束推送按这一轮活动收尾（不再误收同会话新活动），回填设备 / 样式 / 计时；
// 折叠 id 改按事件槽、普通提醒补 apns-expiration。
// 本次改动：新增实时活动令牌登记口与 ActivityKit 结束推送（任务完成 / 失败时替 App 收尾）。
// 本次改动：发送口改为持久队列（eventId 幂等、跨重启重试），APNs 载荷与头带 eventId / 会话线程。
// 本次改动：HMS 用例改走发送路径的载荷装配，入口身份只从已认证的实例号来，不再手搓一条内容。
// 本次改动：鸿蒙载荷的入口 `device` 填电脑实例号（点通知落回那台电脑），不再填手机安装号。
// 本次改动：推送按平台分派，登记口规范化平台，并新增鸿蒙 HMS Push Kit 发送。
// 本次改动：APP 登记口认读令牌，宿主的撤销与发送口认写令牌。
// 本次改动：登记入口直接写偏好值，并去掉老插件按 category 猜 pending 的兜底。
// 本次改动：登记令牌桶前置、落盘移出写锁，新增按设备撤销，APNs 失败按类别记日志。
// 本次改动：总控下线后推送入口不再认老记录，过期令牌在写口统一拒绝。
// 本次改动：鸿蒙载荷按华为上限收敛（入口不再带标题、截断与整包预算），类目走 HMS_CATEGORY，
// 失败原因归类进日志。
//! 离线推送：总控持 APNs 与鸿蒙 HMS 两套凭据，替所有实例给它们的手机发通知。
//!
//! 为什么在这里而不是中转：中转是「一人一台」（还有大量自建），密钥配在那儿等于每台都得配一遍；
//! 总控是全项目唯一一台共用的服务器，配一次所有中转都通。
//!
//! 苹果鉴权用 **token-based**（`.p8` 密钥 + provider JWT），不用证书：密钥不过期，一把能推该团队
//! 全部 App。三样配置：`APNS_KEY`（.p8 内容或路径）、`APNS_KEY_ID`、`APNS_TEAM_ID`，外加
//! `APNS_TOPIC`（App 的 bundle id，默认 `com.dsh.mobile`）。**缺任何一样，APNs 就是关的**——
//! 没配密钥的部署照常跑地址目录，只是不发苹果通知。
//!
//! 鸿蒙走 Push Kit V3（HarmonyOS 5 / NEXT）：`HMS_PROJECT_ID` 与
//! `HMS_SERVICE_ACCOUNT_FILE`（AGC 服务账号 JSON）齐全才开。用服务账号私钥签 PS256 JWT
//! 直接作 Bearer 凭据，调 `v3/{projectId}/messages:send`。缺任何一样只关鸿蒙，不影响
//! APNs 与地址目录。
//!
//! 环境：开发构建拿到的令牌属于沙盒，TestFlight / App Store 的属于生产，两端点不通用。令牌
//! 登记时没带环境就按生产记；真发的时候若苹果回 `BadDeviceToken`，换另一个端点再试一次，
//! 成功就把这台设备的环境改记成那一头——开发者拿手机自测不用手工切环境。
//!
//! 重试分两层：每个目标当场再试一次抖动（1 秒后），更长跨度的失败交给持久队列
//! （`push_queue.rs`）按退避重排，进程重启也接着发；只有令牌永久失效才摘掉那条记录。
//! reqwest 的连接池负责复用连接。
//!
//! 总控在这里能看到通知文字（会话名、审批摘要、提问原文）——苹果那边必须收到明文，谁发推送
//! 谁就得看见内容。地址那部分仍然是密文，总控照样解不开。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PSS_SHA256};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::live_activity_store::{LiveActivityEntry, LiveActivityKey, LiveActivityStore};
use crate::push_queue::{NewPush, QueuedPush};
use crate::push_store::PushEntry;
use crate::state::{now_secs, persist_push_token, AppState};

/// 推送两个入口的正文上限：一条通知就是标题 + 正文 + 一小段交互数据。
const MAX_BODY_BYTES: usize = 16 * 1024;

/// 每实例的发送速率：一分钟 60 条、突发 20 条。总控是公网入口，这条口子连着苹果的接口，
/// 不能让人拿着自己那枚令牌无上限地刷。
pub(crate) const PUSH_PER_SEC: f64 = 1.0;
pub(crate) const PUSH_BURST: f64 = 20.0;

/// 登记接口的每实例令牌桶：突发 20 条，之后每秒补 2 条。放在取全局写锁之前。
const TOKEN_REG_PER_SEC: f64 = 2.0;
const TOKEN_REG_BURST: f64 = 20.0;
/// 多久没上报的桶可以回收，防止被轮换的 instanceId 撑大内存。
const TOKEN_BUCKET_IDLE: Duration = Duration::from_secs(600);
/// 设备号截到这个字节数：够放真实设备 id，又不让超长串占内存与磁盘。
const MAX_DEVICE_ID_BYTES: usize = 128;
/// 事件号同样截断：幂等键要进日志，不能被超长串撑大。
const MAX_EVENT_ID_BYTES: usize = 128;
/// 通知线程号是会话的另一份拷贝：正常会话号远小于这个数，截一下免得挤占 4KB 载荷预算。
const MAX_THREAD_ID_BYTES: usize = 128;
/// 实时活动号截到这个字节数：它是存储键也进日志，别让超长串撑大文件。
const MAX_ACTIVITY_ID_BYTES: usize = 128;

struct TokenBucket {
    tokens: f64,
    last: Instant,
}

/// 取锁之前先过这一关：每个实例自己的令牌桶，扣不到就直接 429。
fn token_register_allowed(instance_id: &str) -> bool {
    static BUCKETS: OnceLock<Mutex<HashMap<String, TokenBucket>>> = OnceLock::new();
    let mut buckets = BUCKETS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let now = Instant::now();
    buckets.retain(|_, bucket| now.duration_since(bucket.last) < TOKEN_BUCKET_IDLE);
    let bucket = buckets
        .entry(instance_id.to_string())
        .or_insert(TokenBucket { tokens: TOKEN_REG_BURST, last: now });
    let dt = now.duration_since(bucket.last).as_secs_f64().max(0.0);
    bucket.tokens = (bucket.tokens + dt * TOKEN_REG_PER_SEC).min(TOKEN_REG_BURST);
    bucket.last = now;
    if bucket.tokens >= 1.0 {
        bucket.tokens -= 1.0;
        true
    } else {
        false
    }
}

/// 按 UTF-8 字符边界截到最多 `max` 字节，别切出半个字。
fn byte_prefix(value: &str, max: usize) -> &str {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// 事件槽：从 `eventId` 截到 `:turn:<turn>` 或 `:card:<rpcId>` 的末尾。
///
/// 同一轮的 completed / failed、同一张卡的占位 → 真 id 落在同一个槽里；没有这两段的
/// 老形状 eventId 返回 `None`，由调用方按旧行为带上会话前缀。
fn event_slot(event_id: &str) -> Option<&str> {
    let mut end: Option<usize> = None;
    for marker in [":turn:", ":card:"] {
        let Some(start) = event_id.find(marker) else {
            continue;
        };
        let value_start = start + marker.len();
        let value_end = event_id[value_start..]
            .find(':')
            .map(|offset| value_start + offset)
            .unwrap_or(event_id.len());
        end = Some(end.map_or(value_end, |current| current.min(value_end)));
    }
    end.map(|end| &event_id[..end])
}

/// FNV-1a 64 位十六进制短 id。只用于把超过 APNs 64 字节上限的折叠 id 压成定长 16 字符，
/// 不做安全校验；同一槽每次算出同一个值，重投才能互相替换。
fn fnv1a64_hex(value: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// 按 UTF-8 字符边界截断设备号。
fn truncate_device_id(value: &str) -> &str {
    byte_prefix(value, MAX_DEVICE_ID_BYTES)
}

/// APNs 生产 / 沙盒入口。令牌跟环境绑定，打错端点会回 `BadDeviceToken`。
const APNS_PRODUCTION: &str = "https://api.push.apple.com";
const APNS_SANDBOX: &str = "https://api.sandbox.push.apple.com";

/// 默认通知的 topic 就是 App 的 bundle id。
const DEFAULT_TOPIC: &str = "com.dsh.mobile";

/// 实时活动（ActivityKit）推送的 topic 后缀：苹果要求按 bundle id 加这一段，与普通通知分开。
const LIVE_ACTIVITY_TOPIC_SUFFIX: &str = ".push-type.liveactivity";
/// 结束推送的 `apns-expiration`：5 分钟后还没投出去就丢，收尾晚了没有意义。
const LIVE_ACTIVITY_EXPIRATION_SECS: u64 = 300;
/// 结束后卡片自动消失的时间：同一个 5 分钟，让锁屏上的人看见「完了」再消失。
const LIVE_ACTIVITY_DISMISSAL_SECS: u64 = 300;
/// 普通提醒离线保留 15 分钟：手机不在线时苹果至少还会按这一格继续投，而不是只试一次。
const ALERT_EXPIRATION_SECS: u64 = 900;
/// 静默推送的 `apns-expiration`：5 分钟内还投不出去就丢。它是「现在去核对一下」的一次
/// 唤起，过了这一轮再叫醒 App 只会读到已经过期的状态。
const BACKGROUND_EXPIRATION_SECS: u64 = 300;
/// 结束事件与活动起点的容差：同一轮收尾与起点前后脚到，别被毫秒差挡掉。
const LIVE_ACTIVITY_ROUND_TOLERANCE_MS: u64 = 5_000;

/// 鸿蒙 Push Kit：服务账号 JWT 的 audience 与按 projectId 发送的入口。
const HMS_JWT_AUD: &str = "https://oauth-login.cloud.huawei.com/oauth2/v3/token";
const HMS_SEND_BASE: &str = "https://push-api.cloud.huawei.com/v3";
/// Push Kit 的业务成功码；HTTP 200 不等于发成功，要看这个。
const HMS_SUCCESS: &str = "80000000";
/// 服务账号 JWT 有效期一小时；提前一分钟换新的，避免拿着刚好到点的令牌去发。
const HMS_JWT_LIFETIME: u64 = 3600;
const HMS_JWT_REFRESH_MARGIN: Duration = Duration::from_secs(60);
/// 华为 Push Kit V3 的载荷上限（官方文档「使用约束」）：
/// - 整条请求体（不含 push token）不能超过 4096 字节，超了整条拒收，业务码 `80300008`；
/// - `clickAction.data` 是 key-value，最大 1024 字节；
/// - 通知标题 / 正文在设备侧按 1024 / 3072 字节截断展示（HarmonyOS Notification Kit），
///   先在服务端截好，通知栏显示的内容才和投递内容一致。
///
/// 整包预算沿用 APNs 的余量习惯留 3800：JSON 转义和字段名都算在里面。
/// 依据：
/// - 整包 4096 / 80300008：https://developer.huawei.com/consumer/cn/doc/harmonyos-references/push-scenariozed-api-intro
/// - data 1024 字节：https://developer.huawei.com/consumer/cn/doc/harmonyos-references/push-api-service-noti
/// - 标题 / 正文展示上限：https://developer.huawei.com/consumer/cn/doc/harmonyos-references/js-apis-inner-notification-notificationcontent
const HMS_PAYLOAD_BUDGET: usize = 3800;
const HMS_CLICK_DATA_BYTES: usize = 1024;
const HMS_TITLE_BYTES: usize = 1024;
const HMS_BODY_BYTES: usize = 3072;

/// AGC 通知自分类类目。必须与 AGC「推送服务 → 配置 → 自分类权益」里实际申请并通过的
/// `category` **逐字一致**（大写英文单词）；不一致时华为把消息归为资讯营销类，受单设备
/// 每日 2 / 5 条频控。默认 `WORK`（工作事项提醒）—— 本项目 AGC 侧是否已申请 WORK 尚未确认，
/// 上线前按实际审核结果用 `HMS_CATEGORY` 覆盖。
const DEFAULT_HMS_CATEGORY: &str = "WORK";
/// APNs provider token 苹果认 30 分钟。同一 token 必须复用：每条推送现签一份新 JWT 会被苹果
/// 判成 provider token 更新太频繁（429 TooManyProviderTokenUpdates）。提前一分钟换。
const APNS_JWT_LIFETIME: u64 = 1800;
const APNS_JWT_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// 一条载荷要守的字节预算。APNs 硬上限 4096，留出余量：超过就先降级再发。
const PAYLOAD_BUDGET: usize = 3800;

/// 一份可用的推送配置。四样齐全才算配置过。
#[derive(Clone)]
pub struct ApnsConfig {
    pub team_id: String,
    pub key_id: String,
    pub topic: String,
    private_key: Arc<SigningKey>,
}

impl ApnsConfig {
    /// 从部署配置装配。`key` 接受 PEM 内容或文件路径（含 `~` 展开）。
    /// 任一要素缺失 / 密钥解析失败都返回 `Err`，调用方据此判定推送关闭。
    pub fn from_env() -> Result<Self, String> {
        let team_id = non_empty("APNS_TEAM_ID")?;
        let key_id = non_empty("APNS_KEY_ID")?;
        let key = non_empty("APNS_KEY")?;
        let topic = std::env::var("APNS_TOPIC")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| DEFAULT_TOPIC.to_string());
        Self::from_parts(&team_id, &key_id, &topic, &key)
    }

    /// 四要素显式装配（测试用它避开环境变量的全局性）。
    fn from_parts(team_id: &str, key_id: &str, topic: &str, key: &str) -> Result<Self, String> {
        let pem = load_pem(key)?;
        let der = pem_to_der(&pem)?;
        let private_key = signing_key_from_der(&der)?;
        Ok(Self {
            team_id: team_id.to_string(),
            key_id: key_id.to_string(),
            topic: topic.to_string(),
            private_key: Arc::new(private_key),
        })
    }

    /// 签一份 provider JWT。每次发送都现签（30 分钟内苹果都认，签一次是微秒级，
    /// 不值得为缓存引入时钟账）。
    fn provider_jwt(&self) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let header = json!({ "alg": "ES256", "kid": self.key_id });
        let claims = json!({ "iss": self.team_id, "iat": now });
        let encode = |value: &Value| base64_url(serde_json::to_string(value).unwrap_or_default().as_bytes());
        let signing_input = format!("{}.{}", encode(&header), encode(&claims));
        let signature: Signature = self.private_key.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", base64_url(&signature.to_bytes()))
    }
}

#[derive(Deserialize)]
struct ServiceAccountFile {
    #[serde(default)]
    key_id: String,
    #[serde(default)]
    private_key: String,
    /// 官方服务账号文件用 sub_account 作 JWT 的 iss；有的导出里叫 client_id。
    #[serde(default)]
    sub_account: String,
    #[serde(default)]
    client_id: String,
}

/// 一份可用的鸿蒙推送配置。项目 ID 与服务账号文件都齐才算配置过。
#[derive(Clone)]
pub struct HmsConfig {
    pub project_id: String,
    key_id: String,
    sub_account: String,
    key: Arc<RsaKeyPair>,
}

impl HmsConfig {
    /// 从部署配置装配；任一要素缺失 / 服务账号文件读不了都返回 `Err`，
    /// 调用方据此只关鸿蒙推送。
    pub fn from_env() -> Result<Self, String> {
        let project_id = non_empty("HMS_PROJECT_ID")?;
        let path = non_empty("HMS_SERVICE_ACCOUNT_FILE")?;
        Self::from_file(&project_id, &path)
    }

    fn from_file(project_id: &str, path: &str) -> Result<Self, String> {
        let account = read_service_account(path)?;
        let sub_account = if account.sub_account.trim().is_empty() {
            account.client_id.to_string()
        } else {
            account.sub_account.to_string()
        };
        Self::from_parts(project_id, &account.key_id, &sub_account, &account.private_key)
    }

    /// 显式装配（测试用它避开环境变量与服务账号文件路径）。
    fn from_parts(
        project_id: &str,
        key_id: &str,
        sub_account: &str,
        private_key: &str,
    ) -> Result<Self, String> {
        Ok(Self {
            project_id: required("HMS_PROJECT_ID", project_id)?,
            key_id: required("服务账号 key_id", key_id)?,
            sub_account: required("服务账号 sub_account", sub_account)?,
            key: Arc::new(rsa_key_from_pem(private_key)?),
        })
    }

    fn sign_jwt(&self, now: u64) -> Result<String, String> {
        let header = json!({ "alg": "PS256", "typ": "JWT", "kid": self.key_id });
        let claims = json!({
            "aud": HMS_JWT_AUD,
            "iss": self.sub_account,
            "iat": now,
            "exp": now + HMS_JWT_LIFETIME,
        });
        let signing_input = format!(
            "{}.{}",
            base64_url(&serde_json::to_vec(&header).map_err(|error| error.to_string())?),
            base64_url(&serde_json::to_vec(&claims).map_err(|error| error.to_string())?),
        );
        let mut signature = vec![0u8; self.key.public().modulus_len()];
        self.key
            .sign(
                &RSA_PSS_SHA256,
                &SystemRandom::new(),
                signing_input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| "服务账号私钥签名失败".to_string())?;
        Ok(format!("{signing_input}.{}", base64_url(&signature)))
    }
}

fn required(name: &str, value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        Err(format!("{name} not set"))
    } else {
        Ok(value.to_string())
    }
}

/// AGC 服务账号 JSON：路径（支持 `~/`）指向下载下来的 `*_private.json`。
fn read_service_account(raw: &str) -> Result<ServiceAccountFile, String> {
    let path = if let Some(rest) = raw.trim().strip_prefix("~/") {
        let home = std::env::var("HOME").map_err(|_| "HMS_SERVICE_ACCOUNT_FILE 带了 ~ 但拿不到 HOME".to_string())?;
        std::path::PathBuf::from(home).join(rest)
    } else {
        std::path::PathBuf::from(raw.trim())
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("服务账号文件读不到（{}）：{error}", path.display()))?;
    let account: ServiceAccountFile = serde_json::from_str(&text)
        .map_err(|error| format!("服务账号文件不是合法 JSON：{error}"))?;
    if account.private_key.trim().is_empty() {
        return Err("服务账号文件缺 private_key".to_string());
    }
    if account.key_id.trim().is_empty() {
        return Err("服务账号文件缺 key_id".to_string());
    }
    if account.sub_account.trim().is_empty() && account.client_id.trim().is_empty() {
        return Err("服务账号文件缺 sub_account / client_id".to_string());
    }
    Ok(account)
}

/// 服务账号私钥是 PKCS#8 PEM（有时把换行存成字面量 `\n`）。
fn rsa_key_from_pem(pem: &str) -> Result<RsaKeyPair, String> {
    use base64::Engine as _;
    let normalized = pem.replace("\\n", "\n").replace('\r', "");
    let body = normalized
        .lines()
        .filter(|line| !line.starts_with("-----") && !line.trim().is_empty())
        .collect::<String>();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|error| format!("服务账号 private_key 的 base64 段解不开：{error}"))?;
    RsaKeyPair::from_pkcs8(&der)
        .map_err(|_| "服务账号 private_key 不是可解析的 PKCS#8 RSA 私钥".to_string())
}

#[derive(Debug)]
pub struct SendError {
    message: String,
    /// 失败归类：日志里记 `kind=` 这一格，按它聚合就是各原因的失败计数。
    /// 不新造存储——现有推送日志里没有失败计数，归类留在已有的失败日志行上。
    kind: &'static str,
    /// 这条令牌永久失效（苹果说它不认），该从表里摘掉。
    invalid_token: bool,
    /// 410：令牌已经注销，换环境也没用。
    unregistered: bool,
    /// 一次抖动（限流 / 苹果那边 5xx / 网络超时）：过一会儿重发一次可能就好了。
    /// 凭据类错误（403 那几种）不算 —— 重发多少次都是同样的拒绝。
    retryable: bool,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl SendError {
    /// 稳定的失败类别，日志里按 `kind=` 统计。
    fn kind(&self) -> &'static str {
        self.kind
    }
}

fn rejected(status: u16, body: &str) -> SendError {
    let reason = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| value.get("reason").and_then(Value::as_str).map(str::to_string));
    let unregistered = status == 410;
    let invalid_token = unregistered
        || matches!(reason.as_deref(), Some("BadDeviceToken" | "ExpiredToken"));
    let kind = if unregistered {
        "unregistered"
    } else if invalid_token {
        "invalid-token"
    } else if status == 429 {
        "throttled"
    } else if status >= 500 {
        "server"
    } else if status == 403 {
        // ExpiredProviderToken / InvalidProviderToken：凭据问题，令牌本身没坏。
        "auth"
    } else if status == 413 {
        // PayloadTooLarge：载荷瘦身没兜住，属于这里要盯的回归。
        "payload"
    } else {
        "rejected"
    };
    SendError {
        message: format!("apns rejected ({status}): {body}"),
        kind,
        invalid_token,
        unregistered,
        // 429 与苹果侧的 5xx 都是「等一会儿再来」，下一拍可能就成。
        retryable: status == 429 || status >= 500,
    }
}

/// 推送出口。`None` = 推送未配置（功能关闭）。
#[derive(Clone)]
pub struct ApnsClient {
    config: ApnsConfig,
    http: reqwest::Client,
    token: Arc<Mutex<Option<ApnsToken>>>,
}

impl ApnsClient {
    pub fn new(config: ApnsConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client with timeout"),
            token: Arc::new(Mutex::new(None)),
        }
    }

    /// 取一份还在有效期内的 provider JWT；没有或快到期才现签一份并缓存。
    /// 同一份 token 在有效期里反复用，避免被苹果判成更新太频繁。
    fn cached_jwt(&self) -> String {
        {
            let guard = self.token.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(token) = guard.as_ref() {
                if Instant::now() < token.expires_at {
                    return token.value.clone();
                }
            }
        }
        let jwt = self.config.provider_jwt();
        let ttl = Duration::from_secs(APNS_JWT_LIFETIME).saturating_sub(APNS_JWT_REFRESH_MARGIN);
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = Some(ApnsToken {
            value: jwt.clone(),
            expires_at: Instant::now() + ttl,
        });
        jwt
    }

    /// 发一条推送。失败交给调用方记日志；推送是增强通道，不影响地址目录。
    ///
    /// `collapse_id` 填 `apns-collapse-id`（苹果限 64 字节）：同一事件重投时替换旧通知，
    /// 不会在通知栏堆两条。
    pub async fn send(
        &self,
        token: &str,
        env: &str,
        payload: &Value,
        collapse_id: Option<&str>,
    ) -> Result<(), SendError> {
        self.deliver(
            token,
            env,
            payload,
            &alert_headers(&self.config.topic, now_secs()),
            collapse_id,
        )
        .await
    }

    /// 发一条 ActivityKit 结束推送。头与普通通知不同（topic 带后缀、push-type 是 liveactivity、
    /// 还要 apns-expiration），所以单独开一个口子，复用同一条发送与失败归类。
    pub async fn send_live_activity(
        &self,
        token: &str,
        env: &str,
        payload: &Value,
        expiration: u64,
    ) -> Result<(), SendError> {
        self.deliver(
            token,
            env,
            payload,
            &live_activity_headers(&self.config.topic, expiration),
            None,
        )
        .await
    }

    /// 发一条 iOS 静默推送：`aps.content-available=1` 让 App 在后台醒来自己核对状态，
    /// 不弹横幅、不出声。头与 alert 不同（`background` + priority 5 + 5 分钟过期），
    /// 所以单独开一个口子，复用同一条发送与失败归类。
    ///
    /// 不排队、不重试：这条通道是 alert 的补充，晚到就失去意义，失败只由调用方记日志。
    pub async fn send_background(
        &self,
        token: &str,
        env: &str,
        payload: &Value,
    ) -> Result<(), SendError> {
        let expiration = now_secs().saturating_add(BACKGROUND_EXPIRATION_SECS);
        self.deliver(
            token,
            env,
            payload,
            &background_headers(&self.config.topic, expiration),
            None,
        )
        .await
    }

    async fn deliver(
        &self,
        token: &str,
        env: &str,
        payload: &Value,
        headers: &[(&'static str, String)],
        collapse_id: Option<&str>,
    ) -> Result<(), SendError> {
        let jwt = self.cached_jwt();
        let mut request = self
            .http
            .post(format!("{}/3/device/{}", endpoint(env), token))
            .header(header::AUTHORIZATION, format!("bearer {jwt}"));
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        if let Some(collapse_id) = collapse_id.filter(|value| !value.is_empty()) {
            request = request.header("apns-collapse-id", collapse_id);
        }
        let response = request
            .json(payload)
            .send()
            .await
            .map_err(|error| {
                // reqwest 的错误串带完整 URL（含设备令牌），不能整条进日志。
                let kind = if error.is_timeout() {
                    "timeout"
                } else if error.is_connect() {
                    "connect"
                } else {
                    "request"
                };
                SendError {
                    message: format!("apns request failed: {kind}"),
                    kind: "network",
                    invalid_token: false,
                    unregistered: false,
                    // 连不上 / 超时是最典型的抖动。
                    retryable: true,
                }
            })?;
        let status = response.status();
        if status.is_success() {
            Ok(())
        } else {
            let body = response.text().await.unwrap_or_default();
            Err(rejected(status.as_u16(), &body))
        }
    }
}

struct HmsToken {
    value: String,
    expires_at: Instant,
}

struct ApnsToken {
    value: String,
    expires_at: Instant,
}

/// 鸿蒙 Push Kit 出口：缓存服务账号 JWT，按 projectId 发通知。
#[derive(Clone)]
pub struct HmsClient {
    config: HmsConfig,
    http: reqwest::Client,
    token: Arc<Mutex<Option<HmsToken>>>,
}

impl HmsClient {
    pub fn new(config: HmsConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client with timeout"),
            token: Arc::new(Mutex::new(None)),
        }
    }

    fn cached_token(&self) -> Option<String> {
        let mut guard = self.token.lock().unwrap_or_else(|error| error.into_inner());
        match guard.as_ref() {
            Some(token) if Instant::now() < token.expires_at => Some(token.value.clone()),
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    /// 服务账号 JWT 本身就是 Bearer 凭据：签一次缓存到到期前一分钟。
    fn access_token(&self) -> Result<String, SendError> {
        if let Some(token) = self.cached_token() {
            return Ok(token);
        }
        let token = self.config.sign_jwt(now_secs()).map_err(|message| SendError {
            message,
            kind: "auth",
            invalid_token: false,
            unregistered: false,
            retryable: false,
        })?;
        let ttl = Duration::from_secs(HMS_JWT_LIFETIME).saturating_sub(HMS_JWT_REFRESH_MARGIN);
        *self.token.lock().unwrap_or_else(|error| error.into_inner()) = Some(HmsToken {
            value: token.clone(),
            expires_at: Instant::now() + ttl,
        });
        Ok(token)
    }

    /// 发一条通知；返回 `Err` 时由调用方决定重试或摘令牌。
    pub async fn send(&self, token: &str, payload: &Value) -> Result<(), SendError> {
        let access_token = self.access_token()?;
        let response = self
            .http
            .post(hms_send_url(&self.config.project_id))
            .bearer_auth(access_token)
            // V3 用请求头区分场景，通知消息固定 push-type: 0。
            .header("push-type", "0")
            .json(payload)
            .send()
            .await
            .map_err(|error| network_error("hms", &error))?;
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        let value = serde_json::from_str::<Value>(&body).unwrap_or(Value::Null);
        let code = value.get("code").and_then(Value::as_str).unwrap_or("");
        if status.is_success() && code == HMS_SUCCESS {
            return Ok(());
        }
        Err(hms_rejected(status.as_u16(), &value, token))
    }
}

/// 网络层失败的统一形状：reqwest 的错误串带完整 URL，不整条进日志。
fn network_error(prefix: &str, error: &reqwest::Error) -> SendError {
    let kind = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else {
        "request"
    };
    SendError {
        message: format!("{prefix} request failed: {kind}"),
        kind: "network",
        invalid_token: false,
        unregistered: false,
        retryable: true,
    }
}

/// V3 的 80100000 消息形如
/// `{"illegalTokens":{"tokenFormatError":["tok"]},"success":1,"failure":1}`。
fn hms_token_format_error(msg: &str, token: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(msg) else {
        return false;
    };
    value
        .get("illegalTokens")
        .and_then(|illegal| illegal.get("tokenFormatError"))
        .and_then(Value::as_array)
        .map(|tokens| tokens.iter().any(|value| value.as_str() == Some(token)))
        .unwrap_or(false)
}

/// 华为的业务错误码转成发送结果。只有明确的「令牌不行」才允许摘记录。
fn hms_rejected(status: u16, body: &Value, token: &str) -> SendError {
    let code = body.get("code").and_then(Value::as_str).unwrap_or("");
    let msg = body.get("msg").and_then(Value::as_str).unwrap_or("");
    let invalid_token = match code {
        // 部分 Token 发送成功：V3 把失败清单塞在 msg 的 JSON 里，只有
        // `tokenFormatError` 里确实有这一枚才算它失效；权益 / 项目类原因不算。
        "80100000" => hms_token_format_error(msg, token),
        // 所有 Token 都无效。配置类原因（无推送权益、项目不匹配）不能当成令牌失效。
        "80300007" => !msg.contains("noPushTypeRight")
            && !msg.contains("noRight")
            && !msg.contains("appinfoError"),
        _ => false,
    };
    let kind = if invalid_token {
        "invalid-token"
    } else if status == 429 {
        "throttled"
    } else if status >= 500 {
        "server"
    } else if status == 401 || status == 403 || code.starts_with("802") {
        // 802xxx：服务账号 JWT / 鉴权失败，换一次凭据或修配置，不是令牌问题。
        "auth"
    } else if code == "80300008" {
        // 请求体超过华为的 4096 字节上限（见 HMS_PAYLOAD_BUDGET 的注释）。
        "payload"
    } else if code == "80300007" {
        // 令牌都在，但应用 / 项目没这个推送权益（noPushTypeRight 等）。
        "rights"
    } else if code.starts_with("801") || code.starts_with("806") {
        // 801xxx：消息结构 / 参数错误；806xxx：推送目标或请求参数错误。
        "params"
    } else {
        "rejected"
    };
    SendError {
        message: format!("hms rejected ({status}): code={code}"),
        kind,
        invalid_token,
        unregistered: false,
        retryable: status == 429 || status >= 500,
    }
}

/// 全局出口。启动时配置过才有；其余全部路径先问它。
static APNS_CLIENT: OnceLock<Option<ApnsClient>> = OnceLock::new();
static HMS_CLIENT: OnceLock<Option<HmsClient>> = OnceLock::new();
/// 鸿蒙通知类目只在启动时从 `HMS_CATEGORY` 读一次；空 / 缺省用 `DEFAULT_HMS_CATEGORY`。
static HMS_CATEGORY: OnceLock<String> = OnceLock::new();

/// `HMS_CATEGORY` 的取值规则：非空就原样用（华为要求逐字一致，不做大小写转换），
/// 缺省 / 空串 / 全空白回默认 `WORK`。
fn normalize_hms_category(value: Option<&str>) -> String {
    match value.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => value.to_string(),
        None => DEFAULT_HMS_CATEGORY.to_string(),
    }
}

fn hms_category() -> &'static str {
    HMS_CATEGORY
        .get()
        .map(String::as_str)
        .unwrap_or(DEFAULT_HMS_CATEGORY)
}

/// 装配全局推送出口。配置缺失 / 密钥解析失败都只是打一条日志，**不崩**：
/// 没配密钥的部署照常提供地址目录。两套配置互相独立，缺一样只关那一路。
pub fn init_from_env() {
    let category = normalize_hms_category(std::env::var("HMS_CATEGORY").ok().as_deref());
    let _ = HMS_CATEGORY.set(category);
    let apns = match ApnsConfig::from_env() {
        Ok(config) => {
            println!("dsh-directory: push enabled, topic={}", config.topic);
            Some(ApnsClient::new(config))
        }
        Err(reason) => {
            println!("dsh-directory: push disabled: {reason}");
            None
        }
    };
    let hms = match HmsConfig::from_env() {
        Ok(config) => {
            println!("dsh-directory: hms push enabled, project_id={}", config.project_id);
            Some(HmsClient::new(config))
        }
        Err(reason) => {
            println!("dsh-directory: hms push disabled: {reason}");
            None
        }
    };
    let _ = APNS_CLIENT.set(apns);
    let _ = HMS_CLIENT.set(hms);
}

/// 任一推送通道打开即可（健康检查露出用）。
pub fn enabled() -> bool {
    apns_enabled() || hms_enabled()
}

fn apns_enabled() -> bool {
    APNS_CLIENT
        .get()
        .map(|client| client.is_some())
        .unwrap_or(false)
}

fn hms_enabled() -> bool {
    HMS_CLIENT
        .get()
        .map(|client| client.is_some())
        .unwrap_or(false)
}

fn apns_client() -> Option<ApnsClient> {
    APNS_CLIENT.get().and_then(|client| client.as_ref().cloned())
}

fn hms_client() -> Option<HmsClient> {
    HMS_CLIENT.get().and_then(|client| client.as_ref().cloned())
}

/// 令牌登记的平台。老客户端不带这个字段，一律按 iOS 记，行为与以前一致。
fn normalize_platform(value: Option<&str>) -> &'static str {
    match value.map(str::trim) {
        Some("harmony") => "harmony",
        _ => "ios",
    }
}

/// 令牌登记的环境。只有这两个值，别的一律按生产记。
fn normalize_env(value: Option<&str>) -> &'static str {
    match value.map(str::trim) {
        Some("sandbox") => "sandbox",
        _ => "production",
    }
}

fn other_env(env: &str) -> &'static str {
    if env == "sandbox" {
        "production"
    } else {
        "sandbox"
    }
}

fn endpoint(env: &str) -> &'static str {
    if env == "sandbox" {
        APNS_SANDBOX
    } else {
        APNS_PRODUCTION
    }
}

/// 实时活动推送的 topic：`<bundle id>.push-type.liveactivity`。苹果按这一段把活动推送与
/// 普通提醒分开，写错了回 `TopicDisallowed`。
fn live_activity_topic(bundle: &str) -> String {
    format!("{bundle}{LIVE_ACTIVITY_TOPIC_SUFFIX}")
}

/// 普通通知的请求头。`apns-expiration` 给手机离线留 15 分钟，过了才丢。
fn alert_headers(bundle: &str, now: u64) -> Vec<(&'static str, String)> {
    vec![
        // 令牌鉴权必须自带 topic（App 的 bundle id），否则苹果回 MissingTopic。
        ("apns-topic", bundle.to_string()),
        ("apns-push-type", "alert".to_string()),
        ("apns-priority", "10".to_string()),
        (
            "apns-expiration",
            now.saturating_add(ALERT_EXPIRATION_SECS).to_string(),
        ),
    ]
}

/// ActivityKit 结束推送的请求头。三项都被苹果卡死：topic 必须带活动后缀、push-type 必须是
/// `liveactivity`、priority 只能是 10；expiration 到了就丢，所以结束推送不做长时间重试。
fn live_activity_headers(bundle: &str, expiration: u64) -> Vec<(&'static str, String)> {
    vec![
        ("apns-topic", live_activity_topic(bundle)),
        ("apns-push-type", "liveactivity".to_string()),
        ("apns-priority", "10".to_string()),
        ("apns-expiration", expiration.to_string()),
    ]
}

/// 静默推送（background）的请求头。`apns-priority` 只有 5 是合法的低优先级：它不打断用户，
/// 也不保证立刻投递；写 10 会被苹果当成「静默推送却要人立刻看见」的矛盾组合。
///
/// topic 仍是 App 的 bundle id；`apns-expiration` 是绝对 Unix 秒（见 `BACKGROUND_EXPIRATION_SECS`）。
fn background_headers(bundle: &str, expiration: u64) -> Vec<(&'static str, String)> {
    vec![
        ("apns-topic", bundle.to_string()),
        ("apns-push-type", "background".to_string()),
        ("apns-priority", "5".to_string()),
        ("apns-expiration", expiration.to_string()),
    ]
}

/// 目标令牌是否该发：空 `device_id` 命中该实例全部令牌，非空时只命中同名设备。
pub fn should_send(token_device: &str, device_id: &str) -> bool {
    device_id.is_empty() || token_device == device_id
}

/// 组装推送载荷。`category` 为空不写 aps.category，`interaction` 为 None 不写顶层
/// `dshInteraction`——普通完成提醒的载荷因此没有多余的键。
fn build_payload(
    instance_id: &str,
    title: &str,
    body: &str,
    session_id: &str,
    category: &str,
    interaction: Option<&Value>,
) -> Value {
    let mut aps = json!({
        "alert": { "title": title, "body": body },
        "sound": "default",
        // 展示前要先过 App 的通知服务扩展（它读响铃账本：本地轮询已经把这一轮响过了就
        // 把这次的声音去掉）。系统只在带这一格时才唤起扩展 —— 缺了它，扩展永远不会被调用，
        // 「本地响完推送又响一声」就拦不住。
        "mutable-content": 1,
    });
    if !category.is_empty() {
        aps["category"] = json!(category);
    }
    let mut payload = json!({
        "aps": aps,
        // 自定义键：App 点通知跳会话用。
        "sessionId": session_id,
        "instanceId": instance_id,
    });
    if let Some(interaction) = interaction {
        payload["dshInteraction"] = interaction.clone();
    }
    payload
}

/// 收尾静默推送的载荷：只有 `aps.content-available=1` 与三个身份键。
///
/// 不写 alert / sound / badge / category —— 这条推送不打扰用户，只让 App 在后台醒来，
/// 按 `eventId` 去核对这一轮的最终状态。`eventId` 为空（老宿主）时不写空键，与 alert
/// 载荷同一套取舍。
fn build_background_payload(instance_id: &str, event_id: &str, session_id: &str) -> Value {
    let mut payload = json!({
        "aps": { "content-available": 1 },
        "sessionId": session_id,
        "instanceId": instance_id,
    });
    if !event_id.is_empty() {
        payload["eventId"] = json!(event_id);
    }
    payload
}

/// ActivityKit 结束推送的载荷。`content-state` 只填 App 那张 `ContentState` 必需的几格：
/// 缺的字段客户端 `Codable` 解码有默认值，塞未知字段反而会被当无效内容。
///
/// `running` 必须显式写 false —— 它解码时的缺省是 true，漏了这张卡会显示成还在跑。
///
/// 身份、样式与计时按每个 token 自己的登记来：`targetDevice` 是手机设备记录 id（不是电脑
/// 实例号），`elapsed` 从这张活动的起点算成定格字符串，`style` 是对象才带。
/// 不写 `startedAt`：ActivityKit 的 `Date` 是 2001 参考秒，硬塞 Unix 秒会变成 1970 年；
/// 非空 `elapsed` 已经把计时定格。
fn build_live_activity_end_payload(
    device_id: &str,
    title: &str,
    body: &str,
    session_id: &str,
    kind: &str,
    entry: &LiveActivityEntry,
    now: u64,
    now_ms: u64,
) -> Value {
    let failed = kind == "failed";
    // 岛右边那一格只有一个字：正文有就用正文（失败原因），没有就退回勾 / 叉。
    let island_word = if body.is_empty() {
        if failed {
            "✗"
        } else {
            "✓"
        }
    } else {
        body
    };
    let target_title = entry
        .title
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(title);
    let mut state = json!({
        "summary": title,
        "status": body,
        "brand": entry.brand.as_deref().unwrap_or(""),
        "running": false,
        "pending": false,
        "runningCount": 0,
        "pendingCount": 0,
        "finished": true,
        "elapsed": elapsed_text(entry.started_at, now_ms),
        "islandKind": if failed { "failed" } else { "done" },
        "islandWord": island_word,
        "cardPrimary": title,
        "islandPrimary": title,
        "targetDevice": device_id,
        "targetSession": session_id,
        "targetTitle": target_title,
    });
    if let Some(style) = entry.style.as_ref().filter(|value| value.is_object()) {
        state["style"] = style.clone();
    }
    json!({
        "aps": {
            // 苹果按这一刻的钟算计时，缺了就整条不收。
            "timestamp": now,
            "event": "end",
            "dismissal-date": now + LIVE_ACTIVITY_DISMISSAL_SECS,
            "content-state": state,
        }
    })
}

/// 定格用时：`m:ss` / `h:mm:ss`，与 iOS 客户端 `durationText` 同一形状。
/// 没有起点（老记录）时写 `0:00`；空串会让客户端继续跑实时计时器。
fn elapsed_text(started_at: Option<u64>, now_ms: u64) -> String {
    let Some(started_at) = started_at else {
        return "0:00".to_string();
    };
    let seconds = now_ms.saturating_sub(started_at).saturating_add(500) / 1000;
    let hours = seconds / 3600;
    let minutes = (seconds % 3600) / 60;
    let rest = seconds % 60;
    if hours > 0 {
        format!("{hours}:{minutes:02}:{rest:02}")
    } else {
        format!("{minutes}:{rest:02}")
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn hms_send_url(project_id: &str) -> String {
    format!("{}/{}/messages:send", HMS_SEND_BASE, project_id)
}

/// 鸿蒙 V3 通知体。V3 没有 V1 的 `message.data`：入口信息放
/// `payload.notification.clickAction.data`，点通知时作为 Want 参数交给客户端；
/// `category` / `clickAction` 在 V3 是必填项。
///
/// 入口里的 `device` 是**电脑实例号**：客户端把 `dsh_entry` 原样交给 `openChat` 当设备记录 id
/// （鸿蒙设备记录的主键就是电脑实例号）。填手机自己的安装号会落到一台不存在的设备上，点开
/// 什么都打不开 —— 与 APNs 载荷顶层那个 `instanceId` 同一口径。
///
/// 载荷按华为上限收敛（`fit_hms_message`）：标题 / 正文先按设备侧展示上限截断，整包再压进
/// `HMS_PAYLOAD_BUDGET`（4096 字节硬上限内留余量）。
fn build_hms_message(
    token: &str,
    instance_id: &str,
    title: &str,
    body: &str,
    session_id: &str,
    category: &str,
) -> Value {
    let mut message = json!({
        "payload": {
            "notification": {
                "category": category,
                "title": title,
                "body": body,
                "clickAction": {
                    "actionType": 0,
                    // 客户端 EntryLinkStore 只认 `dsh_entry` 这个 JSON 串，其余键不要。
                    "data": hms_entry(instance_id, session_id),
                }
            }
        },
        "target": { "token": [token] },
        "pushOptions": { "testMessage": false },
    });
    fit_hms_message(&mut message);
    message
}

/// 点通知的入口数据。**不放标题**：点开后的标题由 App 按 `session` 查本地会话表回填
/// （`App.tsx` 的 `routeEntryRecent` 用 `resolveSessionLocation` 取标题，不读载荷里的），
/// 放一份只会白白占字节。
///
/// `clickAction.data` 在华为侧上限 1024 字节。真顶过上限时先丢 `device`（App 能从会话
/// 反查设备），再丢 `session`（退化成只打开 App 首页）—— 电脑实例号只有 8 / 32 位十六进制，
/// 正常到不了这一步，这里只是守住上限。
fn hms_entry(instance_id: &str, session_id: &str) -> Value {
    let candidates = [
        json!({ "to": "recent", "device": instance_id, "session": session_id }),
        // 先舍 device：App 能按 session 反查设备。
        json!({ "to": "recent", "session": session_id }),
        // 再舍 session：点开只落到 App。
        json!({ "to": "recent", "device": instance_id }),
        json!({ "to": "recent" }),
    ];
    for entry in candidates {
        let data = json!({
            "dsh_entry": serde_json::to_string(&entry).unwrap_or_else(|_| "{}".to_string()),
        });
        if payload_size(&data) <= HMS_CLICK_DATA_BYTES {
            return data;
        }
    }
    json!({ "dsh_entry": "{\"to\":\"recent\"}" })
}

/// 鸿蒙载荷收敛。两步：
/// 1. 标题 / 正文按设备侧展示上限截断（1024 / 3072 字节，超出部分系统本来也会截）；
/// 2. 整包超过华为 4096 字节预算时，先砍正文，再砍标题 —— 正文是细节，标题是「谁在叫你」。
///
/// 不丢 `clickAction`：没有点击动作的通知点开只会进首页，入口那条会话就丢了；入口本身只有
/// 几十字节，这点预算里挤得下。
fn fit_hms_message(payload: &mut Value) {
    truncate_hms_text(payload, "title", HMS_TITLE_BYTES);
    truncate_hms_text(payload, "body", HMS_BODY_BYTES);
    if payload_size(payload) <= HMS_PAYLOAD_BUDGET {
        return;
    }
    if shrink_hms_text(payload, "body") || payload_size(payload) > HMS_PAYLOAD_BUDGET {
        shrink_hms_text(payload, "title");
    }
}

/// 按字节上限截断 `payload.notification.<field>`，只切在字符边界上。
fn truncate_hms_text(payload: &mut Value, field: &str, limit: usize) {
    let text = payload["payload"]["notification"][field]
        .as_str()
        .unwrap_or("")
        .to_string();
    let cut = byte_prefix(&text, limit);
    if cut.len() != text.len() {
        payload["payload"]["notification"][field] = Value::String(cut.to_string());
    }
}

/// 把 `payload.notification.<field>` 反复砍到四分之三，直到整包进预算。已经砍空返回 true。
fn shrink_hms_text(payload: &mut Value, field: &str) -> bool {
    loop {
        let text = payload["payload"]["notification"][field]
            .as_str()
            .unwrap_or("")
            .to_string();
        if text.is_empty() || payload_size(payload) <= HMS_PAYLOAD_BUDGET {
            return text.is_empty();
        }
        let keep = byte_prefix(&text, text.len() * 3 / 4).len();
        payload["payload"]["notification"][field] = Value::String(text[..keep].to_string());
    }
}

/// 载荷字节数（APNs 按这份 JSON 计）。
fn payload_size(payload: &Value) -> usize {
    serde_json::to_vec(payload).map(|bytes| bytes.len()).unwrap_or(0)
}

/// 载荷瘦身：超预算先丢交互数据，再丢类别，最后截正文——只有这一条受影响。
///
/// 降级顺序有讲究：交互数据最贵（审批选项整份塞在里面），类别丢了顶多少几个通知按钮，
/// 正文丢了就只是一条普通提醒。都不改全局，下一条照常完整发。
fn fit_payload(payload: &mut Value) {
    if payload_size(payload) <= PAYLOAD_BUDGET {
        return;
    }
    if let Some(map) = payload.as_object_mut() {
        map.remove("dshInteraction");
    }
    if payload_size(payload) <= PAYLOAD_BUDGET {
        return;
    }
    if let Some(aps) = payload.get_mut("aps").and_then(Value::as_object_mut) {
        aps.remove("category");
    }
    if payload_size(payload) <= PAYLOAD_BUDGET {
        return;
    }
    // 还超就只能是标题 / 正文太长（工具输出整段贴进通知文本）。转义会放大字节数，
    // 所以退着砍而不是按比例一次砍到位。
    if truncate_field(payload, "body") || payload_size(payload) > PAYLOAD_BUDGET {
        truncate_field(payload, "title");
    }
}

/// 把 `aps.alert.<field>` 反复砍到四分之三，直到载荷进预算。已经砍空返回 true。
fn truncate_field(payload: &mut Value, field: &str) -> bool {
    loop {
        let mut text = payload["aps"]["alert"][field]
            .as_str()
            .unwrap_or("")
            .to_string();
        if text.is_empty() || payload_size(payload) <= PAYLOAD_BUDGET {
            return text.is_empty();
        }
        let mut keep = text.len() * 3 / 4;
        while keep > 0 && !text.is_char_boundary(keep) {
            keep -= 1;
        }
        text.truncate(keep);
        payload["aps"]["alert"][field] = Value::String(text);
    }
}

fn non_empty(name: &str) -> Result<String, String> {
    match std::env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(format!("{name} not set")),
    }
}

/// `.p8` 来源：内容（以 `-----BEGIN` 开头）或文件路径（支持 `~/` 展开）。
fn load_pem(key: &str) -> Result<String, String> {
    if key.starts_with("-----BEGIN") {
        return Ok(key.to_string());
    }
    let path = if let Some(rest) = key.strip_prefix("~/") {
        let home =
            std::env::var("HOME").map_err(|_| "APNS_KEY 带了 ~ 但拿不到 HOME".to_string())?;
        std::path::PathBuf::from(home).join(rest)
    } else {
        std::path::PathBuf::from(key)
    };
    std::fs::read_to_string(&path)
        .map_err(|error| format!("APNS_KEY 文件读不到（{}）：{error}", path.display()))
}

fn base64_url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// 剥 PEM 壳：取 `-----BEGIN … KEY-----` 与 `-----END … KEY-----` 之间的 base64，
/// 拼起来解成 DER。只认标准 p8 的 PKCS#8 形状。
fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    let body = pem
        .lines()
        .filter(|line| !line.starts_with("-----") && !line.trim().is_empty())
        .collect::<String>();
    base64::engine::general_purpose::STANDARD
        .decode(body.as_bytes())
        .map_err(|error| format!("APNS_KEY 的 base64 段解不开：{error}"))
}

fn signing_key_from_der(der: &[u8]) -> Result<SigningKey, String> {
    SigningKey::try_from(
        pkcs8::PrivateKeyInfo::try_from(der)
            .map_err(|error| format!("APNS_KEY 不是可解析的 ES256 私钥：{error}"))?,
    )
    .map_err(|error| format!("APNS_KEY 不是可解析的 ES256 私钥：{error}"))
}

/// 推送的几个入口。挂在总控同一个端口上，反代前缀（`/findme/`）由部署侧统一加。
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/push/token", post(token_handler))
        .route("/push/token/delete", post(token_delete_handler))
        .route("/push/live-activity/token", post(live_activity_token_handler))
        .route("/push/send", post(send_handler))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
}

fn reply(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

/// APP 的 WebSocket 握手与推送三个入口都从这里取令牌。
pub(crate) fn bearer(headers: &HeaderMap) -> String {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn instance_of(headers: &HeaderMap) -> String {
    headers
        .get("x-dsh-instance")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string()
}

/// 三个入口共用一把锁，但按用途分开：APP 登记推送令牌是读口，
/// 宿主请求发通知与撤销某台手机是写口。老记录与过期令牌两种口都不认。
/// 总控本来就不校验「你是不是那台设备」，只校验你拿得出那台设备对应口子的令牌。
///
/// **读口不收写令牌**（`/push/token` 只有读令牌能过）：写令牌能改设备地址、能发通知，
/// 不能拿来登记推送令牌。APP 在会话里暂时没有读令牌时（老配对、心跳还没把读令牌带上来），
/// 正确的做法是等心跳 / 重连补上再报，不要退回写令牌重试 —— 那只会每拍换一个 403。
async fn authorized(state: &AppState, headers: &HeaderMap, write: bool) -> Result<String, Response> {
    let instance_id = instance_of(headers);
    let token = bearer(headers);
    if instance_id.is_empty() || token.is_empty() {
        return Err(reply(
            StatusCode::UNAUTHORIZED,
            json!({ "ok": false, "error": "instance token required" }),
        ));
    }
    let ok = {
        let g = state.inner.read().await;
        if write {
            g.verify_write_token(&instance_id, &token)
        } else {
            g.verify_read_token(&instance_id, &token)
        }
    };
    if !ok {
        return Err(reply(
            StatusCode::FORBIDDEN,
            json!({ "ok": false, "error": "bad instance token" }),
        ));
    }
    Ok(instance_id)
}

/// `POST /push/token`：APP 拿到系统推送令牌就打这里。正文
/// `{deviceId, token, platform?, env?, notificationPreferences?}`，`platform` 认 `ios` / `harmony`，
/// 缺省或认不出按 `ios`（老客户端行为不变）。
///
/// 鉴权只用**读令牌**。拿写令牌来的请求一律 403 —— 这是契约不是遗漏，见 `authorized` 的说明。
async fn token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let instance_id = match authorized(&state, &headers, false).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    // 令牌桶在取写锁之前：刷登记的流量根本排不到全局锁上。
    if !token_register_allowed(&instance_id) {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "ok": false, "error": "too many token registrations" }),
        );
    }
    let device_id = body
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let device_id = truncate_device_id(device_id).to_string();
    let token = body
        .get("token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if device_id.is_empty() || token.is_empty() {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "deviceId and token are required" }),
        );
    }
    let platform = normalize_platform(body.get("platform").and_then(Value::as_str)).to_string();
    let env = normalize_env(body.get("env").and_then(Value::as_str)).to_string();
    let notification_preferences = body
        .get("notificationPreferences")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let entry = PushEntry {
        token,
        platform,
        env,
        updated_at: now_secs(),
        notification_preferences,
    };
    let prepared = {
        let mut inner = state.inner.write().await;
        match inner.prepare_push_token(&instance_id, &device_id, entry, &state.limits) {
            Ok(Some(prepared)) => prepared,
            Ok(None) => {
                return reply(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({ "ok": false, "error": "too many devices on this instance" }),
                );
            }
            Err(error) => {
                eprintln!("push store: encode failed: {error}");
                return reply(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "ok": false, "error": "store unavailable" }),
                );
            }
        }
    };
    // fsync 在写锁外：慢盘只挡住这台实例的推送日志，不挡地址目录的全局写锁。
    if let Err(error) = persist_push_token(&prepared) {
        eprintln!("push store: write failed: {error}");
        let mut inner = state.inner.write().await;
        inner.finish_push_token(prepared, false);
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "store unavailable" }),
        );
    }
    {
        let mut inner = state.inner.write().await;
        inner.finish_push_token(prepared, true);
    }
    reply(StatusCode::OK, json!({ "ok": true }))
}

/// `POST /push/token/delete`：宿主解绑 / 设备吊销时，作废这台实例上某台手机的登记。
/// 正文 `{deviceId}`。幂等：没登记过也算成功，重复撤销不报错。
async fn token_delete_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let instance_id = match authorized(&state, &headers, true).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let device_id = body
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let device_id = truncate_device_id(device_id).to_string();
    if device_id.is_empty() {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "deviceId is required" }),
        );
    }
    let mut inner = state.inner.write().await;
    if let Err(error) = inner.delete_push_device(&instance_id, &device_id) {
        eprintln!("push store: removal write failed: {error}");
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "store unavailable" }),
        );
    }
    reply(StatusCode::OK, json!({ "ok": true }))
}

/// `POST /push/live-activity/token`：App 在前台 / 后台窗口内把每张实时活动的 ActivityKit
/// 推送令牌报上来。正文 `{deviceId, activityId, sessionId, token, env?, startedAt?, brand?,
/// style?, title?}`；后四格是活动自己的身份与样式，结束推送要原样带回。
///
/// 鉴权与 `/push/token` 同一套读令牌：报令牌是读口的事，能发通知、能改地址的写令牌不拿来登记。
/// 同一 `activityId` 后报的顶掉先报的 —— 活动重启、令牌轮换都往这一条口子上覆盖。
/// 登记口和通知令牌共用一个按实例的令牌桶：都是「把令牌写进总控」，没必要开第二个口子。
async fn live_activity_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let instance_id = match authorized(&state, &headers, false).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if !token_register_allowed(&instance_id) {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "ok": false, "error": "too many token registrations" }),
        );
    }
    let field = |name: &str| {
        body.get(name)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let device_id = truncate_device_id(&field("deviceId")).to_string();
    let activity_id = byte_prefix(&field("activityId"), MAX_ACTIVITY_ID_BYTES).to_string();
    let session_id = field("sessionId");
    let token = field("token");
    if device_id.is_empty() || activity_id.is_empty() || session_id.is_empty() || token.is_empty() {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "deviceId, activityId, sessionId and token are required" }),
        );
    }
    let env = normalize_env(body.get("env").and_then(Value::as_str)).to_string();
    let started_at = body
        .get("startedAt")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0);
    let brand = field("brand");
    let brand = (!brand.is_empty()).then_some(brand);
    let title = field("title");
    let title = (!title.is_empty()).then_some(title);
    // style 是 `DshLiveStyle` 序列化后的 JSON 字符串；坏串或不是对象就当没报。
    let style = {
        let raw = field("style");
        if raw.is_empty() {
            None
        } else {
            serde_json::from_str::<Value>(&raw)
                .ok()
                .filter(Value::is_object)
        }
    };
    let Some(store) = crate::live_activity_store::global() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "store unavailable" }),
        );
    };
    let entry = LiveActivityEntry {
        token,
        session_id,
        updated_at: now_secs(),
        env,
        started_at,
        brand,
        style,
        title,
    };
    let key = LiveActivityKey {
        instance_id,
        device_id,
        activity_id,
    };
    let written = {
        let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
        guard.record(&key, &entry, entry.updated_at)
    };
    if let Err(error) = written {
        eprintln!(
            "live activity store: write failed instance={} device={} activity={:?}: {error}",
            key.instance_id, key.device_id, key.activity_id
        );
        return reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "ok": false, "error": "store unavailable" }),
        );
    }
    reply(StatusCode::OK, json!({ "ok": true }))
}

/// 一条通知的内容。苹果与鸿蒙从这一份取标题 / 正文 / 会话，不各判一次业务。
struct NotificationContent {
    instance_id: String,
    event_id: String,
    title: String,
    body: String,
    session_id: String,
    workspace_id: String,
    category: String,
    interaction: Option<Value>,
    /// 插件报的这一轮结束时刻（Unix 毫秒）。老插件没有，结束推送按老行为发。
    ended_at: Option<u64>,
}

impl NotificationContent {
    /// 一条通知的内容。实例号只有一处来源：`send_handler` 里 `authorized` 认出来的那个，
    /// 别的地方不要另拼。
    fn new(
        instance_id: &str,
        event_id: &str,
        title: &str,
        body: &str,
        session_id: &str,
        workspace_id: &str,
        category: &str,
        interaction: Option<Value>,
        ended_at: Option<u64>,
    ) -> Self {
        Self {
            instance_id: instance_id.to_string(),
            event_id: event_id.to_string(),
            title: title.to_string(),
            body: body.to_string(),
            session_id: session_id.to_string(),
            workspace_id: workspace_id.to_string(),
            category: category.to_string(),
            interaction,
            ended_at,
        }
    }

    /// 队列项重建同一条内容：发送时再按当前登记装配载荷，令牌 / 平台中途换了也跟得上。
    fn from_queued(item: &QueuedPush) -> Self {
        Self::new(
            &item.instance_id,
            &item.event_id,
            &item.title,
            &item.body,
            &item.session_id,
            &item.workspace_id,
            &item.category,
            item.interaction.clone(),
            // 队列里没有结束时刻这一格：老行为照发，不拿它去猜轮次。
            None,
        )
    }

    fn apns_payload(&self) -> Value {
        let mut payload = build_payload(
            &self.instance_id,
            &self.title,
            &self.body,
            &self.session_id,
            &self.category,
            self.interaction.as_ref(),
        );
        if !self.workspace_id.is_empty() {
            payload["workspaceId"] = json!(self.workspace_id);
        }
        if !self.event_id.is_empty() {
            // 顶层保留：App 的去重 / 回执按事件号对账，不能只藏在 aps 里。
            payload["eventId"] = json!(self.event_id);
        }
        if !self.session_id.is_empty() {
            // 同一会话的通知归到一组，通知栏按会话折叠而不是按 App 堆成一列。
            payload["aps"]["thread-id"] = json!(byte_prefix(&self.session_id, MAX_THREAD_ID_BYTES));
        }
        fit_payload(&mut payload);
        payload
    }

    fn hms_payload(&self, token: &str) -> Value {
        build_hms_message(
            token,
            &self.instance_id,
            &self.title,
            &self.body,
            &self.session_id,
            hms_category(),
        )
    }

    /// `apns-collapse-id`：按事件槽折叠，同槽重投互相替换。
    ///
    /// 没有 `eventId` 的老宿主不设这个头：折叠是「同一事件重投替换」，不是把同一会话里的
    /// 完成提醒和待处理卡互相顶掉；老行为保持通知各自堆叠。
    ///
    /// 槽从 `eventId` 里截到 `:turn:<turn>` / `:card:<rpcId>` 为止（同一轮 completed /
    /// failed、同一张卡占位 → 真 id 共用一个槽）。真实 session id 很长时整串会超苹果的
    /// 64 字节上限，改用稳定的 FNV-1a 短 id，别再把轮次 / 卡片段截掉。
    fn collapse_id(&self) -> Option<String> {
        if self.event_id.is_empty() {
            return None;
        }
        let slot = match event_slot(&self.event_id) {
            Some(slot) => slot.to_string(),
            // 老形状的 eventId 没有轮次 / 卡片段：保留会话前缀，不同会话的同名事件不互相顶。
            None if self.session_id.is_empty() => self.event_id.clone(),
            None => format!("{}:{}", self.session_id, self.event_id),
        };
        Some(if slot.len() <= 64 {
            slot
        } else {
            fnv1a64_hex(&slot)
        })
    }
}

/// 把一条内容拆成逐台要发的载荷：平台决定用哪套模板，身份（实例号 / 会话）只从 `content`
/// 取。元组第一格是登记表里的目标键（手机安装号），它只用来记日志 / 摘令牌，不该出现在
/// 载荷里——入口那个 `device` 永远是电脑实例号。
fn deliveries_for(
    content: &NotificationContent,
    targets: Vec<(String, PushEntry)>,
) -> Vec<(String, PushEntry, Value)> {
    targets
        .into_iter()
        .map(|(device_id, entry)| {
            let payload = if entry.platform == "harmony" {
                content.hms_payload(&entry.token)
            } else {
                content.apns_payload()
            };
            (device_id, entry, payload)
        })
        .collect()
}

/// `POST /push/send`：插件在任务收尾 / 待处理卡片出现时打这里。正文
/// `{eventId?, title, body?, sessionId?, workspaceId?, kind?, category?, interaction?, deviceId?}`。
///
/// `deviceId` 留空 = 推给这台实例登记过的全部手机。`eventId` 是跨请求幂等键：同一个事件对
/// 同一台手机只入队一次；老宿主不带就按老行为每条各算一条。
///
/// 回 202 表示「目标已写进持久队列」，不表示已经发到苹果 / 华为。真正的发送由后台 worker
/// 按退避重试；宿主拿到 202 就可以记自己的去重账。
async fn send_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let instance_id = match authorized(&state, &headers, true).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let title = body
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if title.is_empty() {
        return reply(
            StatusCode::BAD_REQUEST,
            json!({ "ok": false, "error": "title is required" }),
        );
    }
    // 事件号是队列的幂等键：同一事件对同一台设备只发一次。老宿主不带就保持老行为（不去重）。
    let event_id = body
        .get("eventId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let event_id = byte_prefix(event_id, MAX_EVENT_ID_BYTES).to_string();
    let device_id = body
        .get("deviceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let device_id = truncate_device_id(device_id).to_string();
    let session_id = body
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let category = body
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let interaction = body.get("interaction").cloned();
    let workspace_id = body
        .get("workspaceId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    // 事件类别（completed / failed / pending）决定每台手机按哪种偏好放行。认不出就是空串，
    // 按默认全开处理。
    let kind = match body.get("kind").and_then(Value::as_str).map(str::trim) {
        Some(value @ ("completed" | "failed" | "pending")) => value.to_string(),
        _ => String::new(),
    };
    // 这一轮结束的时刻（Unix 毫秒）。老插件不带，收尾时按老行为全部发。
    let ended_at = body
        .get("endedAt")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0);
    let content = NotificationContent::new(
        &instance_id,
        &event_id,
        &title,
        body.get("body").and_then(Value::as_str).unwrap_or(""),
        &session_id,
        &workspace_id,
        &category,
        interaction,
        ended_at,
    );
    // 实时活动收尾先排出去：它按活动自己的令牌走，与「这条通知发给哪几台手机」无关，
    // 也不该被下面那条发送限流挡住 —— App 被系统挂起时，这一刀是它唯一的收尾来源。
    schedule_live_activity_end(&content, &device_id, &kind);

    let mut inner = state.inner.write().await;
    if !inner.push_allowed(&instance_id) {
        return reply(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "ok": false, "error": "too many pushes" }),
        );
    }
    let targets: Vec<(String, PushEntry)> = inner
        .push_targets_of(&instance_id, &device_id)
        .into_iter()
        .filter(|(_, entry)| entry.allows(&kind, &workspace_id, &session_id))
        .collect();
    drop(inner);

    if targets.is_empty() {
        return reply(
            StatusCode::OK,
            json!({ "ok": true, "targets": 0, "queued": 0, "duplicates": 0 }),
        );
    }
    let targets_len = targets.len();
    let pushes: Vec<NewPush> = targets
        .iter()
        .map(|(device_id, _)| NewPush {
            instance_id: content.instance_id.clone(),
            event_id: content.event_id.clone(),
            device_id: device_id.clone(),
            title: content.title.clone(),
            body: content.body.clone(),
            session_id: content.session_id.clone(),
            workspace_id: content.workspace_id.clone(),
            category: content.category.clone(),
            interaction: content.interaction.clone(),
        })
        .collect();
    let Some(queue) = crate::push_queue::global() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "error": "push queue unavailable" }),
        );
    };
    let report = {
        let mut guard = queue.lock().unwrap_or_else(|error| error.into_inner());
        guard.enqueue(pushes, now_secs())
    };
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            eprintln!("push queue: enqueue failed: {error}");
            return reply(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({ "ok": false, "error": "push queue unavailable" }),
            );
        }
    };
    // alert 已经落盘排队，再补一条 iOS 静默推送：本轮结束 / 失败时让 App 在后台自己核对
    // 最新状态。它不落盘、不重试，失败只记日志 —— 202 的语义不变，还是「alert 已排进队列」。
    schedule_background_pushes(&content, &targets, &kind);
    // 202 的含义是「已经落盘排队」，不是「已经发出」：真正的发送由 worker 在后台重试。
    reply(
        StatusCode::ACCEPTED,
        json!({
            "ok": true,
            "targets": targets_len,
            "queued": report.queued,
            "duplicates": report.duplicates,
            "evicted": report.evicted,
        }),
    )
}

/// 抖动重发前等多久：苹果侧的限流窗口是秒级，等一拍就够。
const SEND_RETRY_DELAY: Duration = Duration::from_secs(1);

/// 发一条，抖动类失败再试一次。
///
/// 这条链路上的重试只有这一层：宿主拿到的是总控回的那声 200，它那边的去重账已经记上了，
/// 不会再发第二次（见 `dsh-mobile-plugin/lib/mobile/push-notify.js`）。少这一次重试，
/// 一次限流 / 5xx / 超时就让「等你处理」那条永久消失。
async fn send_with_retry(
    client: &ApnsClient,
    token: &str,
    env: &str,
    payload: &Value,
    collapse_id: Option<&str>,
) -> Result<(), SendError> {
    match client.send(token, env, payload, collapse_id).await {
        Err(error) if error.retryable => {
            tokio::time::sleep(SEND_RETRY_DELAY).await;
            client.send(token, env, payload, collapse_id).await
        }
        other => other,
    }
}

/// `/push/send` 里 completed / failed 的补充通道：给每台 iOS 手机补一条静默推送，让它在
/// 后台醒来核对这一轮的结果（App 在前台、横幅被折叠、或用户关了提醒时，alert 是看不见的，
/// 静默推送是唯一还能指望的信号）。
///
/// 只发 `platform == "ios"` 的目标：鸿蒙侧走 HMS 通知，安卓先不接 FCM，都没有对应的静默
/// 通道。目标已经按这台手机自己的提醒偏好过滤过（`PushEntry::allows`），关掉完成提醒的手机
/// 不会被这一条叫醒。
///
/// 不落盘、不重试：返回排出去的条数（0 = 这个 kind 不该补，或没有 iOS 目标），失败只记日志。
/// 同一 `eventId` 的重投不去重（幂等键只属于 alert 队列）：静默推送本身就是「去核对一下」的
/// 幂等指令，多叫醒一次只是多一次拉取。
fn schedule_background_pushes(
    content: &NotificationContent,
    targets: &[(String, PushEntry)],
    kind: &str,
) -> usize {
    if kind != "completed" && kind != "failed" {
        return 0;
    }
    let deliveries: Vec<(String, String, String)> = targets
        .iter()
        .filter(|(_, entry)| entry.platform == "ios")
        .map(|(device_id, entry)| (device_id.clone(), entry.token.clone(), entry.env.clone()))
        .collect();
    if deliveries.is_empty() {
        return 0;
    }
    let payload =
        build_background_payload(&content.instance_id, &content.event_id, &content.session_id);
    let instance_id = content.instance_id.clone();
    let event_id = content.event_id.clone();
    let scheduled = deliveries.len();
    tokio::spawn(async move {
        for (device_id, token, env) in deliveries {
            deliver_background_push(&instance_id, &event_id, &device_id, &token, &env, &payload)
                .await;
        }
    });
    scheduled
}

/// 静默推送的一次投递：只试一次，失败只记日志。
///
/// 既不做抖动重发，也不像 alert 那样换另一个 APNs 环境再试：静默推送晚到就没有意义，重发
/// 还会在用户已经看到通知之后再唤起一次 App。APNs 没配置时同样只记一行 —— 它是增强通道，
/// 不影响 `/push/send` 已经回出去的 202。
async fn deliver_background_push(
    instance_id: &str,
    event_id: &str,
    device_id: &str,
    token: &str,
    env: &str,
    payload: &Value,
) {
    let Some(client) = apns_client() else {
        eprintln!(
            "push: background skipped instance={instance_id} device={device_id} event={event_id:?} reason=apns-disabled"
        );
        return;
    };
    if let Err(error) = client.send_background(token, env, payload).await {
        eprintln!(
            "push: background send failed instance={instance_id} device={device_id} event={event_id:?} kind={} reason={error}",
            error.kind()
        );
    }
}

/// `/push/send` 里 `kind` 为 completed / failed 时替 App 收尾实时活动。返回排出去的条数
/// （0 = 这条会话没上报过活动，或这个 kind 不该收尾）。
///
/// `pending` 不发：运行中 / 等你处理的本地更新仍由 App 自己推给 ActivityKit。总控只在
/// 「这条会话结束了」这一刻补一刀，防的是 App 被系统挂起、自己收不了尾。
///
/// 只收「这一轮」：插件带来了 `endedAt` 时，活动起点晚于它（含 5 秒容差）的是同会话里新开的
/// 活动，不能被一条迟到的旧完成事件收掉。老插件 / 老记录缺任一端仍按原行为发。
///
/// 载荷按每个 token 自己的设备与登记信息单独构造：`targetDevice` 用手机设备记录 id，标题、
/// 品牌、样式、计时都尽量取活动上报时的那一份。
///
/// 不落盘、不排队：结束推送是尽力而为，晚到一点就没意义；失败只记日志，不影响 `/push/send`
/// 已经回出去的 202。
fn schedule_live_activity_end(
    content: &NotificationContent,
    device_id: &str,
    kind: &str,
) -> usize {
    if kind != "completed" && kind != "failed" {
        return 0;
    }
    let Some(store) = crate::live_activity_store::global() else {
        return 0;
    };
    let now_ms = now_millis();
    let deliveries: Vec<(LiveActivityKey, LiveActivityEntry, Value)> = {
        let guard = store.lock().unwrap_or_else(|error| error.into_inner());
        guard.tokens_for(&content.instance_id, device_id, &content.session_id)
            .into_iter()
            .filter(|(_, entry)| live_activity_end_is_current(entry, content.ended_at))
            .map(|(key, entry)| {
                let payload = build_live_activity_end_payload(
                    &key.device_id,
                    &content.title,
                    &content.body,
                    &content.session_id,
                    kind,
                    &entry,
                    now_ms / 1000,
                    now_ms,
                );
                (key, entry, payload)
            })
            .collect()
    };
    if deliveries.is_empty() {
        return 0;
    }
    let scheduled = deliveries.len();
    tokio::spawn(async move {
        for (key, entry, payload) in deliveries {
            deliver_live_activity_end(&store, &key, &entry, &payload).await;
        }
    });
    scheduled
}

/// 结束事件是不是属于这张活动的这一轮：缺起点、缺结束时刻都按老行为放过；
/// 两端都有时只收起点不晚于 `endedAt + 5s` 的活动。
fn live_activity_end_is_current(entry: &LiveActivityEntry, ended_at: Option<u64>) -> bool {
    match (entry.started_at, ended_at) {
        (Some(started_at), Some(ended_at)) => {
            started_at <= ended_at.saturating_add(LIVE_ACTIVITY_ROUND_TOLERANCE_MS)
        }
        _ => true,
    }
}

/// 给苹果发一条结束推送：抖动重发一次，环境猜错再换另一头试一次。
/// 结果交给 `settle_live_activity_end`：成功改记环境，令牌失效摘记录，其余失败只记日志。
async fn deliver_live_activity_end(
    store: &Arc<Mutex<LiveActivityStore>>,
    key: &LiveActivityKey,
    entry: &LiveActivityEntry,
    payload: &Value,
) {
    let Some(client) = apns_client() else {
        eprintln!(
            "push: live activity end skipped instance={} device={} activity={:?} session={:?} reason=apns-disabled",
            key.instance_id, key.device_id, key.activity_id, entry.session_id
        );
        return;
    };
    let expiration = now_secs().saturating_add(LIVE_ACTIVITY_EXPIRATION_SECS);
    let mut env = entry.env.clone();
    let mut outcome =
        send_live_activity_with_retry(&client, &entry.token, &env, payload, expiration).await;
    if let Err(error) = &outcome {
        // 开发版拿到的是沙盒令牌：换另一头再试一次，成功就把这张活动的环境改记成那一头。
        // 410 是令牌注销了，换环境也一样，直接摘。
        if error.invalid_token && !error.unregistered {
            let other = other_env(&env);
            match send_live_activity_with_retry(&client, &entry.token, other, payload, expiration)
                .await
            {
                Ok(()) => {
                    env = other.to_string();
                    outcome = Ok(());
                }
                // 换环境这一发才是「这枚令牌还有没有用」的最终答案。
                Err(second) => outcome = Err(second),
            }
        }
    }
    settle_live_activity_end(store, key, entry, &env, &outcome);
}

/// 结束推送的那一次短重试：限流 / 5xx / 超时等一拍再来一次；令牌与凭据类错误重发也一样拒。
async fn send_live_activity_with_retry(
    client: &ApnsClient,
    token: &str,
    env: &str,
    payload: &Value,
    expiration: u64,
) -> Result<(), SendError> {
    match client
        .send_live_activity(token, env, payload, expiration)
        .await
    {
        Err(error) if error.retryable => {
            tokio::time::sleep(SEND_RETRY_DELAY).await;
            client
                .send_live_activity(token, env, payload, expiration)
                .await
        }
        other => other,
    }
}

/// 一次结束推送的收尾：成功且换了环境就改记；苹果说不认这枚令牌就按值摘掉；
/// 其余失败打一条带齐上下文的日志 —— 尽力而为不等于静默。
fn settle_live_activity_end(
    store: &Arc<Mutex<LiveActivityStore>>,
    key: &LiveActivityKey,
    entry: &LiveActivityEntry,
    env: &str,
    outcome: &Result<(), SendError>,
) {
    let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
    match outcome {
        Ok(()) => {
            if env != entry.env {
                if let Err(error) = guard.set_env(key, &entry.token, env) {
                    eprintln!(
                        "live activity store: env update failed instance={} device={} activity={:?}: {error}",
                        key.instance_id, key.device_id, key.activity_id
                    );
                }
            }
        }
        Err(error) => {
            if error.invalid_token {
                if let Err(write_error) = guard.remove_token(key, &entry.token) {
                    eprintln!(
                        "live activity store: removal write failed instance={} device={} activity={:?}: {write_error}",
                        key.instance_id, key.device_id, key.activity_id
                    );
                }
            }
            eprintln!(
                "push: live activity end failed instance={} device={} activity={:?} session={:?} kind={} reason={error}",
                key.instance_id,
                key.device_id,
                key.activity_id,
                entry.session_id,
                error.kind()
            );
        }
    }
}

/// 推送服务明确说这枚令牌没了：按值摘，只删登记时那一枚。
async fn forget_token(state: &AppState, instance_id: &str, device_id: &str, token: &str) {
    let mut inner = state.inner.write().await;
    inner.delete_push_token_if_matches(instance_id, device_id, token);
}

/// 令牌刚发出去就失效时，看这台手机是不是已经报过一枚新的：有就重排一次，别把这条丢掉。
async fn token_was_replaced(
    state: &AppState,
    instance_id: &str,
    device_id: &str,
    old_token: &str,
) -> bool {
    let inner = state.inner.read().await;
    inner
        .push_tokens
        .get(&(instance_id.to_string(), device_id.to_string()))
        .map(|entry| entry.token != old_token)
        .unwrap_or(false)
}

/// 队列每拍最多取多少条：一次网络抖动不该把整条队列都堵在同一个循环里。
const QUEUE_DRAIN_BATCH: usize = 20;
/// 可重试失败的退避起点与上限。上限压住 15 分钟，保证 24 小时 TTL 内还在试。
const QUEUE_RETRY_BASE_SECS: u64 = 5;
const QUEUE_RETRY_MAX_SECS: u64 = 900;

fn retry_delay_secs(attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(10);
    QUEUE_RETRY_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(QUEUE_RETRY_MAX_SECS)
}

enum DeliveryOutcome {
    Sent,
    Retry(&'static str),
    Dropped(&'static str),
}

/// 后台 worker：每秒取一批到期的队列项，逐条发。网络请求全在队列锁与全局状态写锁之外。
pub fn spawn_queue_worker(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            drain_queue_once(&state).await;
        }
    });
}

async fn drain_queue_once(state: &AppState) {
    let Some(queue) = crate::push_queue::global() else {
        return;
    };
    let now = now_secs();
    let due = {
        let mut guard = queue.lock().unwrap_or_else(|error| error.into_inner());
        if let Err(error) = guard.expire(now) {
            eprintln!("push queue: expire failed: {error}");
        }
        guard.due(now, QUEUE_DRAIN_BATCH)
    };
    for (key, item) in due {
        match deliver_queued(state, &item).await {
            DeliveryOutcome::Sent => {
                let mut guard = queue.lock().unwrap_or_else(|error| error.into_inner());
                if let Err(error) = guard.settle_done(&key, now_secs(), "sent") {
                    eprintln!(
                        "push queue: sent but removal write failed instance={} device={} event={:?}: {error}",
                        item.instance_id, item.device_id, item.event_id
                    );
                }
            }
            DeliveryOutcome::Retry(reason) => {
                let attempts = item.attempts.saturating_add(1);
                let delay = retry_delay_secs(attempts);
                eprintln!(
                    "push queue: retry instance={} device={} event={:?} attempts={attempts} after={delay}s reason={reason}",
                    item.instance_id, item.device_id, item.event_id
                );
                let mut guard = queue.lock().unwrap_or_else(|error| error.into_inner());
                if let Err(error) =
                    guard.settle_retry(&key, now_secs(), Duration::from_secs(delay))
                {
                    eprintln!(
                        "push queue: retry write failed instance={} device={} event={:?}: {error}",
                        item.instance_id, item.device_id, item.event_id
                    );
                }
            }
            DeliveryOutcome::Dropped(reason) => {
                let mut guard = queue.lock().unwrap_or_else(|error| error.into_inner());
                if let Err(error) = guard.settle_done(&key, now_secs(), reason) {
                    eprintln!(
                        "push queue: drop write failed instance={} device={} event={:?} reason={reason}: {error}",
                        item.instance_id, item.device_id, item.event_id
                    );
                }
            }
        }
    }
}

/// 按当前登记把一条队列项发出去。返回「成功 / 可重试 / 永久失败」，由 worker 决定删还是重排。
///
/// 发送前重新读一次令牌：入队后手机可能上报过新令牌，不能拿旧令牌把这条推到失效。
async fn deliver_queued(state: &AppState, item: &QueuedPush) -> DeliveryOutcome {
    let entry = {
        let inner = state.inner.read().await;
        inner
            .push_tokens
            .get(&(item.instance_id.clone(), item.device_id.clone()))
            .cloned()
    };
    let Some(entry) = entry else {
        return DeliveryOutcome::Dropped("token-missing");
    };
    let content = NotificationContent::from_queued(item);
    let deliveries = deliveries_for(&content, vec![(item.device_id.clone(), entry)]);
    let Some((_, entry, payload)) = deliveries.into_iter().next() else {
        return DeliveryOutcome::Dropped("token-missing");
    };

    if entry.platform == "harmony" {
        let Some(client) = hms_client() else {
            return DeliveryOutcome::Dropped("hms-disabled");
        };
        return match send_hms_with_retry(&client, &entry.token, &payload).await {
            Ok(()) => DeliveryOutcome::Sent,
            Err(error) => {
                if error.invalid_token {
                    forget_token(state, &item.instance_id, &item.device_id, &entry.token).await;
                    if token_was_replaced(
                        state,
                        &item.instance_id,
                        &item.device_id,
                        &entry.token,
                    )
                    .await
                    {
                        return DeliveryOutcome::Retry("token-replaced");
                    }
                }
                let kind = error.kind();
                eprintln!(
                    "push: hms queue send failed instance={} device={} event={:?} kind={kind} reason={error}",
                    item.instance_id, item.device_id, item.event_id
                );
                if error.retryable {
                    DeliveryOutcome::Retry(kind)
                } else {
                    DeliveryOutcome::Dropped(kind)
                }
            }
        };
    }

    let Some(client) = apns_client() else {
        return DeliveryOutcome::Dropped("apns-disabled");
    };
    let collapse = content.collapse_id();
    let outcome = match send_with_retry(
        &client,
        &entry.token,
        &entry.env,
        &payload,
        collapse.as_deref(),
    )
    .await
    {
        Ok(()) => Ok(()),
        // 环境猜错（开发版令牌打到生产入口）就换另一头再试一次，成功就改记。
        // 410 是令牌注销了，换环境也一样，直接摘。
        Err(error) if error.invalid_token && !error.unregistered => {
            let other = other_env(&entry.env);
            match send_with_retry(
                &client,
                &entry.token,
                other,
                &payload,
                collapse.as_deref(),
            )
            .await
            {
                Ok(()) => {
                    let mut inner = state.inner.write().await;
                    if let Err(store_error) = inner.set_push_env(
                        &item.instance_id,
                        &item.device_id,
                        &entry.token,
                        other,
                        &state.limits,
                    ) {
                        eprintln!("push store: env update failed: {store_error}");
                    }
                    return DeliveryOutcome::Sent;
                }
                // 换环境这一发才是「这枚令牌还有没有用」的最终答案。
                // 把第一次的结果当结论的话，换环境只是因为超时失败，也会把一枚
                // 有效令牌摘掉 —— 摘错了要等用户下次冷启动重报才补回来。
                Err(second) => Err(second),
            }
        }
        Err(error) => Err(error),
    };
    match outcome {
        Ok(()) => DeliveryOutcome::Sent,
        Err(error) => {
            if error.invalid_token {
                forget_token(state, &item.instance_id, &item.device_id, &entry.token).await;
                if token_was_replaced(state, &item.instance_id, &item.device_id, &entry.token).await
                {
                    return DeliveryOutcome::Retry("token-replaced");
                }
            }
            let kind = error.kind();
            eprintln!(
                "push: queue send failed instance={} device={} event={:?} kind={kind} reason={error}",
                item.instance_id, item.device_id, item.event_id
            );
            if error.retryable {
                DeliveryOutcome::Retry(kind)
            } else {
                DeliveryOutcome::Dropped(kind)
            }
        }
    }
}

/// 鸿蒙发一条，抖动类失败再试一次；JWT 到期前会自行换新，不靠这次重试。
async fn send_hms_with_retry(
    client: &HmsClient,
    token: &str,
    payload: &Value,
) -> Result<(), SendError> {
    match client.send(token, payload).await {
        Err(error) if error.retryable => {
            tokio::time::sleep(SEND_RETRY_DELAY).await;
            client.send(token, payload).await
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用 RSA 2048 私钥（本地生成，从未在任何平台注册过）。
    const TEST_RSA_KEY: &str = r#"-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDBvXNcySKN/V33
yR2MeT35lSNbdU3aVIWmgT+gpp9zE1YsVgKHgEhZFids4594UAocwtxLkT7LzgPx
pfwzp3N4EWL2Lb081jtIcywmjAuCKdyjjl2hlMDFsfHY7+4fpvbgE0FH/VlZXCqe
fNztd8SOnVjrf2HRED54NphNmd1puZ7KgfnfEmvona7uAVHEhIBmqJY4lk6EEQAh
aSIxu2/43YkzgX0dfAMT5LoU3cYaOs7RIjFOhqem3IIyHtgoLgcusMz9aQc5aL2C
j33DEgaq9fOnngu0QNilzu5wnKzLrMHjTE/UV5NrEUHldEzstRQhZ8zIOOJfkJDj
2UhgZYYHAgMBAAECggEADMSOeLvsogzjh3PilaJb2jng5aMaaVwOnsV/yveQJIZO
tIdKjWF/4xcZrAxoMwabU//ngrdkuwutqNw2fbT4YB5NNkoXYY4AxCqK61NpYr+d
gc3dD8v81EqA1LojKETZmjTKpZLls4TmbiFucdvlwTxPYt23NY7rfwKiEOMl+1SZ
7eKrryCyswY4Prt/S62yL8UQsuK7KqKOQl0MqXECvmlNGtbZBNWAymN3nXLCBVtx
4sxa7WXUATKlTEbqDngp/Hx341iUX/23ZeC2Gq81WclSoINsgNHcIsaIc5OTx9l8
BjwjtTMnrF3syn0BH2xDPUOo2YthfRzInnksj97ECQKBgQDiQt3K5TepU361yLLF
xzLMRIV0a5jHQAQvJviHXQw/O22pvIMP2+UUtwxCX6Ai2EoE7uHNRC3/hFJ+SVS0
iS9uE6+3Sy41kS2cSqLPw1QRnxUQzzar9u5ceC6vqevuJCbzztKB5r+QqhKHCINQ
0opR/mfEryJUokBil0L0gKpxMwKBgQDbNFPGjIhSVgAESrktYSKmHghQGIm0tNzu
FgrzPKsmGuhnT2b+I2OBIQYbiyKFrG0wLK8hBG76lQQWlbxPC6D6oVlhGjnjG939
JTAS+giFQgOYd6rTXd8GIMiJkngeLVhozJFmAKDowupj02kYSnOf9tkF87uCJuvo
KfvrX4D/3QKBgCjZWaGf8ISphl7bdSsv44Ptewqhwlt2u0qoBoapzeQ8nnfeiOr8
EEfFJHl3OjoQQozRdALTJFrVUO9r3dcaTW3aMAcvk5AoPcvRzcMkyLDFv8/hGUXC
txYKvKMKUoYUENRDqs25EyzTB7VJXCvjVwWmoKVp2RDemjEyjewGrr7xAoGBAIUS
7VD5+8BQaU4xtt1vvMMwNEe7vc2whvca9qbXy+ckKradI59hCIVZ8QVDoD+af+bh
Gahnsp/5WzQCzwEFxEKjNUmXzFCtmESYEOlUVVvgyaID8/bBZCWqPVQXUUiwqp1k
o1hTRVxJCFZ1/7U5bZxNFU9huhG3YzvcUQ2BOyUZAoGBALoLOOzy+g22/tmXQJS0
yUHhxD1yZ6oPVOWT2k2FJGJg5iAy31JzWC5Z7IGGztTfXWFs5+hilwHbA1QMoJdt
m3HL0CbT12FsPh9lI72WFOoA2nTHFhejbdncVLsVhyuOybaV5trcXqySrZyZh0v+
hI1tF/x9U4NMTHSZ80j0R6IT
-----END PRIVATE KEY-----
"#;

    /// 一把真实的 ES256 测试私钥（生成后写死在这里；它从未在苹果侧注册过，
    /// 推不出任何真实通知）。
    const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgFg5UYiqkYR5BnCoT
QndCKqnRh0+VOmdhExtEZrVj9TChRANCAARTsnSS77gadbKPl8KC7k3Anwzawv3n
ZatyTBhq0hz791WjzJSgGlDy4f2G6ebtWFSuiyyAY8TM4RUUQFuy8ygC
-----END PRIVATE KEY-----";

    #[test]
    fn only_permanent_device_errors_invalidate_tokens() {
        for (status, reason) in [
            (410, "Unregistered"),
            (400, "BadDeviceToken"),
            (400, "ExpiredToken"),
        ] {
            let error = rejected(status, &json!({ "reason": reason }).to_string());
            assert!(error.invalid_token, "{status} {reason}");
        }
        for (status, reason) in [
            (403, "ExpiredProviderToken"),
            (403, "InvalidProviderToken"),
            (429, "TooManyRequests"),
            (500, "InternalServerError"),
        ] {
            assert!(!rejected(status, &json!({ "reason": reason }).to_string()).invalid_token);
        }
        // 410 一定是「这条令牌没了」，换环境也不用再试。
        assert!(rejected(410, "not json").unregistered);
        assert!(!rejected(400, &json!({ "reason": "BadDeviceToken" }).to_string()).unregistered);
    }

    #[test]
    fn parses_inline_pem_and_signs() {
        let config =
            ApnsConfig::from_parts("TEAM", "KEYID", "com.dsh.mobile", TEST_KEY).expect("测试密钥应可解析");
        let jwt = config.provider_jwt();
        assert_eq!(jwt.matches('.').count(), 2, "{jwt}");
    }

    #[test]
    fn apns_provider_jwt_is_reused_until_expiry() {
        let config =
            ApnsConfig::from_parts("TEAM", "KEYID", "com.dsh.mobile", TEST_KEY).expect("测试密钥应可解析");
        let client = ApnsClient::new(config);
        let first = client.cached_jwt();
        let second = client.cached_jwt();
        // 有效期内必须复用同一份 token，否则苹果按「更新太频繁」回 429。
        assert_eq!(first, second);
        assert!(client.token.lock().unwrap().is_some());
        // 手动把缓存拨到过期，下一次必须重新签并刷新有效期限。
        {
            let mut guard = client.token.lock().unwrap();
            guard.as_mut().unwrap().expires_at = Instant::now() - Duration::from_secs(1);
        }
        let refreshed = client.cached_jwt();
        assert_eq!(refreshed, first, "同一秒内重签的 JWT 内容仍相同");
        assert!(
            client.token.lock().unwrap().as_ref().unwrap().expires_at > Instant::now(),
            "过期后应重新签发并刷新有效期"
        );
    }

    #[test]
    fn config_requires_all_three_parts() {
        std::env::remove_var("APNS_TEAM_ID");
        std::env::remove_var("APNS_KEY_ID");
        std::env::remove_var("APNS_KEY");
        assert!(ApnsConfig::from_env().is_err(), "缺配置必须判推送关闭");
    }

    #[test]
    fn garbage_key_is_rejected_instead_of_panicking() {
        assert!(ApnsConfig::from_parts("T", "K", "topic", "not-a-key").is_err());
    }

    #[test]
    fn inline_pem_is_accepted_as_content() {
        assert!(load_pem(TEST_KEY).unwrap().starts_with("-----BEGIN"));
    }

    #[test]
    fn environments_map_to_endpoints_and_switch_once() {
        assert_eq!(endpoint("sandbox"), APNS_SANDBOX);
        assert_eq!(endpoint("production"), APNS_PRODUCTION);
        // 认不出的环境值按生产走：宁可多试一次沙盒，也别把生产令牌打到沙盒。
        assert_eq!(normalize_env(Some("whatever")), "production");
        assert_eq!(normalize_env(None), "production");
        assert_eq!(normalize_env(Some("sandbox")), "sandbox");
        assert_eq!(other_env("production"), "sandbox");
        assert_eq!(other_env("sandbox"), "production");
    }

    /// 空 deviceId 是「推给该实例全部令牌」，不能被当成无效目标丢掉；
    /// 非空时只命中同名设备。
    #[test]
    fn empty_device_id_targets_all_tokens() {
        assert!(should_send("dev-a", ""));
        assert!(should_send("dev-b", ""));
        assert!(should_send("dev-a", "dev-a"));
        assert!(!should_send("dev-a", "dev-b"));
    }

    /// 富推送：category 进 aps，interaction 原样进顶层 dshInteraction，
    /// 基础字段一个不少。
    #[test]
    fn payload_carries_category_and_interaction() {
        let interaction = json!({ "kind": "approval", "id": "req-1", "options": ["yes", "no"] });
        let payload = build_payload("inst-1", "请审批", "工具调用", "sess-9", "dsh.approval", Some(&interaction));
        assert_eq!(payload["aps"]["category"], "dsh.approval");
        assert_eq!(payload["aps"]["sound"], "default");
        assert_eq!(payload["aps"]["alert"]["title"], "请审批");
        assert_eq!(payload["aps"]["alert"]["body"], "工具调用");
        assert_eq!(payload["dshInteraction"], interaction);
        assert_eq!(payload["sessionId"], "sess-9");
        assert_eq!(payload["instanceId"], "inst-1");
    }

    /// 普通完成提醒不传 category / interaction：载荷里不该冒出空 category 键。
    #[test]
    fn payload_omits_empty_category_and_interaction() {
        let payload = build_payload("inst-1", "完成", "done", "sess-9", "", None);
        assert!(payload["aps"].get("category").is_none(), "空 category 不许写出");
        assert!(payload.get("dshInteraction").is_none());
        assert_eq!(payload["aps"]["alert"]["title"], "完成");
        assert_eq!(payload["sessionId"], "sess-9");
        assert_eq!(payload["instanceId"], "inst-1");
    }

    /// 静默推送的载荷只有 `content-available` 与三个身份键：它不许变成一条可见通知。
    #[test]
    fn background_payload_carries_only_content_available_and_identity() {
        let payload = build_background_payload("computer-1", "evt-1", "sess-9");
        assert_eq!(payload["aps"], json!({ "content-available": 1 }));
        assert_eq!(payload["sessionId"], "sess-9");
        assert_eq!(payload["instanceId"], "computer-1");
        assert_eq!(payload["eventId"], "evt-1");
        // 混进 alert / sound / badge 任何一样，系统都会把它当成可见通知，用户就多收一条。
        for key in ["alert", "sound", "badge"] {
            assert!(payload["aps"].get(key).is_none(), "aps.{key} 不许写出");
        }
        // 老宿主没有 eventId：不写空键，与 alert 载荷同一套取舍。
        let legacy = build_background_payload("computer-1", "", "sess-9");
        assert!(legacy.get("eventId").is_none(), "空 eventId 不许写出");
        assert_eq!(legacy["aps"], json!({ "content-available": 1 }));
    }

    /// 队列化之后一条通知多带两样：顶层 eventId（App 对账）与会话线程；折叠 id 是
    /// 请求头而不是载荷，按事件槽折叠。老宿主没有 eventId 时不写空键、也不折叠。
    #[test]
    fn apns_payload_carries_event_id_and_session_thread() {
        let content = NotificationContent::new(
            "computer-1",
            "evt-1",
            "完成",
            "✓",
            "sess-9",
            "ws-1",
            "dsh.done",
            None,
            None,
        );
        let payload = content.apns_payload();
        assert_eq!(payload["eventId"], "evt-1");
        assert_eq!(payload["aps"]["thread-id"], "sess-9");
        assert_eq!(payload["sessionId"], "sess-9");
        assert_eq!(payload["workspaceId"], "ws-1");
        assert_eq!(content.collapse_id().as_deref(), Some("sess-9:evt-1"));

        let legacy =
            NotificationContent::new("computer-1", "", "完成", "✓", "sess-9", "", "", None, None);
        let legacy_payload = legacy.apns_payload();
        assert!(legacy_payload.get("eventId").is_none(), "空 eventId 不许写出");
        assert_eq!(legacy.collapse_id(), None, "老宿主不折叠");

        let no_session =
            NotificationContent::new("computer-1", "", "完成", "✓", "", "", "", None, None);
        assert_eq!(no_session.collapse_id(), None);
    }

    /// 折叠 id 按事件槽走：同一轮 completed / failed 共用一个槽、同一张卡的占位 → 真 id
    /// 共用一个槽，不同轮次 / 不同卡片互不替换；超过苹果 64 字节上限时换成 16 字符短 id。
    #[test]
    fn collapse_id_is_per_event_slot_and_bounded() {
        let session = "s".repeat(44);
        let content = |event_id: &str| {
            NotificationContent::new(
                "computer-1",
                event_id,
                "完成",
                "✓",
                &session,
                "",
                "",
                None,
                None,
            )
        };
        let turn_completed = content(&format!("{session}:turn:1:completed"));
        let turn_failed = content(&format!("{session}:turn:1:failed"));
        let next_turn = content(&format!("{session}:turn:2:completed"));
        let completed_id = turn_completed.collapse_id().unwrap();
        assert_eq!(completed_id, turn_failed.collapse_id().unwrap());
        assert_ne!(completed_id, next_turn.collapse_id().unwrap());
        assert!(completed_id.len() <= 64, "苹果限 64 字节");

        let card_slot = format!("{session}:card:rpc-1");
        let placeholder = content(&format!("{card_slot}:m-1234"));
        let real = content(&format!("{card_slot}:real-id"));
        assert_eq!(placeholder.collapse_id().as_deref(), Some(card_slot.as_str()));
        assert_eq!(placeholder.collapse_id(), real.collapse_id());

        // 卡片槽太长：稳定短 id，同一张卡的占位 / 真 id 仍相同。
        let long_rpc = "r".repeat(40);
        let long_slot = format!("{session}:card:{long_rpc}");
        let long_placeholder = content(&format!("{long_slot}:m-1234"));
        let long_real = content(&format!("{long_slot}:real-id"));
        let short = long_placeholder.collapse_id().unwrap();
        assert_eq!(short.len(), 16);
        assert!(short.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(short, long_real.collapse_id().unwrap());
        assert_ne!(
            short,
            content(&format!("{session}:card:{}", "x".repeat(40)))
                .collapse_id()
                .unwrap()
        );
    }

    /// 每条都要带 `mutable-content`：没有它，App 的通知服务扩展不会被唤起，
    /// 「本地轮询先响、这条推送后到」就拦不住，用户听两声。
    #[test]
    fn every_payload_asks_for_the_notification_service_extension() {
        for payload in [
            build_payload("i", "完成", "done", "s", "", None),
            build_payload("i", "请审批", "工具调用", "s", "dsh.approval", Some(&json!({ "kind": "approval" }))),
        ] {
            assert_eq!(payload["aps"]["mutable-content"], 1);
            // 客户端只认数字 1（写 true 苹果按非法载荷拒收）。
            assert!(payload["aps"]["mutable-content"].is_number());
        }
    }

    /// 抖动（限流 / 5xx / 网络）才值得重发；令牌与凭据类错误重发多少次都是一样的拒绝。
    #[test]
    fn only_transient_failures_are_retried() {
        for (status, reason) in [(429, "TooManyRequests"), (500, "InternalServerError"), (503, "ServiceUnavailable")] {
            assert!(rejected(status, &json!({ "reason": reason }).to_string()).retryable, "{status}");
        }
        for (status, reason) in [
            (400, "BadDeviceToken"),
            (403, "ExpiredProviderToken"),
            (403, "InvalidProviderToken"),
            (410, "Unregistered"),
        ] {
            assert!(!rejected(status, &json!({ "reason": reason }).to_string()).retryable, "{status} {reason}");
        }
    }

    /// 载荷超预算时依次丢 dshInteraction、aps.category，最终仍在 APNs 上限内。
    #[test]
    fn oversized_payload_degrades_until_it_fits() {
        let interaction = json!({ "kind": "approval", "blob": "x".repeat(5000) });
        let mut payload = build_payload("i", "审批", "工具调用", "s", "dsh.approval", Some(&interaction));
        assert!(payload_size(&payload) > 4096);
        fit_payload(&mut payload);
        assert!(payload_size(&payload) < 4096);
        assert!(payload.get("dshInteraction").is_none(), "先丢交互数据");
        assert_eq!(payload["aps"]["category"], "dsh.approval", "丢完就够，不必再丢类别");
    }

    /// 类别也丢了还不够就砍正文，且不砍坏多字节字符。
    #[test]
    fn oversized_body_is_truncated_on_char_boundary() {
        let mut payload = build_payload("i", "完成", &"工".repeat(3000), "s", "dsh.done", None);
        assert!(payload_size(&payload) > 4096);
        fit_payload(&mut payload);
        assert!(payload_size(&payload) < 4096);
        let body = payload["aps"]["alert"]["body"].as_str().unwrap();
        assert!(body.chars().all(|c| c == '工'), "截断不能切出半个字符");
    }

    /// 够小的载荷一个字节都不动。
    #[test]
    fn small_payload_is_untouched() {
        let mut payload = build_payload(
            "i",
            "完成",
            "done",
            "s",
            "dsh.done",
            Some(&json!({ "kind": "approval" })),
        );
        let before = serde_json::to_string(&payload).unwrap();
        fit_payload(&mut payload);
        assert_eq!(serde_json::to_string(&payload).unwrap(), before);
    }

    /// 每台手机的偏好按会话 → 工作区 → 全局继承；偏好为空对象时未覆盖事件放行。
    #[test]
    fn notification_preferences_resolve_per_scope() {
        let base = |prefs: Value| PushEntry {
            token: "t".into(),
            platform: "ios".into(),
            env: "production".into(),
            updated_at: 0,
            notification_preferences: prefs,
        };
        // 偏好字段改为非 Option、缺失按空对象处理，未覆盖事件仍默认放行。
        assert!(base(json!({})).allows("completed", "", "s1"));
        let entry = base(json!({
            "completed": false,
            "workspaces": { "w1": { "pending": false } },
            "sessions": { "s1": { "pending": true } },
        }));
        // 全局关完成：没有更细覆盖的会话跟着关。
        assert!(!entry.allows("completed", "", "s2"));
        // 会话级覆盖压过全局。
        assert!(entry.allows("pending", "w1", "s1"));
        // 工作区覆盖压过全局（别的会话）。
        assert!(!entry.allows("pending", "w1", "s2"));
        // 没被覆盖的事件落到全局缺省（默认开）。
        assert!(entry.allows("failed", "w1", "s2"));
        // 工作区 id 为空时不查工作区层，直接落到全局。
        assert!(entry.allows("pending", "", "s2"));
    }

    /// 老客户端不传 platform：按 iOS 记，不能因为多了鸿蒙分支就改老行为。
    #[test]
    fn platform_defaults_to_ios_for_old_clients() {
        assert_eq!(normalize_platform(None), "ios");
        assert_eq!(normalize_platform(Some("")), "ios");
        assert_eq!(normalize_platform(Some("ios")), "ios");
        assert_eq!(normalize_platform(Some("harmony")), "harmony");
        // 认不出的值也按老客户端处理，避免把未知平台推给错误通道。
        assert_eq!(normalize_platform(Some("android")), "ios");
    }

    /// 部署环境里项目 ID / 服务账号文件缺一个，鸿蒙推送必须是关的。
    #[test]
    fn hms_config_from_env_is_off_when_missing() {
        std::env::remove_var("HMS_PROJECT_ID");
        std::env::remove_var("HMS_SERVICE_ACCOUNT_FILE");
        assert!(HmsConfig::from_env().is_err());
    }

    /// 项目 ID、key_id、sub_account、私钥缺一就判关闭；齐全才装配。
    #[test]
    fn hms_config_needs_all_parts() {
        assert!(HmsConfig::from_parts("", "kid", "sub", TEST_RSA_KEY).is_err());
        assert!(HmsConfig::from_parts("project", "", "sub", TEST_RSA_KEY).is_err());
        assert!(HmsConfig::from_parts("project", "kid", "", TEST_RSA_KEY).is_err());
        assert!(HmsConfig::from_parts("project", "kid", "sub", "not-a-key").is_err());
        let config = HmsConfig::from_parts("project", "kid", "sub", TEST_RSA_KEY).unwrap();
        assert_eq!(config.project_id, "project");
        assert_eq!(config.key_id, "kid");
        assert_eq!(config.sub_account, "sub");
    }

    /// 服务账号 JSON 文件能读，sub_account 优先、缺失时用 client_id。
    #[test]
    fn hms_service_account_file_is_read() {
        let dir = std::env::temp_dir().join(format!("dsh-hms-sa-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("private.json");
        let account = json!({
            "project_id": "project",
            "key_id": "kid",
            "private_key": TEST_RSA_KEY,
            "sub_account": "sub-1",
        });
        std::fs::write(&path, serde_json::to_vec(&account).unwrap()).unwrap();
        let config = HmsConfig::from_file("project", path.to_str().unwrap()).unwrap();
        assert_eq!(config.key_id, "kid");
        assert_eq!(config.sub_account, "sub-1");

        let path2 = dir.join("private-client-id.json");
        let account2 = json!({
            "key_id": "kid",
            "private_key": TEST_RSA_KEY,
            "client_id": "client-1",
        });
        std::fs::write(&path2, serde_json::to_vec(&account2).unwrap()).unwrap();
        let config2 = HmsConfig::from_file("project", path2.to_str().unwrap()).unwrap();
        assert_eq!(config2.sub_account, "client-1");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// JWT 头是 PS256 / JWT / kid；声明是 aud / iss / iat / exp，签名可被公钥验过。
    #[test]
    fn hms_jwt_header_claims_and_ps256_signature() {
        let client = HmsClient::new(
            HmsConfig::from_parts("project", "kid-1", "sub-1", TEST_RSA_KEY).unwrap(),
        );
        let jwt = client.access_token().unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let decode = |part: &str| -> Value {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(part)
                .unwrap();
            serde_json::from_slice(&bytes).unwrap()
        };
        let header = decode(parts[0]);
        assert_eq!(header["alg"], "PS256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"], "kid-1");
        let claims = decode(parts[1]);
        assert_eq!(claims["aud"], HMS_JWT_AUD);
        assert_eq!(claims["iss"], "sub-1");
        assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), 3600);

        use base64::Engine as _;
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])
            .unwrap();
        let input = format!("{}.{}", parts[0], parts[1]);
        let verifier = ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PSS_2048_8192_SHA256,
            client.config.key.public().as_ref(),
        );
        verifier.verify(input.as_bytes(), &signature).unwrap();
    }

    /// JWT 缓存到到期前一分钟；过期后重新签。
    #[test]
    fn hms_jwt_is_cached_and_refreshed_before_expiry() {
        let client = HmsClient::new(
            HmsConfig::from_parts("project", "kid-1", "sub-1", TEST_RSA_KEY).unwrap(),
        );
        let first = client.access_token().unwrap();
        let second = client.access_token().unwrap();
        assert_eq!(first, second, "有效期内必须复用同一枚 JWT");
        {
            let guard = client.token.lock().unwrap();
            let remaining = guard.as_ref().unwrap().expires_at - Instant::now();
            assert!(remaining <= Duration::from_secs(HMS_JWT_LIFETIME - 60));
            assert!(remaining > Duration::from_secs(3500));
        }
        // 手动把缓存做成过期：下一次必须重新签。
        *client.token.lock().unwrap() = Some(HmsToken {
            value: "stale".into(),
            expires_at: Instant::now() - Duration::from_secs(1),
        });
        assert_eq!(client.cached_token(), None);
        let refreshed = client.access_token().unwrap();
        assert_ne!(refreshed, "stale");
        assert_eq!(refreshed.split('.').count(), 3);
    }

    /// V3 的路径、必填字段与入口数据形状。
    #[test]
    fn hms_v3_uses_project_path_and_v3_payload_shape() {
        assert_eq!(
            hms_send_url("project-1"),
            "https://push-api.cloud.huawei.com/v3/project-1/messages:send"
        );
        let payload = build_hms_message("tok-1", "computer-1", "完成", "任务结束", "sess-9", "WORK");
        // V1 的 message / validate_only 形状不能残留。
        assert!(payload.get("message").is_none());
        assert!(payload.get("validate_only").is_none());
        assert_eq!(payload["payload"]["notification"]["category"], "WORK");
        assert_eq!(payload["payload"]["notification"]["title"], "完成");
        assert_eq!(payload["payload"]["notification"]["body"], "任务结束");
        assert_eq!(payload["payload"]["notification"]["clickAction"]["actionType"], 0);
        let data = payload["payload"]["notification"]["clickAction"]["data"]
            .as_object()
            .expect("clickAction.data 必须是对象");
        assert_eq!(data.len(), 1, "只留 dsh_entry 一格");
        let entry: Value = serde_json::from_str(data["dsh_entry"].as_str().unwrap()).unwrap();
        assert_eq!(
            entry,
            json!({
                "to": "recent",
                // 入口落回那台电脑：电脑实例号，不是手机自己的安装号。
                "device": "computer-1",
                "session": "sess-9",
            })
        );
        assert_eq!(payload["target"]["token"], json!(["tok-1"]));
        assert_eq!(payload["pushOptions"]["testMessage"], false);
    }

    /// 华为 Push Kit 的硬上限是整包 4096 字节（不含 token），超了整条拒收。
    /// 标题 3000 字节：按设备侧展示上限截到 1024，整包仍进预算，且不切坏多字节字符。
    #[test]
    fn hms_payload_truncates_long_title() {
        let payload = build_hms_message(
            "tok-1",
            "computer-1",
            &"标".repeat(1000),
            "任务结束",
            "sess-9",
            "WORK",
        );
        assert!(payload_size(&payload) <= HMS_PAYLOAD_BUDGET);
        let title = payload["payload"]["notification"]["title"].as_str().unwrap();
        assert!(title.len() <= HMS_TITLE_BYTES, "标题不能超过设备侧 1024 字节上限");
        assert!(title.chars().all(|c| c == '标'), "截断不能切出半个字符");
    }

    /// 正文 9000 字节：先按设备侧 3072 字节上限截断；这个长度还在整包预算内。
    #[test]
    fn hms_payload_truncates_long_body() {
        let payload = build_hms_message(
            "tok-1",
            "computer-1",
            "完成",
            &"工".repeat(3000),
            "sess-9",
            "WORK",
        );
        assert!(payload_size(&payload) <= HMS_PAYLOAD_BUDGET);
        let body = payload["payload"]["notification"]["body"].as_str().unwrap();
        assert!(body.len() <= HMS_BODY_BYTES, "正文不能超过设备侧 3072 字节上限");
        assert!(body.chars().all(|c| c == '工'), "截断不能切出半个字符");
    }

    /// 标题 + 正文都顶满各自上限时整包会超过华为的 4096 字节预算：
    /// 先继续砍正文，直到整条请求进预算。
    #[test]
    fn hms_payload_fits_the_4096_byte_budget() {
        let payload = build_hms_message(
            "tok-1",
            "computer-1",
            &"标".repeat(500),
            &"工".repeat(2000),
            "sess-9",
            "WORK",
        );
        assert!(
            payload_size(&payload) <= HMS_PAYLOAD_BUDGET,
            "整包 {} 字节，超了华为 4096 字节上限",
            payload_size(&payload)
        );
        let body = payload["payload"]["notification"]["body"].as_str().unwrap();
        assert!(body.len() < HMS_BODY_BYTES, "整包超预算时正文应继续被砍");
        assert!(body.chars().all(|c| c == '工'));
    }

    /// 入口数据受 clickAction.data 的 1024 字节约束：放大到不现实的实例号 / 会话号时
    /// 按「先丢 device、再丢 session」退化，但始终保住 `to` 与 1024 字节上限。
    #[test]
    fn hms_click_data_stays_within_1024_bytes() {
        let payload = build_hms_message(
            "tok-1",
            &"a".repeat(2000),
            "完成",
            "done",
            "sess-9",
            "WORK",
        );
        let data = &payload["payload"]["notification"]["clickAction"]["data"];
        assert!(
            serde_json::to_vec(data).unwrap().len() <= HMS_CLICK_DATA_BYTES,
            "clickAction.data 不能超过华为的 1024 字节上限"
        );
        let entry: Value = serde_json::from_str(data["dsh_entry"].as_str().unwrap()).unwrap();
        assert_eq!(entry["to"], "recent");
        assert!(entry.get("device").is_none(), "放不下先丢设备，会话里还能反查");
        assert_eq!(entry["session"], "sess-9");

        let payload = build_hms_message(
            "tok-1",
            "computer-1",
            "完成",
            "done",
            &"s".repeat(2000),
            "WORK",
        );
        let data = &payload["payload"]["notification"]["clickAction"]["data"];
        assert!(serde_json::to_vec(data).unwrap().len() <= HMS_CLICK_DATA_BYTES);
        let entry: Value = serde_json::from_str(data["dsh_entry"].as_str().unwrap()).unwrap();
        assert_eq!(entry["to"], "recent");
        assert_eq!(entry["device"], "computer-1");
        assert!(entry.get("session").is_none(), "会话也放不下就退化成只打开 App");
    }

    /// 入口不再依赖标题：客户端点开时按会话 id 查本地会话表回填标题，载荷里放一份
    /// 只会白占 clickAction.data 的 1024 字节额度。
    #[test]
    fn hms_entry_does_not_carry_title() {
        let title = "超长标题".repeat(400);
        let payload = build_hms_message("tok-1", "computer-1", &title, "done", "sess-9", "WORK");
        let data = payload["payload"]["notification"]["clickAction"]["data"]
            .as_object()
            .expect("clickAction.data 必须是对象");
        let raw = data["dsh_entry"].as_str().unwrap();
        let entry: Value = serde_json::from_str(raw).unwrap();
        assert!(entry.get("title").is_none(), "入口不许带标题");
        assert!(!raw.contains("超长标题"), "标题一个字都不该进 clickAction.data");
        assert_eq!(entry["device"], "computer-1");
        assert_eq!(entry["session"], "sess-9");
    }

    /// category 是具名配置：缺省 / 空串回 `WORK`，配了就用配置值（逐字，不做大小写转换）。
    #[test]
    fn hms_category_comes_from_config_with_work_default() {
        assert_eq!(normalize_hms_category(None), DEFAULT_HMS_CATEGORY);
        assert_eq!(normalize_hms_category(Some("")), DEFAULT_HMS_CATEGORY);
        assert_eq!(normalize_hms_category(Some("   ")), DEFAULT_HMS_CATEGORY);
        assert_eq!(normalize_hms_category(Some(" WORK ")), "WORK");
        // AGC 里申请的是哪个就得填哪个，服务端不改写大小写，填错由配置方负责。
        assert_eq!(normalize_hms_category(Some("IM")), "IM");
        assert_eq!(hms_category(), DEFAULT_HMS_CATEGORY, "初始化前按默认 WORK");
        let payload = build_hms_message("tok-1", "computer-1", "完成", "done", "sess-9", "IM");
        assert_eq!(payload["payload"]["notification"]["category"], "IM");
    }

    /// 发送失败按原因归类：日志里 `kind=` 能直接聚合，不新造失败计数存储。
    #[test]
    fn send_failures_are_classified() {
        // APNs：令牌失效 / 未注册 / 限流 / 服务端 / 凭据 / 其它。
        assert_eq!(rejected(400, &json!({ "reason": "BadDeviceToken" }).to_string()).kind(), "invalid-token");
        assert_eq!(rejected(410, "not json").kind(), "unregistered");
        assert_eq!(rejected(429, &json!({ "reason": "TooManyRequests" }).to_string()).kind(), "throttled");
        assert_eq!(rejected(503, &json!({ "reason": "ServiceUnavailable" }).to_string()).kind(), "server");
        assert_eq!(rejected(403, &json!({ "reason": "InvalidProviderToken" }).to_string()).kind(), "auth");
        assert_eq!(rejected(413, &json!({ "reason": "PayloadTooLarge" }).to_string()).kind(), "payload");
        // HMS：服务账号鉴权 / 令牌失效 / 载荷超限 / 参数 / 权益 / 抖动 / 服务端。
        assert_eq!(hms_rejected(401, &json!({ "code": "80200001" }), "t").kind(), "auth");
        assert_eq!(hms_rejected(200, &json!({ "code": "80300007" }), "t").kind(), "invalid-token");
        assert_eq!(hms_rejected(200, &json!({ "code": "80300008" }), "t").kind(), "payload");
        assert_eq!(hms_rejected(200, &json!({ "code": "80100001" }), "t").kind(), "params");
        assert_eq!(
            hms_rejected(200, &json!({ "code": "80300007", "msg": "noPushTypeRight" }), "t").kind(),
            "rights"
        );
        assert_eq!(hms_rejected(429, &json!({}), "t").kind(), "throttled");
        assert_eq!(hms_rejected(503, &json!({}), "t").kind(), "server");
        // 网络超时 / 连不上。
        let network = SendError {
            message: "x".into(),
            kind: "network",
            invalid_token: false,
            unregistered: false,
            retryable: true,
        };
        assert_eq!(network.kind(), "network");
    }

    /// `/push/token` 的鉴权契约：只认读令牌，写令牌打这个口是 403。
    /// 写口（`/push/send`、`/push/token/delete`）反过来也不收读令牌 —— 两条口子各管各的。
    #[tokio::test]
    async fn push_token_registration_accepts_only_the_read_token() {
        let dir = std::env::temp_dir().join(format!("dsh-directory-push-auth-{}", uuid::Uuid::new_v4()));
        let state = AppState::open(
            crate::state::Limits::from_env(),
            &dir.join("tokens.jsonl"),
            Some(&dir.join("push.jsonl")),
        )
        .unwrap();
        {
            let mut inner = state.inner.write().await;
            inner.tokens.insert(
                "aaaaaaaa".into(),
                crate::token_store::TokenEntry {
                    token: "write-token".into(),
                    read_token: Some("read-token".into()),
                    last_seen: 1,
                    expires_at: Some(now_secs() + 3600),
                },
            );
        }
        let headers = |token: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-dsh-instance", "aaaaaaaa".parse().unwrap());
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            headers
        };
        assert_eq!(
            authorized(&state, &headers("read-token"), false).await.unwrap(),
            "aaaaaaaa"
        );
        let rejected = authorized(&state, &headers("write-token"), false)
            .await
            .expect_err("读口不收写令牌");
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

        assert_eq!(
            authorized(&state, &headers("write-token"), true).await.unwrap(),
            "aaaaaaaa"
        );
        let rejected = authorized(&state, &headers("read-token"), true)
            .await
            .expect_err("写口不收读令牌");
        assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
        drop(state);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 派发那条路真的把电脑实例号传进去了：只断言组装函数的话，接错字段照样是绿的。
    ///
    /// 载荷走派发用的同一份装配（`deliveries_for`），内容走构造器；目标那条登记（键是手机
    /// 安装号）只贡献令牌，入口里的设备必须是电脑实例号。
    #[test]
    fn hms_entry_targets_the_computer_instance() {
        let content =
            NotificationContent::new(
                "computer-1",
                "event-1",
                "完成",
                "✓",
                "sess-9",
                "",
                "",
                None,
                None,
            );
        let target = PushEntry {
            token: "phone-token-1".into(),
            platform: "harmony".into(),
            env: "production".into(),
            updated_at: 1,
            notification_preferences: json!({}),
        };
        let deliveries = deliveries_for(&content, vec![("phone-install-1".to_string(), target)]);
        let (device_id, _, payload) = &deliveries[0];
        assert_eq!(device_id, "phone-install-1", "目标键是手机安装号，与载荷里的设备不是一回事");
        let data = payload["payload"]["notification"]["clickAction"]["data"]
            .as_object()
            .expect("clickAction.data 必须是对象");
        let entry: Value = serde_json::from_str(data["dsh_entry"].as_str().unwrap()).unwrap();
        assert_eq!(entry["device"], "computer-1", "入口落回那台电脑，不是手机安装号");
        assert_eq!(entry["session"], "sess-9");
        assert_eq!(payload["target"]["token"], json!(["phone-token-1"]));

        // 苹果那一支的实例号同源：两边都从 content 取，不在分支里另拼。
        let ios = PushEntry {
            token: "apns-token-1".into(),
            platform: "ios".into(),
            env: "production".into(),
            updated_at: 1,
            notification_preferences: json!({}),
        };
        let ios_payload = deliveries_for(&content, vec![("phone-install-1".to_string(), ios)]);
        assert_eq!(ios_payload[0].2["instanceId"], "computer-1");
    }

    /// 只有明确的令牌失效才摘；鉴权、权益、参数类错误不能把有效令牌删掉。
    #[test]
    fn hms_permanent_token_errors_invalidate_only_that_token() {
        let rejected = |body: Value| hms_rejected(200, &body, "tok-1");
        // V3 的 80100001 是「请求参数部分错误」，不是令牌失效。
        assert!(!rejected(json!({ "code": "80100001" })).invalid_token);
        assert!(rejected(json!({ "code": "80300007", "msg": "All the tokens are invalid." })).invalid_token);
        assert!(rejected(json!({
            "code": "80100000",
            "msg": "{\"illegalTokens\":{\"tokenFormatError\":[\"tok-1\"]},\"success\":0,\"failure\":1}",
        }))
        .invalid_token);
        assert!(!rejected(json!({
            "code": "80100000",
            "msg": "{\"illegalTokens\":{\"tokenFormatError\":[\"other-token\"]},\"success\":1,\"failure\":1}",
        }))
        .invalid_token);
        // 推送权益 / 项目不匹配是配置问题，令牌本身不一定坏了。
        assert!(!rejected(json!({ "code": "80300007", "msg": "noPushTypeRight" })).invalid_token);
        assert!(!rejected(json!({ "code": "80100004" })).invalid_token);
    }

    /// 限流 / 5xx 值得重试；鉴权与参数错误重试多少次都一样。
    #[test]
    fn hms_auth_and_parameter_errors_are_not_retried_forever() {
        assert!(hms_rejected(429, &json!({}), "t").retryable);
        assert!(hms_rejected(503, &json!({}), "t").retryable);
        assert!(!hms_rejected(401, &json!({ "code": "80200001" }), "t").retryable);
        assert!(!hms_rejected(400, &json!({ "code": "80600003" }), "t").retryable);
    }

    /// 失效的鸿蒙令牌要真的从表里摘掉，不能只记一条日志。
    #[tokio::test]
    async fn invalid_hms_token_is_removed_from_the_device_table() {
        let dir = std::env::temp_dir()
            .join(format!("dsh-directory-hms-{}", uuid::Uuid::new_v4()));
        let token_path = dir.join("tokens.jsonl");
        let push_path = dir.join("push.jsonl");
        let state = AppState::open(
            crate::state::Limits::from_env(),
            &token_path,
            Some(&push_path),
        )
        .unwrap();
        {
            let mut inner = state.inner.write().await;
            inner
                .upsert_push_token(
                    "inst",
                    "phone",
                    PushEntry {
                        token: "tok".into(),
                        platform: "harmony".into(),
                        env: "production".into(),
                        updated_at: 1,
                        notification_preferences: json!({}),
                    },
                    &state.limits,
                )
                .unwrap();
        }
        // 换了一枚令牌：旧结论不能误删新记录。
        forget_token(&state, "inst", "phone", "stale").await;
        assert_eq!(state.inner.read().await.push_tokens.len(), 1);
        forget_token(&state, "inst", "phone", "tok").await;
        assert!(state.inner.read().await.push_tokens.is_empty());
        drop(state);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 发送口必须先把目标写进队列再回 202；同一个 eventId 重发只回重复计数，不再入队。
    #[tokio::test]
    async fn send_handler_acknowledges_only_after_persisting() {
        let dir = std::env::temp_dir()
            .join(format!("dsh-directory-send-{}", uuid::Uuid::new_v4()));
        let queue = crate::push_queue::install_for_test(&dir.join("queue.jsonl")).unwrap();
        let state = AppState::open(
            crate::state::Limits::from_env(),
            &dir.join("tokens.jsonl"),
            Some(&dir.join("push.jsonl")),
        )
        .unwrap();
        {
            let mut inner = state.inner.write().await;
            inner.tokens.insert(
                "aaaaaaaa".into(),
                crate::token_store::TokenEntry {
                    token: "write-token".into(),
                    read_token: Some("read-token".into()),
                    last_seen: 1,
                    expires_at: Some(now_secs() + 3600),
                },
            );
            inner
                .upsert_push_token(
                    "aaaaaaaa",
                    "phone-1",
                    PushEntry {
                        token: "phone-token".into(),
                        platform: "ios".into(),
                        env: "production".into(),
                        updated_at: 1,
                        notification_preferences: json!({}),
                    },
                    &state.limits,
                )
                .unwrap();
        }
        let headers = {
            let mut headers = HeaderMap::new();
            headers.insert("x-dsh-instance", "aaaaaaaa".parse().unwrap());
            headers.insert(
                header::AUTHORIZATION,
                "Bearer write-token".parse().unwrap(),
            );
            headers
        };
        let send = |body: Value| send_handler(State(state.clone()), headers.clone(), Json(body));

        let response = send(json!({
            "eventId": "evt-1",
            "title": "完成",
            "body": "✓",
            "sessionId": "sess-1",
        }))
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["targets"], 1);
        assert_eq!(value["queued"], 1);
        assert_eq!(queue.lock().unwrap().len(), 1);
        let queued = queue.lock().unwrap().due(now_secs(), 10);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].1.event_id, "evt-1");
        assert_eq!(queued[0].1.device_id, "phone-1");
        assert_eq!(queued[0].1.title, "完成");

        let response = send(json!({
            "eventId": "evt-1",
            "title": "完成",
            "body": "✓",
            "sessionId": "sess-1",
        }))
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["queued"], 0);
        assert_eq!(value["duplicates"], 1);
        assert_eq!(queue.lock().unwrap().len(), 1);

        drop(state);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 实时活动令牌表的测试实例：整个测试进程共用一份（全局表只能装一次），
    /// 各用例用各自唯一的实例号 / 设备号，互不干扰。
    fn live_activity_store() -> Arc<Mutex<LiveActivityStore>> {
        static STORE: OnceLock<Arc<Mutex<LiveActivityStore>>> = OnceLock::new();
        STORE
            .get_or_init(|| {
                let path = std::env::temp_dir().join("dsh-directory-live-activity-tests.jsonl");
                let _ = std::fs::remove_file(&path);
                crate::live_activity_store::install_for_test(&path)
                    .expect("测试用实时活动日志应能打开")
            })
            .clone()
    }

    /// `/push/live-activity/token` 的契约：只认读令牌、四格缺一 400、同一 activityId 覆盖。
    #[tokio::test]
    async fn live_activity_registration_checks_the_read_token_and_every_field() {
        let dir = std::env::temp_dir().join(format!(
            "dsh-directory-live-reg-{}",
            uuid::Uuid::new_v4()
        ));
        let state = AppState::open(
            crate::state::Limits::from_env(),
            &dir.join("tokens.jsonl"),
            None,
        )
        .unwrap();
        {
            let mut inner = state.inner.write().await;
            inner.tokens.insert(
                "aaaaaaaa".into(),
                crate::token_store::TokenEntry {
                    token: "write-token".into(),
                    read_token: Some("read-token".into()),
                    last_seen: 1,
                    expires_at: Some(now_secs() + 3600),
                },
            );
        }
        let headers = |token: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-dsh-instance", "aaaaaaaa".parse().unwrap());
            headers.insert(
                header::AUTHORIZATION,
                format!("Bearer {token}").parse().unwrap(),
            );
            headers
        };
        let body = json!({
            "deviceId": "phone-1",
            "activityId": "act-1",
            "sessionId": "sess-1",
            "token": "la-token",
            "startedAt": 1_700_000_000_000u64,
            "brand": "DSH",
            "style": "{\"tint\":\"#111\"}",
            "title": "修登录",
        });
        let register = |headers: HeaderMap, body: Value| {
            live_activity_token_handler(State(state.clone()), headers, Json(body))
        };

        // 缺一格就是 400：正文契约少一样都拼不出一个能收尾的活动。
        for missing in ["deviceId", "activityId", "sessionId", "token"] {
            let mut incomplete = body.clone();
            incomplete.as_object_mut().unwrap().remove(missing);
            let response = register(headers("read-token"), incomplete).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "缺 {missing}");
        }
        // 写令牌能发通知、能改地址，不能拿来登记活动令牌。
        let response = register(headers("write-token"), body.clone()).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let response = register(headers("read-token"), body.clone()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(value["ok"], true);
        let instance = "aaaaaaaa";
        let stored = live_activity_store()
            .lock()
            .unwrap()
            .tokens_for(instance, "phone-1", "sess-1");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].1.token, "la-token");
        assert_eq!(stored[0].1.env, "production", "不带 env 按生产记");
        assert_eq!(stored[0].1.started_at, Some(1_700_000_000_000));
        assert_eq!(stored[0].1.brand.as_deref(), Some("DSH"));
        assert_eq!(stored[0].1.style, Some(json!({ "tint": "#111" })));
        assert_eq!(stored[0].1.title.as_deref(), Some("修登录"));

        // 同一 activityId 再报一次：令牌与环境跟着换，表里不会留两条。
        let mut overwrite = body.clone();
        overwrite["token"] = json!("la-token-2");
        overwrite["env"] = json!("sandbox");
        let response = register(headers("read-token"), overwrite).await;
        assert_eq!(response.status(), StatusCode::OK);
        let stored = live_activity_store()
            .lock()
            .unwrap()
            .tokens_for(instance, "phone-1", "sess-1");
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].1.token, "la-token-2");
        assert_eq!(stored[0].1.env, "sandbox");

        drop(state);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 结束推送的载荷形状与 iOS 客户端那张 `ContentState` 对齐：不多不少正好这些键，
    /// 身份、样式与计时取这张活动自己的登记。
    #[test]
    fn live_activity_end_payload_matches_the_client_state() {
        let now = 1_700_000_000u64;
        let now_ms = now * 1000;
        let entry = LiveActivityEntry {
            token: "la-token".into(),
            session_id: "sess-9".into(),
            updated_at: now,
            env: "production".into(),
            started_at: Some(now_ms - 201_000),
            brand: Some("DSH".into()),
            style: Some(json!({ "tint": "#4a9eff" })),
            title: Some("修复登录".into()),
        };
        let payload = build_live_activity_end_payload(
            "phone-1",
            "修复登录",
            "✓",
            "sess-9",
            "completed",
            &entry,
            now,
            now_ms,
        );
        let aps = payload["aps"].as_object().expect("aps 必须是对象");
        assert_eq!(aps["timestamp"], now);
        assert_eq!(aps["event"], "end");
        assert_eq!(aps["dismissal-date"], now + LIVE_ACTIVITY_DISMISSAL_SECS);
        let state = aps["content-state"]
            .as_object()
            .expect("content-state 必须是对象");
        // 少一格客户端会按默认值兜底，多一格是客户端不认识的字段（`Codable` 严格解码）。
        let expected = [
            "summary",
            "status",
            "brand",
            "running",
            "pending",
            "runningCount",
            "pendingCount",
            "finished",
            "elapsed",
            "islandKind",
            "islandWord",
            "cardPrimary",
            "islandPrimary",
            "targetDevice",
            "targetSession",
            "targetTitle",
            "style",
        ];
        assert_eq!(
            state.len(),
            expected.len(),
            "content-state 只能有这几格: {:?}",
            state.keys().collect::<Vec<_>>()
        );
        for key in expected {
            assert!(state.contains_key(key), "缺 {key}");
        }
        assert_eq!(state["summary"], "修复登录");
        assert_eq!(state["status"], "✓");
        assert_eq!(state["brand"], "DSH");
        assert_eq!(state["running"], false);
        assert_eq!(state["pending"], false);
        assert_eq!(state["runningCount"], 0);
        assert_eq!(state["pendingCount"], 0);
        assert_eq!(state["finished"], true);
        assert_eq!(state["elapsed"], "3:21", "201 秒要定格成 3:21");
        assert_eq!(state["islandKind"], "done");
        assert_eq!(state["islandWord"], "✓");
        assert_eq!(state["cardPrimary"], "修复登录");
        assert_eq!(state["islandPrimary"], "修复登录");
        assert_eq!(state["targetDevice"], "phone-1", "手机设备记录 id，不是电脑实例号");
        assert_eq!(state["targetSession"], "sess-9");
        assert_eq!(state["targetTitle"], "修复登录");
        assert_eq!(state["style"], json!({ "tint": "#4a9eff" }));
        assert!(
            state.get("startedAt").is_none(),
            "不要写 ActivityKit 的 2001 参考秒"
        );

        // 失败：状态档与那个字换一套；正文有内容时就用正文（失败原因），不退回叉。
        let failed = build_live_activity_end_payload(
            "phone-1",
            "修复登录",
            "",
            "sess-9",
            "failed",
            &entry,
            now,
            now_ms,
        );
        assert_eq!(failed["aps"]["content-state"]["islandKind"], "failed");
        assert_eq!(failed["aps"]["content-state"]["islandWord"], "✗");
        assert_eq!(failed["aps"]["content-state"]["status"], "");
        let with_reason = build_live_activity_end_payload(
            "phone-1",
            "修复登录",
            "编译失败",
            "sess-9",
            "failed",
            &entry,
            now,
            now_ms,
        );
        assert_eq!(with_reason["aps"]["content-state"]["islandKind"], "failed");
        assert_eq!(with_reason["aps"]["content-state"]["islandWord"], "编译失败");
        assert_eq!(with_reason["aps"]["content-state"]["status"], "编译失败");
    }

    /// 老记录没有起点 / 品牌 / 样式：`elapsed` 写 `0:00` 定格（空串会让客户端继续跑），
    /// 标题退回结束通知自己的，`style` 整个键不写。
    #[test]
    fn live_activity_end_payload_without_metadata_still_freezes() {
        let now = 1_700_000_000u64;
        let entry = LiveActivityEntry {
            token: "la-token".into(),
            session_id: "sess-9".into(),
            updated_at: now,
            env: "production".into(),
            started_at: None,
            brand: None,
            style: None,
            title: None,
        };
        let payload = build_live_activity_end_payload(
            "phone-1",
            "完成",
            "✓",
            "sess-9",
            "completed",
            &entry,
            now,
            now * 1000,
        );
        let state = &payload["aps"]["content-state"];
        assert_eq!(state["elapsed"], "0:00");
        assert_eq!(state["brand"], "");
        assert_eq!(state["targetTitle"], "完成");
        assert!(state.get("style").is_none(), "不是对象就不写 style");
        // 超过一小时按 h:mm:ss。
        assert_eq!(elapsed_text(Some(1_000), 1_000 + 3_721_000), "1:02:01");
        assert_eq!(elapsed_text(Some(1_000), 1_000 + 65_000), "1:05");
    }

    /// 苹果对活动推送挑得很死：topic 带后缀、push-type 是 liveactivity、priority 10、带过期时刻。
    #[test]
    fn live_activity_headers_use_the_activitykit_topic_and_type() {
        let headers = live_activity_headers("com.dsh.mobile", 1_700_000_300);
        let value = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(
            value("apns-topic"),
            Some("com.dsh.mobile.push-type.liveactivity")
        );
        assert_eq!(value("apns-push-type"), Some("liveactivity"));
        assert_eq!(value("apns-priority"), Some("10"));
        assert_eq!(value("apns-expiration"), Some("1700000300"));
        // 普通通知那套头不许被活动推送改掉。
        let alert = alert_headers("com.dsh.mobile", 1_700_000_000);
        assert_eq!(alert[0].1, "com.dsh.mobile");
        assert_eq!(alert[1].1, "alert");
        assert_eq!(
            alert
                .iter()
                .find(|(key, _)| *key == "apns-expiration")
                .map(|(_, value)| value.as_str()),
            Some("1700000900"),
            "普通提醒离线保留 15 分钟"
        );
    }

    /// 静默推送的头：push-type 是 background、priority 只能是 5（低优先级、不打断），
    /// topic 仍是 App 的 bundle id，过期时刻按 5 分钟留。
    #[test]
    fn background_headers_use_the_background_push_type_and_low_priority() {
        assert_eq!(BACKGROUND_EXPIRATION_SECS, 300, "5 分钟内没投出去就丢");
        let headers = background_headers("com.dsh.mobile", 1_700_000_300);
        let value = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(value("apns-topic"), Some("com.dsh.mobile"));
        assert_eq!(value("apns-push-type"), Some("background"));
        assert_eq!(value("apns-priority"), Some("5"));
        assert_eq!(value("apns-expiration"), Some("1700000300"));
        // 三条通道各用各的头：alert 与活动推送不许被静默推送改掉。
        let alert = alert_headers("com.dsh.mobile", 1_700_000_000);
        assert_eq!(alert[1].1, "alert");
        let activity = live_activity_headers("com.dsh.mobile", 1_700_000_300);
        assert_eq!(activity[1].1, "liveactivity");
    }

    /// 只有 completed / failed 才补静默推送，且只补 iOS 目标：鸿蒙 / 安卓没有这条通道。
    #[tokio::test]
    async fn background_pushes_are_scheduled_only_for_finished_ios_targets() {
        let content =
            NotificationContent::new("computer-1", "evt-1", "完成", "✓", "sess-9", "", "", None, None);
        let ios = PushEntry {
            token: "apns-token".into(),
            platform: "ios".into(),
            env: "production".into(),
            updated_at: 1,
            notification_preferences: json!({}),
        };
        let harmony = PushEntry {
            token: "hms-token".into(),
            platform: "harmony".into(),
            env: "production".into(),
            updated_at: 1,
            notification_preferences: json!({}),
        };
        let targets = vec![
            ("phone-1".to_string(), ios.clone()),
            ("phone-2".to_string(), harmony.clone()),
        ];
        // 两台手机都在目标里，但只有那台 iOS 会被叫醒。
        assert_eq!(schedule_background_pushes(&content, &targets, "completed"), 1);
        assert_eq!(schedule_background_pushes(&content, &targets, "failed"), 1);
        // 等你处理不是收尾：App 自己会更新，不补。
        assert_eq!(schedule_background_pushes(&content, &targets, "pending"), 0);
        assert_eq!(schedule_background_pushes(&content, &targets, ""), 0);
        // 只有鸿蒙目标 / 没有目标：一条都不排。
        assert_eq!(
            schedule_background_pushes(&content, &[("phone-2".to_string(), harmony)], "completed"),
            0
        );
        assert_eq!(schedule_background_pushes(&content, &[], "completed"), 0);
    }

    /// 结束推送的收尾：换环境成功就改记；苹果说不认这枚令牌就按值摘掉。
    #[test]
    fn live_activity_settlement_records_env_and_forgets_invalid_tokens() {
        let store = live_activity_store();
        let instance = format!("inst-{}", uuid::Uuid::new_v4());
        let key = LiveActivityKey {
            instance_id: instance.clone(),
            device_id: "phone".into(),
            activity_id: "act-1".into(),
        };
        let entry = LiveActivityEntry {
            token: "la-token".into(),
            session_id: "sess-1".into(),
            updated_at: now_secs(),
            env: "production".into(),
            started_at: None,
            brand: None,
            style: None,
            title: None,
        };
        store
            .lock()
            .unwrap()
            .record(&key, &entry, entry.updated_at)
            .unwrap();

        // 换到沙盒才成：记录改记成沙盒，令牌还在。
        settle_live_activity_end(&store, &key, &entry, "sandbox", &Ok(()));
        let found = store.lock().unwrap().tokens_for(&instance, "phone", "sess-1");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1.env, "sandbox");

        // 410：这枚令牌没了，直接摘，重启后也不回来。
        let gone = SendError {
            message: "apns rejected (410): Unregistered".into(),
            kind: "unregistered",
            invalid_token: true,
            unregistered: true,
            retryable: false,
        };
        settle_live_activity_end(&store, &key, &found[0].1, "sandbox", &Err(gone));
        assert!(store
            .lock()
            .unwrap()
            .tokens_for(&instance, "phone", "sess-1")
            .is_empty());

        // 鉴权类失败不摘令牌：重发一次修好凭据就还能用。
        store
            .lock()
            .unwrap()
            .record(&key, &entry, entry.updated_at)
            .unwrap();
        let auth = SendError {
            message: "apns rejected (403): InvalidProviderToken".into(),
            kind: "auth",
            invalid_token: false,
            unregistered: false,
            retryable: false,
        };
        settle_live_activity_end(&store, &key, &entry, "production", &Err(auth));
        assert_eq!(
            store
                .lock()
                .unwrap()
                .tokens_for(&instance, "phone", "sess-1")
                .len(),
            1
        );
    }

    /// 只有「这条会话结束了」才收尾：pending 不发，别的设备 / 会话不发，没令牌也不发。
    #[tokio::test]
    async fn live_activity_end_is_scheduled_only_for_finished_sessions() {
        let store = live_activity_store();
        let instance = format!("inst-{}", uuid::Uuid::new_v4());
        let key = LiveActivityKey {
            instance_id: instance.clone(),
            device_id: "phone-1".into(),
            activity_id: "act-1".into(),
        };
        let entry = LiveActivityEntry {
            token: "la-token".into(),
            session_id: "sess-1".into(),
            updated_at: now_secs(),
            env: "production".into(),
            started_at: None,
            brand: None,
            style: None,
            title: None,
        };
        store
            .lock()
            .unwrap()
            .record(&key, &entry, entry.updated_at)
            .unwrap();

        let content =
            NotificationContent::new(&instance, "evt-1", "完成", "✓", "sess-1", "", "", None, None);
        // pending：运行中 / 等你处理的本地更新仍由 App 做，总控不发。
        assert_eq!(schedule_live_activity_end(&content, "", "pending"), 0);
        // 认不出的 kind 也不发。
        assert_eq!(schedule_live_activity_end(&content, "", ""), 0);
        // 别的设备、别的会话都不命中。
        assert_eq!(schedule_live_activity_end(&content, "phone-2", "completed"), 0);
        let other_session =
            NotificationContent::new(&instance, "evt-1", "完成", "✓", "sess-2", "", "", None, None);
        assert_eq!(
            schedule_live_activity_end(&other_session, "", "completed"),
            0
        );
        // 对上了：排出去一条（测试环境没配 APNs，发送任务只打日志）。
        assert_eq!(schedule_live_activity_end(&content, "phone-1", "completed"), 1);
        assert_eq!(schedule_live_activity_end(&content, "", "failed"), 1);

        // 没上报过活动的实例：一条都不排。
        let stranger =
            NotificationContent::new("inst-none", "evt-1", "完成", "✓", "sess-1", "", "", None, None);
        assert_eq!(
            schedule_live_activity_end(&stranger, "", "completed"),
            0
        );
    }

    /// 结束推送只收「这一轮」：同会话新开的活动的起点晚于旧完成事件的 endedAt 时不发；
    /// 这一轮自己的结束照发。老记录没有起点，仍按原行为发。
    #[tokio::test]
    async fn live_activity_end_skips_a_stale_completion_for_the_next_activity() {
        let store = live_activity_store();
        let now_ms = now_millis();
        let now = now_secs();
        let instance = format!("inst-{}", uuid::Uuid::new_v4());
        let key = LiveActivityKey {
            instance_id: instance.clone(),
            device_id: "phone-1".into(),
            activity_id: "act-new".into(),
        };
        let entry = LiveActivityEntry {
            token: "la-token-new".into(),
            session_id: "sess-1".into(),
            updated_at: now,
            env: "production".into(),
            started_at: Some(now_ms),
            brand: None,
            style: None,
            title: None,
        };
        store
            .lock()
            .unwrap()
            .record(&key, &entry, entry.updated_at)
            .unwrap();

        let end_at = |ended_at: Option<u64>| {
            NotificationContent::new(
                &instance,
                "evt-old",
                "完成",
                "✓",
                "sess-1",
                "",
                "",
                None,
                ended_at,
            )
        };
        // 一分钟前结束的旧一轮：新活动起点在它之后，不能被收掉。
        assert_eq!(
            schedule_live_activity_end(&end_at(Some(now_ms - 60_000)), "", "completed"),
            0
        );
        // 这一轮自己的结束（endedAt 与起点同拍）正常发。
        assert_eq!(
            schedule_live_activity_end(&end_at(Some(now_ms)), "", "completed"),
            1
        );

        // 老记录没有 started_at：带 endedAt 也按原行为发。
        let legacy_instance = format!("inst-{}", uuid::Uuid::new_v4());
        let legacy_key = LiveActivityKey {
            instance_id: legacy_instance.clone(),
            device_id: "phone-1".into(),
            activity_id: "act-legacy".into(),
        };
        let legacy = LiveActivityEntry {
            token: "la-token-legacy".into(),
            session_id: "sess-1".into(),
            updated_at: now,
            env: "production".into(),
            started_at: None,
            brand: None,
            style: None,
            title: None,
        };
        store
            .lock()
            .unwrap()
            .record(&legacy_key, &legacy, legacy.updated_at)
            .unwrap();
        let legacy_content = NotificationContent::new(
            &legacy_instance,
            "evt-old",
            "完成",
            "✓",
            "sess-1",
            "",
            "",
            None,
            Some(now_ms - 60_000),
        );
        assert_eq!(
            schedule_live_activity_end(&legacy_content, "", "completed"),
            1
        );

        // 5 秒容差边界：正好 5000ms 算这一轮，多 1ms 就不算。
        assert!(live_activity_end_is_current(&entry, Some(now_ms - 5_000)));
        assert!(!live_activity_end_is_current(&entry, Some(now_ms - 5_001)));
    }
}
