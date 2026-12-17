// 本次改动：按 IP 限制设备握手频率，超额封禁一段时间，阈值可环境变量覆盖。
// 本次改动：推送登记按实例限额、令牌桶前置与落盘移出写锁，并新增按设备撤销登记的入口。
// 本次改动：读写令牌拆分、令牌过期与轮换、来源 IP 改取可信头、出站通道有界、实例号校验。
// 本次改动：总控下线后去掉老令牌兼容，过期令牌在写口拒绝，注册留轮换例外。
//! 目录状态与注册鉴权：有效令牌重连不占新注册配额，静默死链按单调期限回收。
//! 容量淘汰把设备踢下线时，让订阅方收到离线而不是停在旧地址。
//!
//! 设备记录是不透明密文；重启后等待设备重新上报，不恢复过期的在线地址。
//! 未授权注册（令牌不符 / 缺令牌）按来源 IP 限流：少量突发后长时间才放行一次，
//! 抑制单个 IP 反复猜令牌或重放已登记的 instanceId。

use std::{
    collections::HashMap,
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{extract::ws::Message, http::HeaderMap};
use tokio::sync::{mpsc, RwLock};
use futures_util::{Stream, StreamExt};

use crate::model::{AppOut, DeviceOut};
use crate::push::should_send;
use crate::push_store::{PushEntry, PushKey, PushStore};
use crate::token_store::{TokenEntry, TokenStore};

/// 一条连接的出站通道。写线程独占 socket 的写端，其它地方往这里丢消息。
/// 有界：单条连接攒够一队列就判它死，不能让慢客户端把内存吃满。
pub type Tx = mpsc::Sender<Message>;

/// 单条连接最多排队多少条出站消息；满了就不再往里塞，直接关这条连接。
pub const WS_TX_CAPACITY: usize = 64;

/// 新签发令牌的有效期；没有期限的老记录直接不认。
pub const TOKEN_TTL_SECS: u64 = 365 * 24 * 3600;

pub const WS_PING_INTERVAL: Duration = Duration::from_secs(20);
pub const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// 一台实例最多登记多少台手机：够一家人共用，又不让单个实例刷满全站配额。
pub(crate) const MAX_PUSH_PER_INSTANCE: usize = 12;

/// Ping 只保活代理；入站帧才延长活跃期限，排入写队列不算对端活着。
pub async fn receive_ws<S, E>(
    stream: &mut S, tx: &Tx, last_received: &mut tokio::time::Instant,
    ping_interval: Duration, idle_timeout: Duration,
) -> Result<Message, &'static str>
where S: Stream<Item = Result<Message, E>> + Unpin {
    loop {
        let deadline = *last_received + idle_timeout;
        let next_ping = (tokio::time::Instant::now() + ping_interval).min(deadline);
        match tokio::time::timeout_at(next_ping, stream.next()).await {
            Ok(Some(Ok(message))) => {
                *last_received = tokio::time::Instant::now();
                return Ok(message);
            }
            Ok(Some(Err(_))) => return Err("peer_err"),
            Ok(None) => return Err("peer_eof"),
            Err(_) if tokio::time::Instant::now() >= deadline => return Err("hb_timeout"),
            Err(_) => {
                if tx.try_send(Message::Ping(Vec::new().into())).is_err() { return Err("hb_send_fail"); }
            }
        }
    }
}

/// 给已排队的错误/关闭帧一个短收尾窗口，阻塞写端不能无限拖住离线和配额回收。
pub async fn stop_writer(mut writer: tokio::task::JoinHandle<()>) {
    if tokio::time::timeout(Duration::from_millis(250), &mut writer).await.is_err() {
        writer.abort();
        let _ = writer.await;
    }
}

/// 防滥用 / 容量的可调参数，全部有默认值，可用环境变量覆盖。
#[derive(Clone)]
pub struct Limits {
    /// 设备记录总量上限。到线后靠淘汰「最久没被 APP 查」的那条腾位。
    pub max_devices: usize,
    /// 每台设备的令牌记录上限。到线后淘汰最久没来注册的（挡住「不停换 instanceId」把内存吃满）。
    pub max_tokens: usize,
    /// 推送令牌记录上限（一台电脑可以被多台手机登记）。到线后淘汰最久没更新的。
    pub max_push_tokens: usize,
    /// 单个来源 IP 的并发连接上限（含设备与 APP）。
    pub max_conns_per_ip: u32,
    /// 全局新注册速率（每秒令牌数）与突发上限，用于挡住 CC 洪峰。
    pub reg_per_sec: f64,
    pub reg_burst: f64,
    /// 单个来源 IP 的未授权注册失败额度（突发次数）与恢复间隔（秒）。
    /// 额度用尽后，该 IP 每 `reg_fail_refill_secs` 秒才恢复一次尝试机会。
    pub reg_fail_burst: f64,
    pub reg_fail_refill_secs: f64,
    /// 单个来源 IP 在一个窗口内允许的连接尝试（握手）次数，超过就封禁。
    pub conn_rate_per_min: usize,
    pub conn_rate_window_secs: usize,
    pub conn_rate_ban_secs: usize,
}

impl Limits {
    pub fn from_env() -> Self {
        fn usizev(k: &str, d: usize) -> usize {
            std::env::var(k)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(d)
        }
        fn u32v(k: &str, d: u32) -> u32 {
            std::env::var(k)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(d)
        }
        fn f64v(k: &str, d: f64) -> f64 {
            std::env::var(k)
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(d)
        }
        Self {
            max_devices: usizev("MAX_DEVICES", 100_000),
            max_tokens: usizev("MAX_TOKENS", 200_000),
            max_push_tokens: usizev("MAX_PUSH_TOKENS", 200_000),
            max_conns_per_ip: u32v("MAX_CONNS_PER_IP", 50),
            reg_per_sec: f64v("REG_RATE_PER_SEC", 500.0),
            reg_burst: f64v("REG_RATE_BURST", 1000.0),
            reg_fail_burst: f64v("REG_FAIL_BURST", 5.0),
            reg_fail_refill_secs: f64v("REG_FAIL_REFILL_SECS", 300.0),
            conn_rate_per_min: usizev("CONN_RATE_PER_MIN", 10),
            conn_rate_window_secs: usizev("CONN_RATE_WINDOW_SECS", 60),
            conn_rate_ban_secs: usizev("CONN_RATE_BAN_SECS", 300),
        }
    }
}

/// 令牌桶。只在内存里、按需补充，算出「这一发能不能放行」。
struct RateBucket {
    tokens: f64,
    last: Instant,
}

impl RateBucket {
    fn new(burst: f64) -> Self {
        Self {
            tokens: burst,
            last: Instant::now(),
        }
    }

    fn try_take(&mut self, per_sec: f64, burst: f64, now: Instant) -> bool {
        self.refill(per_sec, burst, now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// 只按经过的时间补令牌到上限，不消耗。用于「当前是否够一次」的只读判定。
    fn refill(&mut self, per_sec: f64, burst: f64, now: Instant) {
        let dt = now.duration_since(self.last).as_secs_f64().max(0.0);
        self.tokens = (self.tokens + dt * per_sec).min(burst);
        self.last = now;
    }
}

fn refill_per_sec(limits: &Limits) -> f64 {
    if limits.reg_fail_refill_secs > 0.0 {
        1.0 / limits.reg_fail_refill_secs
    } else {
        0.0
    }
}

/// 单个来源 IP 的握手计数：固定窗口内超额就封禁一段时间，封禁期内的请求只回 429，
/// 既不重新计数也不续封，到点自动恢复。
struct ConnRateEntry {
    last_seen: Instant,
    window_start: Instant,
    attempts: usize,
    banned_until: Option<Instant>,
}

impl ConnRateEntry {
    fn new(now: Instant) -> Self {
        Self {
            last_seen: now,
            window_start: now,
            attempts: 0,
            banned_until: None,
        }
    }

    /// 记一次连接尝试；返回 true 表示这次应直接回 429。
    fn take(&mut self, limits: &Limits, now: Instant) -> bool {
        self.last_seen = now;
        let ban = Duration::from_secs(limits.conn_rate_ban_secs.max(1) as u64);
        if let Some(until) = self.banned_until {
            if now < until {
                return true;
            }
            self.banned_until = None;
            self.window_start = now;
            self.attempts = 0;
        }
        let window = Duration::from_secs(limits.conn_rate_window_secs.max(1) as u64);
        if now.saturating_duration_since(self.window_start) >= window {
            self.window_start = now;
            self.attempts = 0;
        }
        self.attempts += 1;
        if self.attempts > limits.conn_rate_per_min.max(1) {
            self.banned_until = Some(now + ban);
            true
        } else {
            false
        }
    }
}

/// 一台当前在线的设备。`conn_id` 用来分辨「这条连接还是不是当初登记的那条」——
/// 设备重连时新旧两条连接可能短暂并存，旧连接退出时不能把新记录删掉。
pub struct DeviceEntry {
    pub conn_id: u64,
    /// 不透明密文载荷（信封 JSON）。总控不解析。
    pub payload: String,
    /// 最近一次被 APP 查询 / 订阅的时间（秒）。满载淘汰就按它挑「最久没人查」的。
    pub last_app_interest: u64,
    /// 这条设备连接的出站通道。
    pub control: Tx,
}

/// 一位正在等自检结果的 APP：那条连接的出站通道，以及它在自己连接内的编号
/// （断开时按编号摘，别把下一位的等待位误删）。
pub struct DiagnoseWaiter {
    pub id: u64,
    pub tx: Tx,
}

/// 一次注册的处理结果。
pub enum RegisterOutcome {
    Ok {
        /// 写令牌。
        token: String,
        /// 读令牌，始终随写令牌一起签发。
        read_token: String,
        /// 为腾位置被淘汰掉的旧设备：instanceId 与出站通道（调用方负责关连接并广播离线）。
        evicted: Vec<(String, Tx)>,
        /// 同一 instanceId 上被新连接顶掉的那条旧设备通道（只发 Close，不广播离线）。
        superseded: Option<Tx>,
    },
    /// 触发全局注册速率上限。
    RateLimited,
    /// 记录已满且没有可淘汰的对象（每条都在被订阅）。
    Full,
    /// 这台设备已经登记过令牌，但这次没带上同一枚 —— 视为冒充，拒绝。
    Unauthorized,
    /// instanceId 不是已知的实例号形状。
    InvalidInstanceId,
    /// 令牌未能持久化，不能向客户端承诺注册成功。
    StorageUnavailable,
}

/// 一次推送登记的结果。满额只拒这一条，不淘汰别的实例。
pub enum PushRegisterOutcome {
    Registered,
    InstanceFull,
}

/// 写锁内备好的一次登记：字节已编码，落盘留给调用方在锁外做。
pub struct PushRegistration {
    store: Option<Arc<Mutex<PushStore>>>,
    bytes: Vec<u8>,
    key: PushKey,
    victims: Vec<PushKey>,
}

pub struct Inner {
    /// 在线设备：instanceId → 记录。
    pub devices: HashMap<String, DeviceEntry>,
    /// 每台设备的令牌。**故意不随设备断开而删除**：设备重连要拿回同一个令牌，APP 手里的
    /// 才不会失效。超上限时按最久未注册淘汰。
    pub tokens: HashMap<String, TokenEntry>,
    /// 推送令牌：(instanceId, deviceId) → 那台手机的 APNs 令牌。与设备令牌一样不随断线删除，
    /// 手机重装 / 换机时被新令牌覆盖，苹果说它失效时摘掉。
    pub push_tokens: HashMap<PushKey, PushEntry>,
    /// 订阅者：instanceId → (订阅 id → 出站通道)。
    pub watchers: HashMap<String, HashMap<u64, Tx>>,
    /// 正在等自检结果的 APP：instanceId → 那一条连接。只留一位 —— 同一台设备同一时刻
    /// 只会有一个「自检」在跑，后问的顶掉先问的（先问的那条自己会超时）。
    pub diagnose_waiters: HashMap<String, DiagnoseWaiter>,
    /// 每个来源 IP 当前的连接数。
    pub ip_conns: HashMap<String, u32>,
    /// 每个来源 IP 的握手频率计数与封禁截止。
    conn_rate: HashMap<String, ConnRateEntry>,
    pub next_conn: u64,
    pub next_watcher: u64,
    reg_bucket: RateBucket,
    /// 每个来源 IP 的未授权注册失败额度桶。只有鉴权失败才扣，成功注册不扣。
    fail_buckets: HashMap<String, RateBucket>,
    /// 每台设备的推送发送速率桶（键是 instanceId）。
    push_buckets: HashMap<String, RateBucket>,
    token_store: Option<TokenStore>,
    /// 推送日志用自己的锁：登记可以在全局写锁外追加，不把 fsync 算在地址目录的锁上。
    push_store: Option<Arc<Mutex<PushStore>>>,
}

impl Inner {
    fn new(burst: f64) -> Self {
        Self {
            devices: HashMap::new(),
            tokens: HashMap::new(),
            push_tokens: HashMap::new(),
            watchers: HashMap::new(),
            diagnose_waiters: HashMap::new(),
            ip_conns: HashMap::new(),
            conn_rate: HashMap::new(),
            next_conn: 0,
            next_watcher: 0,
            reg_bucket: RateBucket::new(burst),
            fail_buckets: HashMap::new(),
            push_buckets: HashMap::new(),
            token_store: None,
            push_store: None,
        }
    }

    /// 旧连接退出不能清掉已经接替它的新地址。
    pub fn disconnect_device(&mut self, instance_id: &str, conn_id: u64, registered: bool) -> (bool, bool) {
        let current = self.devices.get(instance_id).map(|device| device.conn_id);
        let owned = current == Some(conn_id);
        if owned {
            self.devices.remove(instance_id);
            self.broadcast_device(instance_id, AppOut::Offline { instance_id: instance_id.to_string() });
            // 还在等自检的那一位别干等到超时：设备这条腿断了，答案已经不可能回来。
            if let Some(waiter) = self.diagnose_waiters.remove(instance_id) {
                let event = AppOut::DiagnosisUnavailable {
                    instance_id: instance_id.to_string(),
                    reason: "device_offline".to_string(),
                };
                if let Ok(text) = serde_json::to_string(&event) {
                    let _ = waiter.tx.try_send(Message::Text(text.into()));
                }
            }
        }
        (owned, registered && current.is_some() && current != Some(conn_id))
    }

    /// 调用方持状态锁，消息直接入订阅队列，不在变更与事件之间让出执行权。
    /// 队列满的那条订阅就是死连接：摘掉它，别让慢 APP 拖住整台设备的广播。
    fn broadcast_device(&mut self, instance_id: &str, event: AppOut) {
        let Ok(payload) = serde_json::to_string(&event) else { return };
        let blocked = {
            let Some(watchers) = self.watchers.get_mut(instance_id) else { return };
            let blocked: Vec<u64> = watchers
                .iter()
                .filter_map(|(id, sender)| {
                    if sender.try_send(Message::Text(payload.clone().into())).is_err() {
                        Some(*id)
                    } else {
                        None
                    }
                })
                .collect();
            blocked
        };
        for id in blocked {
            let empty = self
                .watchers
                .get_mut(instance_id)
                .map(|m| { m.remove(&id); m.is_empty() })
                .unwrap_or(false);
            if empty {
                self.watchers.remove(instance_id);
            }
        }
    }

    /// 把「请自检」转给这台设备此刻那条连接，并记住问话的那一位。
    ///
    /// 设备不在总控上（没连、或那条连接的写端已经没了）返回 false，调用方据此当场回
    /// `diagnosis_unavailable`，别让手机干等一次超时。
    pub fn ask_device(&mut self, instance_id: &str, asker_id: u64, asker: Tx) -> bool {
        let ask = match serde_json::to_string(&DeviceOut::Ask) {
            Ok(text) => text,
            Err(_) => return false,
        };
        let Some(entry) = self.devices.get_mut(instance_id) else {
            return false;
        };
        if entry.control.try_send(Message::Text(ask.into())).is_err() {
            return false;
        }
        self.diagnose_waiters.insert(
            instance_id.to_string(),
            DiagnoseWaiter { id: asker_id, tx: asker },
        );
        true
    }

    /// 设备回了自检结果：只交给当前这条设备连接登记的那位等待者，并把等待位清掉。
    ///
    /// 已经没人等（APP 关掉了弹窗 / 换了另一台）就丢掉这份答案，不回错 —— 设备那边
    /// 没有理由为「对方走了」重发。
    pub fn answer_diagnosis(&mut self, instance_id: &str, conn_id: u64, payload: String) -> bool {
        if self.devices.get(instance_id).map(|device| device.conn_id) != Some(conn_id) {
            return false;
        }
        let Some(waiter) = self.diagnose_waiters.remove(instance_id) else {
            return false;
        };
        let event = AppOut::Diagnosis {
            instance_id: instance_id.to_string(),
            payload,
        };
        match serde_json::to_string(&event) {
            Ok(text) => waiter.tx.try_send(Message::Text(text.into())).is_ok(),
            Err(_) => false,
        }
    }

    /// APP 那条连接断了：它要是还在等结果，把等待位摘掉。
    pub fn drop_diagnose_waiter(&mut self, instance_id: &str, asker_id: u64) {
        if self.diagnose_waiters.get(instance_id).map(|waiter| waiter.id) == Some(asker_id) {
            self.diagnose_waiters.remove(instance_id);
        }
    }

    /// 返回本次成功注册后需要淘汰的旧令牌，持久化失败时不改现有鉴权。
    fn token_victims(&self, instance_id: &str, max: usize) -> Vec<String> {
        let total = self.tokens.len() + usize::from(!self.tokens.contains_key(instance_id));
        if total <= max.max(1) {
            return Vec::new();
        }
        let mut entries: Vec<(&str, u64)> = self
            .tokens
            .iter()
            .filter(|(id, _)| id.as_str() != instance_id)
            .map(|(id, entry)| (id.as_str(), entry.last_seen))
            .collect();
        entries.sort_by_key(|(id, last)| (*last, *id));
        let remove = (entries.len() + 1).saturating_sub(max.max(1));
        entries
            .into_iter()
            .take(remove)
            .map(|(id, _)| id.to_string())
            .collect()
    }

    /// 写口鉴权（`/push/send`、`/push/token/delete`）：只认未过期的写令牌。
    pub fn verify_write_token(&self, instance_id: &str, token: &str) -> bool {
        let now = now_secs();
        self.tokens
            .get(instance_id)
            .filter(|entry| entry.expires_at.is_some() && !entry.expired(now))
            .map(|entry| entry.matches_write(token))
            .unwrap_or(false)
    }

    /// 读口鉴权（`/ws/app`、`/push/token`）：只认未过期的读令牌。
    pub fn verify_read_token(&self, instance_id: &str, token: &str) -> bool {
        let now = now_secs();
        self.tokens
            .get(instance_id)
            .filter(|entry| entry.expires_at.is_some() && !entry.expired(now))
            .map(|entry| entry.matches_read(token))
            .unwrap_or(false)
    }

    /// 解绑：作废这台实例的令牌，连订阅、在线记录、自检等待位一起摘掉。
    /// 删除也过日志，重启后旧令牌不会回来；落盘失败则内存不动。
    pub fn revoke_instance_token(&mut self, instance_id: &str) -> bool {
        if !self.tokens.contains_key(instance_id) && !self.devices.contains_key(instance_id) {
            return false;
        }
        if let Some(store) = &mut self.token_store {
            if let Err(error) = store.record_removal(instance_id) {
                eprintln!("token store: removal write failed: {error}");
                return false;
            }
        }
        if let Some(device) = self.devices.remove(instance_id) {
            let _ = device.control.try_send(Message::Close(None));
        }
        self.tokens.remove(instance_id);
        self.watchers.remove(instance_id);
        self.diagnose_waiters.remove(instance_id);
        true
    }

    /// 登记 / 覆盖一台手机的推送令牌；同步路径（环境回写与测试）在同一把锁内完成落盘。
    pub fn upsert_push_token(
        &mut self,
        instance_id: &str,
        device_id: &str,
        entry: PushEntry,
        limits: &Limits,
    ) -> io::Result<PushRegisterOutcome> {
        let removed = match self.push_write_plan(instance_id, device_id, limits) {
            Ok(victims) => victims,
            Err(outcome) => return Ok(outcome),
        };
        if let Some(store) = &self.push_store {
            let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
            guard.record(instance_id, device_id, &entry, removed.clone())?;
        }
        for key in &removed {
            self.push_tokens.remove(key);
        }
        self.push_tokens
            .insert((instance_id.to_string(), device_id.to_string()), entry);
        if let Some(store) = &self.push_store {
            let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
            if let Err(error) = guard.compact_if_needed(&self.push_tokens) {
                eprintln!("push store: compaction failed: {error}");
            }
        }
        Ok(PushRegisterOutcome::Registered)
    }

    /// 写锁内备好一次登记：容量判定 + 内存占位 + 编码日志行，落盘交给调用方在锁外做。
    pub fn prepare_push_token(
        &mut self,
        instance_id: &str,
        device_id: &str,
        entry: PushEntry,
        limits: &Limits,
    ) -> io::Result<Option<PushRegistration>> {
        let victims = match self.push_write_plan(instance_id, device_id, limits) {
            Ok(victims) => victims,
            Err(_) => return Ok(None),
        };
        let bytes = PushStore::encode_record(instance_id, device_id, &entry, victims.clone())?;
        let key = (instance_id.to_string(), device_id.to_string());
        // 先占住名额，避免并发登记一起挤过容量判定；落盘失败时回滚。
        self.push_tokens.insert(key.clone(), entry);
        Ok(Some(PushRegistration {
            store: self.push_store.as_ref().map(Arc::clone),
            bytes,
            key,
            victims,
        }))
    }

    /// 写锁内收尾：成功就摘掉被淘汰项，失败就撤销占位。
    pub fn finish_push_token(&mut self, registration: PushRegistration, persisted: bool) {
        if persisted {
            for key in registration.victims {
                self.push_tokens.remove(&key);
            }
            if let Some(store) = &self.push_store {
                let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
                if let Err(error) = guard.compact_if_needed(&self.push_tokens) {
                    eprintln!("push store: compaction failed: {error}");
                }
            }
        } else {
            self.push_tokens.remove(&registration.key);
        }
    }

    /// 这台实例要推给哪些手机。`device_id` 空 = 全部已登记设备。
    pub fn push_targets_of(&self, instance_id: &str, device_id: &str) -> Vec<(String, PushEntry)> {
        self.push_tokens
            .iter()
            .filter(|((instance, device), _)| {
                instance.as_str() == instance_id && should_send(device, device_id)
            })
            .map(|((_, device), entry)| (device.clone(), entry.clone()))
            .collect()
    }

    /// 苹果认了另一头环境：把这条记录改记成那个环境（只改登记时那一枚）。
    pub fn set_push_env(
        &mut self,
        instance_id: &str,
        device_id: &str,
        token: &str,
        env: &str,
        limits: &Limits,
    ) -> io::Result<()> {
        let key = (instance_id.to_string(), device_id.to_string());
        let Some(existing) = self.push_tokens.get(&key).cloned() else {
            return Ok(());
        };
        // 这期间手机换了令牌：旧结论作废，别把新令牌的环境改错。
        if existing.token != token {
            return Ok(());
        }
        let next = PushEntry {
            env: env.to_string(),
            updated_at: now_secs(),
            ..existing
        };
        self.upsert_push_token(instance_id, device_id, next, limits)
            .map(|_| ())
    }

    /// 苹果说这条令牌没了：按值删，只删登记时那一枚，别把期间新上报的删掉。
    pub fn delete_push_token_if_matches(
        &mut self,
        instance_id: &str,
        device_id: &str,
        token: &str,
    ) {
        let key = (instance_id.to_string(), device_id.to_string());
        let matched = self
            .push_tokens
            .get(&key)
            .map(|entry| entry.token == token)
            .unwrap_or(false);
        if matched {
            if let Err(error) = self.remove_push_token(instance_id, device_id, &key) {
                eprintln!("push store: removal write failed: {error}");
            }
        }
    }

    /// 宿主解绑 / 设备吊销：按设备作废这台实例上的推送登记，不看令牌现值。幂等。
    pub fn delete_push_device(&mut self, instance_id: &str, device_id: &str) -> io::Result<()> {
        let key = (instance_id.to_string(), device_id.to_string());
        if !self.push_tokens.contains_key(&key) {
            return Ok(());
        }
        self.remove_push_token(instance_id, device_id, &key)
    }

    /// 苹果侧失效与显式撤销共用的摘除：删除也过日志，否则重启后这枚令牌又回来。
    fn remove_push_token(
        &mut self,
        instance_id: &str,
        device_id: &str,
        key: &PushKey,
    ) -> io::Result<()> {
        if let Some(store) = &self.push_store {
            let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
            guard.record_removal(instance_id, device_id)?;
        }
        self.push_tokens.remove(key);
        Ok(())
    }

    /// 这台实例这一发推送能不能发（每实例一分钟 60 条、突发 20 条）。
    pub fn push_allowed(&mut self, instance_id: &str) -> bool {
        let bucket = self
            .push_buckets
            .entry(instance_id.to_string())
            .or_insert_with(|| RateBucket::new(crate::push::PUSH_BURST));
        bucket.try_take(crate::push::PUSH_PER_SEC, crate::push::PUSH_BURST, Instant::now())
    }

    /// 长期没发过推送的桶清掉，别让它随实例数涨内存。
    pub fn sweep_push_buckets(&mut self, keep_idle: Duration) {
        let now = Instant::now();
        self.push_buckets
            .retain(|_, bucket| now.duration_since(bucket.last) < keep_idle);
    }

    /// 本次登记的容量判定。先按实例限额挡住，全局到线也只在本实例内腾位，绝不淘汰别的实例。
    fn push_write_plan(
        &self,
        instance_id: &str,
        device_id: &str,
        limits: &Limits,
    ) -> Result<Vec<PushKey>, PushRegisterOutcome> {
        let key = (instance_id.to_string(), device_id.to_string());
        let existed = self.push_tokens.contains_key(&key);
        let in_instance = self
            .push_tokens
            .keys()
            .filter(|(instance, _)| instance.as_str() == instance_id)
            .count()
            + usize::from(!existed);
        if !existed && in_instance > MAX_PUSH_PER_INSTANCE {
            return Err(PushRegisterOutcome::InstanceFull);
        }
        let total = self.push_tokens.len() + usize::from(!existed);
        let need = total.saturating_sub(limits.max_push_tokens.max(1));
        if need == 0 {
            return Ok(Vec::new());
        }
        let mut candidates: Vec<(PushKey, u64)> = self
            .push_tokens
            .iter()
            .filter(|(existing, _)| existing.0.as_str() == instance_id && **existing != key)
            .map(|(existing, entry)| ((*existing).clone(), entry.updated_at))
            .collect();
        if candidates.len() < need {
            return Err(PushRegisterOutcome::InstanceFull);
        }
        candidates.sort_by_key(|(key, updated)| (*updated, (*key).clone()));
        Ok(candidates
            .into_iter()
            .take(need)
            .map(|(key, _)| key)
            .collect())
    }

    /// 这个来源 IP 的未授权注册额度是否已耗尽（耗尽 = 当前应直接拒，先别握手）。    ///
    /// 只读判定：按经过时间把令牌补满到上限后再看够不够一次；没有失败记录就不拦。
    pub fn reg_fail_throttled(&self, ip: &str, limits: &Limits, now: Instant) -> bool {
        let per_sec = refill_per_sec(limits);
        let burst = limits.reg_fail_burst.max(1.0);
        match self.fail_buckets.get(ip) {
            Some(bucket) => {
                let dt = now.duration_since(bucket.last).as_secs_f64().max(0.0);
                let projected = (bucket.tokens + dt * per_sec).min(burst);
                projected < 1.0
            }
            None => false,
        }
    }

    /// 记一次未授权注册失败：扣掉该 IP 一次额度。额度已空也保持为空，靠时间慢慢恢复。
    pub fn record_reg_fail(&mut self, ip: &str, limits: &Limits, now: Instant) {
        let per_sec = refill_per_sec(limits);
        let burst = limits.reg_fail_burst.max(1.0);
        let bucket = self
            .fail_buckets
            .entry(ip.to_string())
            .or_insert_with(|| RateBucket::new(burst));
        let _ = bucket.try_take(per_sec, burst, now);
    }

    /// 定期清理已长期无活动的失败桶，避免被轮换 IP 撑大内存。
    pub fn sweep_reg_fails(&mut self, limits: &Limits, now: Instant) {
        let per_sec = refill_per_sec(limits);
        if per_sec <= 0.0 {
            self.fail_buckets.clear();
            return;
        }
        // 从空额度恢复满需要的时长 + 10 分钟缓冲；超过这个时间没再失败就清掉。
        let keep_idle =
            Duration::from_secs_f64(limits.reg_fail_burst.max(1.0) / per_sec + 600.0);
        self.fail_buckets
            .retain(|_, bucket| now.duration_since(bucket.last) < keep_idle);
    }

    /// 记一次该 IP 的连接尝试；true 表示握手前应直接回 429。
    /// 没有真实 IP 的本地直连不计数，避免误伤开发调试。
    pub fn take_conn_rate(&mut self, ip: &str, limits: &Limits, now: Instant) -> bool {
        if ip == "unknown" {
            return false;
        }
        self.conn_rate
            .entry(ip.to_owned())
            .or_insert_with(|| ConnRateEntry::new(now))
            .take(limits, now)
    }

    /// 定期清理长期没有握手的频率桶，避免轮换 IP 撑大内存。
    pub fn sweep_conn_rates(&mut self, limits: &Limits, now: Instant) {
        let keep_idle = Duration::from_secs(
            limits.conn_rate_window_secs.max(1) as u64
                + limits.conn_rate_ban_secs.max(1) as u64
                + 600,
        );
        self.conn_rate
            .retain(|_, entry| now.saturating_duration_since(entry.last_seen) < keep_idle);
    }

    /// 收下一次设备注册：校验令牌 → 新身份限速 → 容量与持久化 → 发布在线记录。
    pub fn register(
        &mut self,
        instance_id: &str,
        conn_id: u64,
        payload: String,
        control: Tx,
        provided_token: Option<&str>,
        now: u64,
        limits: &Limits,
    ) -> RegisterOutcome {
        // 实例号在握手前已校验，这里再兜一次，防止别处直接调用注册。
        if !valid_instance_id(instance_id) {
            return RegisterOutcome::InvalidInstanceId;
        }
        // 授权：已登记过令牌的设备，重连/覆盖时必须带上同一枚写令牌；否则当成冒充拒绝。
        // 老记录没有读令牌，直接拒绝；新记录过期后凭写令牌轮换出一对新的，不把在线订阅踢掉。
        let known = self.tokens.contains_key(instance_id);
        let (token, read_token, expires_at, rotate) = if known {
            let entry = self.tokens.get(instance_id).unwrap();
            let Some(read_token) = entry.read_token.clone() else {
                return RegisterOutcome::Unauthorized;
            };
            let matched = provided_token
                .map(|p| entry.matches_write(p))
                .unwrap_or(false);
            if !matched {
                return RegisterOutcome::Unauthorized;
            }
            if entry.expired(now) {
                (String::new(), String::new(), Some(now + TOKEN_TTL_SECS), true)
            } else {
                (
                    entry.token.clone(),
                    read_token,
                    entry.expires_at,
                    false,
                )
            }
        } else {
            // 令牌已被作废、在线壳还在：先把残留订阅清掉再重新签发。
            if self.devices.contains_key(instance_id) {
                let _ = self.revoke_instance_token(instance_id);
            }
            if !self.reg_bucket.try_take(limits.reg_per_sec, limits.reg_burst, Instant::now()) {
                return RegisterOutcome::RateLimited;
            }
            (String::new(), String::new(), Some(now + TOKEN_TTL_SECS), true)
        };
        let (token, read_token) = if rotate {
            (
                uuid::Uuid::new_v4().to_string(),
                uuid::Uuid::new_v4().to_string(),
            )
        } else {
            (token, read_token)
        };

        let exists = self.devices.contains_key(instance_id);
        let victim = if !exists && self.devices.len() >= limits.max_devices {
            let candidate = self
                .devices
                .iter()
                .filter(|(id, _)| self.watchers.get(*id).map(|m| m.is_empty()).unwrap_or(true))
                .min_by_key(|(_, entry)| entry.last_app_interest)
                .map(|(id, _)| id.clone());
            match candidate {
                Some(id) => Some(id),
                None => return RegisterOutcome::Full,
            }
        } else {
            None
        };
        let entry = TokenEntry {
            token: token.clone(),
            read_token: Some(read_token.clone()),
            last_seen: now,
            expires_at,
        };
        let removed = self.token_victims(instance_id, limits.max_tokens);
        if let Some(store) = &mut self.token_store {
            if let Err(error) = store.record(instance_id, &entry, removed.clone()) {
                eprintln!("token store: registration write failed: {error}");
                return RegisterOutcome::StorageUnavailable;
            }
        }
        self.tokens.insert(instance_id.to_string(), entry);
        for id in removed {
            self.tokens.remove(&id);
            // 令牌都没了，留在表里的订阅与自检等待位也一并作废。
            self.watchers.remove(&id);
            self.diagnose_waiters.remove(&id);
        }
        if let Some(store) = &mut self.token_store {
            if let Err(error) = store.compact_if_needed(&self.tokens) {
                eprintln!("token store: compaction failed: {error}");
            }
        }
        let mut evicted = Vec::new();
        if let Some((id, entry)) = victim.and_then(|id| self.devices.remove_entry(&id)) {
            evicted.push((id, entry.control));
        }
        // 同一实例被另一条连接顶掉：把旧 control 交给调用方发 Close，让宿主立刻重连夺回。
        // 不发离线：这台设备是在线换连接，不是掉线。
        let superseded = self
            .devices
            .get(instance_id)
            .filter(|device| device.conn_id != conn_id)
            .map(|device| device.control.clone());
        self.devices.insert(
            instance_id.to_string(),
            DeviceEntry {
                conn_id,
                payload,
                last_app_interest: now,
                control,
            },
        );
        RegisterOutcome::Ok { token, read_token, evicted, superseded }
    }
}

/// 在写锁外追加登记日志：只拿 store 自己的锁，不占全局写锁。
pub fn persist_push_token(registration: &PushRegistration) -> io::Result<()> {
    if let Some(store) = &registration.store {
        let mut guard = store.lock().unwrap_or_else(|error| error.into_inner());
        guard.append(&registration.bytes)?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub inner: Arc<RwLock<Inner>>,
    pub limits: Limits,
}

impl AppState {
    pub fn open(limits: Limits, token_path: &Path, push_path: Option<&Path>) -> io::Result<Self> {
        let (store, tokens) = TokenStore::open(token_path)?;
        let mut inner = Inner::new(limits.reg_burst);
        inner.tokens = tokens;
        inner.token_store = Some(store);
        // 推送令牌单独一份日志：地址目录是核心，推送是增强，但两者都不能「重启后静默丢一半」。
        // 打不开就拒绝启动，和令牌文件同一条口径（部署目录写不了是必须人来看的事）。
        if let Some(push_path) = push_path {
            let (push_store, push_tokens) = PushStore::open(push_path)?;
            inner.push_tokens = push_tokens;
            inner.push_store = Some(Arc::new(Mutex::new(push_store)));
        }
        Ok(Self {
            inner: Arc::new(RwLock::new(inner)),
            limits,
        })
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 实例号只认小写十六进制：新版 32 位，老设备原来是 8 位，仍放行，
/// 否则格式收紧会把老用户直接踢下线。
pub fn valid_instance_id(instance_id: &str) -> bool {
    let all_hex = instance_id
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (instance_id.len() == 8 || instance_id.len() == 32) && all_hex
}

/// 从代理头里取真实客户端 IP。nginx 用 `X-Real-IP` 覆盖写入直连对端，这一格最可信；
/// 取不到再看 `X-Forwarded-For` 的**最后一段**（`$proxy_add_x_forwarded_for` 把对端追加在末尾），
/// 最左段是客户端自己写的、可伪造，不能拿来当限流键。两段都要是合法 IP 字面量，否则当没有。
pub fn client_ip(headers: &HeaderMap) -> String {
    let valid = |value: &str| value.parse::<std::net::IpAddr>().is_ok();
    if let Some(xr) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let s = xr.trim();
        if valid(s) {
            return s.to_string();
        }
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(last) = xff.split(',').last() {
            let s = last.trim();
            if valid(s) {
                return s.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// 这个 IP 还有没有并发余量（只读检查，真正计数在 `ip_acquire`）。
pub async fn ip_has_room(state: &AppState, ip: &str) -> bool {
    let g = state.inner.read().await;
    g.ip_conns.get(ip).copied().unwrap_or(0) < state.limits.max_conns_per_ip
}

pub async fn ip_acquire(state: &AppState, ip: &str) {
    let mut g = state.inner.write().await;
    *g.ip_conns.entry(ip.to_string()).or_insert(0) += 1;
}

pub async fn ip_release(state: &AppState, ip: &str) {
    let mut g = state.inner.write().await;
    let empty = if let Some(c) = g.ip_conns.get_mut(ip) {
        *c = c.saturating_sub(1);
        *c == 0
    } else {
        false
    };
    if empty {
        g.ip_conns.remove(ip);
    }
}

/// 这个来源 IP 的未授权注册额度是否已耗尽（耗尽则该次握手直接 429）。
pub async fn reg_fail_throttled(state: &AppState, ip: &str) -> bool {
    let g = state.inner.read().await;
    g.reg_fail_throttled(ip, &state.limits, Instant::now())
}

/// 握手前记一次该 IP 的连接尝试；true 表示这次请求应回 429，不升级不注册。
pub async fn conn_rate_take(state: &AppState, ip: &str) -> bool {
    if ip == "unknown" {
        return false;
    }
    let mut g = state.inner.write().await;
    g.take_conn_rate(ip, &state.limits, Instant::now())
}

/// 记一次未授权注册失败，扣该 IP 一次额度。
pub async fn record_reg_fail(state: &AppState, ip: &str) {
    let mut g = state.inner.write().await;
    g.record_reg_fail(ip, &state.limits, Instant::now());
}

/// 把这台设备当前的密文载荷读出来，顺便刷新「被 APP 关注」的时间。
pub async fn snapshot(state: &AppState, instance_id: &str) -> (bool, Option<String>) {
    let mut g = state.inner.write().await;
    let now = now_secs();
    match g.devices.get_mut(instance_id) {
        Some(entry) => {
            entry.last_app_interest = now;
            (true, Some(entry.payload.clone()))
        }
        None => (false, None),
    }
}

/// 载荷有变化时，只通知正在订阅这台设备的 APP。没订阅者就什么都不做（链路自然静默）。
pub async fn broadcast_update(state: &AppState, instance_id: &str, payload: &str) {
    let mut g = state.inner.write().await;
    g.broadcast_device(instance_id, AppOut::Update {
        instance_id: instance_id.to_string(), payload: payload.to_string(),
    });
}

/// 容量淘汰把设备踢下线时，给订阅方补一条离线，和正常断线走同一口径。
pub async fn broadcast_offline(state: &AppState, instance_id: &str) {
    let mut g = state.inner.write().await;
    g.broadcast_device(instance_id, AppOut::Offline { instance_id: instance_id.to_string() });
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
