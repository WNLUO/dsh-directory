// 2026-12-26：暴露队列写失败与待发条数，供 healthz 只读查看。
// 本次改动：新增持久幂等推送队列：发送前先落盘、按 (实例, eventId, 设备) 去重、失败跨请求重排。
//! 推送队列：先把「该发什么」落盘，再回 202；发送在后台按秒重试，重启后接着发。
//!
//! 为什么需要它：`/push/send` 原来回 200 时发送任务还悬在内存里，进程一重启、或者苹果那边
//! 抖一下，这条提醒就永久没了，而宿主已经把它记进自己的去重账。队列把「收到」与「发出」拆开：
//! 落盘成功才算收到；发送成功才删；失败按退避重排，跨请求、跨重启都由这一层负责。
//!
//! 幂等键是 `(instanceId, eventId, deviceId)`。没有 `eventId` 的老宿主不去重，每次请求各算一条，
//! 保持原有行为。完成的事件留一条短墓碑（默认 24 小时），宿主没收到响应重发时不会再弹一遍。
//!
//! 文件是一行一条 JSON 的追加日志：`pending` 是待发项（同键后来者覆盖前者），`done` 是删除记录
//! （成功 / 永久失败 / 过期 / 容量淘汰）。启动时重放；超过阈值压成当前快照。路径由
//! `PUSH_QUEUE_PATH` 配置，默认 `data/push-queue.jsonl`；条数上限 `PUSH_QUEUE_MAX`（默认 10000），
//! 未发项寿命 `PUSH_QUEUE_TTL_SECS`（默认 24 小时）。
//!
//! 队列自己有锁，网络请求不在这把锁里做：worker 取出 due 项、放锁发送、回来再落盘。全局
//! `AppState` 的写锁更不会横跨一次推送。

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_QUEUE_PATH: &str = "data/push-queue.jsonl";
pub const DEFAULT_QUEUE_MAX: usize = 10_000;
pub const DEFAULT_QUEUE_TTL_SECS: u64 = 24 * 3600;
/// 完成墓碑留多久：覆盖宿主请求超时 / 丢响应后的重试窗口即可。
const DONE_TTL_SECS: u64 = 24 * 3600;

/// 一条待入队的通知内容。设备相关的东西（令牌 / 平台 / 环境）不在这里：入队后到真正发送前
/// 手机可能重新登记过令牌，发送时按 `(instanceId, deviceId)` 现取当前登记才不会被旧令牌拖死。
#[derive(Clone, Debug)]
pub struct NewPush {
    pub instance_id: String,
    pub event_id: String,
    pub device_id: String,
    pub title: String,
    pub body: String,
    pub session_id: String,
    pub workspace_id: String,
    pub category: String,
    pub interaction: Option<Value>,
}

/// 队列里的一条待发项。`nonce` 只给没有 `eventId` 的老请求用：它们不去重，需要各自唯一的键。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct QueuedPush {
    pub instance_id: String,
    #[serde(default)]
    pub event_id: String,
    pub device_id: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub workspace_id: String,
    #[serde(default)]
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction: Option<Value>,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub next_at: u64,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub nonce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueueKey {
    instance_id: String,
    event_id: String,
    device_id: String,
    nonce: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnqueueReport {
    /// 这次真正落盘的条数。
    pub queued: usize,
    /// 因为同 eventId 已经在队列里 / 刚发过而被吃掉的条数。
    pub duplicates: usize,
    /// 队列满被淘汰的条数（含这次新来顶不进去的）。
    pub evicted: usize,
}

#[derive(Clone, Debug)]
struct DoneEntry {
    at: u64,
    reason: String,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct DoneKey {
    instance_id: String,
    event_id: String,
    device_id: String,
}

impl From<&QueuedPush> for DoneKey {
    fn from(item: &QueuedPush) -> Self {
        Self {
            instance_id: item.instance_id.clone(),
            event_id: item.event_id.clone(),
            device_id: item.device_id.clone(),
        }
    }
}

/// 追加日志的两种记录。`pending` 同键覆盖（重试更新 attempts / nextAt 也走它）。
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum QueueRecord {
    Pending {
        item: QueuedPush,
    },
    Done {
        instance_id: String,
        device_id: String,
        #[serde(default)]
        event_id: String,
        #[serde(default)]
        nonce: u64,
        at: u64,
        #[serde(default)]
        reason: String,
    },
}

pub struct PushQueue {
    path: PathBuf,
    file: File,
    items: HashMap<QueueKey, QueuedPush>,
    done: HashMap<DoneKey, DoneEntry>,
    records: usize,
    max_items: usize,
    ttl: Duration,
    done_ttl: Duration,
    failed: bool,
    next_nonce: u64,
}

/// 全局队列。生产只在 `main` 里初始化一次；`send_handler` 和 worker 都从这里拿。
static QUEUE: OnceLock<Arc<Mutex<PushQueue>>> = OnceLock::new();

impl PushQueue {
    pub fn open(path: &Path) -> io::Result<Self> {
        let max_items = env_usize("PUSH_QUEUE_MAX", DEFAULT_QUEUE_MAX).max(1);
        let ttl_secs = env_u64("PUSH_QUEUE_TTL_SECS", DEFAULT_QUEUE_TTL_SECS).max(1);
        Self::open_with(
            path,
            max_items,
            Duration::from_secs(ttl_secs),
            Duration::from_secs(DONE_TTL_SECS),
        )
    }

    fn open_with(
        path: &Path,
        max_items: usize,
        ttl: Duration,
        done_ttl: Duration,
    ) -> io::Result<Self> {
        if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = private_file(path, false)?;
        let mut items: HashMap<QueueKey, QueuedPush> = HashMap::new();
        let mut done: HashMap<DoneKey, DoneEntry> = HashMap::new();
        let mut reader = BufReader::new(file.try_clone()?);
        let mut line = Vec::new();
        let mut complete_bytes = 0;
        let mut records = 0;
        let mut next_nonce = 0;
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            // 没换行的末条是写到一半的：截掉，半条不能对应一次成功入队。
            if line.last() != Some(&b'\n') {
                file.set_len(complete_bytes)?;
                file.sync_data()?;
                break;
            }
            let record: QueueRecord = serde_json::from_slice(&line)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            match record {
                QueueRecord::Pending { mut item } => {
                    let mut key = QueueKey {
                        instance_id: item.instance_id.clone(),
                        event_id: item.event_id.clone(),
                        device_id: item.device_id.clone(),
                        nonce: if item.event_id.is_empty() {
                            item.nonce
                        } else {
                            0
                        },
                    };
                    // 理论上同一份 key 不会被写两遍；真撞了就当作覆盖，老日志不会把队列撑坏。
                    if items.contains_key(&key) && item.event_id.is_empty() {
                        loop {
                            next_nonce += 1;
                            key.nonce = next_nonce;
                            if !items.contains_key(&key) {
                                break;
                            }
                        }
                    }
                    next_nonce = next_nonce.max(key.nonce);
                    item.nonce = key.nonce;
                    items.insert(key, item);
                }
                QueueRecord::Done {
                    instance_id,
                    device_id,
                    event_id,
                    nonce,
                    at,
                    reason,
                } => {
                    items.remove(&QueueKey {
                        instance_id: instance_id.clone(),
                        event_id: event_id.clone(),
                        device_id: device_id.clone(),
                        nonce: if event_id.is_empty() { nonce } else { 0 },
                    });
                    if !event_id.is_empty() {
                        done.insert(
                            DoneKey {
                                instance_id,
                                event_id,
                                device_id,
                            },
                            DoneEntry { at, reason },
                        );
                    }
                }
            }
            complete_bytes += line.len() as u64;
            records += 1;
        }
        Ok(Self {
            path: path.to_path_buf(),
            file,
            items,
            done,
            records,
            max_items: max_items.max(1),
            ttl,
            done_ttl,
            failed: false,
            next_nonce,
        })
    }

    /// 一批目标入队并落盘。同 `(instanceId, eventId, deviceId)` 已经在队列里、或者刚发完
    /// （墓碑还在）都算重复，不重复入队。没有 `eventId` 的老请求每条各算一条。
    pub fn enqueue(&mut self, pushes: Vec<NewPush>, now: u64) -> io::Result<EnqueueReport> {
        if self.failed {
            return Err(io::Error::other(
                "push queue requires restart after a write failure",
            ));
        }
        self.prune_done(now);
        let mut report = EnqueueReport::default();
        let mut records: Vec<QueueRecord> = Vec::new();
        let mut removed: HashMap<QueueKey, &'static str> = HashMap::new();
        let mut evicted = 0usize;

        // 寿命到了的旧项先腾位，顺便留墓碑：同一个 eventId 迟到也不该再发一遍。
        let expired: Vec<QueueKey> = self
            .items
            .iter()
            .filter(|(_, item)| item.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            let Some(item) = self.items.get(&key) else {
                continue;
            };
            eprintln!(
                "push queue: expired before send instance={} device={} event={:?} attempts={}",
                item.instance_id, item.device_id, item.event_id, item.attempts
            );
            records.push(done_record(item, now, "expired"));
            removed.insert(key, "expired");
        }

        let mut accepted: Vec<(QueueKey, QueuedPush)> = Vec::new();
        let mut seen: HashSet<QueueKey> = HashSet::new();
        for push in pushes {
            let key = if push.event_id.is_empty() {
                self.next_nonce += 1;
                QueueKey {
                    instance_id: push.instance_id.clone(),
                    event_id: String::new(),
                    device_id: push.device_id.clone(),
                    nonce: self.next_nonce,
                }
            } else {
                QueueKey {
                    instance_id: push.instance_id.clone(),
                    event_id: push.event_id.clone(),
                    device_id: push.device_id.clone(),
                    nonce: 0,
                }
            };
            if !seen.insert(key.clone()) {
                report.duplicates += 1;
                continue;
            }
            if !push.event_id.is_empty() {
                let done_key = DoneKey {
                    instance_id: push.instance_id.clone(),
                    event_id: push.event_id.clone(),
                    device_id: push.device_id.clone(),
                };
                if (self.items.contains_key(&key) && !removed.contains_key(&key))
                    || self.done.contains_key(&done_key)
                {
                    report.duplicates += 1;
                    continue;
                }
            }
            accepted.push((
                key,
                QueuedPush {
                    instance_id: push.instance_id,
                    event_id: push.event_id,
                    device_id: push.device_id,
                    title: push.title,
                    body: push.body,
                    session_id: push.session_id,
                    workspace_id: push.workspace_id,
                    category: push.category,
                    interaction: push.interaction,
                    attempts: 0,
                    next_at: now,
                    created_at: now,
                    expires_at: now.saturating_add(self.ttl.as_secs()),
                    nonce: 0,
                },
            ));
        }
        // 新项也要带各自的无 eventId 键；上面建 item 时先填 0，这里按 key 回填。
        for (key, item) in &mut accepted {
            item.nonce = key.nonce;
        }

        // 有界：优先淘汰队列里最老的；一批新项自己就顶破上限时，再淘汰这一批里最晚来的。
        let live = self.items.len() + accepted.len() - removed.len();
        let mut overflow = live.saturating_sub(self.max_items);
        if overflow > 0 {
            let mut victims: Vec<(QueueKey, u64, String)> = self
                .items
                .iter()
                .filter(|(key, _)| !removed.contains_key(*key))
                .map(|(key, item)| (key.clone(), item.created_at, item.device_id.clone()))
                .collect();
            victims.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
            for (key, _, _) in victims.into_iter().take(overflow) {
                let Some(item) = self.items.get(&key) else {
                    continue;
                };
                eprintln!(
                    "push queue: full, evicting instance={} device={} event={:?} attempts={}",
                    item.instance_id, item.device_id, item.event_id, item.attempts
                );
                records.push(done_record(item, now, "queue-full"));
                removed.insert(key, "queue-full");
                evicted += 1;
                overflow -= 1;
            }
        }
        if overflow > 0 {
            let keep = accepted.len().saturating_sub(overflow);
            for (_, item) in accepted.drain(keep..) {
                eprintln!(
                    "push queue: full, dropping new instance={} device={} event={:?}",
                    item.instance_id, item.device_id, item.event_id
                );
            }
            evicted += overflow;
        }

        for (_, item) in &accepted {
            records.push(QueueRecord::Pending { item: item.clone() });
        }
        report.evicted = evicted;
        report.queued = accepted.len();

        if !records.is_empty() {
            self.write_records(&records)?;
        }
        for (key, reason) in &removed {
            if let Some(item) = self.items.remove(key) {
                if !item.event_id.is_empty() {
                    self.done.insert(
                        DoneKey::from(&item),
                        DoneEntry {
                            at: now,
                            reason: (*reason).to_string(),
                        },
                    );
                }
            }
        }
        for (_, item) in &accepted {
            // 过期后重新入队的同一事件：旧墓碑不能再压着这条新的待发项。
            if !item.event_id.is_empty() {
                self.done.remove(&DoneKey::from(item));
            }
            self.items.insert(
                QueueKey {
                    instance_id: item.instance_id.clone(),
                    event_id: item.event_id.clone(),
                    device_id: item.device_id.clone(),
                    nonce: item.nonce,
                },
                item.clone(),
            );
        }
        self.after_write();
        Ok(report)
    }

    /// 到期的待发项。只读，不删：发送前进程挂了，重启后这条还在。
    pub fn due(&self, now: u64, max: usize) -> Vec<(QueueKey, QueuedPush)> {
        // 队列写失败后不再发：继续发只会每拍重发同一条却删不掉。重启后按落盘内容继续。
        if self.failed {
            return Vec::new();
        }
        let mut due: Vec<(QueueKey, QueuedPush)> = self
            .items
            .iter()
            .filter(|(_, item)| item.next_at <= now && item.expires_at > now)
            .map(|(key, item)| (key.clone(), item.clone()))
            .collect();
        due.sort_by(|a, b| {
            (a.1.next_at, a.1.created_at, &a.0).cmp(&(b.1.next_at, b.1.created_at, &b.0))
        });
        due.truncate(max);
        due
    }

    /// 发送成功：删项并留墓碑。墓碑先落盘，成功之后才从内存删——写失败最多重发，不会静默丢。
    pub fn settle_done(&mut self, key: &QueueKey, now: u64, reason: &str) -> io::Result<bool> {
        let Some(item) = self.items.get(key).cloned() else {
            return Ok(false);
        };
        self.write_records(&[done_record(&item, now, reason)])?;
        self.items.remove(key);
        if !item.event_id.is_empty() {
            self.done.insert(
                DoneKey::from(&item),
                DoneEntry {
                    at: now,
                    reason: reason.to_string(),
                },
            );
        }
        if reason != "sent" {
            eprintln!(
                "push queue: dropped instance={} device={} event={:?} attempts={} reason={reason}",
                item.instance_id, item.device_id, item.event_id, item.attempts
            );
        }
        self.after_write();
        Ok(true)
    }

    /// 可重试失败：attempts + 1、nextAt 推后，落盘后仍留在队列里。
    pub fn settle_retry(&mut self, key: &QueueKey, now: u64, delay: Duration) -> io::Result<bool> {
        let Some(mut item) = self.items.get(key).cloned() else {
            return Ok(false);
        };
        item.attempts = item.attempts.saturating_add(1);
        item.next_at = now.saturating_add(delay.as_secs().max(1));
        self.write_records(&[QueueRecord::Pending { item: item.clone() }])?;
        self.items.insert(key.clone(), item);
        self.after_write();
        Ok(true)
    }

    /// 把过期项清掉（worker 每拍先调一次）。返回清掉的条数。
    pub fn expire(&mut self, now: u64) -> io::Result<usize> {
        // worker 每秒都会经过这里，顺手把超过保留期的完成墓碑扔掉，内存不随推送总量涨。
        self.prune_done(now);
        if self.failed {
            return Ok(0);
        }
        let expired: Vec<QueueKey> = self
            .items
            .iter()
            .filter(|(_, item)| item.expires_at <= now)
            .map(|(key, _)| key.clone())
            .collect();
        if expired.is_empty() {
            return Ok(0);
        }
        let mut records = Vec::with_capacity(expired.len());
        for key in &expired {
            if let Some(item) = self.items.get(key) {
                eprintln!(
                    "push queue: expired before send instance={} device={} event={:?} attempts={}",
                    item.instance_id, item.device_id, item.event_id, item.attempts
                );
                records.push(done_record(item, now, "expired"));
            }
        }
        self.write_records(&records)?;
        for key in &expired {
            if let Some(item) = self.items.remove(key) {
                if !item.event_id.is_empty() {
                    self.done.insert(
                        DoneKey::from(&item),
                        DoneEntry {
                            at: now,
                            reason: "expired".into(),
                        },
                    );
                }
            }
        }
        self.after_write();
        Ok(expired.len())
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// 写失败后队列会一直拒收，直到进程重启；healthz 靠这一格把「停摆了」暴露出来。
    pub fn failed(&self) -> bool {
        self.failed
    }

    #[cfg(test)]
    fn done_len(&self) -> usize {
        self.done.len()
    }

    fn prune_done(&mut self, now: u64) {
        let ttl = self.done_ttl.as_secs();
        self.done
            .retain(|_, entry| now.saturating_sub(entry.at) <= ttl);
    }

    fn write_records(&mut self, records: &[QueueRecord]) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "push queue requires restart after a write failure",
            ));
        }
        let mut bytes = Vec::new();
        for record in records {
            serde_json::to_writer(&mut bytes, record)?;
            bytes.push(b'\n');
        }
        if let Err(error) = self
            .file
            .write_all(&bytes)
            .and_then(|_| self.file.sync_data())
        {
            self.failed = true;
            return Err(error);
        }
        self.records += records.len();
        Ok(())
    }

    fn after_write(&mut self) {
        if let Err(error) = self.compact_if_needed() {
            eprintln!("push queue: compaction failed: {error}");
        }
    }

    /// 日志涨到当前快照的两倍（至少 1024 行）就压一次，别随重试次数无限长。
    fn compact_if_needed(&mut self) -> io::Result<()> {
        if self.failed
            || self.records
                <= (self.items.len() + self.done.len())
                    .saturating_mul(2)
                    .max(1024)
        {
            return Ok(());
        }
        let temporary = self.path.with_extension("tmp");
        {
            let mut next = private_file(&temporary, true)?;
            for item in self.items.values() {
                serde_json::to_writer(&mut next, &QueueRecord::Pending { item: item.clone() })?;
                next.write_all(b"\n")?;
            }
            for (key, entry) in &self.done {
                serde_json::to_writer(
                    &mut next,
                    &QueueRecord::Done {
                        instance_id: key.instance_id.clone(),
                        device_id: key.device_id.clone(),
                        event_id: key.event_id.clone(),
                        nonce: 0,
                        at: entry.at,
                        reason: entry.reason.clone(),
                    },
                )?;
                next.write_all(b"\n")?;
            }
            next.sync_all()?;
        }
        fs::rename(&temporary, &self.path)?;
        self.file = private_file(&self.path, false)?;
        self.records = self.items.len() + self.done.len();
        Ok(())
    }
}

fn done_record(item: &QueuedPush, now: u64, reason: &str) -> QueueRecord {
    QueueRecord::Done {
        instance_id: item.instance_id.clone(),
        device_id: item.device_id.clone(),
        event_id: item.event_id.clone(),
        nonce: item.nonce,
        at: now,
        reason: reason.to_string(),
    }
}

fn private_file(path: &Path, truncate: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).write(true);
    if truncate {
        options.truncate(true);
    } else {
        options.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(default)
}

/// 启动时打开队列。打不开就拒绝启动：部署目录写不了是必须人来看的事，和令牌 / 推送令牌同一口径。
pub fn init_from_env() -> io::Result<()> {
    let path = std::env::var_os("PUSH_QUEUE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| DEFAULT_QUEUE_PATH.into());
    let queue = PushQueue::open(&path)?;
    println!(
        "dsh-directory: push queue at {} ({} pending)",
        path.display(),
        queue.len()
    );
    let _ = QUEUE.set(Arc::new(Mutex::new(queue)));
    Ok(())
}

pub fn global() -> Option<Arc<Mutex<PushQueue>>> {
    QUEUE.get().cloned()
}

#[cfg(test)]
pub fn install_for_test(path: &Path) -> io::Result<Arc<Mutex<PushQueue>>> {
    if let Some(queue) = QUEUE.get() {
        return Ok(Arc::clone(queue));
    }
    let queue = Arc::new(Mutex::new(PushQueue::open(path)?));
    let _ = QUEUE.set(Arc::clone(&queue));
    Ok(QUEUE.get().cloned().unwrap_or(queue))
}

#[cfg(test)]
#[path = "push_queue_tests.rs"]
mod tests;
