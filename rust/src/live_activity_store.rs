// 2026-12-26：记录活动自己的起点、品牌、样式与标题，结束推送按这一轮的真实身份收尾。
// 本次改动：新增实时活动令牌日志：按 (实例, 设备, 活动) 覆盖，按会话查，TTL 12 小时、上限 2 万条。
//! 实时活动（Live Activity）令牌：App 在窗口内把每张活动的 ActivityKit 推送令牌报上来，
//! 任务收尾时总控拿这枚令牌直接给苹果发 `end`，不用等 App 被系统唤醒。
//!
//! 与推送令牌那份（`push_store.rs`）同一个形状：一行一条记录的追加日志，重放得到当前表，
//! 定期压成快照。键多一格 `activityId` —— 同一台手机上可以同时挂着好几张活动（每条会话一张），
//! 每张各有一枚只认自己那张的令牌。同一活动重复上报就覆盖：活动重启、令牌轮换都靠后报的顶掉先报的。
//!
//! 寿命：活动结束后没谁再来覆盖它，所以 12 小时没更新的记录当死记录，写入与重启时都清；
//! 全局最多留两万条，超出按 `updatedAt` 最旧的淘汰。这两个数不做成配置 —— 令牌过了这个钟点
//! 苹果也不会认，调大调小没有实际意义；时长与条数都是纯函数，重启重放后再算一遍得到同一张表，
//! 所以淘汰不必单独进日志，只有显式删除（苹果说这枚令牌失效了）才写删除记录。

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::state::now_secs;

/// 实时活动令牌的默认落盘路径。
pub const DEFAULT_PATH: &str = "data/live-activity-tokens.jsonl";
/// 一张活动多久没上报就当死记录（秒）。
pub const DEFAULT_TTL_SECS: u64 = 12 * 3600;
/// 全表最多留多少张活动。
pub const DEFAULT_MAX_ENTRIES: usize = 20_000;

/// 一张实时活动的推送令牌。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct LiveActivityEntry {
    /// ActivityKit 给这张活动单独发的推送令牌，与 App 的通知令牌不是同一枚。
    pub token: String,
    /// 这张活动对应哪条会话：收尾时按它挑活动，逐字比对。
    #[serde(default)]
    pub session_id: String,
    /// 最近一次上报的时间（秒），TTL 与淘汰都看它。
    pub updated_at: u64,
    /// 这枚令牌属于苹果的哪个环境：`production` / `sandbox`。老记录缺这一格按生产算。
    #[serde(default = "default_env")]
    pub env: String,
    /// 这张活动的计时起点（Unix 毫秒）。老记录没有，结束时就写 `0:00` 定格。
    #[serde(default)]
    pub started_at: Option<u64>,
    /// 卡片上显示的品牌名，由 App 上报；缺省不显示。
    #[serde(default)]
    pub brand: Option<String>,
    /// `DshLiveStyle` 序列化后的对象，由 App 上报；结束推送原样带回，卡片样式不丢。
    #[serde(default)]
    pub style: Option<Value>,
    /// 这张活动上报时的标题，优先于结束通知的标题。
    #[serde(default)]
    pub title: Option<String>,
}

fn default_env() -> String {
    "production".to_string()
}

/// 键：哪台电脑上的哪台手机里的哪张活动。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LiveActivityKey {
    pub instance_id: String,
    pub device_id: String,
    pub activity_id: String,
}

#[derive(Deserialize, Serialize)]
struct Record {
    instance_id: String,
    device_id: String,
    activity_id: String,
    /// `None` = 这条是删除记录（苹果说这枚令牌失效了）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<LiveActivityEntry>,
}

pub struct LiveActivityStore {
    path: PathBuf,
    file: File,
    entries: HashMap<LiveActivityKey, LiveActivityEntry>,
    records: usize,
    max_entries: usize,
    ttl: Duration,
    failed: bool,
}

impl LiveActivityStore {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_with(
            path,
            DEFAULT_MAX_ENTRIES,
            Duration::from_secs(DEFAULT_TTL_SECS),
        )
    }

    fn open_with(path: &Path, max_entries: usize, ttl: Duration) -> io::Result<Self> {
        if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = private_file(path, false)?;
        let mut store = Self {
            path: path.to_path_buf(),
            file,
            entries: HashMap::new(),
            records: 0,
            max_entries: max_entries.max(1),
            ttl,
            failed: false,
        };
        let mut reader = BufReader::new(store.file.try_clone()?);
        let mut line = Vec::new();
        let mut complete_bytes = 0;
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            // 没有换行的末条是没写完的半条：截掉，它不可能对应一次成功的上报。
            if line.last() != Some(&b'\n') {
                store.file.set_len(complete_bytes)?;
                store.file.sync_data()?;
                break;
            }
            let record: Record = serde_json::from_slice(&line)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            let key = LiveActivityKey {
                instance_id: record.instance_id,
                device_id: record.device_id,
                activity_id: record.activity_id,
            };
            match record.entry {
                Some(entry) => {
                    store.entries.insert(key, entry);
                }
                // 删除记录：这枚令牌没了，重启后也别再回来。
                None => {
                    store.entries.remove(&key);
                }
            }
            complete_bytes += line.len() as u64;
            store.records += 1;
        }
        // 重启时按同一套规则清一遍：死记录不该因为进程重启又活过来。
        store.purge_expired(now_secs());
        store.enforce_capacity();
        Ok(store)
    }

    /// 登记 / 覆盖一张活动的令牌。同一 `activityId` 后报的顶掉先报的。
    pub fn record(
        &mut self,
        key: &LiveActivityKey,
        entry: &LiveActivityEntry,
        now: u64,
    ) -> io::Result<()> {
        self.purge_expired(now);
        self.append(&Record {
            instance_id: key.instance_id.clone(),
            device_id: key.device_id.clone(),
            activity_id: key.activity_id.clone(),
            entry: Some(entry.clone()),
        })?;
        self.entries.insert(key.clone(), entry.clone());
        self.enforce_capacity();
        if let Err(error) = self.compact_if_needed() {
            eprintln!("live activity store: compaction failed: {error}");
        }
        Ok(())
    }

    /// 摘掉一张活动。删除也过日志，否则重启后这枚死令牌又回来了。
    pub fn record_removal(&mut self, key: &LiveActivityKey) -> io::Result<()> {
        self.append(&Record {
            instance_id: key.instance_id.clone(),
            device_id: key.device_id.clone(),
            activity_id: key.activity_id.clone(),
            entry: None,
        })?;
        self.entries.remove(key);
        if let Err(error) = self.compact_if_needed() {
            eprintln!("live activity store: compaction failed: {error}");
        }
        Ok(())
    }

    /// 按值删：只有当前令牌还是这一枚才删，别把期间新上报的活动删掉。
    pub fn remove_token(&mut self, key: &LiveActivityKey, token: &str) -> io::Result<bool> {
        let matched = self
            .entries
            .get(key)
            .map(|entry| entry.token == token)
            .unwrap_or(false);
        if !matched {
            return Ok(false);
        }
        self.record_removal(key)?;
        Ok(true)
    }

    /// 苹果认了另一头环境：把这枚令牌的环境改记成那个环境（只改令牌还是那一枚的）。
    pub fn set_env(&mut self, key: &LiveActivityKey, token: &str, env: &str) -> io::Result<()> {
        let Some(existing) = self.entries.get(key).cloned() else {
            return Ok(());
        };
        if existing.token != token || existing.env == env {
            return Ok(());
        }
        let next = LiveActivityEntry {
            env: env.to_string(),
            ..existing
        };
        self.record(key, &next, now_secs())
    }

    /// 收尾时要发哪几张活动：实例相同、设备相同（`device_id` 空 = 该实例全部）、会话号逐字相同。
    /// 超过 TTL 没上报的记录不参与 —— 苹果早就不认那枚令牌了。
    pub fn tokens_for(
        &self,
        instance_id: &str,
        device_id: &str,
        session_id: &str,
    ) -> Vec<(LiveActivityKey, LiveActivityEntry)> {
        self.tokens_for_at(instance_id, device_id, session_id, now_secs())
    }

    fn tokens_for_at(
        &self,
        instance_id: &str,
        device_id: &str,
        session_id: &str,
        now: u64,
    ) -> Vec<(LiveActivityKey, LiveActivityEntry)> {
        let ttl = self.ttl.as_secs();
        let mut found: Vec<(LiveActivityKey, LiveActivityEntry)> = self
            .entries
            .iter()
            .filter(|(key, entry)| {
                key.instance_id == instance_id
                    && (device_id.is_empty() || key.device_id == device_id)
                    && entry.session_id == session_id
                    && now.saturating_sub(entry.updated_at) <= ttl
            })
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect();
        found.sort_by(|a, b| {
            (a.1.updated_at, &a.0.device_id, &a.0.activity_id)
                .cmp(&(b.1.updated_at, &b.0.device_id, &b.0.activity_id))
        });
        found
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    fn purge_expired(&mut self, now: u64) {
        let ttl = self.ttl.as_secs();
        self.entries
            .retain(|_, entry| now.saturating_sub(entry.updated_at) <= ttl);
    }

    /// 超出全表上限就淘汰最久没上报的。新报的 `updated_at` 是最新的，不会被自己挤掉。
    fn enforce_capacity(&mut self) {
        let overflow = self.entries.len().saturating_sub(self.max_entries);
        if overflow == 0 {
            return;
        }
        let mut victims: Vec<(u64, LiveActivityKey)> = self
            .entries
            .iter()
            .map(|(key, entry)| (entry.updated_at, key.clone()))
            .collect();
        victims.sort_by(|a, b| {
            (a.0, &a.1.device_id, &a.1.activity_id).cmp(&(b.0, &b.1.device_id, &b.1.activity_id))
        });
        for (_, key) in victims.into_iter().take(overflow) {
            self.entries.remove(&key);
        }
    }

    fn append(&mut self, record: &Record) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "live activity store requires restart after a write failure",
            ));
        }
        let mut bytes = serde_json::to_vec(record)?;
        bytes.push(b'\n');
        if let Err(error) = self
            .file
            .write_all(&bytes)
            .and_then(|_| self.file.sync_data())
        {
            self.failed = true;
            return Err(error);
        }
        self.records += 1;
        Ok(())
    }

    /// 日志涨到当前快照的两倍（至少 1024 行）就压一次，别随上报次数无限长。
    fn compact_if_needed(&mut self) -> io::Result<()> {
        if self.failed || self.records <= self.entries.len().saturating_mul(2).max(1024) {
            return Ok(());
        }
        let temporary = self.path.with_extension("tmp");
        let mut next = private_file(&temporary, true)?;
        for (key, entry) in &self.entries {
            serde_json::to_writer(
                &mut next,
                &Record {
                    instance_id: key.instance_id.clone(),
                    device_id: key.device_id.clone(),
                    activity_id: key.activity_id.clone(),
                    entry: Some(entry.clone()),
                },
            )?;
            next.write_all(b"\n")?;
        }
        next.sync_all()?;
        fs::rename(&temporary, &self.path)?;
        self.file = private_file(&self.path, false)?;
        self.records = self.entries.len();
        Ok(())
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

/// 全局表。启动时打开一次；登记口与收尾发送都从这里拿。
static STORE: OnceLock<Arc<Mutex<LiveActivityStore>>> = OnceLock::new();

/// 启动时打开日志。打不开就拒绝启动：与令牌 / 推送队列同一口径。
pub fn init_from_env() -> io::Result<()> {
    let path = std::env::var_os("PUSH_LIVE_ACTIVITY_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| DEFAULT_PATH.into());
    let store = LiveActivityStore::open(&path)?;
    println!(
        "dsh-directory: live activity tokens at {} ({} entries)",
        path.display(),
        store.len()
    );
    let _ = STORE.set(Arc::new(Mutex::new(store)));
    Ok(())
}

pub fn global() -> Option<Arc<Mutex<LiveActivityStore>>> {
    STORE.get().cloned()
}

#[cfg(test)]
pub fn install_for_test(path: &Path) -> io::Result<Arc<Mutex<LiveActivityStore>>> {
    if let Some(store) = STORE.get() {
        return Ok(Arc::clone(store));
    }
    let store = Arc::new(Mutex::new(LiveActivityStore::open(path)?));
    let _ = STORE.set(Arc::clone(&store));
    Ok(STORE.get().cloned().unwrap_or(store))
}

#[cfg(test)]
#[path = "live_activity_store_tests.rs"]
mod tests;
