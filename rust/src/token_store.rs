// 本次改动：令牌记录带读令牌与过期时间，并支持落盘作废。
// 本次改动：总控下线后不再兼容老记录，读写令牌各走各的口。
//! 设备令牌的追加日志：先持久化注册结果，再允许发布在线地址。

use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

#[derive(Clone, Deserialize, Serialize)]
pub struct TokenEntry {
    /// 写令牌。只给新记录的写口用；老记录没有读令牌，直接不认。
    pub token: String,
    /// 读令牌。老记录没有这一格，读写两用已随总控下线。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_token: Option<String>,
    pub last_seen: u64,
    /// 过期时间（秒）。老记录没有这一格，由鉴权口单独拒绝；新签发的带过期。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

impl TokenEntry {
    /// 写口鉴权：只认新记录的写令牌；老记录直接拒绝。
    pub fn matches_write(&self, token: &str) -> bool {
        self.read_token.is_some() && self.token == token
    }

    /// 读口鉴权：只认新记录的读令牌，不再回退到写令牌。
    pub fn matches_read(&self, token: &str) -> bool {
        self.read_token.as_deref() == Some(token)
    }

    /// 有期限就看期限；没有期限的老记录由鉴权口单独拒绝。
    pub fn expired(&self, now: u64) -> bool {
        self.expires_at.map(|deadline| now >= deadline).unwrap_or(false)
    }
}

#[derive(Deserialize, Serialize)]
struct Record {
    instance_id: String,
    /// `None` = 作废记录（解绑），重启后这枚令牌不再回来。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<TokenEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    removed: Vec<String>,
}

pub struct TokenStore {
    path: PathBuf,
    file: File,
    records: usize,
    failed: bool,
}

impl TokenStore {
    #[cfg(test)]
    pub fn read_only_for_test(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            file: File::open(path).unwrap(),
            records: 0,
            failed: false,
        }
    }

    pub fn open(path: &Path) -> io::Result<(Self, HashMap<String, TokenEntry>)> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = private_file(path, false)?;
        let mut tokens = HashMap::new();
        let mut reader = BufReader::new(file.try_clone()?);
        let mut line = Vec::new();
        let mut complete_bytes = 0;
        let mut records = 0;
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            // 没有换行的末条未完成写入不可能收到注册成功回执。
            if line.last() != Some(&b'\n') {
                file.set_len(complete_bytes)?;
                file.sync_data()?;
                break;
            }
            let record: Record = serde_json::from_slice(&line)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            for id in record.removed {
                tokens.remove(&id);
            }
            let key = record.instance_id;
            match record.entry {
                Some(entry) => {
                    tokens.insert(key, entry);
                }
                // 作废记录：解绑后重启也不能把旧令牌带回来。
                None => {
                    tokens.remove(&key);
                }
            }
            complete_bytes += line.len() as u64;
            records += 1;
        }
        Ok((
            Self {
                path: path.to_path_buf(),
                file,
                records,
                failed: false,
            },
            tokens,
        ))
    }

    pub fn record(
        &mut self,
        instance_id: &str,
        entry: &TokenEntry,
        removed: Vec<String>,
    ) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "token store requires restart after a write failure",
            ));
        }
        let mut bytes = serde_json::to_vec(&Record {
            instance_id: instance_id.to_string(),
            entry: Some(entry.clone()),
            removed,
        })?;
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

    /// 解绑时作废令牌：删除也要过日志，否则重启后这枚令牌又回来了。
    pub fn record_removal(&mut self, instance_id: &str) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other(
                "token store requires restart after a write failure",
            ));
        }
        let mut bytes = serde_json::to_vec(&Record {
            instance_id: instance_id.to_string(),
            entry: None,
            removed: Vec::new(),
        })?;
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

    /// 重连也会更新最近注册时间；定期压成当前令牌表，日志不随重连次数无限增长。
    pub fn compact_if_needed(&mut self, tokens: &HashMap<String, TokenEntry>) -> io::Result<()> {
        if self.records <= tokens.len().saturating_mul(2).max(1024) {
            return Ok(());
        }
        let temporary = self.path.with_extension("tmp");
        let mut next = private_file(&temporary, true)?;
        for (instance_id, entry) in tokens {
            serde_json::to_writer(
                &mut next,
                &Record {
                    instance_id: instance_id.clone(),
                    entry: Some(entry.clone()),
                    removed: Vec::new(),
                },
            )?;
            next.write_all(b"\n")?;
        }
        next.sync_all()?;
        fs::rename(&temporary, &self.path)?;
        self.file = next;
        self.records = tokens.len();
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

#[cfg(test)]
#[path = "token_store_tests.rs"]
mod tests;
