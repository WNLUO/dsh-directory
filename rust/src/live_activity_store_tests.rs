// 2026-12-26：补元数据字段的落盘重放与本轮过滤用到的起点读取。
// 本次改动：新增实时活动令牌日志的测试：重放、覆盖、TTL、上限、按会话查询与按值删除。
//! 实时活动令牌日志：重启重放、同活动覆盖、TTL 与上限淘汰、按会话查询、按值删除、跨重启不留死令牌。

use super::*;

fn path() -> PathBuf {
    std::env::temp_dir()
        .join(format!("dsh-directory-live-activity-{}", uuid::Uuid::new_v4()))
        .join("live.jsonl")
}

fn key(instance: &str, device: &str, activity: &str) -> LiveActivityKey {
    LiveActivityKey {
        instance_id: instance.into(),
        device_id: device.into(),
        activity_id: activity.into(),
    }
}

fn entry(token: &str, session: &str, updated_at: u64) -> LiveActivityEntry {
    LiveActivityEntry {
        token: token.into(),
        session_id: session.into(),
        updated_at,
        env: "production".into(),
        started_at: None,
        brand: None,
        style: None,
        title: None,
    }
}

/// 旧版本写下的记录只有四格：新字段全缺也必须能读出来，重启不能因为升级而拒启动。
#[test]
fn legacy_records_without_metadata_still_load() {
    let path = path();
    let now = now_secs();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        &path,
        format!(
            "{{\"instance_id\":\"inst-a\",\"device_id\":\"phone-1\",\"activity_id\":\"act-1\",\
             \"entry\":{{\"token\":\"t1\",\"session_id\":\"s1\",\"updated_at\":{now},\
             \"env\":\"sandbox\"}}}}\n"
        ),
    )
    .unwrap();
    let store = LiveActivityStore::open(&path).unwrap();
    let found = store.tokens_for_at("inst-a", "phone-1", "s1", now);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1.token, "t1");
    assert_eq!(found[0].1.env, "sandbox");
    assert_eq!(found[0].1.started_at, None);
    assert_eq!(found[0].1.brand, None);
    assert_eq!(found[0].1.style, None);
    assert_eq!(found[0].1.title, None);
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn journal_replays_upserts_and_removals() {
    let path = path();
    let now = now_secs();
    let mut store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.len(), 0);
    store
        .record(&key("inst-a", "phone-1", "act-1"), &entry("t1", "s1", now), now)
        .unwrap();
    store
        .record(&key("inst-a", "phone-1", "act-2"), &entry("t2", "s2", now + 1), now + 1)
        .unwrap();
    store
        .record_removal(&key("inst-a", "phone-1", "act-1"))
        .unwrap();
    drop(store);
    let store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.len(), 1);
    let found = store.tokens_for_at("inst-a", "", "s2", now + 2);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].1.token, "t2");
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 同一张活动重新上报：令牌、会话、时间全换成后报的那份，表里不会留两条。
#[test]
fn repeated_registration_overwrites_the_same_activity() {
    let path = path();
    let now = now_secs();
    let activity = key("inst-a", "phone-1", "act-1");
    let mut store = LiveActivityStore::open(&path).unwrap();
    store.record(&activity, &entry("old-token", "s1", now), now).unwrap();
    store
        .record(&activity, &entry("new-token", "s2", now + 5), now + 5)
        .unwrap();
    assert_eq!(store.len(), 1);
    drop(store);
    let store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.len(), 1);
    assert!(store.tokens_for_at("inst-a", "", "s1", now + 10).is_empty());
    let found = store.tokens_for_at("inst-a", "", "s2", now + 10);
    assert_eq!(found[0].1.token, "new-token");
    assert_eq!(found[0].1.updated_at, now + 5);
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[test]
fn same_activity_on_two_instances_stays_separate() {
    let path = path();
    let now = now_secs();
    let mut store = LiveActivityStore::open(&path).unwrap();
    store
        .record(&key("inst-a", "phone", "act"), &entry("ta", "s", now), now)
        .unwrap();
    store
        .record(&key("inst-b", "phone", "act"), &entry("tb", "s", now), now)
        .unwrap();
    drop(store);
    let store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.tokens_for_at("inst-a", "", "s", now).len(), 1);
    assert_eq!(store.tokens_for_at("inst-a", "", "s", now)[0].1.token, "ta");
    assert_eq!(store.tokens_for_at("inst-b", "", "s", now)[0].1.token, "tb");
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 收尾时按「实例 + 设备（空 = 全部）+ 会话」挑活动；会话号逐字比对，查不到就是不发。
#[test]
fn tokens_for_filters_by_device_and_session() {
    let path = path();
    let now = now_secs();
    let mut store = LiveActivityStore::open(&path).unwrap();
    for (key, entry) in [
        (key("inst-1", "phone-1", "act-1"), entry("t1", "s1", now)),
        (key("inst-1", "phone-2", "act-2"), entry("t2", "s1", now + 1)),
        (key("inst-1", "phone-1", "act-3"), entry("t3", "s2", now + 2)),
        (key("inst-2", "phone-1", "act-4"), entry("t4", "s1", now + 3)),
    ] {
        store.record(&key, &entry, now).unwrap();
    }
    let ids = |found: Vec<(LiveActivityKey, LiveActivityEntry)>| {
        found
            .into_iter()
            .map(|(key, _)| key.activity_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(store.tokens_for_at("inst-1", "", "s1", now + 10)),
        vec!["act-1", "act-2"],
        "deviceId 为空命中该实例上这条会话的全部活动"
    );
    assert_eq!(
        ids(store.tokens_for_at("inst-1", "phone-1", "s1", now + 10)),
        vec!["act-1"]
    );
    assert_eq!(
        ids(store.tokens_for_at("inst-1", "phone-1", "s2", now + 10)),
        vec!["act-3"]
    );
    assert_eq!(
        ids(store.tokens_for_at("inst-2", "", "s1", now + 10)),
        vec!["act-4"]
    );
    assert!(store.tokens_for_at("inst-1", "", "s9", now + 10).is_empty());
    // 别的设备 + 这条会话：不能把同一实例上别的手机的活动也算进来。
    assert!(store.tokens_for_at("inst-1", "phone-2", "s2", now + 10).is_empty());
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 12 小时没上报的记录不再参与收尾，下一次写入时清出表，重启后也不回来。
#[test]
fn entries_expire_after_the_ttl() {
    let path = path();
    let now = now_secs();
    let ttl = Duration::from_secs(DEFAULT_TTL_SECS);
    let mut store = LiveActivityStore::open_with(&path, DEFAULT_MAX_ENTRIES, ttl).unwrap();
    store
        .record(
            &key("inst-a", "phone", "act-old"),
            &entry("t-old", "s1", now - DEFAULT_TTL_SECS - 1),
            now,
        )
        .unwrap();
    assert!(
        store.tokens_for_at("inst-a", "", "s1", now).is_empty(),
        "过期的令牌不参与收尾"
    );
    store
        .record(
            &key("inst-a", "phone", "act-new"),
            &entry("t-new", "s2", now),
            now,
        )
        .unwrap();
    assert_eq!(store.len(), 1, "下一次写入时过期记录被清掉");
    drop(store);
    let store = LiveActivityStore::open_with(&path, DEFAULT_MAX_ENTRIES, ttl).unwrap();
    assert_eq!(store.len(), 1);
    assert!(store.tokens_for_at("inst-a", "", "s1", now).is_empty());
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 落盘时已经过期的记录，重启时按同一套规则丢掉。
#[test]
fn expired_records_are_dropped_on_reopen() {
    let path = path();
    let now = now_secs();
    // 按落盘格式直接写一行「写入时还新鲜、现在已过期」的记录，看重启会不会清掉它。
    let store = LiveActivityStore::open(&path).unwrap();
    let stale = now - DEFAULT_TTL_SECS - 1;
    let record = Record {
        instance_id: "inst-a".into(),
        device_id: "phone".into(),
        activity_id: "act-stale".into(),
        entry: Some(entry("t-stale", "s1", stale)),
    };
    let mut bytes = serde_json::to_vec(&record).unwrap();
    bytes.push(b'\n');
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&bytes).unwrap();
    drop(store);
    let store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.len(), 0, "重启后过期的活动不能复活");
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 全表上限到了按 `updatedAt` 最旧的淘汰；新报的那条不会被自己挤掉。
#[test]
fn oldest_entries_are_evicted_at_the_capacity() {
    let path = path();
    let now = now_secs();
    let mut store =
        LiveActivityStore::open_with(&path, 3, Duration::from_secs(DEFAULT_TTL_SECS)).unwrap();
    for offset in 0..4u64 {
        store
            .record(
                &key("inst-a", "phone", &format!("act-{offset}")),
                &entry("t", "s1", now + offset),
                now + offset,
            )
            .unwrap();
    }
    assert_eq!(store.len(), 3);
    let ids: Vec<String> = store
        .tokens_for_at("inst-a", "", "s1", now + 10)
        .into_iter()
        .map(|(key, _)| key.activity_id)
        .collect();
    assert_eq!(ids, vec!["act-1", "act-2", "act-3"], "最旧的 act-0 被淘汰");
    drop(store);
    let store =
        LiveActivityStore::open_with(&path, 3, Duration::from_secs(DEFAULT_TTL_SECS)).unwrap();
    assert_eq!(store.len(), 3, "重启后仍是同一张表");
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 按值删：令牌已经换过就不删，删对了重启后也不回来。
#[test]
fn remove_token_only_matches_the_current_one() {
    let path = path();
    let now = now_secs();
    let activity = key("inst-a", "phone", "act");
    let mut store = LiveActivityStore::open(&path).unwrap();
    store.record(&activity, &entry("t1", "s1", now), now).unwrap();
    assert!(!store.remove_token(&activity, "stale").unwrap());
    assert_eq!(store.len(), 1, "换过令牌的旧结论不能删新记录");
    assert!(store.remove_token(&activity, "t1").unwrap());
    assert_eq!(store.len(), 0);
    // 删除记录也落盘：重启后这条死令牌不能回来。
    store
        .record(
            &key("inst-a", "phone", "act-2"),
            &entry("t2", "s1", now),
            now,
        )
        .unwrap();
    drop(store);
    let store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.len(), 1);
    assert_eq!(store.tokens_for_at("inst-a", "", "s1", now)[0].1.token, "t2");
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 苹果认了另一头环境：只改令牌还是那一枚的记录，`updatedAt` 不动。
#[test]
fn set_env_updates_only_the_matching_token() {
    let path = path();
    let now = now_secs();
    let activity = key("inst-a", "phone", "act");
    let mut store = LiveActivityStore::open(&path).unwrap();
    store.record(&activity, &entry("t1", "s1", now), now).unwrap();
    store.set_env(&activity, "stale", "sandbox").unwrap();
    assert_eq!(
        store.tokens_for_at("inst-a", "", "s1", now)[0].1.env,
        "production"
    );
    store.set_env(&activity, "t1", "sandbox").unwrap();
    let found = store.tokens_for_at("inst-a", "", "s1", now);
    assert_eq!(found[0].1.env, "sandbox");
    assert_eq!(found[0].1.updated_at, now, "换环境不续 TTL");
    drop(store);
    let store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.tokens_for_at("inst-a", "", "s1", now)[0].1.env, "sandbox");
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 没写完的尾记录截掉，之后还能接着写。
#[test]
fn incomplete_tail_is_removed_before_next_write() {
    let path = path();
    let now = now_secs();
    let mut store = LiveActivityStore::open(&path).unwrap();
    store
        .record(&key("inst-a", "phone", "act-1"), &entry("t1", "s1", now), now)
        .unwrap();
    store.file.write_all(b"{\"instance_id\":\"unfinished").unwrap();
    drop(store);
    let mut store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.len(), 1);
    store
        .record(&key("inst-a", "phone", "act-2"), &entry("t2", "s1", now), now)
        .unwrap();
    drop(store);
    let store = LiveActivityStore::open(&path).unwrap();
    assert_eq!(store.len(), 2);
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// 令牌文件必须是 0600：这枚令牌能替用户收尾锁屏上的活动。
#[cfg(unix)]
#[test]
fn journal_is_private() {
    use std::os::unix::fs::PermissionsExt;

    let path = path();
    let store = LiveActivityStore::open(&path).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    drop(store);
    fs::remove_dir_all(path.parent().unwrap()).unwrap();
}
