// 本次改动：补按 IP 连接限流的窗口、封禁、IP 隔离与 unknown 放行测试。
// 本次改动：出站通道构造改有界，实例号改用合法十六进制。
// 本次改动：构造 PushEntry 改用空对象，偏好字段不再是 Option。
// 本次改动：老令牌兼容移除后，鉴权与注册测试改按新令牌形状断言。
//! 新身份限速、死链期限、阻塞写端回收及持久令牌恢复的行为验证。

use super::*;

fn limits(max_devices: usize, reg_per_sec: f64, reg_burst: f64, max_tokens: usize) -> Limits {
    Limits {
        max_devices,
        max_tokens,
        max_push_tokens: 1000,
        max_conns_per_ip: 50,
        reg_per_sec,
        reg_burst,
        reg_fail_burst: 5.0,
        reg_fail_refill_secs: 300.0,
        conn_rate_per_min: 10,
        conn_rate_window_secs: 60,
        conn_rate_ban_secs: 300,
    }
}

fn tx() -> Tx {
    let (tx, rx) = mpsc::channel::<Message>(WS_TX_CAPACITY);
    std::mem::forget(rx);
    tx
}

#[test]
fn rate_limit_rejects_after_burst() {
    let l = limits(100, 0.0, 1.0, 1000);
    let mut inner = Inner::new(1.0);
    assert!(matches!(
        inner.register("aaaaaaaa", 1, "pa".into(), tx(), None, 1000, &l),
        RegisterOutcome::Ok { .. }
    ));
    assert!(matches!(
        inner.register("bbbbbbbb", 2, "pb".into(), tx(), None, 1000, &l),
        RegisterOutcome::RateLimited
    ));
}

#[test]
fn over_capacity_evicts_least_recently_interested() {
    let l = limits(1, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    assert!(matches!(
        inner.register("aaaaaaaa", 1, "pa".into(), tx(), None, 100, &l),
        RegisterOutcome::Ok { .. }
    ));
    match inner.register("bbbbbbbb", 2, "pb".into(), tx(), None, 200, &l) {
        RegisterOutcome::Ok { evicted, .. } => {
            assert_eq!(evicted.len(), 1);
            assert_eq!(evicted[0].0, "aaaaaaaa", "淘汰项的 instanceId 要对，离线才广播给对的人");
        }
        _ => panic!("expected ok"),
    }
    assert!(inner.devices.contains_key("bbbbbbbb"));
    assert!(!inner.devices.contains_key("aaaaaaaa"));
}

#[test]
fn full_when_everything_is_watched() {
    let l = limits(1, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    assert!(matches!(
        inner.register("aaaaaaaa", 1, "pa".into(), tx(), None, 100, &l),
        RegisterOutcome::Ok { .. }
    ));
    inner
        .watchers
        .entry("aaaaaaaa".into())
        .or_default()
        .insert(1, tx());
    assert!(matches!(
        inner.register("bbbbbbbb", 2, "pb".into(), tx(), None, 200, &l),
        RegisterOutcome::Full
    ));
}

#[test]
fn re_register_requires_matching_token() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let first = registered_token(inner.register("aaaaaaaa", 1, "pa".into(), tx(), None, 100, &l));
    assert!(matches!(
        inner.register("aaaaaaaa", 2, "pa".into(), tx(), None, 200, &l),
        RegisterOutcome::Unauthorized
    ));
    assert!(matches!(
        inner.register("aaaaaaaa", 2, "pa".into(), tx(), Some("wrong"), 200, &l),
        RegisterOutcome::Unauthorized
    ));
    assert_eq!(
        registered_token(inner.register("aaaaaaaa", 2, "pa".into(), tx(), Some(&first), 200, &l)),
        first
    );
}

#[test]
fn token_ports_reject_legacy_and_expired_entries() {
    // 总控下线后老记录不能两用，写口与读口都必须拒绝无期限和已过期的令牌。
    let mut inner = Inner::new(1000.0);
    inner.tokens.insert("aaaaaaaa".into(), TokenEntry {
        token: "legacy".into(),
        read_token: None,
        last_seen: 0,
        expires_at: None,
    });
    assert!(!inner.verify_write_token("aaaaaaaa", "legacy"));
    assert!(!inner.verify_read_token("aaaaaaaa", "legacy"));

    let now = now_secs();
    inner.tokens.insert("bbbbbbbb".into(), TokenEntry {
        token: "expired-write".into(),
        read_token: Some("expired-read".into()),
        last_seen: 0,
        expires_at: Some(now.saturating_sub(1)),
    });
    assert!(!inner.verify_write_token("bbbbbbbb", "expired-write"));
    assert!(!inner.verify_read_token("bbbbbbbb", "expired-read"));

    inner.tokens.insert("cccccccc".into(), TokenEntry {
        token: "current-write".into(),
        read_token: Some("current-read".into()),
        last_seen: 0,
        expires_at: Some(now + 3600),
    });
    assert!(inner.verify_write_token("cccccccc", "current-write"));
    assert!(inner.verify_read_token("cccccccc", "current-read"));
    assert!(!inner.verify_read_token("cccccccc", "current-write"));
}

#[test]
fn register_rotates_expired_token_but_rejects_legacy_entry() {
    // 总控下线后老记录不可续用；只有带期限的写令牌过期才允许设备自行轮换。
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let (first_write, first_read) = registered_tokens(inner.register(
        "aaaaaaaa", 1, "old".into(), tx(), None, 1000, &l,
    ));
    inner.tokens.get_mut("aaaaaaaa").unwrap().expires_at = Some(1000);
    match inner.register("aaaaaaaa", 2, "new".into(), tx(), Some(&first_write), 1001, &l) {
        RegisterOutcome::Ok { token, read_token, .. } => {
            assert_ne!(token, first_write);
            assert_ne!(read_token, first_read);
            assert_eq!(inner.tokens["aaaaaaaa"].expires_at, Some(1001 + TOKEN_TTL_SECS));
        }
        _ => panic!("expected rotation"),
    }

    inner.tokens.insert("bbbbbbbb".into(), TokenEntry {
        token: "legacy-write".into(),
        read_token: None,
        last_seen: 0,
        expires_at: None,
    });
    assert!(matches!(
        inner.register("bbbbbbbb", 3, "p".into(), tx(), Some("legacy-write"), 1001, &l),
        RegisterOutcome::Unauthorized
    ));
}

#[test]
fn token_map_is_capped() {
    let l = limits(100, 1000.0, 1000.0, 2);
    let mut inner = Inner::new(1000.0);
    for (i, id) in ["aaaaaaaa", "bbbbbbbb", "cccccccc"].iter().enumerate() {
        assert!(matches!(
            inner.register(id, i as u64 + 1, "p".into(), tx(), None, 100 + i as u64, &l),
            RegisterOutcome::Ok { .. }
        ));
    }
    assert!(inner.tokens.len() <= 2, "tokens={}", inner.tokens.len());
    assert!(!inner.tokens.contains_key("aaaaaaaa"));
    assert!(inner.tokens.contains_key("cccccccc"));
}

fn registered_token(outcome: RegisterOutcome) -> String {
    registered_tokens(outcome).0
}

fn registered_tokens(outcome: RegisterOutcome) -> (String, String) {
    match outcome {
        RegisterOutcome::Ok { token, read_token, .. } => (token, read_token),
        _ => panic!("expected successful registration"),
    }
}

fn temp_path() -> std::path::PathBuf {
    std::env::temp_dir()
        .join(format!("dsh-directory-state-{}", uuid::Uuid::new_v4()))
        .join("tokens.jsonl")
}

#[tokio::test]
async fn persistent_tokens_survive_restart_without_online_records() {
    let path = temp_path();
    let l = limits(100, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let first = {
        let mut inner = state.inner.write().await;
        let token =
            registered_token(inner.register("aaaaaaaa", 1, "old-address".into(), tx(), None, 100, &l));
        inner
            .watchers
            .entry("aaaaaaaa".into())
            .or_default()
            .insert(1, tx());
        token
    };
    drop(state);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    assert_eq!(snapshot(&state, "aaaaaaaa").await, (false, None));
    {
        let mut inner = state.inner.write().await;
        assert!(inner.watchers.is_empty());
        assert_eq!(
            inner.tokens["aaaaaaaa"].token, first,
            "APP原令牌仍可通过同一张鉴权表"
        );
        assert!(matches!(
            inner.register("aaaaaaaa", 2, "bad".into(), tx(), None, 200, &l),
            RegisterOutcome::Unauthorized
        ));
        assert!(matches!(
            inner.register("aaaaaaaa", 2, "bad".into(), tx(), Some("forged"), 200, &l),
            RegisterOutcome::Unauthorized
        ));
        assert_eq!(
            registered_token(inner.register(
                "aaaaaaaa",
                2,
                "new-address".into(),
                tx(),
                Some(&first),
                200,
                &l
            )),
            first
        );
    }
    assert_eq!(
        snapshot(&state, "aaaaaaaa").await,
        (true, Some("new-address".into()))
    );
    drop(state);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn unknown_client_token_is_not_adopted_or_persisted() {
    let path = temp_path();
    let l = limits(100, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let first = registered_token(state.inner.write().await.register(
        "bbbbbbbb",
        1,
        "p".into(),
        tx(),
        Some("forged"),
        100,
        &l,
    ));
    assert_ne!(first, "forged");
    drop(state);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let inner = state.inner.read().await;
    assert_eq!(inner.tokens["bbbbbbbb"].token, first);
    drop(inner);
    drop(state);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn token_eviction_and_recent_registration_persist_across_restarts() {
    let path = temp_path();
    let l = limits(100, 1000.0, 1000.0, 2);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    {
        let mut inner = state.inner.write().await;
        let a = registered_token(inner.register("aaaaaaaa", 1, "p".into(), tx(), None, 100, &l));
        registered_token(inner.register("bbbbbbbb", 2, "p".into(), tx(), None, 200, &l));
        registered_token(inner.register("aaaaaaaa", 3, "p".into(), tx(), Some(&a), 300, &l));
        registered_token(inner.register("cccccccc", 4, "p".into(), tx(), None, 400, &l));
    }
    drop(state);
    let state = AppState::open(l, &path, None).unwrap();
    let inner = state.inner.read().await;
    assert!(inner.tokens.contains_key("aaaaaaaa"));
    assert!(!inner.tokens.contains_key("bbbbbbbb"));
    assert!(inner.tokens.contains_key("cccccccc"));
    drop(inner);
    drop(state);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn failed_persistence_does_not_publish_or_evict_devices() {
    let path = temp_path();
    let l = limits(1, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let original = registered_token(state.inner.write().await.register(
        "aaaaaaaa",
        1,
        "p".into(),
        tx(),
        None,
        100,
        &l,
    ));
    // 只读句柄让真实write_all失败，不借助文件权限或运行用户假设。
    let store = TokenStore::read_only_for_test(&path);
    {
        let mut inner = state.inner.write().await;
        inner.token_store = Some(store);
        assert!(matches!(
            inner.register("bbbbbbbb", 2, "p".into(), tx(), None, 200, &l),
            RegisterOutcome::StorageUnavailable
        ));
        assert_eq!(inner.tokens["aaaaaaaa"].token, original);
        assert!(!inner.tokens.contains_key("bbbbbbbb"));
        assert!(inner.devices.contains_key("aaaaaaaa"));
        assert!(!inner.devices.contains_key("bbbbbbbb"));
    }
    drop(state);
    let state = AppState::open(l, &path, None).unwrap();
    let inner = state.inner.read().await;
    assert_eq!(inner.tokens.len(), 1);
    assert_eq!(inner.tokens["aaaaaaaa"].token, original);
    drop(inner);
    drop(state);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}


#[test]
fn authenticated_reconnect_does_not_consume_new_registration_budget() {
    let l = limits(100, 0.0, 1.0, 1000);
    let mut inner = Inner::new(1.0);
    let token = registered_token(inner.register("aaaaaaaa", 1, "old".into(), tx(), None, 1000, &l));
    assert!(matches!(inner.register("aaaaaaaa", 2, "bad".into(), tx(), Some("wrong"), 1001, &l), RegisterOutcome::Unauthorized));
    assert_eq!(registered_token(inner.register("aaaaaaaa", 3, "new".into(), tx(), Some(&token), 1002, &l)), token);
    assert_eq!(inner.devices["aaaaaaaa"].conn_id, 3);
    assert_eq!(inner.devices["aaaaaaaa"].payload, "new");
    assert!(matches!(inner.register("bbbbbbbb", 4, "other".into(), tx(), None, 1003, &l), RegisterOutcome::RateLimited));
}

#[tokio::test]
async fn unanswered_pings_expire_even_when_the_writer_queue_accepts_them() {
    let (sender, mut replies) = mpsc::channel(WS_TX_CAPACITY);
    let mut stream = futures_util::stream::pending::<Result<Message, ()>>();
    let mut last_received = tokio::time::Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(1), receive_ws(
        &mut stream, &sender, &mut last_received, Duration::from_millis(2), Duration::from_millis(15),
    )).await.expect("死链必须有界退出");
    assert_eq!(result.unwrap_err(), "hb_timeout");
    assert!(matches!(replies.try_recv(), Ok(Message::Ping(_))));
}

#[tokio::test]
async fn incoming_pong_refreshes_the_monotonic_deadline() {
    let (sender, _replies) = mpsc::channel(WS_TX_CAPACITY);
    let mut stream = futures_util::stream::iter([Ok::<_, ()>(Message::Pong(Vec::new().into()))]);
    let mut last_received = tokio::time::Instant::now() - Duration::from_secs(1);
    let before = tokio::time::Instant::now();
    assert!(matches!(receive_ws(&mut stream, &sender, &mut last_received, Duration::from_secs(20), Duration::from_secs(60)).await, Ok(Message::Pong(_))));
    assert!(last_received >= before);
}

#[tokio::test]
async fn stopping_a_blocked_writer_drops_its_socket_task() {
    let (dropped, wait_drop) = tokio::sync::oneshot::channel();
    struct OnDrop(Option<tokio::sync::oneshot::Sender<()>>);
    impl Drop for OnDrop { fn drop(&mut self) { let _ = self.0.take().unwrap().send(()); } }
    let guard = OnDrop(Some(dropped));
    let writer = tokio::spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    });
    tokio::time::timeout(Duration::from_secs(1), stop_writer(writer)).await.expect("写端不能阻塞离线广播和配额释放");
    wait_drop.await.unwrap();
}


#[test]
fn old_connection_cleanup_preserves_the_replacement_address() {
    let l = limits(100, 0.0, 1.0, 1000);
    let mut inner = Inner::new(1.0);
    let token = registered_token(inner.register("aaaaaaaa", 1, "old".into(), tx(), None, 1000, &l));
    registered_token(inner.register("aaaaaaaa", 2, "new".into(), tx(), Some(&token), 1001, &l));
    assert_eq!(inner.disconnect_device("aaaaaaaa", 1, true), (false, true));
    assert_eq!(inner.devices["aaaaaaaa"].payload, "new");
    assert_eq!(inner.disconnect_device("aaaaaaaa", 2, true), (true, false));
    assert!(!inner.devices.contains_key("aaaaaaaa"));
}


#[tokio::test]
async fn offline_is_queued_before_replacement_update_while_old_writer_stalls() {
    let l = limits(100, 0.0, 1.0, 1000);
    let mut inner = Inner::new(1.0);
    let token = registered_token(inner.register("aaaaaaaa", 1, "old".into(), tx(), None, 1000, &l));
    let (watcher, mut events) = mpsc::channel(WS_TX_CAPACITY);
    inner.watchers.entry("aaaaaaaa".into()).or_default().insert(1, watcher);
    let state = AppState { inner: Arc::new(RwLock::new(inner)), limits: l.clone() };
    {
        let mut guard = state.inner.write().await;
        assert_eq!(guard.disconnect_device("aaaaaaaa", 1, true), (true, false));
    }
    let writer = tokio::spawn(std::future::pending::<()>());
    let stopping = tokio::spawn(stop_writer(writer));
    {
        let mut guard = state.inner.write().await;
        registered_token(guard.register("aaaaaaaa", 2, "new".into(), tx(), Some(&token), 1001, &l));
    }
    broadcast_update(&state, "aaaaaaaa", "new").await;
    stopping.await.unwrap();
    let event = |message: Message| match message { Message::Text(text) => serde_json::from_str::<serde_json::Value>(&text).unwrap(), _ => panic!("text event") };
    assert_eq!(event(events.try_recv().expect("断开必须同步排离线"))["type"], "offline");
    assert_eq!(event(events.try_recv().unwrap())["type"], "update");
    assert!(events.try_recv().is_err(), "写端收尾不能再发迟到离线");
    {
        let mut guard = state.inner.write().await;
        assert_eq!(guard.disconnect_device("aaaaaaaa", 1, true), (false, true));
    }
    assert!(events.try_recv().is_err(), "旧连接不能为新记录发offline");
    assert_eq!(snapshot(&state, "aaaaaaaa").await, (true, Some("new".into())));
}

fn text_event(message: Message) -> serde_json::Value {
    match message {
        Message::Text(text) => serde_json::from_str(&text).unwrap(),
        _ => panic!("text event"),
    }
}

fn channel() -> (Tx, mpsc::Receiver<Message>) {
    mpsc::channel(WS_TX_CAPACITY)
}

#[test]
fn ask_without_an_online_device_is_refused() {
    let mut inner = Inner::new(1000.0);
    let (asker, _asker_rx) = channel();
    assert!(!inner.ask_device("aaaaaaaa", 1, asker));
    assert!(inner.diagnose_waiters.is_empty());
}

#[test]
fn answer_reaches_only_the_waiter_of_that_connection() {
    let l = limits(10, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let (device, mut device_rx) = channel();
    assert!(matches!(
        inner.register("aaaaaaaa", 7, "pa".into(), device, None, 1000, &l),
        RegisterOutcome::Ok { .. }
    ));
    let (asker, mut asker_rx) = channel();
    assert!(inner.ask_device("aaaaaaaa", 11, asker));
    assert_eq!(text_event(device_rx.try_recv().expect("设备要收到 ask"))["type"], "ask");

    // 旧连接（换了号的那条）回话不算数，等待位不动。
    assert!(!inner.answer_diagnosis("aaaaaaaa", 8, "stale".into()));
    assert!(inner.diagnose_waiters.contains_key("aaaaaaaa"));
    assert!(asker_rx.try_recv().is_err());

    assert!(inner.answer_diagnosis("aaaaaaaa", 7, "sealed".into()));
    let answer = text_event(asker_rx.try_recv().expect("APP 要收到 diagnosis"));
    assert_eq!(answer["type"], "diagnosis");
    assert_eq!(answer["payload"], "sealed");
    assert!(inner.diagnose_waiters.is_empty());
    assert!(!inner.answer_diagnosis("aaaaaaaa", 7, "again".into()));
}

#[test]
fn device_going_offline_tells_the_waiting_app() {
    let l = limits(10, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let (device, _device_rx) = channel();
    assert!(matches!(
        inner.register("aaaaaaaa", 7, "pa".into(), device, None, 1000, &l),
        RegisterOutcome::Ok { .. }
    ));
    let (asker, mut asker_rx) = channel();
    assert!(inner.ask_device("aaaaaaaa", 11, asker));
    assert_eq!(inner.disconnect_device("aaaaaaaa", 7, true), (true, false));
    let event = text_event(asker_rx.try_recv().expect("等结果的那位要被告知"));
    assert_eq!(event["type"], "diagnosis_unavailable");
    assert_eq!(event["reason"], "device_offline");
    assert!(inner.diagnose_waiters.is_empty());
}

#[test]
fn closing_the_asking_connection_clears_only_its_own_slot() {
    let l = limits(10, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let (device, _device_rx) = channel();
    assert!(matches!(
        inner.register("aaaaaaaa", 7, "pa".into(), device, None, 1000, &l),
        RegisterOutcome::Ok { .. }
    ));
    let (asker, _asker_rx) = channel();
    assert!(inner.ask_device("aaaaaaaa", 11, asker));
    inner.drop_diagnose_waiter("aaaaaaaa", 12);
    assert!(inner.diagnose_waiters.contains_key("aaaaaaaa"));
    inner.drop_diagnose_waiter("aaaaaaaa", 11);
    assert!(inner.diagnose_waiters.is_empty());
}

#[test]
fn unauthorized_registration_throttles_after_burst() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let ip = "1.2.3.4";
    let now = Instant::now();
    assert!(!inner.reg_fail_throttled(ip, &l, now), "没有失败记录就不拦");
    for i in 0..4 {
        inner.record_reg_fail(ip, &l, now);
        assert!(
            !inner.reg_fail_throttled(ip, &l, now),
            "第 {} 次失败仍在额度内",
            i + 1
        );
    }
    inner.record_reg_fail(ip, &l, now); // 第 5 次把突发额度用尽
    assert!(inner.reg_fail_throttled(ip, &l, now), "额度用尽后同一 IP 应被限流");
}

#[test]
fn reg_fail_budget_recovers_after_interval() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let ip = "5.6.7.8";
    let t0 = Instant::now();
    for _ in 0..5 {
        inner.record_reg_fail(ip, &l, t0);
    }
    assert!(inner.reg_fail_throttled(ip, &l, t0));
    // 过一个恢复间隔，应重新攒够一次机会。
    let later = t0 + Duration::from_secs(300);
    assert!(!inner.reg_fail_throttled(ip, &l, later), "过了恢复间隔应放行一次");
}

#[test]
fn reg_fail_budget_is_per_ip() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    for _ in 0..5 {
        inner.record_reg_fail("9.9.9.9", &l, t0);
    }
    assert!(inner.reg_fail_throttled("9.9.9.9", &l, t0));
    assert!(!inner.reg_fail_throttled("8.8.8.8", &l, t0), "别的 IP 不受影响");
}

#[test]
fn idle_reg_fail_buckets_are_swept() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    inner.record_reg_fail("7.7.7.7", &l, t0);
    assert_eq!(inner.fail_buckets.len(), 1);
    let much_later =
        t0 + Duration::from_secs_f64(l.reg_fail_refill_secs * l.reg_fail_burst + 601.0);
    inner.sweep_reg_fails(&l, much_later);
    assert!(inner.fail_buckets.is_empty(), "长期无活动的失败桶应被清理");
}

fn push_entry(token: &str, env: &str, updated_at: u64) -> PushEntry {
    PushEntry {
        token: token.into(),
        platform: "ios".into(),
        env: env.into(),
        updated_at,
        notification_preferences: serde_json::json!({}),
    }
}

fn temp_push_path() -> std::path::PathBuf {
    std::env::temp_dir()
        .join(format!("dsh-directory-push-state-{}", uuid::Uuid::new_v4()))
        .join("push.jsonl")
}

#[tokio::test]
async fn push_tokens_survive_restart() {
    let token_path = temp_path();
    let push_path = temp_push_path();
    let l = limits(100, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &token_path, Some(&push_path)).unwrap();
    let instance_token = {
        let mut inner = state.inner.write().await;
        // 总控下线后兼容别名已删；写口统一按真实时间校验期限。
        let token = registered_token(inner.register("aaaaaaaa", 1, "addr".into(), tx(), None, now_secs(), &l));
        inner
            .upsert_push_token("aaaaaaaa", "phone", push_entry("t1", "production", 10), &l)
            .unwrap();
        token
    };
    drop(state);
    let state = AppState::open(l.clone(), &token_path, Some(&push_path)).unwrap();
    let inner = state.inner.read().await;
    assert!(inner.verify_write_token("aaaaaaaa", &instance_token));
    let targets = inner.push_targets_of("aaaaaaaa", "");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].1.token, "t1");
    assert_eq!(targets[0].1.env, "production");
}

#[tokio::test]
async fn dead_token_removal_survives_restart() {
    let token_path = temp_path();
    let push_path = temp_push_path();
    let l = limits(100, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &token_path, Some(&push_path)).unwrap();
    {
        let mut inner = state.inner.write().await;
        inner
            .upsert_push_token("aaaaaaaa", "phone", push_entry("t1", "production", 10), &l)
            .unwrap();
        // 只删登记时那一枚：期间手机换了新令牌，旧结论不能把新记录删掉。
        inner.delete_push_token_if_matches("aaaaaaaa", "phone", "stale");
        assert_eq!(inner.push_tokens.len(), 1);
        inner.delete_push_token_if_matches("aaaaaaaa", "phone", "t1");
        assert!(inner.push_tokens.is_empty());
    }
    drop(state);
    let state = AppState::open(l.clone(), &token_path, Some(&push_path)).unwrap();
    assert!(state.inner.read().await.push_tokens.is_empty());
}

#[tokio::test]
async fn push_env_follows_the_endpoint_that_answered() {
    let path = temp_path();
    let l = limits(100, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let mut inner = state.inner.write().await;
    inner
        .upsert_push_token("aaaaaaaa", "phone", push_entry("t1", "production", 10), &l)
        .unwrap();
    // 令牌已经换过了：旧那一发得出的环境结论作废。
    inner.set_push_env("aaaaaaaa", "phone", "old-token", "sandbox", &l).unwrap();
    assert_eq!(inner.push_tokens[&("aaaaaaaa".into(), "phone".into())].env, "production");
    inner.set_push_env("aaaaaaaa", "phone", "t1", "sandbox", &l).unwrap();
    assert_eq!(inner.push_tokens[&("aaaaaaaa".into(), "phone".into())].env, "sandbox");
}

#[tokio::test]
async fn push_targets_cover_all_devices_or_one() {
    let path = temp_path();
    let l = limits(100, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let mut inner = state.inner.write().await;
    inner
        .upsert_push_token("aaaaaaaa", "phone-1", push_entry("t1", "production", 10), &l)
        .unwrap();
    inner
        .upsert_push_token("aaaaaaaa", "phone-2", push_entry("t2", "production", 20), &l)
        .unwrap();
    inner
        .upsert_push_token("bbbbbbbb", "phone-1", push_entry("t3", "production", 30), &l)
        .unwrap();
    assert_eq!(inner.push_targets_of("aaaaaaaa", "").len(), 2);
    let one = inner.push_targets_of("aaaaaaaa", "phone-2");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].1.token, "t2");
    assert_eq!(inner.push_targets_of("aaaaaaaa", "phone-9").len(), 0);
}

#[tokio::test]
async fn push_rate_limit_is_per_instance() {
    let path = temp_path();
    let l = limits(100, 1000.0, 1000.0, 1000);
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let mut inner = state.inner.write().await;
    let mut allowed = 0;
    for _ in 0..100 {
        if inner.push_allowed("aaaaaaaa") {
            allowed += 1;
        }
    }
    assert_eq!(allowed, crate::push::PUSH_BURST as usize);
    assert!(inner.push_allowed("bbbbbbbb"), "别的实例不共用这个桶");
}

#[tokio::test]
async fn push_token_table_evicts_least_recently_updated() {
    let path = temp_path();
    let mut l = limits(100, 1000.0, 1000.0, 1000);
    l.max_push_tokens = 1;
    let state = AppState::open(l.clone(), &path, None).unwrap();
    let mut inner = state.inner.write().await;
    inner
        .upsert_push_token("aaaaaaaa", "phone-1", push_entry("t1", "production", 10), &l)
        .unwrap();
    inner
        .upsert_push_token("aaaaaaaa", "phone-2", push_entry("t2", "production", 20), &l)
        .unwrap();
    assert_eq!(inner.push_tokens.len(), 1);
    assert!(inner.push_tokens.contains_key(&("aaaaaaaa".into(), "phone-2".into())));
}

#[test]
fn conn_rate_rejects_eleventh_attempt_within_window() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    for i in 0..10 {
        assert!(
            !inner.take_conn_rate("1.2.3.4", &l, t0 + Duration::from_secs(i)),
            "第 {} 次握手应放行",
            i + 1
        );
    }
    assert!(
        inner.take_conn_rate("1.2.3.4", &l, t0 + Duration::from_secs(10)),
        "同一分钟第 11 次应被拒"
    );
}

#[test]
fn conn_rate_stays_banned_then_recovers() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    for _ in 0..10 {
        assert!(!inner.take_conn_rate("1.2.3.4", &l, t0));
    }
    let banned_at = t0 + Duration::from_secs(10);
    assert!(inner.take_conn_rate("1.2.3.4", &l, banned_at));
    assert!(
        inner.take_conn_rate("1.2.3.4", &l, banned_at + Duration::from_secs(299)),
        "封禁期内继续拒绝"
    );
    assert!(
        !inner.take_conn_rate("1.2.3.4", &l, banned_at + Duration::from_secs(300)),
        "5 分钟后应恢复"
    );
}

#[test]
fn conn_rate_window_resets_without_ban() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    for _ in 0..10 {
        assert!(!inner.take_conn_rate("2.3.4.5", &l, t0));
    }
    for i in 0..10 {
        assert!(!inner.take_conn_rate("2.3.4.5", &l, t0 + Duration::from_secs(60 + i)));
    }
    assert!(inner.take_conn_rate("2.3.4.5", &l, t0 + Duration::from_secs(70)));
}

#[test]
fn conn_rate_buckets_are_per_ip() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    for _ in 0..11 {
        let _ = inner.take_conn_rate("9.9.9.9", &l, t0);
    }
    assert!(inner.take_conn_rate("9.9.9.9", &l, t0));
    assert!(
        !inner.take_conn_rate("8.8.8.8", &l, t0),
        "别的 IP 不共用这份额度"
    );
}

#[test]
fn conn_rate_allows_unknown_ip() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    for i in 0..30 {
        assert!(
            !inner.take_conn_rate("unknown", &l, t0 + Duration::from_secs(i)),
            "取不到真实 IP 不应误伤"
        );
    }
    assert!(inner.conn_rate.is_empty(), "unknown 不建计数桶");
}

#[test]
fn idle_conn_rate_buckets_are_swept() {
    let l = limits(100, 1000.0, 1000.0, 1000);
    let mut inner = Inner::new(1000.0);
    let t0 = Instant::now();
    inner.take_conn_rate("7.7.7.7", &l, t0);
    assert_eq!(inner.conn_rate.len(), 1);
    let much_later = t0 + Duration::from_secs(
        (l.conn_rate_window_secs + l.conn_rate_ban_secs + 601) as u64,
    );
    inner.sweep_conn_rates(&l, much_later);
    assert!(inner.conn_rate.is_empty(), "长期无活动的频率桶应被清理");
}
