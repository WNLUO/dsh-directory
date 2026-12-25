// 本次改动：新增持久推送队列的恢复、幂等、TTL/上限、重排与永久失败用例。
use super::*;

fn temp_dir() -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("dsh-directory-push-queue-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn push(event_id: &str, device_id: &str) -> NewPush {
    NewPush {
        instance_id: "aaaaaaaa".into(),
        event_id: event_id.into(),
        device_id: device_id.into(),
        title: "完成".into(),
        body: "✓".into(),
        session_id: "sess-1".into(),
        workspace_id: "ws-1".into(),
        category: "dsh.done".into(),
        interaction: None,
    }
}

fn open_queue(path: &Path, max_items: usize, ttl_secs: u64) -> PushQueue {
    PushQueue::open_with(
        path,
        max_items,
        Duration::from_secs(ttl_secs),
        Duration::from_secs(DONE_TTL_SECS),
    )
    .unwrap()
}

/// 落盘重启恢复：发出去之前进程没了，重启后 due 还能取到同一条。
#[test]
fn pending_item_survives_restart() {
    let dir = temp_dir();
    let path = dir.join("queue.jsonl");
    let now = 1_000;
    {
        let mut queue = open_queue(&path, 10, 3600);
        let report = queue.enqueue(vec![push("evt-1", "phone-1")], now).unwrap();
        assert_eq!(report.queued, 1);
        assert_eq!(queue.len(), 1);
    }
    let queue = open_queue(&path, 10, 3600);
    assert_eq!(queue.len(), 1);
    let due = queue.due(now, 10);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].1.event_id, "evt-1");
    assert_eq!(due[0].1.device_id, "phone-1");
    assert_eq!(due[0].1.title, "完成");
    assert_eq!(due[0].1.attempts, 0);
    drop(queue);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 同一个 eventId 对同一台设备只入队一次；重启后仍然只算一次。
#[test]
fn same_event_id_is_deduplicated_per_device() {
    let dir = temp_dir();
    let path = dir.join("queue.jsonl");
    let now = 2_000;
    let mut queue = open_queue(&path, 10, 3600);
    assert_eq!(
        queue
            .enqueue(vec![push("evt-1", "phone-1")], now)
            .unwrap()
            .queued,
        1
    );
    let duplicate = queue.enqueue(vec![push("evt-1", "phone-1")], now).unwrap();
    assert_eq!(duplicate.queued, 0);
    assert_eq!(duplicate.duplicates, 1);
    assert_eq!(queue.len(), 1);
    drop(queue);

    let mut queue = open_queue(&path, 10, 3600);
    let duplicate = queue.enqueue(vec![push("evt-1", "phone-1")], now).unwrap();
    assert_eq!(duplicate.queued, 0);
    assert_eq!(duplicate.duplicates, 1);
    assert_eq!(queue.len(), 1);
    drop(queue);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 同一条事件对两台手机都要发：幂等键带 deviceId，不是只按事件去重。
#[test]
fn same_event_targets_every_device() {
    let dir = temp_dir();
    let path = dir.join("queue.jsonl");
    let mut queue = open_queue(&path, 10, 3600);
    let report = queue
        .enqueue(
            vec![push("evt-1", "phone-1"), push("evt-1", "phone-2")],
            3_000,
        )
        .unwrap();
    assert_eq!(report.queued, 2);
    assert_eq!(report.duplicates, 0);
    let due = queue.due(3_000, 10);
    assert_eq!(due.len(), 2);
    let mut devices: Vec<&str> = due
        .iter()
        .map(|(_, item)| item.device_id.as_str())
        .collect();
    devices.sort_unstable();
    assert_eq!(devices, vec!["phone-1", "phone-2"]);
    drop(queue);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// TTL 到期的未发项被清掉并留墓碑；队列到上限时淘汰最老的，条数始终有界。
#[test]
fn ttl_and_capacity_are_bounded() {
    let dir = temp_dir();
    let path = dir.join("queue.jsonl");
    {
        let mut queue = open_queue(&path, 10, 10);
        let now = 4_000;
        assert_eq!(
            queue
                .enqueue(vec![push("evt-ttl", "phone-1")], now)
                .unwrap()
                .queued,
            1
        );
        assert!(queue.due(now + 10, 10).is_empty(), "过期项不再是 due");
        assert_eq!(queue.expire(now + 10).unwrap(), 1);
        assert_eq!(queue.len(), 0);
    }

    let path = dir.join("capped.jsonl");
    {
        let mut queue = open_queue(&path, 2, 3600);
        let report = queue
            .enqueue(
                vec![
                    push("evt-1", "phone-1"),
                    push("evt-2", "phone-1"),
                    push("evt-3", "phone-1"),
                ],
                5_000,
            )
            .unwrap();
        assert_eq!(report.queued, 2, "一批新项自己顶破上限时只留两条");
        assert_eq!(report.evicted, 1);
        assert_eq!(queue.len(), 2);

        // 后来者挤掉最老的一条，队列还是两条。
        let report = queue
            .enqueue(vec![push("evt-4", "phone-1")], 5_100)
            .unwrap();
        assert_eq!(report.queued, 1);
        assert_eq!(report.evicted, 1);
        assert_eq!(queue.len(), 2);
        let due = queue.due(5_100, 10);
        assert_eq!(due.len(), 2);
        assert!(due.iter().any(|(_, item)| item.event_id == "evt-4"));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 可重试失败不删项：attempts 加一、nextAt 推后，重启后仍按重排时间接着发。
#[test]
fn retryable_failure_is_rescheduled_and_survives_restart() {
    let dir = temp_dir();
    let path = dir.join("queue.jsonl");
    let now = 6_000;
    {
        let mut queue = open_queue(&path, 10, 3600);
        queue.enqueue(vec![push("evt-1", "phone-1")], now).unwrap();
        let (key, item) = queue.due(now, 10).remove(0);
        assert_eq!(item.attempts, 0);
        assert!(queue
            .settle_retry(&key, now, Duration::from_secs(30))
            .unwrap());
        assert!(queue.due(now, 10).is_empty(), "没到 nextAt 不该重发");
        let due = queue.due(now + 30, 10);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1.attempts, 1);
    }
    let mut queue = open_queue(&path, 10, 3600);
    let due = queue.due(now + 30, 10);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].1.attempts, 1);
    assert_eq!(due[0].1.event_id, "evt-1");

    let (key, _) = queue.due(now + 30, 10).remove(0);
    assert!(queue
        .settle_retry(&key, now + 30, Duration::from_secs(60))
        .unwrap());
    let due = queue.due(now + 90, 10);
    assert_eq!(due[0].1.attempts, 2);
    drop(queue);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 永久失败记录原因后删项；同一事件之后再来不会重复入队。
#[test]
fn permanent_failure_is_recorded_and_removed() {
    let dir = temp_dir();
    let path = dir.join("queue.jsonl");
    let now = 7_000;
    {
        let mut queue = open_queue(&path, 10, 3600);
        queue
            .enqueue(vec![push("evt-bad", "phone-1")], now)
            .unwrap();
        let (key, _) = queue.due(now, 10).remove(0);
        assert!(queue.settle_done(&key, now, "invalid-token").unwrap());
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.done_len(), 1);
    }
    let raw = std::fs::read_to_string(&path).unwrap();
    assert!(
        raw.contains("invalid-token"),
        "永久失败原因要留在日志里：{raw}"
    );
    assert!(raw.contains("\"type\":\"done\""), "必须有删除记录：{raw}");

    let mut queue = open_queue(&path, 10, 3600);
    let report = queue
        .enqueue(vec![push("evt-bad", "phone-1")], now + 1)
        .unwrap();
    assert_eq!(report.queued, 0);
    assert_eq!(report.duplicates, 1);
    drop(queue);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 老宿主不带 eventId：保持老行为，每次都入队，不去重也不留墓碑。
#[test]
fn legacy_without_event_id_is_not_deduplicated() {
    let dir = temp_dir();
    let path = dir.join("queue.jsonl");
    let now = 8_000;
    let mut queue = open_queue(&path, 10, 3600);
    let report = queue
        .enqueue(vec![push("", "phone-1"), push("", "phone-1")], now)
        .unwrap();
    assert_eq!(report.queued, 2);
    assert_eq!(report.duplicates, 0);
    let due = queue.due(now, 10);
    assert_eq!(due.len(), 2);
    for (key, item) in due {
        assert!(item.event_id.is_empty());
        assert!(queue.settle_done(&key, now, "sent").unwrap());
    }
    assert_eq!(queue.len(), 0);
    assert_eq!(queue.done_len(), 0, "没有 eventId 就没有墓碑");

    let report = queue.enqueue(vec![push("", "phone-1")], now + 1).unwrap();
    assert_eq!(report.queued, 1, "同一个空 eventId 不能被当成重复");
    assert_eq!(queue.len(), 1);
    drop(queue);
    std::fs::remove_dir_all(&dir).unwrap();
}
