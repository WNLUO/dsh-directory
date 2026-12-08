// 本次改动：握手前按 IP 限制连接频率，超限直接回 429，不进入注册流程。
// 本次改动：升级前校验实例号与帧上限，出站改有界队列，注册收读写令牌并顶掉旧连接。
//! 设备侧长连接：注册令牌持久成功后才回执并发布在线地址。 入站静默超时回收且不等待阻塞写端。
//! 被容量淘汰的设备由这里补广播离线，订阅方不会停在旧地址。
//!
//! 未授权注册按来源 IP 限流：额度耗尽后，同一 IP 的握手在升级前就被 429，不进注册流程。
//!
//! 设备（插件宿主）主动连上来，报 `instanceId` 与一份**加密载荷**（全部连接地址封在里面，
//! 总控不解析）；连接一断，这台就算离线，订阅它的 APP 会收到一条离线事件。载荷没变化时
//! 这里不发任何主动消息，链路保持静默。

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;

use crate::model::{DeviceIn, DeviceOut, MAX_PAYLOAD_BYTES, MAX_WS_MESSAGE_BYTES};
use crate::state::{
    broadcast_offline, broadcast_update, client_ip, conn_rate_take, ip_acquire, ip_has_room,
    ip_release, now_secs, record_reg_fail, reg_fail_throttled, valid_instance_id, AppState,
    RegisterOutcome, Tx, receive_ws, stop_writer, WS_IDLE_TIMEOUT, WS_PING_INTERVAL,
    WS_TX_CAPACITY,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceQuery {
    instance_id: String,
    /// 这台设备上次注册时拿到的令牌。首次注册为空；之后重连/覆盖必须带上同一枚（防冒充）。
    #[serde(default)]
    token: Option<String>,
}

pub async fn handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<AppState>,
    Query(query): Query<DeviceQuery>,
) -> Response {
    let ip = client_ip(&headers);
    // 按 IP 限制握手频率：一分钟超过阈值就封五分钟，升级前直接 429，不进注册。
    if conn_rate_take(&state, &ip).await {
        return (StatusCode::TOO_MANY_REQUESTS, "too many connections from this IP").into_response();
    }
    // 未授权注册刷太多次的 IP 先在握手阶段挡掉，省得每次都建连接再断。
    if reg_fail_throttled(&state, &ip).await {
        return (StatusCode::TOO_MANY_REQUESTS, "too many failed registrations").into_response();
    }
    if !ip_has_room(&state, &ip).await {
        return (StatusCode::TOO_MANY_REQUESTS, "too many connections").into_response();
    }
    let DeviceQuery { instance_id, token } = query;
    // 实例号形状不对直接在升级前挡掉，别让它刷进令牌表。
    if !valid_instance_id(&instance_id) {
        return (StatusCode::BAD_REQUEST, "invalid instanceId").into_response();
    }
    // 注册帧先整条收进内存才判大小是内存口子：在握手前就交给 axum 按上限裁。
    let ws = ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES);
    ws.on_upgrade(move |socket| handle(socket, state, instance_id, ip, token))
}

async fn handle(
    socket: WebSocket,
    state: AppState,
    instance_id: String,
    ip: String,
    provided_token: Option<String>,
) {
    ip_acquire(&state, &ip).await;
    let started = std::time::Instant::now();

    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Message>(WS_TX_CAPACITY);
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let closing = matches!(&msg, Message::Close(_));
            if sink.send(msg).await.is_err() || closing { break; }
        }
    });

    let conn_id = {
        let mut g = state.inner.write().await;
        g.next_conn += 1;
        g.next_conn
    };
    let mut registered = false;
    #[allow(unused_assignments)]
    let mut reason: &'static str = "closed";

    let mut last_received = tokio::time::Instant::now();
    loop {
        let msg = match receive_ws(&mut stream, &tx, &mut last_received, WS_PING_INTERVAL, WS_IDLE_TIMEOUT).await {
            Ok(message) => message,
            Err(why) => { reason = why; break; }
        };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Ping(p) => {
                if tx.try_send(Message::Pong(p)).is_err() {
                    reason = "queue_full";
                    break;
                }
                continue;
            }
            Message::Close(_) => {
                reason = "client_close";
                break;
            }
            _ => continue,
        };
        match serde_json::from_str::<DeviceIn>(&text) {
            Ok(DeviceIn::Register { payload }) => {
                if payload.len() > MAX_PAYLOAD_BYTES {
                    send_json(&tx, &DeviceOut::Error { message: "payload too large".into() });
                    reason = "payload_too_large";
                    break;
                }
                let now = now_secs();
                let limits = state.limits.clone();
                let had_existing = {
                    let g = state.inner.read().await;
                    g.devices.contains_key(&instance_id)
                };
                let outcome = {
                    let mut g = state.inner.write().await;
                    g.register(
                        &instance_id,
                        conn_id,
                        payload.clone(),
                        tx.clone(),
                        provided_token.as_deref(),
                        now,
                        &limits,
                    )
                };
                match outcome {
                    RegisterOutcome::Ok { token, read_token, evicted, superseded: old_control } => {
                        for (evicted_id, control) in evicted {
                            let _ = control.try_send(Message::Close(None));
                            broadcast_offline(&state, &evicted_id).await;
                        }
                        // 同号被新连接顶掉：只让旧宿主立刻断开重连，不发离线。
                        if let Some(control) = old_control {
                            let _ = control.try_send(Message::Close(None));
                        }
                        if !send_json(
                            &tx,
                            &DeviceOut::Registered {
                                instance_id: instance_id.clone(),
                                token,
                                read_token,
                            },
                        ) {
                            reason = "queue_full";
                            break;
                        }
                        broadcast_update(&state, &instance_id, &payload).await;
                        registered = true;
                        eprintln!(
                            "diag register id={} ip={} outcome=ok replaced={} token={}",
                            instance_id,
                            ip,
                            had_existing,
                            provided_token.is_some()
                        );
                    }
                    RegisterOutcome::RateLimited => {
                        eprintln!("diag register id={} ip={} outcome=rate_limited", instance_id, ip);
                        send_json(&tx, &DeviceOut::Error { message: "rate limited, retry later".into() });
                        reason = "rate_limited";
                        break;
                    }
                    RegisterOutcome::Full => {
                        eprintln!("diag register id={} ip={} outcome=server_full", instance_id, ip);
                        send_json(&tx, &DeviceOut::Error { message: "server busy, retry later".into() });
                        reason = "server_full";
                        break;
                    }
                    RegisterOutcome::StorageUnavailable => {
                        send_json(&tx, &DeviceOut::Error { message: "server busy, retry later".into() });
                        reason = "token_store_unavailable";
                        break;
                    }
                    RegisterOutcome::InvalidInstanceId => {
                        send_json(&tx, &DeviceOut::Error { message: "bad instanceId".into() });
                        reason = "invalid_instance_id";
                        break;
                    }
                    RegisterOutcome::Unauthorized => {
                        // 扣该 IP 一次未授权额度；连续刷到额度耗尽，后续握手直接被 429。
                        record_reg_fail(&state, &ip).await;
                        eprintln!(
                            "diag register id={} ip={} outcome=unauthorized token={}",
                            instance_id,
                            ip,
                            provided_token.is_some()
                        );
                        // 明确的「身份冲突」而不是笼统的 unauthorized：这个 id 已经有别的令牌在用了
                        // （同一 instanceId 被多台机器/多进程共用，或本机令牌丢了）。客户端据此走
                        // 「换身份或长退避」而不是当成一次性网络错误重试。
                        send_json(&tx, &DeviceOut::Error { message: "identity_conflict".into() });
                        reason = "unauthorized";
                        break;
                    }
                }
            }
            Ok(DeviceIn::Update { payload }) => {
                if !registered {
                    if !send_json(&tx, &DeviceOut::Error { message: "send register first".into() }) {
                        reason = "queue_full";
                        break;
                    }
                    continue;
                }
                if payload.len() > MAX_PAYLOAD_BYTES {
                    if !send_json(&tx, &DeviceOut::Error { message: "payload too large".into() }) {
                        reason = "queue_full";
                        break;
                    }
                    continue;
                }
                let owned = {
                    let mut g = state.inner.write().await;
                    match g.devices.get_mut(&instance_id) {
                        Some(entry) if entry.conn_id == conn_id => {
                            entry.payload = payload.clone();
                            true
                        }
                        _ => false,
                    }
                };
                if owned {
                    if !send_json(&tx, &DeviceOut::Updated) {
                        reason = "queue_full";
                        break;
                    }
                    broadcast_update(&state, &instance_id, &payload).await;
                } else {
                    // 记录已被淘汰 / 换了一条连接：让设备重新注册。
                    if !send_json(&tx, &DeviceOut::Error { message: "send register first".into() }) {
                        reason = "queue_full";
                        break;
                    }
                }
            }
            Ok(DeviceIn::Answer { payload }) => {
                if !registered {
                    if !send_json(&tx, &DeviceOut::Error { message: "send register first".into() }) {
                        reason = "queue_full";
                        break;
                    }
                    continue;
                }
                if payload.len() > MAX_PAYLOAD_BYTES {
                    if !send_json(&tx, &DeviceOut::Error { message: "payload too large".into() }) {
                        reason = "queue_full";
                        break;
                    }
                    continue;
                }
                // 只转给此刻在等这份答案的那一条 APP 连接；没人等就丢掉（对方关了弹窗）。
                // 不回执：设备侧没有「对方收到没有」可做，重发一份也没有意义。
                let _ = {
                    let mut g = state.inner.write().await;
                    g.answer_diagnosis(&instance_id, conn_id, payload)
                };
            }
            Err(_) => {
                if !send_json(&tx, &DeviceOut::Error { message: "bad message".into() }) {
                    reason = "queue_full";
                    break;
                }
            }
        }
    }

    // 连接结束：只有「登记这条记录的仍是当前连接」时才删除并广播离线，避免重连竞态里
    // 旧连接把新记录清掉。
    let (_, superseded) = {
        let mut g = state.inner.write().await;
        g.disconnect_device(&instance_id, conn_id, registered)
    };
    drop(tx);
    stop_writer(writer).await;
    eprintln!(
        "diag conn_end id={} ip={} dur_ms={} registered={} superseded={} reason={}",
        instance_id,
        ip,
        started.elapsed().as_millis(),
        registered,
        superseded,
        if superseded { "superseded" } else { reason }
    );
    ip_release(&state, &ip).await;
}

fn send_json(tx: &Tx, out: &DeviceOut) -> bool {
    if let Ok(payload) = serde_json::to_string(out) {
        tx.try_send(Message::Text(payload.into())).is_ok()
    } else {
        false
    }
}
