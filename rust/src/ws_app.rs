// 本次改动：升级前校验实例号与帧上限，出站改有界队列，鉴权只认读令牌。
// 本次改动：握手令牌优先走 Authorization 头，查询串只留作老客户端兼容，不再进访问日志。
//! APP 侧长连接（`/ws/app`）。 入站静默超时回收且不等待阻塞写端。
//!
//! APP 拿着插件转交的令牌连上来，可以查一次（`query`），也可以订阅（`watch`）——
//! 订阅后先给一份当前快照，之后只在载荷变化 / 设备掉线时才收到推送，平时一个字都不发。
//! 推送里是密文载荷，APP 用自己那份 HK 解。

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

use crate::model::{AppIn, AppOut, MAX_WS_MESSAGE_BYTES};
use crate::push::bearer;
use crate::state::{
    client_ip, ip_acquire, ip_has_room, ip_release, now_secs, snapshot, valid_instance_id,
    AppState, Tx, receive_ws, stop_writer, WS_IDLE_TIMEOUT, WS_PING_INTERVAL, WS_TX_CAPACITY,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppQuery {
    instance_id: String,
    /// 老客户端把令牌放在查询串里；新客户端走 Authorization 头，这里只作兜底。
    #[serde(default)]
    token: Option<String>,
}

pub async fn handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<AppState>,
    Query(query): Query<AppQuery>,
) -> Response {
    let ip = client_ip(&headers);
    if !ip_has_room(&state, &ip).await {
        return (StatusCode::TOO_MANY_REQUESTS, "too many connections").into_response();
    }
    // 实例号形状不对直接 400；读口只认读令牌，老记录那枚两用令牌仍放行。
    if !valid_instance_id(&query.instance_id) {
        return (StatusCode::BAD_REQUEST, "invalid instanceId").into_response();
    }
    let header_token = bearer(&headers);
    let token = if header_token.is_empty() {
        query.token.as_deref().unwrap_or("")
    } else {
        header_token.as_str()
    };
    let authorized = {
        let g = state.inner.read().await;
        g.verify_read_token(&query.instance_id, token)
    };
    if !authorized {
        return (StatusCode::UNAUTHORIZED, "invalid token").into_response();
    }
    let instance_id = query.instance_id;
    // 注册帧先整条收进内存才判大小是内存口子：在握手前就交给 axum 按上限裁。
    let ws = ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES);
    ws.on_upgrade(move |socket| handle(socket, state, instance_id, ip))
}

async fn handle(socket: WebSocket, state: AppState, instance_id: String, ip: String) {
    ip_acquire(&state, &ip).await;

    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Message>(WS_TX_CAPACITY);
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let closing = matches!(&msg, Message::Close(_));
            if sink.send(msg).await.is_err() || closing { break; }
        }
    });

    let watcher_id = {
        let mut g = state.inner.write().await;
        g.next_watcher += 1;
        g.next_watcher
    };
    let mut watching = false;
    // 这一条连接此刻有没有在等自检结果（有就在断开时把等待位摘掉）。
    let mut awaiting_diagnosis: Option<u64> = None;

    let mut last_received = tokio::time::Instant::now();
    loop {
        let msg = match receive_ws(&mut stream, &tx, &mut last_received, WS_PING_INTERVAL, WS_IDLE_TIMEOUT).await {
            Ok(message) => message,
            Err(_) => break,
        };
        let text = match msg {
            Message::Text(t) => t.to_string(),
            Message::Ping(p) => {
                if tx.try_send(Message::Pong(p)).is_err() {
                    break;
                }
                continue;
            }
            Message::Close(_) => break,
            _ => continue,
        };
        match serde_json::from_str::<AppIn>(&text) {
            Ok(AppIn::Query) => {
                let (online, payload) = snapshot(&state, &instance_id).await;
                if !send_snapshot(&tx, &instance_id, online, payload) {
                    break;
                }
            }
            Ok(AppIn::Watch) => {
                // 注册订阅、刷新关注时间、读取当前载荷，一次性在同一把写锁里完成。
                let (online, payload) = {
                    let mut g = state.inner.write().await;
                    let now = now_secs();
                    g.watchers
                        .entry(instance_id.clone())
                        .or_default()
                        .insert(watcher_id, tx.clone());
                    match g.devices.get_mut(&instance_id) {
                        Some(entry) => {
                            entry.last_app_interest = now;
                            (true, Some(entry.payload.clone()))
                        }
                        None => (false, None),
                    }
                };
                watching = true;
                if !send_snapshot(&tx, &instance_id, online, payload) {
                    break;
                }
            }
            Ok(AppIn::Unwatch) => {
                if watching {
                    let mut g = state.inner.write().await;
                    if let Some(m) = g.watchers.get_mut(&instance_id) {
                        m.remove(&watcher_id);
                        if m.is_empty() {
                            g.watchers.remove(&instance_id);
                        }
                    }
                    watching = false;
                }
            }
            Ok(AppIn::Ask) => {
                // 转达一次「请自检」：设备不在总控上就当场回一句 unavailable，
                // 让手机立刻能说「电脑那边没连上」，而不是干等超时。
                let (asker_id, delivered) = {
                    let mut g = state.inner.write().await;
                    g.next_watcher += 1;
                    let asker_id = g.next_watcher;
                    let delivered = g.ask_device(&instance_id, asker_id, tx.clone());
                    (asker_id, delivered)
                };
                let sent = if delivered {
                    awaiting_diagnosis = Some(asker_id);
                    send_json(&tx, &AppOut::Asked { instance_id: instance_id.clone() })
                } else {
                    send_json(
                        &tx,
                        &AppOut::DiagnosisUnavailable {
                            instance_id: instance_id.clone(),
                            reason: "device_offline".into(),
                        },
                    )
                };
                if !sent {
                    break;
                }
            }
            Err(_) => {
                if !send_json(&tx, &AppOut::Error { message: "bad message".into() }) {
                    break;
                }
            }
        }
    }

    if watching {
        let mut g = state.inner.write().await;
        if let Some(m) = g.watchers.get_mut(&instance_id) {
            m.remove(&watcher_id);
            if m.is_empty() {
                g.watchers.remove(&instance_id);
            }
        }
    }
    if let Some(asker_id) = awaiting_diagnosis {
        let mut g = state.inner.write().await;
        g.drop_diagnose_waiter(&instance_id, asker_id);
    }
    drop(tx);
    stop_writer(writer).await;
    ip_release(&state, &ip).await;
}

fn send_snapshot(tx: &Tx, instance_id: &str, online: bool, payload: Option<String>) -> bool {
    send_json(
        tx,
        &AppOut::Snapshot {
            instance_id: instance_id.to_string(),
            online,
            payload,
        },
    )
}

fn send_json(tx: &Tx, out: &AppOut) -> bool {
    if let Ok(payload) = serde_json::to_string(out) {
        tx.try_send(Message::Text(payload.into())).is_ok()
    } else {
        false
    }
}
