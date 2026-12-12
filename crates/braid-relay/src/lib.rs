use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use braid_crypto::NodeIdentity;
use braid_proto::{NodeId, RelayEnvelope, RelayFrame};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::Serialize;
use tokio::sync::{RwLock, mpsc};
use tower_http::cors::CorsLayer;
use tracing::{debug, info};

const MAX_OFFLINE_MAILBOX_PER_NODE: usize = 64;

#[derive(Default)]
pub struct RelayState {
    online: RwLock<HashMap<NodeId, mpsc::UnboundedSender<RelayEnvelope>>>,
    offline_mailbox: RwLock<HashMap<NodeId, VecDeque<RelayEnvelope>>>,
    forwarded_count: AtomicU64,
}

#[derive(Serialize)]
struct RelayStats {
    online_nodes: usize,
    queued_mailboxes: usize,
    total_forwarded_envelopes: u64,
    zero_knowledge: bool,
}

pub fn build_relay_router(state: Arc<RelayState>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { Json(serde_json::json!({"status":"ok","zero_knowledge":true})) }))
        .route("/stats", get(stats_handler))
        .route("/ws", get(ws_handler))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn stats_handler(State(state): State<Arc<RelayState>>) -> Json<RelayStats> {
    let online_nodes = state.online.read().await.len();
    let queued_mailboxes = state.offline_mailbox.read().await.len();
    Json(RelayStats {
        online_nodes,
        queued_mailboxes,
        total_forwarded_envelopes: state.forwarded_count.load(Ordering::Relaxed),
        zero_knowledge: true,
    })
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: Arc<RelayState>) {
    let (mut sender, mut receiver) = socket.split();

    // Step 1: Issue random challenge nonce
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let nonce_hex = hex::encode(nonce);
    let challenge = RelayFrame::Challenge {
        nonce_hex: nonce_hex.clone(),
    };
    if let Ok(json) = serde_json::to_string(&challenge) {
        if sender.send(Message::Text(json.into())).await.is_err() {
            return;
        }
    }

    // Step 2: Verify Ed25519 proof-of-possession
    let authed_node_id = match receiver.next().await {
        Some(Ok(Message::Text(txt))) => match serde_json::from_str::<RelayFrame>(&txt) {
            Ok(RelayFrame::Authenticate {
                node_id,
                public_key_hex,
                signature_hex,
            }) => match NodeIdentity::verify_hex(&public_key_hex, nonce_hex.as_bytes(), &signature_hex) {
                Ok(derived) if derived == node_id => Some(node_id),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    };

    let Some(node_id) = authed_node_id else {
        let reject = RelayFrame::Authenticated {
            ok: false,
            queued_messages: 0,
            error: Some("invalid Ed25519 signature".into()),
        };
        if let Ok(json) = serde_json::to_string(&reject) {
            let _ = sender.send(Message::Text(json.into())).await;
        }
        return;
    };

    // Drain any offline encrypted envelopes queued while this peer slept/roamed
    let queued = state
        .offline_mailbox
        .write()
        .await
        .remove(&node_id)
        .unwrap_or_default();
    let queued_count = queued.len();

    let (tx, mut rx) = mpsc::unbounded_channel::<RelayEnvelope>();
    state.online.write().await.insert(node_id, tx);
    info!(node = %node_id.short(), queued_count, "peer connected to zero-knowledge relay");

    let ack = RelayFrame::Authenticated {
        ok: true,
        queued_messages: queued_count,
        error: None,
    };
    if let Ok(json) = serde_json::to_string(&ack) {
        if sender.send(Message::Text(json.into())).await.is_err() {
            state.online.write().await.remove(&node_id);
            return;
        }
    }

    for env in queued {
        if let Ok(json) = serde_json::to_string(&RelayFrame::Forward { envelope: env }) {
            let _ = sender.send(Message::Text(json.into())).await;
        }
    }

    // Step 3: Blind ciphertext forwarding loop
    loop {
        tokio::select! {
            Some(env) = rx.recv() => {
                if let Ok(json) = serde_json::to_string(&RelayFrame::Forward { envelope: env }) {
                    if sender.send(Message::Text(json.into())).await.is_err() {
                        break;
                    }
                }
            }
            maybe_msg = receiver.next() => {
                match maybe_msg {
                    Some(Ok(Message::Text(txt))) => {
                        match serde_json::from_str::<RelayFrame>(&txt) {
                            Ok(RelayFrame::Forward { envelope }) => {
                                // Enforce sender authenticity so no peer can spoof `from`
                                if envelope.from != node_id {
                                    debug!(claimed = %envelope.from.short(), actual = %node_id.short(), "dropped spoofed envelope");
                                    continue;
                                }
                                let dest = envelope.to;
                                state.forwarded_count.fetch_add(1, Ordering::Relaxed);
                                let delivered = {
                                    let guard = state.online.read().await;
                                    if let Some(peer_tx) = guard.get(&dest) {
                                        peer_tx.send(envelope.clone()).is_ok()
                                    } else {
                                        false
                                    }
                                };
                                if !delivered {
                                    let mut mailboxes = state.offline_mailbox.write().await;
                                    let q = mailboxes.entry(dest).or_default();
                                    if q.len() >= MAX_OFFLINE_MAILBOX_PER_NODE {
                                        q.pop_front();
                                    }
                                    q.push_back(envelope);
                                }
                            }
                            Ok(RelayFrame::Ping) => {
                                if let Ok(pong) = serde_json::to_string(&RelayFrame::Pong) {
                                    let _ = sender.send(Message::Text(pong.into())).await;
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }

    state.online.write().await.remove(&node_id);
    debug!(node = %node_id.short(), "peer disconnected from relay");
}

pub async fn serve_relay(listener: tokio::net::TcpListener) -> anyhow::Result<()> {
    let state = Arc::new(RelayState::default());
    let app = build_relay_router(state);
    axum::serve(listener, app).await?;
    Ok(())
}
