use std::time::Duration;

use anyhow::{Context, Result};
use braid_crypto::{NodeIdentity, open_relay_envelope, seal_relay_envelope};
use braid_proto::{NodeId, RelayFrame, WireMessage};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, info, warn};

/// End-to-end encrypted WebSocket relay client (`Tier 2: Relayed`).
/// Automatically reconnects, authenticates via Ed25519 challenge-response,
/// and guarantees that the relay server never sees plaintext payloads.
#[derive(Clone)]
pub struct RelayClient {
    identity: NodeIdentity,
    relay_url: String,
    outbound_tx: mpsc::UnboundedSender<RelayFrame>,
}

impl RelayClient {
    pub fn spawn(
        identity: NodeIdentity,
        relay_url: String,
    ) -> (Self, mpsc::UnboundedReceiver<(NodeId, WireMessage)>) {
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<RelayFrame>();
        let (incoming_tx, incoming_rx) = mpsc::unbounded_channel::<(NodeId, WireMessage)>();

        let loop_id = identity.clone();
        let loop_url = relay_url.clone();

        tokio::spawn(async move {
            loop {
                info!(relay = %loop_url, "connecting to zero-knowledge braid-relay");
                match connect_async(&loop_url).await {
                    Ok((ws_stream, _)) => {
                        let (mut write, mut read) = ws_stream.split();

                        // Wait for Challenge frame from relay
                        let authed = match read.next().await {
                            Some(Ok(Message::Text(txt))) => {
                                match serde_json::from_str::<RelayFrame>(&txt) {
                                    Ok(RelayFrame::Challenge { nonce_hex }) => {
                                        let sig = loop_id.sign_hex(nonce_hex.as_bytes());
                                        let auth = RelayFrame::Authenticate {
                                            node_id: loop_id.node_id(),
                                            public_key_hex: loop_id.public_key_hex(),
                                            signature_hex: sig,
                                        };
                                        if let Ok(json) = serde_json::to_string(&auth) {
                                            let _ = write.send(Message::Text(json.into())).await;
                                        }
                                        matches!(
                                            read.next().await,
                                            Some(Ok(Message::Text(resp)))
                                                if matches!(
                                                    serde_json::from_str::<RelayFrame>(&resp),
                                                    Ok(RelayFrame::Authenticated { ok: true, .. })
                                                )
                                        )
                                    }
                                    _ => false,
                                }
                            }
                            _ => false,
                        };

                        if !authed {
                            warn!(relay = %loop_url, "relay authentication failed, retrying");
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            continue;
                        }
                        info!(relay = %loop_url, node = %loop_id.node_id().short(), "authenticated with braid-relay");

                        loop {
                            tokio::select! {
                                Some(frame) = outbound_rx.recv() => {
                                    if let Ok(json) = serde_json::to_string(&frame) {
                                        if write.send(Message::Text(json.into())).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                maybe_msg = read.next() => {
                                    match maybe_msg {
                                        Some(Ok(Message::Text(txt))) => {
                                            match serde_json::from_str::<RelayFrame>(&txt) {
                                                Ok(RelayFrame::Forward { envelope }) => {
                                                    match open_relay_envelope(&loop_id, &envelope) {
                                                        Ok(wire_msg) => {
                                                            let _ = incoming_tx.send((envelope.from, wire_msg));
                                                        }
                                                        Err(e) => {
                                                            warn!(from = %envelope.from.short(), error = %e, "failed decrypting E2EE relay envelope");
                                                        }
                                                    }
                                                }
                                                Ok(RelayFrame::Ping) => {
                                                    if let Ok(pong) = serde_json::to_string(&RelayFrame::Pong) {
                                                        let _ = write.send(Message::Text(pong.into())).await;
                                                    }
                                                }
                                                _ => {}
                                            }
                                        }
                                        Some(Ok(Message::Close(_))) | None => break,
                                        Some(Err(e)) => {
                                            debug!(error = %e, "relay websocket error");
                                            break;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        debug!(relay = %loop_url, error = %e, "relay connect failed");
                    }
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });

        (
            Self {
                identity,
                relay_url,
                outbound_tx,
            },
            incoming_rx,
        )
    }

    pub fn relay_url(&self) -> &str {
        &self.relay_url
    }

    pub fn send_e2ee(
        &self,
        recipient: NodeId,
        recipient_x25519_hex: &str,
        msg: &WireMessage,
    ) -> Result<()> {
        let envelope = seal_relay_envelope(&self.identity, recipient, recipient_x25519_hex, msg)
            .context("seal E2EE relay envelope")?;
        self.outbound_tx
            .send(RelayFrame::Forward { envelope })
            .map_err(|_| anyhow::anyhow!("relay channel closed"))
    }
}
