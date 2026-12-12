use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use braid_crypto::{
    BraidPeerVerifier, NodeIdentity, build_client_tls_config, build_server_tls_config,
    extract_node_id_from_der, install_crypto_provider,
};
use braid_proto::{NodeId, WireMessage};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig};
use rustls_pki_types::CertificateDer;
use thiserror::Error;
use tokio::sync::{RwLock, mpsc, oneshot};
use tracing::{debug, warn};

const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024; // 32 MiB max frame

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("crypto error: {0}")]
    Crypto(#[from] braid_crypto::CryptoError),
    #[error("quic error: {0}")]
    Quic(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("peer {0} unreachable on all paths")]
    PeerUnreachable(String),
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
}

pub struct IncomingQuicMessage {
    pub from: NodeId,
    pub remote_addr: SocketAddr,
    pub message: WireMessage,
    pub reply_tx: oneshot::Sender<Option<WireMessage>>,
}

/// Mutual-TLS QUIC mesh node supporting multiplexed bidirectional RPC streams
/// and zero-overhead connection reuse.
#[derive(Clone)]
pub struct QuicMeshNode {
    endpoint: Endpoint,
    local_addr: SocketAddr,
    pool: Arc<RwLock<HashMap<NodeId, Connection>>>,
    incoming_tx: mpsc::UnboundedSender<IncomingQuicMessage>,
}

impl QuicMeshNode {
    pub fn bind(
        bind_addr: SocketAddr,
        identity: &NodeIdentity,
        verifier: Arc<BraidPeerVerifier>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<IncomingQuicMessage>), TransportError> {
        install_crypto_provider();

        let server_tls = build_server_tls_config(identity, verifier.clone())?;
        let quic_server_crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server_crypto));
        let mut transport = TransportConfig::default();
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.max_idle_timeout(Some(
            Duration::from_secs(45)
                .try_into()
                .expect("valid idle timeout"),
        ));
        let transport = Arc::new(transport);
        server_cfg.transport_config(transport.clone());

        let client_tls = build_client_tls_config(identity, verifier)?;
        let quic_client_crypto = QuicClientConfig::try_from(client_tls)
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let mut client_cfg = ClientConfig::new(Arc::new(quic_client_crypto));
        client_cfg.transport_config(transport);

        let mut endpoint = Endpoint::server(server_cfg, bind_addr)?;
        endpoint.set_default_client_config(client_cfg);
        let local_addr = endpoint.local_addr()?;

        let pool: Arc<RwLock<HashMap<NodeId, Connection>>> = Arc::new(RwLock::new(HashMap::new()));
        let (tx, rx) = mpsc::unbounded_channel();

        let accept_endpoint = endpoint.clone();
        let accept_pool = pool.clone();
        let accept_tx = tx.clone();
        tokio::spawn(async move {
            while let Some(incoming) = accept_endpoint.accept().await {
                let tx_clone = accept_tx.clone();
                let pool_clone = accept_pool.clone();
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(conn) => {
                            let Some(peer_id) = peer_node_id(&conn) else {
                                warn!("closing QUIC conn without verified NodeId");
                                conn.close(1u32.into(), b"missing node id");
                                return;
                            };
                            let remote_addr = conn.remote_address();
                            debug!(peer = %peer_id.short(), %remote_addr, "accepted QUIC mTLS connection");
                            pool_clone.write().await.insert(peer_id, conn.clone());
                            serve_connection(peer_id, remote_addr, conn, tx_clone).await;
                        }
                        Err(e) => {
                            debug!(error = %e, "incoming QUIC handshake failed");
                        }
                    }
                });
            }
        });

        Ok((
            Self {
                endpoint,
                local_addr,
                pool,
                incoming_tx: tx,
            },
            rx,
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn connect(&self, addr: SocketAddr) -> Result<(NodeId, Connection, u32), TransportError> {
        let start = Instant::now();
        let connecting = self
            .endpoint
            .connect(addr, "braid.local")
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let conn = tokio::time::timeout(Duration::from_millis(1500), connecting)
            .await
            .map_err(|_| TransportError::Quic(format!("connect timeout to {addr}")))?
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let rtt_ms = start.elapsed().as_millis().max(1) as u32;
        let peer_id = peer_node_id(&conn)
            .ok_or_else(|| TransportError::Quic("peer cert missing NodeId".into()))?;
        self.pool.write().await.insert(peer_id, conn.clone());
        // Spawn full-duplex server loop on outbound connections too so the peer
        // can reuse the same QUIC connection to push replies/events back.
        tokio::spawn(serve_connection(
            peer_id,
            addr,
            conn.clone(),
            self.incoming_tx.clone(),
        ));
        Ok((peer_id, conn, rtt_ms))
    }

    /// Sends a `WireMessage` over an existing or newly opened QUIC connection and awaits an optional reply.
    pub async fn request(
        &self,
        peer_id: Option<NodeId>,
        addr: SocketAddr,
        msg: &WireMessage,
    ) -> Result<(NodeId, Option<WireMessage>, u32), TransportError> {
        let start = Instant::now();
        let (resolved_id, conn) = if let Some(pid) = peer_id {
            // Drop the read lock before connect() updates the same pool.
            let cached = self.pool.read().await.get(&pid).cloned();
            if let Some(existing) = cached {
                if existing.close_reason().is_none() {
                    (pid, existing)
                } else {
                    let (id, c, _) = self.connect(addr).await?;
                    (id, c)
                }
            } else {
                let (id, c, _) = self.connect(addr).await?;
                (id, c)
            }
        } else {
            let (id, c, _) = self.connect(addr).await?;
            (id, c)
        };

        if peer_id.is_some_and(|expected| expected != resolved_id) {
            return Err(TransportError::Quic("unexpected peer identity".into()));
        }
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        write_framed(&mut send, msg).await?;
        send.finish()
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        let reply = read_framed_optional(&mut recv).await?;
        let rtt_ms = start.elapsed().as_millis().max(1) as u32;
        Ok((resolved_id, reply, rtt_ms))
    }

    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
    }
}

fn peer_node_id(conn: &Connection) -> Option<NodeId> {
    let identity = conn.peer_identity()?;
    let certs = identity.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    let first = certs.first()?;
    extract_node_id_from_der(first.as_ref()).ok()
}

async fn serve_connection(
    peer_id: NodeId,
    remote_addr: SocketAddr,
    conn: Connection,
    tx: mpsc::UnboundedSender<IncomingQuicMessage>,
) {
    loop {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            break;
        };
        let tx_clone = tx.clone();
        tokio::spawn(async move {
            match read_framed_optional(&mut recv).await {
                Ok(Some(msg)) => {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    if tx_clone
                        .send(IncomingQuicMessage {
                            from: peer_id,
                            remote_addr,
                            message: msg,
                            reply_tx,
                        })
                        .is_ok()
                    {
                        if let Ok(Some(reply_msg)) =
                            tokio::time::timeout(Duration::from_secs(30), reply_rx).await
                                .unwrap_or(Ok(None))
                        {
                            let _ = write_framed(&mut send, &reply_msg).await;
                        }
                    }
                    let _ = send.finish();
                }
                Ok(None) => {}
                Err(e) => {
                    debug!(peer = %peer_id.short(), error = %e, "failed reading QUIC stream frame");
                }
            }
        });
    }
}

async fn write_framed(send: &mut quinn::SendStream, msg: &WireMessage) -> Result<(), TransportError> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge(bytes.len()));
    }
    let len_prefix = (bytes.len() as u32).to_be_bytes();
    send.write_all(&len_prefix)
        .await
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    send.write_all(&bytes)
        .await
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    Ok(())
}

async fn read_framed_optional(
    recv: &mut quinn::RecvStream,
) -> Result<Option<WireMessage>, TransportError> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None),
        Err(e) => return Err(TransportError::Quic(e.to_string())),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    let msg: WireMessage = serde_json::from_slice(&payload)?;
    Ok(Some(msg))
}
