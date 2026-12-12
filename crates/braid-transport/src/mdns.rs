use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use anyhow::{Context, Result};
use braid_proto::NodeId;
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::sync::mpsc;
use tracing::{debug, warn};

pub const BRAID_MDNS_SERVICE: &str = "_braid._udp.local.";

#[derive(Debug, Clone)]
pub struct DiscoveredLanPeer {
    pub node_id: NodeId,
    pub display_name: String,
    pub zone: String,
    pub platform: String,
    pub addrs: Vec<SocketAddr>,
    pub http_port: u16,
}

/// Zero-config LAN peer advertiser and browser powered by pure-Rust `mdns-sd`.
pub struct LanDiscovery {
    daemon: ServiceDaemon,
    fullname: String,
}

impl LanDiscovery {
    pub fn start(
        node_id: NodeId,
        display_name: &str,
        zone: &str,
        platform: &str,
        quic_port: u16,
        http_port: u16,
    ) -> Result<(Self, mpsc::UnboundedReceiver<DiscoveredLanPeer>)> {
        let daemon = ServiceDaemon::new().context("create mDNS service daemon")?;
        let instance_name = format!("braid-{}", node_id.short());
        let host_label = format!("{}.local.", instance_name);

        let mut props = HashMap::new();
        props.insert("node_id".to_string(), node_id.to_hex());
        props.insert("name".to_string(), display_name.to_string());
        props.insert("zone".to_string(), zone.to_string());
        props.insert("platform".to_string(), platform.to_string());
        props.insert("http_port".to_string(), http_port.to_string());

        let service_info = ServiceInfo::new(
            BRAID_MDNS_SERVICE,
            &instance_name,
            &host_label,
            "",
            quic_port,
            Some(props),
        )
        .context("build mDNS ServiceInfo")?
        .enable_addr_auto();

        let fullname = service_info.get_fullname().to_string();
        daemon
            .register(service_info)
            .context("register mDNS service")?;

        let receiver = daemon
            .browse(BRAID_MDNS_SERVICE)
            .context("browse mDNS service")?;

        let (tx, rx) = mpsc::unbounded_channel();
        let own_id = node_id;

        std::thread::Builder::new()
            .name("braid-mdns-browser".into())
            .spawn(move || {
                while let Ok(event) = receiver.recv() {
                    if let ServiceEvent::ServiceResolved(info) = event {
                        let Some(peer_id_str) = info.get_property_val_str("node_id") else {
                            continue;
                        };
                        let Ok(peer_id) = NodeId::from_str(peer_id_str) else {
                            continue;
                        };
                        if peer_id == own_id {
                            continue;
                        }
                        let name = info
                            .get_property_val_str("name")
                            .unwrap_or("unknown")
                            .to_string();
                        let zone = info
                            .get_property_val_str("zone")
                            .unwrap_or("home")
                            .to_string();
                        let platform = info
                            .get_property_val_str("platform")
                            .unwrap_or("unknown")
                            .to_string();
                        let http_port = info
                            .get_property_val_str("http_port")
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(7420);
                        let port = info.get_port();
                        let addrs: Vec<SocketAddr> = info
                            .get_addresses()
                            .iter()
                            .copied()
                            .filter(|ip| match ip {
                                IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
                                IpAddr::V6(_) => false,
                            })
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect();

                        if !addrs.is_empty() {
                            debug!(peer = %peer_id.short(), ?addrs, "mDNS resolved LAN peer");
                            let _ = tx.send(DiscoveredLanPeer {
                                node_id: peer_id,
                                display_name: name,
                                zone,
                                platform,
                                addrs,
                                http_port,
                            });
                        }
                    }
                }
            })
            .context("spawn mDNS listener thread")?;

        Ok((Self { daemon, fullname }, rx))
    }

    pub fn shutdown(self) {
        if let Err(e) = self.daemon.unregister(&self.fullname) {
            warn!(error = %e, "mDNS unregister warning");
        }
        let _ = self.daemon.shutdown();
    }
}
