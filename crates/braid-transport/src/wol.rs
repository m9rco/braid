use std::net::UdpSocket;

use anyhow::{Context, Result, bail};

/// Parses a MAC address formatted as `AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`.
pub fn parse_mac_address(mac: &str) -> Result<[u8; 6]> {
    let cleaned = mac.trim().replace('-', ":");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 6 {
        bail!("invalid MAC address '{mac}': expected 6 octets");
    }
    let mut out = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        out[idx] = u8::from_str_radix(part, 16)
            .with_context(|| format!("invalid hex byte '{part}' in MAC '{mac}'"))?;
    }
    Ok(out)
}

/// Builds the 102-byte Wake-on-LAN L2 magic packet (`6 x 0xFF` + `16 x MAC`).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0u8; 102];
    packet[..6].fill(0xFF);
    for i in 0..16 {
        let offset = 6 + i * 6;
        packet[offset..offset + 6].copy_from_slice(&mac);
    }
    packet
}

/// Broadcasts a Wake-on-LAN magic packet on the local subnet so a sleeping desktop
/// (e.g. Home Windows GPU) wakes up when triggered from office or 5G mobile.
pub fn send_wake_on_lan(mac_str: &str, broadcast_addr: Option<&str>) -> Result<String> {
    let mac = parse_mac_address(mac_str)?;
    let packet = build_magic_packet(mac);
    let target = broadcast_addr.unwrap_or("255.255.255.255:9");

    let socket = UdpSocket::bind("0.0.0.0:0").context("bind UDP socket for WoL")?;
    socket
        .set_broadcast(true)
        .context("enable SO_BROADCAST for WoL")?;
    socket
        .send_to(&packet, target)
        .with_context(|| format!("send WoL magic packet to {target}"))?;

    Ok(format!("sent 102-byte WoL magic packet for {mac_str} to {target}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_packet_layout_is_valid() {
        let mac = parse_mac_address("AA:BB:CC:DD:EE:FF").unwrap();
        let pkt = build_magic_packet(mac);
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        assert_eq!(&pkt[6..12], &mac);
        assert_eq!(&pkt[96..102], &mac);
    }
}
