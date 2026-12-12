use base64::Engine;
use braid_proto::{NodeId, TrustTier};
use chrono::{DateTime, Duration, Utc};
use qrcode::QrCode;
use qrcode::render::{svg, unicode};
use serde::{Deserialize, Serialize};

use crate::identity::{CryptoError, NodeIdentity};

/// Short-lived signed pairing ticket encoded into `braid://pair/<base64url>` and QR codes
/// for effortless Mac / Windows / iOS / Android onboarding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingTicket {
    pub issuer_node_id: NodeId,
    pub issuer_name: String,
    pub issuer_pubkey_hex: String,
    pub issuer_x25519_hex: String,
    pub zone: String,
    pub endpoints: Vec<String>,
    pub relay_url: Option<String>,
    pub default_trust_tier: TrustTier,
    pub expires_at: DateTime<Utc>,
    pub signature_hex: String,
}

#[derive(Serialize)]
struct PairingSigningPayload<'a> {
    issuer_node_id: NodeId,
    issuer_name: &'a str,
    issuer_pubkey_hex: &'a str,
    issuer_x25519_hex: &'a str,
    zone: &'a str,
    endpoints: &'a [String],
    relay_url: Option<&'a str>,
    default_trust_tier: TrustTier,
    expires_at: DateTime<Utc>,
}

impl PairingTicket {
    pub fn issue(
        identity: &NodeIdentity,
        issuer_name: impl Into<String>,
        zone: impl Into<String>,
        endpoints: Vec<String>,
        relay_url: Option<String>,
        default_trust_tier: TrustTier,
        ttl_secs: i64,
    ) -> Result<Self, CryptoError> {
        let issuer_name = issuer_name.into();
        let zone = zone.into();
        let expires_at = Utc::now() + Duration::seconds(ttl_secs);
        let issuer_pubkey_hex = identity.public_key_hex();
        let issuer_x25519_hex = identity.x25519_public_hex();

        let payload = PairingSigningPayload {
            issuer_node_id: identity.node_id(),
            issuer_name: &issuer_name,
            issuer_pubkey_hex: &issuer_pubkey_hex,
            issuer_x25519_hex: &issuer_x25519_hex,
            zone: &zone,
            endpoints: &endpoints,
            relay_url: relay_url.as_deref(),
            default_trust_tier,
            expires_at,
        };
        let bytes = serde_json::to_vec(&payload)?;
        let signature_hex = identity.sign_hex(&bytes);

        Ok(Self {
            issuer_node_id: identity.node_id(),
            issuer_name,
            issuer_pubkey_hex,
            issuer_x25519_hex,
            zone,
            endpoints,
            relay_url,
            default_trust_tier,
            expires_at,
            signature_hex,
        })
    }

    pub fn verify(&self) -> Result<(), CryptoError> {
        if Utc::now() > self.expires_at {
            return Err(CryptoError::TokenExpired);
        }
        let payload = PairingSigningPayload {
            issuer_node_id: self.issuer_node_id,
            issuer_name: &self.issuer_name,
            issuer_pubkey_hex: &self.issuer_pubkey_hex,
            issuer_x25519_hex: &self.issuer_x25519_hex,
            zone: &self.zone,
            endpoints: &self.endpoints,
            relay_url: self.relay_url.as_deref(),
            default_trust_tier: self.default_trust_tier,
            expires_at: self.expires_at,
        };
        let bytes = serde_json::to_vec(&payload)?;
        let derived_id =
            NodeIdentity::verify_hex(&self.issuer_pubkey_hex, &bytes, &self.signature_hex)?;
        if derived_id != self.issuer_node_id {
            return Err(CryptoError::BadSignature);
        }
        Ok(())
    }

    pub fn to_uri(&self) -> Result<String, CryptoError> {
        let json = serde_json::to_vec(self)?;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json);
        Ok(format!("braid://pair/{b64}"))
    }

    pub fn from_uri(uri: &str) -> Result<Self, CryptoError> {
        let encoded = uri
            .trim()
            .strip_prefix("braid://pair/")
            .ok_or_else(|| CryptoError::Pairing("expected braid://pair/... prefix".into()))?;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| CryptoError::Pairing(e.to_string()))?;
        let ticket: Self = serde_json::from_slice(&raw)?;
        ticket.verify()?;
        Ok(ticket)
    }

    /// Renders a compact Unicode QR code directly inside the terminal.
    pub fn render_terminal_qr(&self) -> Result<String, CryptoError> {
        let uri = self.to_uri()?;
        let code = QrCode::new(uri.as_bytes()).map_err(|e| CryptoError::Pairing(e.to_string()))?;
        Ok(code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .quiet_zone(true)
            .build())
    }

    /// Renders an SVG QR code suitable for embedding in the PWA / Web UI.
    pub fn render_svg_qr(&self) -> Result<String, CryptoError> {
        let uri = self.to_uri()?;
        let code = QrCode::new(uri.as_bytes()).map_err(|e| CryptoError::Pairing(e.to_string()))?;
        Ok(code
            .render::<svg::Color>()
            .min_dimensions(220, 220)
            .dark_color(svg::Color("#0f172a"))
            .light_color(svg::Color("#ffffff"))
            .build())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_uri_and_qr_roundtrip() {
        let id = NodeIdentity::generate();
        let ticket = PairingTicket::issue(
            &id,
            "work-mac",
            "home",
            vec!["192.0.2.10:7421".into()],
            Some("wss://relay.example.com/ws".into()),
            TrustTier::Owner,
            600,
        )
        .unwrap();
        let uri = ticket.to_uri().unwrap();
        let parsed = PairingTicket::from_uri(&uri).unwrap();
        assert_eq!(parsed.issuer_node_id, id.node_id());
        assert!(ticket.render_terminal_qr().unwrap().len() > 20);
        assert!(ticket.render_svg_qr().unwrap().contains("<svg"));
    }
}
