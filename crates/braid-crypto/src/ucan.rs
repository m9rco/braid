use braid_proto::{CapabilityGrant, NodeId, RevocationCertificate, TrustTier};
use chrono::{Duration, Utc};
use serde::Serialize;

use crate::identity::{CryptoError, NodeIdentity};

#[derive(Serialize)]
struct GrantSigningView<'a> {
    grant_id: &'a str,
    issuer: NodeId,
    issuer_pubkey_hex: &'a str,
    audience: NodeId,
    trust_tier: TrustTier,
    capabilities: &'a [String],
    not_before: chrono::DateTime<Utc>,
    expires_at: chrono::DateTime<Utc>,
}

#[derive(Serialize)]
struct RevocationSigningView<'a> {
    revoked_node_id: NodeId,
    issuer: NodeId,
    issuer_pubkey_hex: &'a str,
    reason: &'a str,
    revoked_at: chrono::DateTime<Utc>,
}

/// Issues a signed UCAN-style capability grant that any node can verify offline.
pub fn issue_capability_grant(
    issuer: &NodeIdentity,
    audience: NodeId,
    trust_tier: TrustTier,
    capabilities: Vec<String>,
    ttl_secs: i64,
) -> Result<CapabilityGrant, CryptoError> {
    let now = Utc::now();
    let expires_at = now + Duration::seconds(ttl_secs);
    let grant_id = format!(
        "grt_{}",
        hex::encode(&blake3::hash(format!("{}:{}:{}", issuer.node_id(), audience, now.timestamp_nanos_opt().unwrap_or(0)).as_bytes()).as_bytes()[..8])
    );
    let issuer_pubkey_hex = issuer.public_key_hex();

    let view = GrantSigningView {
        grant_id: &grant_id,
        issuer: issuer.node_id(),
        issuer_pubkey_hex: &issuer_pubkey_hex,
        audience,
        trust_tier,
        capabilities: &capabilities,
        not_before: now,
        expires_at,
    };
    let bytes = serde_json::to_vec(&view)?;
    let signature_hex = issuer.sign_hex(&bytes);

    Ok(CapabilityGrant {
        grant_id,
        issuer: issuer.node_id(),
        issuer_pubkey_hex,
        audience,
        trust_tier,
        capabilities,
        not_before: now,
        expires_at,
        signature_hex,
    })
}

pub fn verify_capability_grant(grant: &CapabilityGrant) -> Result<(), CryptoError> {
    let now = Utc::now();
    if now < grant.not_before || now > grant.expires_at {
        return Err(CryptoError::TokenExpired);
    }
    let view = GrantSigningView {
        grant_id: &grant.grant_id,
        issuer: grant.issuer,
        issuer_pubkey_hex: &grant.issuer_pubkey_hex,
        audience: grant.audience,
        trust_tier: grant.trust_tier,
        capabilities: &grant.capabilities,
        not_before: grant.not_before,
        expires_at: grant.expires_at,
    };
    let bytes = serde_json::to_vec(&view)?;
    let derived = NodeIdentity::verify_hex(&grant.issuer_pubkey_hex, &bytes, &grant.signature_hex)?;
    if derived != grant.issuer {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
}

/// Checks if a verified grant covers a requested capability (supports `*` and `prefix:*`).
pub fn grant_allows(grant: &CapabilityGrant, required: &str) -> bool {
    grant.capabilities.iter().any(|cap| {
        if cap == "*" || cap == required {
            return true;
        }
        if let Some(prefix) = cap.strip_suffix(":*") {
            return required.starts_with(prefix)
                && required[prefix.len()..].starts_with(':');
        }
        false
    })
}

pub fn issue_revocation(
    issuer: &NodeIdentity,
    revoked_node_id: NodeId,
    reason: impl Into<String>,
) -> Result<RevocationCertificate, CryptoError> {
    let reason = reason.into();
    let revoked_at = Utc::now();
    let issuer_pubkey_hex = issuer.public_key_hex();
    let view = RevocationSigningView {
        revoked_node_id,
        issuer: issuer.node_id(),
        issuer_pubkey_hex: &issuer_pubkey_hex,
        reason: &reason,
        revoked_at,
    };
    let bytes = serde_json::to_vec(&view)?;
    let signature_hex = issuer.sign_hex(&bytes);

    Ok(RevocationCertificate {
        revoked_node_id,
        issuer: issuer.node_id(),
        issuer_pubkey_hex,
        reason,
        revoked_at,
        signature_hex,
    })
}

pub fn verify_revocation(cert: &RevocationCertificate) -> Result<(), CryptoError> {
    let view = RevocationSigningView {
        revoked_node_id: cert.revoked_node_id,
        issuer: cert.issuer,
        issuer_pubkey_hex: &cert.issuer_pubkey_hex,
        reason: &cert.reason,
        revoked_at: cert.revoked_at,
    };
    let bytes = serde_json::to_vec(&view)?;
    let derived = NodeIdentity::verify_hex(&cert.issuer_pubkey_hex, &bytes, &cert.signature_hex)?;
    if derived != cert.issuer {
        return Err(CryptoError::BadSignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ucan_grant_and_revocation_verify() {
        let owner = NodeIdentity::generate();
        let cloud_gpu = NodeIdentity::generate();

        let grant = issue_capability_grant(
            &owner,
            cloud_gpu.node_id(),
            TrustTier::ComputeOnly,
            vec!["execute:inference".into(), "execute:sandbox:*".into()],
            3600,
        )
        .unwrap();

        verify_capability_grant(&grant).unwrap();
        assert!(grant_allows(&grant, "execute:inference"));
        assert!(grant_allows(&grant, "execute:sandbox:cargo"));
        assert!(!grant_allows(&grant, "memory:read"));

        let rev = issue_revocation(&owner, cloud_gpu.node_id(), "decommissioned").unwrap();
        verify_revocation(&rev).unwrap();
    }
}
