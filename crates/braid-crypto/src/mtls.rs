use std::collections::HashSet;
use std::sync::{Arc, Once, RwLock};

use braid_proto::NodeId;
use ed25519_dalek::VerifyingKey;
use ed25519_dalek::pkcs8::{DecodePublicKey, EncodePrivateKey};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, SanType};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::FromDer;

use crate::identity::{CryptoError, NodeIdentity};

static CRYPTO_INIT: Once = Once::new();

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[allow(deprecated)]
pub fn install_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub struct NodeTlsCert {
    pub cert_der: CertificateDer<'static>,
    pub key_der: PrivateKeyDer<'static>,
}

/// Generates a self-signed TLS 1.3 certificate embedding `urn:braid:node:<node_id>` in SAN URI.
pub fn generate_node_tls_cert(identity: &NodeIdentity) -> Result<NodeTlsCert, CryptoError> {
    let mut params = CertificateParams::new(vec!["braid.local".to_string()])
        .map_err(|e| CryptoError::Cert(e.to_string()))?;
    let mut dn = DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, identity.node_id().to_hex());
    params.distinguished_name = dn;
    params.subject_alt_names.push(SanType::URI(
        identity
            .node_id()
            .to_urn()
            .try_into()
            .map_err(|e: rcgen::Error| CryptoError::Cert(e.to_string()))?,
    ));

    // TLS CertificateVerify must prove possession of the paired identity key.
    let encoded = identity
        .signing_key()
        .to_pkcs8_der()
        .map_err(|e| CryptoError::Cert(e.to_string()))?;
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(encoded.as_bytes()),
        &rcgen::PKCS_ED25519,
    )
    .map_err(|e| CryptoError::Cert(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CryptoError::Cert(e.to_string()))?;

    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    Ok(NodeTlsCert { cert_der, key_der })
}

/// Derives the peer ID from its Ed25519 public key and checks the SAN URI.
pub fn extract_node_id_from_der(cert_der: &[u8]) -> Result<NodeId, CryptoError> {
    let (rest, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| CryptoError::Cert(e.to_string()))?;
    if !rest.is_empty() {
        return Err(CryptoError::Cert("trailing certificate data".into()));
    }
    let public_key = VerifyingKey::from_public_key_der(cert.public_key().raw)
        .map_err(|e| CryptoError::Cert(e.to_string()))?;
    let derived = NodeId::from_public_key(public_key.as_bytes());
    let san = cert
        .subject_alternative_name()
        .map_err(|e| CryptoError::Cert(e.to_string()))?
        .ok_or_else(|| CryptoError::Cert("missing subject alternative name".into()))?;
    let mut identities = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) if uri.starts_with("urn:braid:node:") => Some(*uri),
            _ => None,
        });
    if identities.next() != Some(derived.to_urn().as_str()) || identities.next().is_some() {
        return Err(CryptoError::Cert(
            "expected exactly one Braid SAN matching the Ed25519 key".into(),
        ));
    }
    Ok(derived)
}

/// Mutual TLS verifier enforcing peer revocation list and optional strict allowlist.
#[derive(Debug, Default)]
pub struct BraidPeerVerifier {
    /// When `strict_allowlist` is true, only paired `allowed_nodes` can connect.
    strict_allowlist: bool,
    allowed_nodes: RwLock<HashSet<NodeId>>,
    revoked_nodes: RwLock<HashSet<NodeId>>,
}

impl BraidPeerVerifier {
    pub fn new(strict_allowlist: bool) -> Arc<Self> {
        Arc::new(Self {
            strict_allowlist,
            allowed_nodes: RwLock::new(HashSet::new()),
            revoked_nodes: RwLock::new(HashSet::new()),
        })
    }

    pub fn allow_node(&self, node_id: NodeId) {
        if let Ok(mut guard) = self.allowed_nodes.write() {
            guard.insert(node_id);
        }
    }

    pub fn revoke_node(&self, node_id: NodeId) {
        if let Ok(mut guard) = self.revoked_nodes.write() {
            guard.insert(node_id);
        }
    }

    /// Recheck at delivery time as revocation may follow an earlier handshake.
    pub fn is_allowed(&self, node_id: NodeId) -> bool {
        let Ok(revoked) = self.revoked_nodes.read() else {
            return false;
        };
        !revoked.contains(&node_id)
            && (!self.strict_allowlist
                || self
                    .allowed_nodes
                    .read()
                    .is_ok_and(|allowed| allowed.contains(&node_id)))
    }

    fn verify_peer_cert(&self, cert: &CertificateDer<'_>) -> Result<(), TlsError> {
        let node_id = extract_node_id_from_der(cert.as_ref())
            .map_err(|e| TlsError::General(format!("invalid braid cert: {e}")))?;
        if !self.is_allowed(node_id) {
            return Err(TlsError::General(format!(
                "node {} is not authorized",
                node_id.short()
            )));
        }
        Ok(())
    }

    fn supported_schemes() -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

impl ServerCertVerifier for BraidPeerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.verify_peer_cert(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::supported_schemes()
    }
}

impl ClientCertVerifier for BraidPeerVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.verify_peer_cert(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &crypto_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        Self::supported_schemes()
    }
}

pub fn build_server_tls_config(
    identity: &NodeIdentity,
    verifier: Arc<BraidPeerVerifier>,
) -> Result<rustls::ServerConfig, CryptoError> {
    install_crypto_provider();
    let tls_cert = generate_node_tls_cert(identity)?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| CryptoError::Cert(e.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![tls_cert.cert_der], tls_cert.key_der)
        .map_err(|e| CryptoError::Cert(e.to_string()))?;
    cfg.alpn_protocols = vec![b"braid/1".to_vec()];
    Ok(cfg)
}

pub fn build_client_tls_config(
    identity: &NodeIdentity,
    verifier: Arc<BraidPeerVerifier>,
) -> Result<rustls::ClientConfig, CryptoError> {
    install_crypto_provider();
    let tls_cert = generate_node_tls_cert(identity)?;
    let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| CryptoError::Cert(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![tls_cert.cert_der], tls_cert.key_der)
        .map_err(|e| CryptoError::Cert(e.to_string()))?;
    cfg.alpn_protocols = vec![b"braid/1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_embeds_and_extracts_node_id() {
        let id = NodeIdentity::generate();
        let tls = generate_node_tls_cert(&id).unwrap();
        let extracted = extract_node_id_from_der(tls.cert_der.as_ref()).unwrap();
        assert_eq!(extracted, id.node_id());
    }

    #[test]
    fn rejects_san_claiming_a_different_ed25519_identity() {
        let id = NodeIdentity::generate();
        let mut params = CertificateParams::new(vec!["braid.local".to_string()]).unwrap();
        params
            .subject_alt_names
            .push(SanType::URI(id.node_id().to_urn().try_into().unwrap()));
        let unrelated = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = params.self_signed(&unrelated).unwrap();
        let verifier = BraidPeerVerifier::new(true);
        verifier.allow_node(id.node_id());
        assert!(verifier.verify_peer_cert(cert.der()).is_err());
    }

    #[test]
    fn revocation_overrides_pairing_in_both_modes() {
        let id = NodeIdentity::generate();
        let tls = generate_node_tls_cert(&id).unwrap();
        for strict in [true, false] {
            let verifier = BraidPeerVerifier::new(strict);
            assert_eq!(verifier.verify_peer_cert(&tls.cert_der).is_ok(), !strict);
            verifier.allow_node(id.node_id());
            assert!(verifier.verify_peer_cert(&tls.cert_der).is_ok());
            verifier.revoke_node(id.node_id());
            verifier.allow_node(id.node_id());
            assert!(!verifier.is_allowed(id.node_id()));
            assert!(verifier.verify_peer_cert(&tls.cert_der).is_err());
        }
    }
}
