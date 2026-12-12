pub mod e2ee;
pub mod identity;
pub mod mtls;
pub mod pairing;
pub mod secret_guard;
pub mod ucan;

pub use e2ee::{open_relay_envelope, seal_relay_envelope};
pub use identity::{CryptoError, NodeIdentity};
pub use mtls::{
    BraidPeerVerifier, build_client_tls_config, build_server_tls_config, extract_node_id_from_der,
    generate_node_tls_cert, install_crypto_provider,
};
pub use pairing::PairingTicket;
pub use secret_guard::{SecretFinding, SecretGuard};
pub use ucan::{
    grant_allows, issue_capability_grant, issue_revocation, verify_capability_grant,
    verify_revocation,
};
