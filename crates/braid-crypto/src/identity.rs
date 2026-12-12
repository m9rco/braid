use std::fs;
use std::path::Path;

use braid_proto::NodeId;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("hex decode error: {0}")]
    Hex(#[from] hex::FromHexError),
    #[error("invalid key material: {0}")]
    InvalidKey(String),
    #[error("signature verification failed")]
    BadSignature,
    #[error("encryption/decryption failed: {0}")]
    Aead(String),
    #[error("certificate error: {0}")]
    Cert(String),
    #[error("token expired or not yet valid")]
    TokenExpired,
    #[error("pairing ticket error: {0}")]
    Pairing(String),
}

#[derive(Serialize, Deserialize)]
struct PersistedKeyFile {
    ed25519_secret_hex: String,
    x25519_secret_hex: String,
}

#[derive(Clone)]
pub struct NodeIdentity {
    signing_key: SigningKey,
    x25519_secret_bytes: Zeroizing<[u8; 32]>,
    node_id: NodeId,
}

impl NodeIdentity {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let x25519_secret = X25519Secret::random_from_rng(OsRng);
        let x25519_secret_bytes = Zeroizing::new(x25519_secret.to_bytes());
        let node_id = NodeId::from_public_key(signing_key.verifying_key().as_bytes());
        Self {
            signing_key,
            x25519_secret_bytes,
            node_id,
        }
    }

    pub fn load_or_generate(path: &Path) -> Result<Self, CryptoError> {
        if path.exists() {
            let raw = fs::read_to_string(path)?;
            let parsed: PersistedKeyFile = serde_json::from_str(&raw)?;
            let ed_bytes = hex::decode(parsed.ed25519_secret_hex)?;
            let x_bytes = hex::decode(parsed.x25519_secret_hex)?;
            if ed_bytes.len() != 32 || x_bytes.len() != 32 {
                return Err(CryptoError::InvalidKey("expected 32-byte keys".into()));
            }
            let mut ed_arr = [0u8; 32];
            ed_arr.copy_from_slice(&ed_bytes);
            let mut x_arr = [0u8; 32];
            x_arr.copy_from_slice(&x_bytes);
            let signing_key = SigningKey::from_bytes(&ed_arr);
            let node_id = NodeId::from_public_key(signing_key.verifying_key().as_bytes());
            Ok(Self {
                signing_key,
                x25519_secret_bytes: Zeroizing::new(x_arr),
                node_id,
            })
        } else {
            let id = Self::generate();
            id.save(path)?;
            Ok(id)
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), CryptoError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let payload = PersistedKeyFile {
            ed25519_secret_hex: hex::encode(self.signing_key.to_bytes()),
            x25519_secret_hex: hex::encode(*self.x25519_secret_bytes),
        };
        let serialized = serde_json::to_string_pretty(&payload)?;
        fs::write(path, serialized)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key().as_bytes())
    }

    pub fn x25519_secret(&self) -> X25519Secret {
        X25519Secret::from(*self.x25519_secret_bytes)
    }

    pub fn x25519_public(&self) -> X25519Public {
        X25519Public::from(&self.x25519_secret())
    }

    pub fn x25519_public_hex(&self) -> String {
        hex::encode(self.x25519_public().as_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing_key.sign(message).to_bytes().to_vec()
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign(message))
    }

    pub fn verify_hex(
        public_key_hex: &str,
        message: &[u8],
        signature_hex: &str,
    ) -> Result<NodeId, CryptoError> {
        let pk_bytes = hex::decode(public_key_hex)?;
        let sig_bytes = hex::decode(signature_hex)?;
        if pk_bytes.len() != 32 || sig_bytes.len() != 64 {
            return Err(CryptoError::InvalidKey("bad key or signature size".into()));
        }
        let mut pk_arr = [0u8; 32];
        pk_arr.copy_from_slice(&pk_bytes);
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_bytes);

        let vk = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify(message, &sig)
            .map_err(|_| CryptoError::BadSignature)?;
        Ok(NodeId::from_public_key(vk.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip_and_sign() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.json");
        let id1 = NodeIdentity::load_or_generate(&path).unwrap();
        let id2 = NodeIdentity::load_or_generate(&path).unwrap();
        assert_eq!(id1.node_id(), id2.node_id());
        assert_eq!(id1.x25519_public_hex(), id2.x25519_public_hex());

        let sig = id1.sign_hex(b"hello braid");
        let verified_id = NodeIdentity::verify_hex(&id1.public_key_hex(), b"hello braid", &sig)
            .unwrap();
        assert_eq!(verified_id, id1.node_id());
        assert!(NodeIdentity::verify_hex(&id1.public_key_hex(), b"tampered", &sig).is_err());
    }
}
