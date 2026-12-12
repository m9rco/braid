use base64::Engine;
use braid_proto::{NodeId, RelayEnvelope, WireMessage};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use chrono::Utc;
use rand::RngCore;
use rand::rngs::OsRng;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519Public};

use crate::identity::{CryptoError, NodeIdentity};

fn derive_aead_key(shared_secret: &[u8; 32], from: NodeId, to: NodeId) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("braid-relay-e2ee-v1");
    hasher.update(shared_secret);
    hasher.update(from.as_bytes());
    hasher.update(to.as_bytes());
    *hasher.finalize().as_bytes()
}

// The non-UTF-8 domain prefix separates this transcript from text-based
// relay login challenges. Field order is part of the wire protocol.
fn envelope_transcript(env: &RelayEnvelope) -> Result<Vec<u8>, CryptoError> {
    let mut bytes = b"\xffbraid-relay-envelope-v1\0".to_vec();
    serde_json::to_writer(
        &mut bytes,
        &(
            env.from,
            env.to,
            &env.sender_ed25519_hex,
            &env.ephemeral_x25519_hex,
            &env.nonce_hex,
            &env.ciphertext_b64,
            env.sent_at,
        ),
    )?;
    Ok(bytes)
}

/// Seals a `WireMessage` with X25519 + ChaCha20-Poly1305 and signs the envelope.
pub fn seal_relay_envelope(
    sender: &NodeIdentity,
    recipient: NodeId,
    recipient_x25519_hex: &str,
    msg: &WireMessage,
) -> Result<RelayEnvelope, CryptoError> {
    let recip_bytes = hex::decode(recipient_x25519_hex)?;
    if recip_bytes.len() != 32 {
        return Err(CryptoError::InvalidKey(
            "invalid recipient x25519 key".into(),
        ));
    }
    let mut recip_arr = [0u8; 32];
    recip_arr.copy_from_slice(&recip_bytes);
    let recip_pub = X25519Public::from(recip_arr);

    let eph_secret = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = X25519Public::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&recip_pub);

    let key_bytes = derive_aead_key(shared.as_bytes(), sender.node_id(), recipient);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext = serde_json::to_vec(msg)?;
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(sender.node_id().as_bytes());
    aad.extend_from_slice(recipient.as_bytes());

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| CryptoError::Aead(e.to_string()))?;

    let mut envelope = RelayEnvelope {
        from: sender.node_id(),
        to: recipient,
        sender_ed25519_hex: sender.public_key_hex(),
        ephemeral_x25519_hex: hex::encode(eph_pub.as_bytes()),
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_b64: base64::engine::general_purpose::STANDARD.encode(ciphertext),
        sent_at: Utc::now(),
        signature_hex: String::new(),
    };
    envelope.signature_hex = sender.sign_hex(&envelope_transcript(&envelope)?);
    Ok(envelope)
}

/// Opens and authenticates an end-to-end encrypted `RelayEnvelope`.
pub fn open_relay_envelope(
    recipient: &NodeIdentity,
    envelope: &RelayEnvelope,
) -> Result<WireMessage, CryptoError> {
    if envelope.to != recipient.node_id() {
        return Err(CryptoError::Aead("envelope recipient mismatch".into()));
    }
    let signer = NodeIdentity::verify_hex(
        &envelope.sender_ed25519_hex,
        &envelope_transcript(envelope)?,
        &envelope.signature_hex,
    )?;
    if signer != envelope.from {
        return Err(CryptoError::BadSignature);
    }
    let eph_bytes = hex::decode(&envelope.ephemeral_x25519_hex)?;
    if eph_bytes.len() != 32 {
        return Err(CryptoError::InvalidKey("invalid ephemeral key".into()));
    }
    let mut eph_arr = [0u8; 32];
    eph_arr.copy_from_slice(&eph_bytes);
    let eph_pub = X25519Public::from(eph_arr);

    let nonce_bytes = hex::decode(&envelope.nonce_hex)?;
    if nonce_bytes.len() != 12 {
        return Err(CryptoError::Aead("invalid nonce length".into()));
    }
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| CryptoError::Aead(e.to_string()))?;

    let shared = recipient.x25519_secret().diffie_hellman(&eph_pub);
    let key_bytes = derive_aead_key(shared.as_bytes(), envelope.from, envelope.to);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));

    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(envelope.from.as_bytes());
    aad.extend_from_slice(envelope.to.as_bytes());

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| CryptoError::Aead(e.to_string()))?;

    Ok(serde_json::from_slice(&plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_e2ee_roundtrip_and_tamper_resistance() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let msg = WireMessage::Heartbeat {
            node_id: alice.node_id(),
            epoch: 7,
            sent_at: Utc::now(),
        };

        let mut env =
            seal_relay_envelope(&alice, bob.node_id(), &bob.x25519_public_hex(), &msg).unwrap();
        let opened = open_relay_envelope(&bob, &env).unwrap();
        match opened {
            WireMessage::Heartbeat { epoch, .. } => assert_eq!(epoch, 7),
            _ => panic!("wrong variant"),
        }

        // Wrong recipient cannot decrypt
        let eve = NodeIdentity::generate();
        assert!(open_relay_envelope(&eve, &env).is_err());

        // The authenticated sender can't be changed by the forwarding relay.
        env.from = eve.node_id();
        assert!(open_relay_envelope(&bob, &env).is_err());
    }

    #[test]
    fn relay_requires_signature_bound_to_sender_and_packet() {
        let alice = NodeIdentity::generate();
        let bob = NodeIdentity::generate();
        let eve = NodeIdentity::generate();
        let msg = WireMessage::Heartbeat {
            node_id: alice.node_id(),
            epoch: 1,
            sent_at: Utc::now(),
        };
        let env =
            seal_relay_envelope(&alice, bob.node_id(), &bob.x25519_public_hex(), &msg).unwrap();
        let mut packet = serde_json::to_value(&env).unwrap();
        packet.as_object_mut().unwrap().remove("signature_hex");
        assert!(serde_json::from_value::<RelayEnvelope>(packet).is_err());

        let mut forged = env.clone();
        forged.sender_ed25519_hex = eve.public_key_hex();
        forged.signature_hex = eve.sign_hex(&envelope_transcript(&forged).unwrap());
        assert!(matches!(
            open_relay_envelope(&bob, &forged),
            Err(CryptoError::BadSignature)
        ));

        let mut modified = env.clone();
        modified.sent_at += chrono::Duration::seconds(1);
        assert!(matches!(
            open_relay_envelope(&bob, &modified),
            Err(CryptoError::BadSignature)
        ));
        let mut modified = env;
        modified.ciphertext_b64.push('A');
        assert!(matches!(
            open_relay_envelope(&bob, &modified),
            Err(CryptoError::BadSignature)
        ));
    }
}
