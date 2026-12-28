//! Post-quantum encrypted transport using PQ Noise_IK via the `clatter` crate.
//!
//! Handshake pattern: PQ Noise_IK with ML-KEM-1024 for both ephemeral and
//! static keys, ChaCha20-Poly1305 for symmetric encryption, BLAKE2s for hashing.
//!
//! ```text
//! pqIK:
//!   pre-responder: S (initiator knows responder's static public key)
//!   -> skem, e, s     (msg 1: initiator → responder)
//!   <- ekem, skem     (msg 2: responder → initiator)
//! ```

use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::hash::Blake2s;
use clatter::crypto::kem::rust_crypto_ml_kem::MlKem1024;
use clatter::handshakepattern::noise_pqik;
use clatter::traits::{Handshaker, Kem};
use clatter::transportstate::TransportState;
use clatter::{KeyPair, PqHandshake};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("handshake error: {0}")]
    Handshake(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("key generation error: {0}")]
    KeyGen(String),
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("buffer too small: need {needed}, have {have}")]
    BufferTooSmall { needed: usize, have: usize },
}

/// ML-KEM-1024 public key size in bytes.
pub const ML_KEM_1024_PUBLIC_KEY_SIZE: usize = 1568;
/// ML-KEM-1024 secret key size in bytes.
pub const ML_KEM_1024_SECRET_KEY_SIZE: usize = 3168;
/// ML-KEM-1024 ciphertext size in bytes.
pub const ML_KEM_1024_CIPHERTEXT_SIZE: usize = 1568;

/// Type alias for the ML-KEM-1024 keypair used in the Noise handshake.
pub type StaticKeyPair = KeyPair<
    <MlKem1024 as Kem>::PubKey,
    <MlKem1024 as Kem>::SecretKey,
>;

/// Type alias for the PQ handshake state.
type PqHandshakeState = PqHandshake<MlKem1024, MlKem1024, ChaChaPoly, Blake2s>;

/// Type alias for the finalized transport state.
type PqTransportState = TransportState<ChaChaPoly, Blake2s>;

/// Generate a new ML-KEM-1024 static keypair for the Noise handshake.
pub fn generate_static_keypair() -> Result<StaticKeyPair, TransportError> {
    MlKem1024::genkey().map_err(|e| TransportError::KeyGen(e.to_string()))
}

/// Get the raw bytes of a static public key.
pub fn static_public_key_bytes(kp: &StaticKeyPair) -> Vec<u8> {
    use clatter::bytearray::ByteArray;
    kp.public.as_slice().to_vec()
}

/// Get the raw bytes of a static secret key.
pub fn static_secret_key_bytes(kp: &StaticKeyPair) -> Vec<u8> {
    use clatter::bytearray::ByteArray;
    kp.secret.as_slice().to_vec()
}

/// Reconstruct a static keypair from raw bytes (public + secret).
pub fn static_keypair_from_bytes(
    public: &[u8],
    secret: &[u8],
) -> Result<StaticKeyPair, TransportError> {
    use clatter::bytearray::ByteArray;
    if public.len() != ML_KEM_1024_PUBLIC_KEY_SIZE {
        return Err(TransportError::InvalidKeyLength {
            expected: ML_KEM_1024_PUBLIC_KEY_SIZE,
            got: public.len(),
        });
    }
    if secret.len() != ML_KEM_1024_SECRET_KEY_SIZE {
        return Err(TransportError::InvalidKeyLength {
            expected: ML_KEM_1024_SECRET_KEY_SIZE,
            got: secret.len(),
        });
    }
    Ok(KeyPair {
        public: <MlKem1024 as Kem>::PubKey::from_slice(public),
        secret: <MlKem1024 as Kem>::SecretKey::from_slice(secret),
    })
}

/// Reconstruct a static public key from raw bytes.
pub fn static_public_key_from_bytes(
    bytes: &[u8],
) -> Result<<MlKem1024 as Kem>::PubKey, TransportError> {
    use clatter::bytearray::ByteArray;
    if bytes.len() != ML_KEM_1024_PUBLIC_KEY_SIZE {
        return Err(TransportError::InvalidKeyLength {
            expected: ML_KEM_1024_PUBLIC_KEY_SIZE,
            got: bytes.len(),
        });
    }
    Ok(<MlKem1024 as Kem>::PubKey::from_slice(bytes))
}

/// Initiator side of the PQ Noise_IK handshake.
///
/// The initiator knows the responder's static public key (pre-shared).
pub struct Initiator {
    handshake: Option<PqHandshakeState>,
}

impl Initiator {
    /// Create a new initiator.
    ///
    /// # Arguments
    /// * `own_static` - Initiator's own static ML-KEM-1024 keypair
    /// * `responder_static_pubkey` - Responder's static public key (pre-shared)
    pub fn new(
        own_static: StaticKeyPair,
        responder_static_pubkey: &[u8],
    ) -> Result<Self, TransportError> {
        let rs = static_public_key_from_bytes(responder_static_pubkey)?;
        let handshake = PqHandshakeState::new(
            noise_pqik(),
            &[],     // prologue
            true,    // is initiator
            Some(own_static), // s: own static keypair
            None,    // e: ephemeral (generated internally)
            Some(rs), // rs: responder's static public key
            None,    // re: remote ephemeral (not known yet)
        )
        .map_err(|e| TransportError::Handshake(e.to_string()))?;
        Ok(Self { handshake: Some(handshake) })
    }

    /// Write the first handshake message (→ skem, e, s).
    ///
    /// Returns the number of bytes written to `out`.
    pub fn write_message_1(&mut self, out: &mut [u8]) -> Result<usize, TransportError> {
        let hs = self.handshake.as_mut().ok_or_else(|| {
            TransportError::Handshake("handshake already consumed".into())
        })?;
        hs.write_message(&[], out)
            .map_err(|e| TransportError::Handshake(e.to_string()))
    }

    /// Read the second handshake message (← ekem, skem) and finalize.
    ///
    /// Consumes the initiator. Returns the encrypted transport on success.
    pub fn read_message_2_and_finalize(
        mut self,
        msg: &[u8],
    ) -> Result<PqTransport, TransportError> {
        let mut hs = self.handshake.take().ok_or_else(|| {
            TransportError::Handshake("handshake already consumed".into())
        })?;
        let mut dummy = [0u8; 65535];
        hs.read_message(msg, &mut dummy)
            .map_err(|e| TransportError::Handshake(e.to_string()))?;
        let transport = hs
            .finalize()
            .map_err(|e| TransportError::Handshake(e.to_string()))?;
        Ok(PqTransport { transport })
    }
}

/// Responder side of the PQ Noise_IK handshake.
pub struct Responder {
    handshake: Option<PqHandshakeState>,
}

impl Responder {
    /// Create a new responder.
    ///
    /// # Arguments
    /// * `own_static` - Responder's own static ML-KEM-1024 keypair
    pub fn new(own_static: StaticKeyPair) -> Result<Self, TransportError> {
        let handshake = PqHandshakeState::new(
            noise_pqik(),
            &[],     // prologue
            false,   // is responder
            Some(own_static), // s: own static keypair
            None,    // e: ephemeral (generated internally)
            None,    // rs: remote static (learned from msg 1)
            None,    // re: remote ephemeral (learned from msg 1)
        )
        .map_err(|e| TransportError::Handshake(e.to_string()))?;
        Ok(Self { handshake: Some(handshake) })
    }

    /// Read the first handshake message (→ skem, e, s).
    pub fn read_message_1(&mut self, msg: &[u8]) -> Result<(), TransportError> {
        let hs = self.handshake.as_mut().ok_or_else(|| {
            TransportError::Handshake("handshake already consumed".into())
        })?;
        let mut dummy = [0u8; 65535];
        hs.read_message(msg, &mut dummy)
            .map_err(|e| TransportError::Handshake(e.to_string()))?;
        Ok(())
    }

    /// Write the second handshake message (← ekem, skem) and finalize.
    ///
    /// Consumes the responder. Returns (bytes_written, transport) on success.
    pub fn write_message_2_and_finalize(
        mut self,
        out: &mut [u8],
    ) -> Result<(usize, PqTransport), TransportError> {
        let mut hs = self.handshake.take().ok_or_else(|| {
            TransportError::Handshake("handshake already consumed".into())
        })?;
        let n = hs
            .write_message(&[], out)
            .map_err(|e| TransportError::Handshake(e.to_string()))?;
        let transport = hs
            .finalize()
            .map_err(|e| TransportError::Handshake(e.to_string()))?;
        Ok((n, PqTransport { transport }))
    }
}

/// Encrypted transport established after a successful PQ Noise_IK handshake.
///
/// All data sent through this transport is encrypted with ChaCha20-Poly1305.
pub struct PqTransport {
    transport: PqTransportState,
}

impl PqTransport {
    /// Encrypt and send a message.
    ///
    /// Returns the number of bytes written to `out`.
    pub fn send(&mut self, plaintext: &[u8], out: &mut [u8]) -> Result<usize, TransportError> {
        self.transport
            .send(plaintext, out)
            .map_err(|e| TransportError::Transport(e.to_string()))
    }

    /// Receive and decrypt a message.
    ///
    /// Returns the number of bytes written to `out`.
    pub fn receive(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize, TransportError> {
        self.transport
            .receive(ciphertext, out)
            .map_err(|e| TransportError::Transport(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_static_keypair() {
        let kp = generate_static_keypair().expect("keygen failed");
        let pubkey_bytes = static_public_key_bytes(&kp);
        assert_eq!(pubkey_bytes.len(), ML_KEM_1024_PUBLIC_KEY_SIZE);
        let secret_bytes = static_secret_key_bytes(&kp);
        assert_eq!(secret_bytes.len(), ML_KEM_1024_SECRET_KEY_SIZE);
    }

    #[test]
    fn test_static_keypair_roundtrip() {
        let kp = generate_static_keypair().expect("keygen failed");
        let pubkey_bytes = static_public_key_bytes(&kp);
        let secret_bytes = static_secret_key_bytes(&kp);

        let kp2 = static_keypair_from_bytes(&pubkey_bytes, &secret_bytes)
            .expect("reconstruct failed");
        assert_eq!(
            static_public_key_bytes(&kp2),
            pubkey_bytes,
            "pubkey should match after roundtrip"
        );
    }

    #[test]
    fn test_handshake_and_transport() {
        // Generate static keys for both sides
        let alice_static = generate_static_keypair().expect("alice keygen");
        let bob_static = generate_static_keypair().expect("bob keygen");
        let bob_pubkey = static_public_key_bytes(&bob_static);

        // Alice (initiator) knows Bob's static public key
        let mut alice = Initiator::new(alice_static, &bob_pubkey).expect("alice init");
        let mut bob = Responder::new(bob_static).expect("bob init");

        // Message 1: Alice → Bob
        let mut msg1 = [0u8; 65535];
        let n1 = alice.write_message_1(&mut msg1).expect("alice msg1");
        assert!(n1 > 0, "msg1 should not be empty");

        // Bob reads message 1
        bob.read_message_1(&msg1[..n1]).expect("bob read msg1");

        // Message 2: Bob → Alice (consumes bob)
        let mut msg2 = [0u8; 65535];
        let (n2, mut bob_transport) = bob.write_message_2_and_finalize(&mut msg2).expect("bob msg2");
        assert!(n2 > 0, "msg2 should not be empty");

        // Alice reads message 2 and finalizes (consumes alice)
        let mut alice_transport = alice.read_message_2_and_finalize(&msg2[..n2]).expect("alice finalize");

        // Now both have transport - test encrypted communication
        let plaintext = b"Hello from Alice to Bob!";
        let mut encrypted = [0u8; 65535];
        let enc_len = alice_transport
            .send(plaintext, &mut encrypted)
            .expect("alice send");

        let mut decrypted = [0u8; 65535];
        let dec_len = bob_transport
            .receive(&encrypted[..enc_len], &mut decrypted)
            .expect("bob receive");

        assert_eq!(
            &decrypted[..dec_len],
            plaintext,
            "decrypted message should match plaintext"
        );

        // Test reverse direction
        let reply = b"Hello from Bob to Alice!";
        let mut encrypted2 = [0u8; 65535];
        let enc_len2 = bob_transport
            .send(reply, &mut encrypted2)
            .expect("bob send");

        let mut decrypted2 = [0u8; 65535];
        let dec_len2 = alice_transport
            .receive(&encrypted2[..enc_len2], &mut decrypted2)
            .expect("alice receive");

        assert_eq!(
            &decrypted2[..dec_len2],
            reply,
            "reply should match"
        );
    }

    #[test]
    fn test_wrong_static_key_fails() {
        let alice_static = generate_static_keypair().expect("alice keygen");
        let bob_static = generate_static_keypair().expect("bob keygen");
        let eve_static = generate_static_keypair().expect("eve keygen");
        let eve_pubkey = static_public_key_bytes(&eve_static);

        // Alice uses Eve's public key instead of Bob's
        let mut alice = Initiator::new(alice_static, &eve_pubkey).expect("alice init");
        let mut bob = Responder::new(bob_static).expect("bob init");

        let mut msg1 = [0u8; 65535];
        let n1 = alice.write_message_1(&mut msg1).expect("alice msg1");

        // Bob should fail to read message 1 (decapsulation failure)
        assert!(
            bob.read_message_1(&msg1[..n1]).is_err(),
            "handshake should fail with wrong static key"
        );
    }

    #[test]
    fn test_multiple_messages() {
        let alice_static = generate_static_keypair().expect("alice keygen");
        let bob_static = generate_static_keypair().expect("bob keygen");
        let bob_pubkey = static_public_key_bytes(&bob_static);

        let mut alice = Initiator::new(alice_static, &bob_pubkey).expect("alice init");
        let mut bob = Responder::new(bob_static).expect("bob init");

        let mut msg1 = [0u8; 65535];
        let n1 = alice.write_message_1(&mut msg1).expect("alice msg1");
        bob.read_message_1(&msg1[..n1]).expect("bob read msg1");

        let mut msg2 = [0u8; 65535];
        let (n2, mut bob_t) = bob.write_message_2_and_finalize(&mut msg2).expect("bob msg2");
        let mut alice_t = alice.read_message_2_and_finalize(&msg2[..n2]).expect("alice finalize");

        // Send multiple messages back and forth
        for i in 0..10 {
            let msg = format!("Message {} from Alice", i);
            let mut enc = [0u8; 65535];
            let enc_len = alice_t.send(msg.as_bytes(), &mut enc).expect("send");
            let mut dec = [0u8; 65535];
            let dec_len = bob_t.receive(&enc[..enc_len], &mut dec).expect("receive");
            assert_eq!(&dec[..dec_len], msg.as_bytes());
        }
    }
}
