//! Cryptographic identity: ML-DSA-87 keypair generation and IPv6 derivation.
//!
//! Each host generates a long-term ML-DSA-87 keypair. The public key IS the
//! identity. The IPv6 address is derived from the public key:
//!
//!   IPv6 = SHA-256(public_key)[0..16] with first 7 bits forced to `1111110`
//!
//! This ensures addresses always fall in `fc00::/7` (Unique Local Addresses).
//! Same key -> same IPv6, on any network, no DHCP, no configuration.

use ml_dsa::{
    EncodedVerifyingKey, Generate, KeyExport, Keypair, MlDsa87, Signature, Signer, SigningKey,
    Verifier, VerifyingKey,
};
use sha2::{Digest, Sha256};
use std::net::Ipv6Addr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid seed length: expected 32, got {0}")]
    InvalidSeedLength(usize),
    #[error("invalid public key length: expected {ML_DSA_87_PUBLIC_KEY_SIZE}, got {0}")]
    InvalidPublicKeyLength(usize),
    #[error("signature verification failed")]
    VerificationFailed,
}

/// ML-DSA-87 public key size in bytes.
pub const ML_DSA_87_PUBLIC_KEY_SIZE: usize = 2592;
/// ML-DSA-87 private key seed size in bytes.
pub const ML_DSA_87_SEED_SIZE: usize = 32;
/// ML-DSA-87 signature size in bytes.
pub const ML_DSA_87_SIGNATURE_SIZE: usize = 4627;

/// A connettilo identity: ML-DSA-87 keypair + derived IPv6 address.
#[derive(Clone)]
pub struct Identity {
    signing_key: SigningKey<MlDsa87>,
    ipv6: Ipv6Addr,
}

impl Identity {
    /// Generate a new random ML-DSA-87 keypair and derive the IPv6 address.
    pub fn generate() -> Self {
        let signing_key = SigningKey::<MlDsa87>::generate();
        let ipv6 = Self::derive_ipv6_from_signing_key(&signing_key);
        Self { signing_key, ipv6 }
    }

    /// Reconstruct an identity from a 32-byte seed.
    pub fn from_seed(seed: &[u8]) -> Result<Self, IdentityError> {
        if seed.len() != ML_DSA_87_SEED_SIZE {
            return Err(IdentityError::InvalidSeedLength(seed.len()));
        }
        let seed_arr: [u8; 32] = seed.try_into().unwrap();
        let signing_key = SigningKey::<MlDsa87>::from_seed(&seed_arr.into());
        let ipv6 = Self::derive_ipv6_from_signing_key(&signing_key);
        Ok(Self { signing_key, ipv6 })
    }

    /// Get the ML-DSA-87 public (verifying) key bytes.
    pub fn public_key(&self) -> Vec<u8> {
        let vk = self.signing_key.verifying_key();
        vk.to_bytes().to_vec()
    }

    /// Get the 32-byte seed (sufficient to regenerate the full keypair).
    pub fn seed(&self) -> Vec<u8> {
        self.signing_key.to_bytes().to_vec()
    }

    /// Get the derived IPv6 address.
    pub fn ipv6(&self) -> Ipv6Addr {
        self.ipv6
    }

    /// Sign a message with the private key.
    pub fn sign(&self, message: &[u8]) -> Signature<MlDsa87> {
        self.signing_key.sign(message)
    }

    /// Verify a signature against this identity's public key.
    pub fn verify(&self, message: &[u8], signature: &Signature<MlDsa87>) -> bool {
        self.signing_key
            .verifying_key()
            .verify(message, signature)
            .is_ok()
    }

    /// Verify a signature against an arbitrary public key.
    pub fn verify_with_public_key(
        public_key: &[u8],
        message: &[u8],
        signature: &Signature<MlDsa87>,
    ) -> bool {
        if public_key.len() != ML_DSA_87_PUBLIC_KEY_SIZE {
            return false;
        }
        let enc = match EncodedVerifyingKey::<MlDsa87>::try_from(public_key) {
            Ok(e) => e,
            Err(_) => return false,
        };
        let vk = VerifyingKey::<MlDsa87>::decode(&enc);
        vk.verify(message, signature).is_ok()
    }

    fn derive_ipv6_from_signing_key(signing_key: &SigningKey<MlDsa87>) -> Ipv6Addr {
        let vk = signing_key.verifying_key();
        let pubkey_bytes = vk.to_bytes();
        derive_ipv6(&pubkey_bytes).expect("IPv6 derivation from valid pubkey should not fail")
    }
}

/// Derive an IPv6 address from a public key.
///
/// IPv6 = SHA-256(public_key)[0..16] with first 7 bits forced to `1111110`
/// so the address always falls in fc00::/7 (Unique Local Addresses).
pub fn derive_ipv6(public_key: &[u8]) -> Result<Ipv6Addr, IdentityError> {
    let hash = Sha256::digest(public_key);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&hash[0..16]);

    // Force first 7 bits to `1111110` (fc00::/7 ULA range)
    // First byte: 0b1111110x -> 0xFC or 0xFD
    bytes[0] = (bytes[0] & 0x01) | 0xFC;

    Ok(Ipv6Addr::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_identity() {
        let id = Identity::generate();
        assert_eq!(id.public_key().len(), ML_DSA_87_PUBLIC_KEY_SIZE);
        assert_eq!(id.seed().len(), ML_DSA_87_SEED_SIZE);
    }

    #[test]
    fn test_ipv6_in_ula_range() {
        let id = Identity::generate();
        let octets = id.ipv6().octets();
        assert!(
            octets[0] == 0xFC || octets[0] == 0xFD,
            "IPv6 must be in fc00::/7, got {:02x}",
            octets[0]
        );
    }

    #[test]
    fn test_ipv6_deterministic() {
        let id1 = Identity::generate();
        let seed = id1.seed();
        let id2 = Identity::from_seed(&seed).expect("reconstruct failed");
        assert_eq!(id1.ipv6(), id2.ipv6(), "same seed -> same IPv6");
        assert_eq!(id1.public_key(), id2.public_key(), "same seed -> same pubkey");
    }

    #[test]
    fn test_sign_verify() {
        let id = Identity::generate();
        let message = b"hello connettilo";
        let sig = id.sign(message);
        assert!(id.verify(message, &sig), "signature should verify");
    }

    #[test]
    fn test_verify_wrong_message() {
        let id = Identity::generate();
        let sig = id.sign(b"original");
        assert!(!id.verify(b"tampered", &sig), "wrong message should not verify");
    }

    #[test]
    fn test_verify_with_public_key() {
        let id = Identity::generate();
        let message = b"test message";
        let sig = id.sign(message);
        let pubkey = id.public_key();
        assert!(
            Identity::verify_with_public_key(&pubkey, message, &sig),
            "verification with raw pubkey should succeed"
        );
    }

    #[test]
    fn test_verify_with_wrong_public_key() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();
        let message = b"test message";
        let sig = id1.sign(message);
        let wrong_pubkey = id2.public_key();
        assert!(
            !Identity::verify_with_public_key(&wrong_pubkey, message, &sig),
            "verification with wrong pubkey should fail"
        );
    }

    #[test]
    fn test_derive_ipv6_format() {
        let pubkey = vec![0u8; ML_DSA_87_PUBLIC_KEY_SIZE];
        let ipv6 = derive_ipv6(&pubkey).expect("derivation failed");
        let octets = ipv6.octets();
        assert!(octets[0] == 0xFC || octets[0] == 0xFD);
    }

    #[test]
    fn test_different_keys_different_ipv6() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();
        assert_ne!(id1.ipv6(), id2.ipv6(), "different keys -> different IPv6");
    }

    #[test]
    fn test_seed_roundtrip() {
        let id1 = Identity::generate();
        let seed = id1.seed();
        let id2 = Identity::from_seed(&seed).expect("from_seed failed");
        let msg = b"roundtrip test";
        let sig1 = id1.sign(msg);
        assert!(id2.verify(msg, &sig1), "key from seed should verify sigs");
    }

    #[test]
    fn test_from_seed_invalid_length() {
        let short_seed = vec![0u8; 16];
        assert!(Identity::from_seed(&short_seed).is_err());
    }
}
