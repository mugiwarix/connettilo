//! Peer discovery: two-phase targeted spray with cookie exchange.
//!
//! ## Phase 1: Spray (~48B)
//! Small unauthenticated packet announcing presence + derived IPv6.
//! Sent to fixed target ranges on a rate-limited round-robin cycle.
//!
//! ## Phase 2: Cookie exchange (~64B)
//! Responder sends an HMAC-authenticated cookie to verify return-routability.
//! Prevents spoofed sprays from triggering large responses.
//!
//! ## Phase 3: Key exchange (fragmented, ~7KB)
//! Full ML-DSA-87 public key + signature, sent only after cookie verification.
//! Application-level fragmentation into ~1200B chunks.
//!
//! ## Phase 4: Encrypted handshake
//! PQ Noise_IK handshake (see `transport` module) after identity verification.

use rand::Rng;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use thiserror::Error;

use crate::identity::{Identity, ML_DSA_87_PUBLIC_KEY_SIZE, ML_DSA_87_SIGNATURE_SIZE};
use ml_dsa::SignatureEncoding;

/// Magic byte for discovery packets.
const DISCOVERY_MAGIC: u8 = 0xD1;

/// Protocol version.
pub const VERSION: u8 = 0x01;

/// Default spray targets (used when no --subnets option is provided).
pub const DEFAULT_SPRAY_TARGETS: &[&str] = &["62.19.189.0/24", "151.218.243.0/24"];

/// Default spray cycle interval (30 seconds).
pub const DEFAULT_SPRAY_INTERVAL: Duration = Duration::from_secs(30);

/// Fragment payload size (~1200B total packet size).
pub const FRAGMENT_PAYLOAD_SIZE: usize = 1193;

/// Fragment header size: magic(1) + frag_id(2) + frag_index(2) + frag_total(2).
pub const FRAGMENT_HEADER_SIZE: usize = 7;

/// Cookie validity duration (5 minutes).
pub const COOKIE_VALIDITY: Duration = Duration::from_secs(300);

/// Fragment reassembly timeout (30 seconds).
pub const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum concurrent reassembly sessions.
/// Prevents memory exhaustion from many spoofed fragment streams.
pub const MAX_REASSEMBLY_SESSIONS: usize = 64;

/// Maximum fragments per reassembly session.
/// At 1193 bytes per fragment, 64 fragments = ~76KB max payload.
/// The key exchange payload is ~7.3KB (7 fragments), so 64 is generous.
pub const MAX_FRAGMENTS_PER_SESSION: u16 = 64;

/// Maximum total bytes across all reassembly buffers (1MB).
/// Prevents cumulative memory exhaustion.
pub const MAX_REASSEMBLY_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid packet")]
    InvalidPacket,
    #[error("invalid magic byte")]
    InvalidMagic,
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("cookie validation failed")]
    CookieInvalid,
    #[error("cookie expired")]
    CookieExpired,
    #[error("signature verification failed")]
    SignatureInvalid,
    #[error("IPv6 mismatch: spray announced {announced}, key derives {derived}")]
    Ipv6Mismatch { announced: String, derived: String },
    #[error("fragment reassembly timeout")]
    ReassemblyTimeout,
    #[error("too many reassembly sessions")]
    TooManySessions,
    #[error("too many fragments in session")]
    TooManyFragments,
    #[error("reassembly buffer limit exceeded")]
    BufferLimitExceeded,
    #[error("invalid fragment")]
    InvalidFragment,
    #[error("hash error: {0}")]
    Hash(String),
}

/// Generate all target IP addresses from a list of CIDR subnets.
///
/// Skips network and broadcast addresses for each subnet.
pub fn generate_spray_targets(subnets: &[&str]) -> Vec<Ipv4Addr> {
    let mut targets = Vec::new();
    for cidr in subnets {
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.len() != 2 {
            continue;
        }
        let base: Ipv4Addr = match parts[0].parse() {
            Ok(ip) => ip,
            Err(_) => continue,
        };
        let prefix_len: u32 = match parts[1].parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if prefix_len > 32 {
            continue;
        }
        let base_u32 = u32::from(base);
        let mask = if prefix_len == 0 { 0 } else { u32::MAX << (32 - prefix_len) };
        let network = base_u32 & mask;
        let count = 1u32 << (32 - prefix_len);
        for i in 0..count {
            // Skip network and broadcast addresses
            if i == 0 || i == count - 1 {
                continue;
            }
            targets.push(Ipv4Addr::from(network + i));
        }
    }
    targets
}

/// Current Unix timestamp in seconds.
fn now_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

// ============================================================================
// Phase 1: Spray packet
// ============================================================================

/// Phase 1 spray packet (~48 bytes).
///
/// Format: [magic(1) + version(1) + IPv6(16) + nonce(16) + timestamp(8) + reserved(6)]
#[derive(Debug, Clone)]
pub struct SprayPacket {
    pub ipv6: [u8; 16],
    pub nonce: [u8; 16],
    pub timestamp: u64,
}

impl SprayPacket {
    pub const SIZE: usize = 48;

    /// Create a new spray packet from an identity.
    pub fn new(identity: &Identity) -> Self {
        let mut rng = rand::thread_rng();
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce);
        Self {
            ipv6: identity.ipv6().octets(),
            nonce,
            timestamp: now_timestamp(),
        }
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0] = DISCOVERY_MAGIC;
        buf[1] = VERSION;
        buf[2..18].copy_from_slice(&self.ipv6);
        buf[18..34].copy_from_slice(&self.nonce);
        buf[34..42].copy_from_slice(&self.timestamp.to_be_bytes());
        // bytes 42..48 are reserved (zero)
        buf
    }

    /// Parse from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, DiscoveryError> {
        if data.len() < Self::SIZE {
            return Err(DiscoveryError::InvalidPacket);
        }
        if data[0] != DISCOVERY_MAGIC {
            return Err(DiscoveryError::InvalidMagic);
        }
        if data[1] != VERSION {
            return Err(DiscoveryError::UnsupportedVersion(data[1]));
        }
        let mut ipv6 = [0u8; 16];
        ipv6.copy_from_slice(&data[2..18]);
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&data[18..34]);
        let timestamp = u64::from_be_bytes(data[34..42].try_into().unwrap());
        Ok(Self { ipv6, nonce, timestamp })
    }

    /// Get the announced IPv6 address.
    pub fn ipv6_addr(&self) -> std::net::Ipv6Addr {
        std::net::Ipv6Addr::from(self.ipv6)
    }
}

// ============================================================================
// Phase 2: Cookie packet
// ============================================================================

/// Phase 2 cookie packet (~64 bytes).
///
/// Format: [magic(1) + type(1) + nonce(16) + HMAC-SHA256(32) + timestamp(8) + reserved(6)]
#[derive(Debug, Clone)]
pub struct CookiePacket {
    pub nonce: [u8; 16],
    pub hmac: [u8; 32],
    pub timestamp: u64,
}

impl CookiePacket {
    pub const SIZE: usize = 64;
    pub const TYPE: u8 = 0x02;

    /// Create a cookie for a given source address, keyed with the responder's secret.
    pub fn create(source_ip: IpAddr, source_port: u16, secret: &[u8; 32]) -> Self {
        let mut rng = rand::thread_rng();
        let mut nonce = [0u8; 16];
        rng.fill(&mut nonce);
        let timestamp = now_timestamp();

        // HMAC over: nonce + timestamp + source IP + source port
        let mut mac = Sha256::new();
        mac.update(secret);
        mac.update(&nonce);
        mac.update(&timestamp.to_be_bytes());
        match source_ip {
            IpAddr::V4(ip) => mac.update(&ip.octets()),
            IpAddr::V6(ip) => mac.update(&ip.octets()),
        }
        mac.update(&source_port.to_be_bytes());
        let hmac: [u8; 32] = mac.finalize().into();

        Self { nonce, hmac, timestamp }
    }

    /// Validate a cookie echo against the expected values.
    pub fn validate(
        &self,
        source_ip: IpAddr,
        source_port: u16,
        secret: &[u8; 32],
    ) -> Result<(), DiscoveryError> {
        // Check timestamp validity
        let now = now_timestamp();
        if now > self.timestamp + COOKIE_VALIDITY.as_secs() {
            return Err(DiscoveryError::CookieExpired);
        }

        // Recompute HMAC
        let mut mac = Sha256::new();
        mac.update(secret);
        mac.update(&self.nonce);
        mac.update(&self.timestamp.to_be_bytes());
        match source_ip {
            IpAddr::V4(ip) => mac.update(&ip.octets()),
            IpAddr::V6(ip) => mac.update(&ip.octets()),
        }
        mac.update(&source_port.to_be_bytes());
        let expected: [u8; 32] = mac.finalize().into();

        if expected != self.hmac {
            return Err(DiscoveryError::CookieInvalid);
        }
        Ok(())
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0] = DISCOVERY_MAGIC;
        buf[1] = Self::TYPE;
        buf[2..18].copy_from_slice(&self.nonce);
        buf[18..50].copy_from_slice(&self.hmac);
        buf[50..58].copy_from_slice(&self.timestamp.to_be_bytes());
        // bytes 58..64 are reserved (zero)
        buf
    }

    /// Parse from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, DiscoveryError> {
        if data.len() < Self::SIZE {
            return Err(DiscoveryError::InvalidPacket);
        }
        if data[0] != DISCOVERY_MAGIC {
            return Err(DiscoveryError::InvalidMagic);
        }
        if data[1] != Self::TYPE {
            return Err(DiscoveryError::InvalidPacket);
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&data[2..18]);
        let mut hmac = [0u8; 32];
        hmac.copy_from_slice(&data[18..50]);
        let timestamp = u64::from_be_bytes(data[50..58].try_into().unwrap());
        Ok(Self { nonce, hmac, timestamp })
    }
}

// ============================================================================
// Phase 3: Key exchange (fragmented)
// ============================================================================

/// Phase 3 key exchange packet type.
pub const KEY_EXCHANGE_TYPE: u8 = 0x03;

/// Fragment header: [magic(1) + type(1) + frag_id(2) + frag_index(2) + frag_total(2)]
pub const KEY_EXCHANGE_HEADER_SIZE: usize = 8;

/// A single fragment of the key exchange payload.
#[derive(Debug, Clone)]
pub struct KeyExchangeFragment {
    pub frag_id: u16,
    pub frag_index: u16,
    pub frag_total: u16,
    pub payload: Vec<u8>,
}

impl KeyExchangeFragment {
    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(KEY_EXCHANGE_HEADER_SIZE + self.payload.len());
        buf.push(DISCOVERY_MAGIC);
        buf.push(KEY_EXCHANGE_TYPE);
        buf.extend_from_slice(&self.frag_id.to_be_bytes());
        buf.extend_from_slice(&self.frag_index.to_be_bytes());
        buf.extend_from_slice(&self.frag_total.to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Parse from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, DiscoveryError> {
        if data.len() < KEY_EXCHANGE_HEADER_SIZE {
            return Err(DiscoveryError::InvalidFragment);
        }
        if data[0] != DISCOVERY_MAGIC {
            return Err(DiscoveryError::InvalidMagic);
        }
        if data[1] != KEY_EXCHANGE_TYPE {
            return Err(DiscoveryError::InvalidPacket);
        }
        let frag_id = u16::from_be_bytes(data[2..4].try_into().unwrap());
        let frag_index = u16::from_be_bytes(data[4..6].try_into().unwrap());
        let frag_total = u16::from_be_bytes(data[6..8].try_into().unwrap());
        let payload = data[KEY_EXCHANGE_HEADER_SIZE..].to_vec();
        Ok(Self {
            frag_id,
            frag_index,
            frag_total,
            payload,
        })
    }
}

/// Split a payload into fragments.
pub fn fragment_payload(payload: &[u8], frag_id: u16) -> Vec<KeyExchangeFragment> {
    let total = payload.len().div_ceil(FRAGMENT_PAYLOAD_SIZE) as u16;
    let mut fragments = Vec::with_capacity(total as usize);
    for i in 0..total {
        let start = i as usize * FRAGMENT_PAYLOAD_SIZE;
        let end = std::cmp::min(start + FRAGMENT_PAYLOAD_SIZE, payload.len());
        fragments.push(KeyExchangeFragment {
            frag_id,
            frag_index: i,
            frag_total: total,
            payload: payload[start..end].to_vec(),
        });
    }
    fragments
}

/// Reassemble fragments into the original payload.
pub struct FragmentReassembler {
    frag_id: u16,
    frag_total: u16,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    first_received: SystemTime,
}

impl FragmentReassembler {
    pub fn new(frag_id: u16, frag_total: u16) -> Result<Self, DiscoveryError> {
        if frag_total == 0 || frag_total > MAX_FRAGMENTS_PER_SESSION {
            return Err(DiscoveryError::TooManyFragments);
        }
        Ok(Self {
            frag_id,
            frag_total,
            fragments: vec![None; frag_total as usize],
            received: 0,
            first_received: SystemTime::now(),
        })
    }

    /// Add a fragment. Returns Some(payload) when all fragments are received.
    pub fn add_fragment(&mut self, frag: KeyExchangeFragment) -> Result<Option<Vec<u8>>, DiscoveryError> {
        if frag.frag_id != self.frag_id {
            return Err(DiscoveryError::InvalidFragment);
        }
        if frag.frag_total != self.frag_total {
            return Err(DiscoveryError::InvalidFragment);
        }
        if frag.frag_index >= self.frag_total {
            return Err(DiscoveryError::InvalidFragment);
        }

        let idx = frag.frag_index as usize;
        if self.fragments[idx].is_none() {
            self.fragments[idx] = Some(frag.payload);
            self.received += 1;
        }

        if self.received == self.frag_total as usize {
            let mut payload = Vec::new();
            for f in &self.fragments {
                if let Some(data) = f {
                    payload.extend_from_slice(data);
                }
            }
            Ok(Some(payload))
        } else {
            Ok(None)
        }
    }

    /// Check if reassembly has timed out.
    pub fn is_timed_out(&self) -> bool {
        self.first_received
            .elapsed()
            .map(|e| e > REASSEMBLY_TIMEOUT)
            .unwrap_or(false)
    }

    /// Get the current buffer size in bytes (sum of received fragment payloads).
    pub fn buffer_size(&self) -> usize {
        self.fragments
            .iter()
            .filter_map(|f| f.as_ref())
            .map(|f| f.len())
            .sum()
    }
}

/// Build the Phase 3 key exchange payload.
///
/// Format: [ML-DSA-87 pubkey(2592) + ML-KEM-1024 pubkey(1568) + signature(4627)
///          + cookie_nonce(16) + cookie_hmac(32) + cookie_timestamp(8)]
///
/// The signature covers: cookie_nonce + cookie_timestamp + kem_pubkey
/// This prevents KEM pubkey substitution attacks.
pub fn build_key_exchange_payload(
    identity: &Identity,
    kem_pubkey: &[u8],
    cookie: &CookiePacket,
) -> Vec<u8> {
    let pubkey = identity.public_key();
    // Sign: cookie nonce + timestamp + KEM pubkey (binds KEM key to identity)
    let mut sign_data = Vec::new();
    sign_data.extend_from_slice(&cookie.nonce);
    sign_data.extend_from_slice(&cookie.timestamp.to_be_bytes());
    sign_data.extend_from_slice(kem_pubkey);
    let signature = identity.sign(&sign_data);
    let sig_bytes = signature.to_bytes();

    let mut payload = Vec::with_capacity(
        pubkey.len() + kem_pubkey.len() + sig_bytes.len() + 16 + 32 + 8,
    );
    payload.extend_from_slice(&pubkey);
    payload.extend_from_slice(kem_pubkey);
    payload.extend_from_slice(&sig_bytes);
    payload.extend_from_slice(&cookie.nonce);
    payload.extend_from_slice(&cookie.hmac);
    payload.extend_from_slice(&cookie.timestamp.to_be_bytes());
    payload
}

/// Verify a key exchange payload and extract the public keys.
///
/// Returns (ML-DSA-87 public key, ML-KEM-1024 public key) on success.
pub fn verify_and_extract_pubkey(
    payload: &[u8],
    announced_ipv6: &[u8; 16],
    source_ip: IpAddr,
    source_port: u16,
    cookie_secret: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>), DiscoveryError> {
    let expected_len = ML_DSA_87_PUBLIC_KEY_SIZE + crate::transport::ML_KEM_1024_PUBLIC_KEY_SIZE
        + ML_DSA_87_SIGNATURE_SIZE + 16 + 32 + 8;
    if payload.len() != expected_len {
        return Err(DiscoveryError::InvalidPacket);
    }

    let pubkey = &payload[0..ML_DSA_87_PUBLIC_KEY_SIZE];
    let kem_start = ML_DSA_87_PUBLIC_KEY_SIZE;
    let kem_end = kem_start + crate::transport::ML_KEM_1024_PUBLIC_KEY_SIZE;
    let kem_pubkey = &payload[kem_start..kem_end];
    let sig_start = kem_end;
    let sig_end = sig_start + ML_DSA_87_SIGNATURE_SIZE;
    let sig_bytes = &payload[sig_start..sig_end];
    let cookie_nonce = &payload[sig_end..sig_end + 16];
    let cookie_hmac = &payload[sig_end + 16..sig_end + 48];
    let cookie_timestamp =
        u64::from_be_bytes(payload[sig_end + 48..sig_end + 56].try_into().unwrap());

    // Reconstruct cookie and validate
    let mut nonce_arr = [0u8; 16];
    nonce_arr.copy_from_slice(cookie_nonce);
    let mut hmac_arr = [0u8; 32];
    hmac_arr.copy_from_slice(cookie_hmac);
    let cookie = CookiePacket {
        nonce: nonce_arr,
        hmac: hmac_arr,
        timestamp: cookie_timestamp,
    };
    cookie.validate(source_ip, source_port, cookie_secret)?;

    // Verify signature over cookie nonce + timestamp + KEM pubkey
    let mut sign_data = Vec::new();
    sign_data.extend_from_slice(cookie_nonce);
    sign_data.extend_from_slice(&cookie_timestamp.to_be_bytes());
    sign_data.extend_from_slice(kem_pubkey);

    let signature = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig_bytes)
        .map_err(|_| DiscoveryError::SignatureInvalid)?;

    if !Identity::verify_with_public_key(pubkey, &sign_data, &signature) {
        return Err(DiscoveryError::SignatureInvalid);
    }

    // Verify IPv6 matches
    let derived_ipv6 = crate::identity::derive_ipv6(pubkey)
        .map_err(|e| DiscoveryError::Hash(e.to_string()))?;
    let derived_octets = derived_ipv6.octets();
    if &derived_octets != announced_ipv6 {
        return Err(DiscoveryError::Ipv6Mismatch {
            announced: std::net::Ipv6Addr::from(*announced_ipv6).to_string(),
            derived: derived_ipv6.to_string(),
        });
    }

    Ok((pubkey.to_vec(), kem_pubkey.to_vec()))
}

// ============================================================================
// Spray sender (rate-limited round-robin)
// ============================================================================

/// Rate-limited spray sender.
///
/// Sends spray packets to all targets in randomized order, then sleeps
/// for the configured interval before the next cycle.
pub struct SpraySender {
    socket: Arc<UdpSocket>,
    identity: Arc<Identity>,
    targets: Vec<Ipv4Addr>,
    port: u16,
    interval: Duration,
    concurrency: usize,
}

impl SpraySender {
    pub fn new(
        socket: Arc<UdpSocket>,
        identity: Arc<Identity>,
        port: u16,
        interval: Duration,
        subnets: &[&str],
        concurrency: usize,
    ) -> Self {
        let targets = generate_spray_targets(subnets);
        Self {
            socket,
            identity,
            targets,
            port,
            interval,
            concurrency,
        }
    }

    /// Run the spray loop. Runs indefinitely until the task is cancelled.
    pub async fn run(self) {
        use futures::stream::{self, StreamExt};

        loop {
            // Randomize target order each cycle.
            let mut targets = self.targets.clone();
            {
                let mut rng = rand::thread_rng();
                use rand::seq::SliceRandom;
                targets.shuffle(&mut rng);
            }

            let packet = SprayPacket::new(&self.identity);
            let bytes = packet.to_bytes();
            let socket = self.socket.clone();
            let port = self.port;

            // Send all targets concurrently (bounded) instead of sequentially.
            // Sequential .await per packet is too slow for large subnets (e.g. /22).
            stream::iter(targets.into_iter().map(|target| {
                let socket = socket.clone();
                let bytes = bytes.clone();
                async move {
                    let addr = SocketAddr::new(IpAddr::V4(target), port);
                    let _ = socket.send_to(&bytes, addr).await;
                }
            }))
            .buffer_unordered(self.concurrency)
            .collect::<Vec<()>>()
            .await;

            tokio::time::sleep(self.interval).await;
        }
    }

    /// Send a single spray cycle (one packet to each target in random order).
    pub async fn send_cycle(&self) {
        use futures::stream::{self, StreamExt};

        let mut targets = self.targets.clone();
        {
            let mut rng = rand::thread_rng();
            use rand::seq::SliceRandom;
            targets.shuffle(&mut rng);
        }

        let packet = SprayPacket::new(&self.identity);
        let bytes = packet.to_bytes();
        let socket = self.socket.clone();
        let port = self.port;

        stream::iter(targets.into_iter().map(|target| {
            let socket = socket.clone();
            let bytes = bytes.clone();
            async move {
                let addr = SocketAddr::new(IpAddr::V4(target), port);
                let _ = socket.send_to(&bytes, addr).await;
            }
        }))
        .buffer_unordered(self.concurrency)
        .collect::<Vec<()>>()
        .await;
    }

    /// Get the list of spray targets.
    pub fn targets(&self) -> &[Ipv4Addr] {
        &self.targets
    }
}

// ============================================================================
// Discovery responder (cookie secret management)
// ============================================================================

/// Discovery responder that handles incoming spray packets and manages
/// cookie secrets for return-routability verification.
pub struct DiscoveryResponder {
    socket: Arc<UdpSocket>,
    cookie_secret: [u8; 32],
    /// Pending reassembly buffers keyed by (source_addr, frag_id).
    reassembly: Arc<Mutex<std::collections::HashMap<(SocketAddr, u16), FragmentReassembler>>>,
    /// Pending sprays keyed by source address (announced IPv6 + nonce).
    pending_sprays: Arc<Mutex<std::collections::HashMap<SocketAddr, SprayPacket>>>,
}

impl DiscoveryResponder {
    pub fn new(socket: Arc<UdpSocket>) -> Self {
        let mut rng = rand::thread_rng();
        let mut cookie_secret = [0u8; 32];
        rng.fill(&mut cookie_secret);
        Self {
            socket,
            cookie_secret,
            reassembly: Arc::new(Mutex::new(std::collections::HashMap::new())),
            pending_sprays: Arc::new(Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Handle an incoming packet. Returns an action for the caller to take.
    pub async fn handle_packet(
        &self,
        data: &[u8],
        source: SocketAddr,
    ) -> Result<DiscoveryAction, DiscoveryError> {
        if data.is_empty() {
            return Err(DiscoveryError::InvalidPacket);
        }
        if data[0] != DISCOVERY_MAGIC {
            return Err(DiscoveryError::InvalidMagic);
        }

        match data[1] {
            VERSION => {
                // Phase 1: Spray packet
                let spray = SprayPacket::from_bytes(data)?;
                // Store pending spray
                {
                    let mut pending = self.pending_sprays.lock().await;
                    pending.insert(source, spray.clone());
                }
                // Send cookie response
                let cookie = CookiePacket::create(source.ip(), source.port(), &self.cookie_secret);
                let cookie_bytes = cookie.to_bytes();
                self.socket.send_to(&cookie_bytes, source).await?;
                Ok(DiscoveryAction::CookieSent {
                    spray,
                    cookie,
                })
            }
            CookiePacket::TYPE => {
                // This is a cookie packet received by the initiator side.
                // The initiator should handle this separately.
                Err(DiscoveryError::InvalidPacket)
            }
            KEY_EXCHANGE_TYPE => {
                // Phase 3: Key exchange fragment
                let frag = KeyExchangeFragment::from_bytes(data)?;

                // Validate fragment count early
                if frag.frag_total == 0 || frag.frag_total > MAX_FRAGMENTS_PER_SESSION {
                    return Err(DiscoveryError::TooManyFragments);
                }

                let key = (source, frag.frag_id);
                let mut reassembly_map = self.reassembly.lock().await;

                // Clean up timed-out sessions periodically
                reassembly_map.retain(|_, r| !r.is_timed_out());

                // Check if we need to create a new session
                if !reassembly_map.contains_key(&key) {
                    // Enforce session limit
                    if reassembly_map.len() >= MAX_REASSEMBLY_SESSIONS {
                        return Err(DiscoveryError::TooManySessions);
                    }

                    // Enforce total memory limit
                    let total_bytes: usize = reassembly_map.values().map(|r| r.buffer_size()).sum();
                    if total_bytes >= MAX_REASSEMBLY_BYTES {
                        return Err(DiscoveryError::BufferLimitExceeded);
                    }

                    let reassembler = FragmentReassembler::new(frag.frag_id, frag.frag_total)?;
                    reassembly_map.insert(key, reassembler);
                }

                // Check memory limit before adding fragment
                let current_total: usize = reassembly_map.values().map(|r| r.buffer_size()).sum();
                if current_total + frag.payload.len() > MAX_REASSEMBLY_BYTES {
                    return Err(DiscoveryError::BufferLimitExceeded);
                }

                let reassembler = reassembly_map.get_mut(&key).unwrap();

                // Check timeout
                if reassembler.is_timed_out() {
                    reassembly_map.remove(&key);
                    return Err(DiscoveryError::ReassemblyTimeout);
                }

                match reassembler.add_fragment(frag)? {
                    Some(payload) => {
                        reassembly_map.remove(&key);

                        // Get the announced IPv6 from pending sprays
                        let pending = self.pending_sprays.lock().await;
                        let spray = pending.get(&source).ok_or(DiscoveryError::InvalidPacket)?;
                        let announced_ipv6 = spray.ipv6;
                        drop(pending);

                        // Verify the key exchange payload
                        let (pubkey, kem_pubkey) = verify_and_extract_pubkey(
                            &payload,
                            &announced_ipv6,
                            source.ip(),
                            source.port(),
                            &self.cookie_secret,
                        )?;

                        // Clean up pending spray
                        let mut pending = self.pending_sprays.lock().await;
                        pending.remove(&source);

                        Ok(DiscoveryAction::IdentityVerified {
                            source,
                            public_key: pubkey,
                            kem_public_key: kem_pubkey,
                            ipv6: std::net::Ipv6Addr::from(announced_ipv6),
                        })
                    }
                    None => Ok(DiscoveryAction::FragmentReceived),
                }
            }
            _ => Err(DiscoveryError::InvalidPacket),
        }
    }

    /// Get the cookie secret (for testing).
    pub fn cookie_secret(&self) -> &[u8; 32] {
        &self.cookie_secret
    }
}

/// Actions resulting from handling a discovery packet.
#[derive(Debug)]
pub enum DiscoveryAction {
    /// Cookie was sent in response to a spray.
    CookieSent { spray: SprayPacket, cookie: CookiePacket },
    /// A fragment was received but reassembly is incomplete.
    FragmentReceived,
    /// Identity was verified after full key exchange.
    IdentityVerified {
        source: SocketAddr,
        public_key: Vec<u8>,
        kem_public_key: Vec<u8>,
        ipv6: std::net::Ipv6Addr,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_spray_targets() {
        let targets = generate_spray_targets(DEFAULT_SPRAY_TARGETS);
        // Two /24 ranges, minus network and broadcast = 254 + 254 = 508
        assert_eq!(targets.len(), 508, "expected 508 targets, got {}", targets.len());

        // Check first range
        assert!(targets.iter().any(|ip| ip.octets()[0] == 62 && ip.octets()[1] == 19 && ip.octets()[2] == 189));
        // Check second range
        assert!(targets.iter().any(|ip| ip.octets()[0] == 151 && ip.octets()[1] == 218 && ip.octets()[2] == 243));
    }

    #[test]
    fn test_spray_packet_roundtrip() {
        let identity = Identity::generate();
        let packet = SprayPacket::new(&identity);
        let bytes = packet.to_bytes();
        assert_eq!(bytes.len(), SprayPacket::SIZE);

        let parsed = SprayPacket::from_bytes(&bytes).expect("parse failed");
        assert_eq!(parsed.ipv6, packet.ipv6);
        assert_eq!(parsed.nonce, packet.nonce);
        assert_eq!(parsed.timestamp, packet.timestamp);
        assert_eq!(parsed.ipv6_addr(), identity.ipv6());
    }

    #[test]
    fn test_spray_packet_invalid_magic() {
        let mut bytes = [0u8; SprayPacket::SIZE];
        bytes[0] = 0xFF;
        assert!(SprayPacket::from_bytes(&bytes).is_err());
    }

    #[test]
    fn test_cookie_create_and_validate() {
        let secret = [0xAB; 32];
        let source_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let source_port = 41800;

        let cookie = CookiePacket::create(source_ip, source_port, &secret);
        assert!(cookie.validate(source_ip, source_port, &secret).is_ok());
    }

    #[test]
    fn test_cookie_wrong_secret() {
        let secret1 = [0xAB; 32];
        let secret2 = [0xCD; 32];
        let source_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let source_port = 41800;

        let cookie = CookiePacket::create(source_ip, source_port, &secret1);
        assert!(cookie.validate(source_ip, source_port, &secret2).is_err());
    }

    #[test]
    fn test_cookie_wrong_source() {
        let secret = [0xAB; 32];
        let source_ip1: IpAddr = "203.0.113.5".parse().unwrap();
        let source_ip2: IpAddr = "203.0.113.6".parse().unwrap();
        let source_port = 41800;

        let cookie = CookiePacket::create(source_ip1, source_port, &secret);
        assert!(cookie.validate(source_ip2, source_port, &secret).is_err());
    }

    #[test]
    fn test_cookie_roundtrip() {
        let secret = [0xAB; 32];
        let source_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let source_port = 41800;

        let cookie = CookiePacket::create(source_ip, source_port, &secret);
        let bytes = cookie.to_bytes();
        assert_eq!(bytes.len(), CookiePacket::SIZE);

        let parsed = CookiePacket::from_bytes(&bytes).expect("parse failed");
        assert_eq!(parsed.nonce, cookie.nonce);
        assert_eq!(parsed.hmac, cookie.hmac);
        assert_eq!(parsed.timestamp, cookie.timestamp);
        assert!(parsed.validate(source_ip, source_port, &secret).is_ok());
    }

    #[test]
    fn test_fragmentation_roundtrip() {
        let payload: Vec<u8> = (0..7000).map(|i| (i % 256) as u8).collect();
        let fragments = fragment_payload(&payload, 12345);

        // Should be ~6 fragments for 7000 bytes at 1193 bytes each
        assert!(fragments.len() >= 5 && fragments.len() <= 7);

        // Reassemble
        let mut reassembler = FragmentReassembler::new(12345, fragments.len() as u16).expect("new failed");
        let mut result = None;
        for frag in fragments {
            if let Some(payload) = reassembler.add_fragment(frag).expect("add failed") {
                result = Some(payload);
            }
        }

        let reassembled = result.expect("reassembly incomplete");
        assert_eq!(reassembled, payload);
    }

    #[test]
    fn test_reassembler_rejects_too_many_fragments() {
        // MAX_FRAGMENTS_PER_SESSION + 1 should be rejected
        let result = FragmentReassembler::new(1, MAX_FRAGMENTS_PER_SESSION + 1);
        assert!(result.is_err());
        match result {
            Err(DiscoveryError::TooManyFragments) => {}
            _ => panic!("expected TooManyFragments error"),
        }
    }

    #[test]
    fn test_reassembler_rejects_zero_fragments() {
        let result = FragmentReassembler::new(1, 0);
        assert!(result.is_err());
    }

    #[test]
    fn test_reassembler_buffer_size() {
        let mut r = FragmentReassembler::new(1, 3).expect("new failed");
        assert_eq!(r.buffer_size(), 0);

        let frag = KeyExchangeFragment {
            frag_id: 1,
            frag_index: 0,
            frag_total: 3,
            payload: vec![0xAA; 100],
        };
        r.add_fragment(frag).expect("add failed");
        assert_eq!(r.buffer_size(), 100);
    }

    #[test]
    fn test_max_constants_are_reasonable() {
        // Key exchange payload is ~7.3KB = ~7 fragments at 1193B each
        // MAX_FRAGMENTS_PER_SESSION should be well above this
        assert!(MAX_FRAGMENTS_PER_SESSION >= 16);
        // MAX_REASSEMBLY_BYTES should be well above a single key exchange
        assert!(MAX_REASSEMBLY_BYTES >= 65536);
        // Session limit should be reasonable
        assert!(MAX_REASSEMBLY_SESSIONS >= 16);
        assert!(MAX_REASSEMBLY_SESSIONS <= 1024);
    }

    #[test]
    fn test_fragment_roundtrip() {
        let frag = KeyExchangeFragment {
            frag_id: 42,
            frag_index: 0,
            frag_total: 3,
            payload: vec![0xAA; 100],
        };
        let bytes = frag.to_bytes();
        let parsed = KeyExchangeFragment::from_bytes(&bytes).expect("parse failed");
        assert_eq!(parsed.frag_id, 42);
        assert_eq!(parsed.frag_index, 0);
        assert_eq!(parsed.frag_total, 3);
        assert_eq!(parsed.payload, vec![0xAA; 100]);
    }

    #[test]
    fn test_key_exchange_payload_build_and_verify() {
        let identity = Identity::generate();
        let kem_pubkey = vec![0u8; crate::transport::ML_KEM_1024_PUBLIC_KEY_SIZE];
        let secret = [0xAB; 32];
        let source_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let source_port = 41800;

        let cookie = CookiePacket::create(source_ip, source_port, &secret);
        let payload = build_key_exchange_payload(&identity, &kem_pubkey, &cookie);

        let expected_len = ML_DSA_87_PUBLIC_KEY_SIZE
            + crate::transport::ML_KEM_1024_PUBLIC_KEY_SIZE
            + ML_DSA_87_SIGNATURE_SIZE + 16 + 32 + 8;
        assert_eq!(payload.len(), expected_len);

        let announced_ipv6 = identity.ipv6().octets();
        let (pubkey, extracted_kem) = verify_and_extract_pubkey(
            &payload,
            &announced_ipv6,
            source_ip,
            source_port,
            &secret,
        ).expect("verification failed");

        assert_eq!(pubkey, identity.public_key());
        assert_eq!(extracted_kem, kem_pubkey);
    }

    #[test]
    fn test_key_exchange_wrong_cookie_secret() {
        let identity = Identity::generate();
        let kem_pubkey = vec![0u8; crate::transport::ML_KEM_1024_PUBLIC_KEY_SIZE];
        let secret1 = [0xAB; 32];
        let secret2 = [0xCD; 32];
        let source_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let source_port = 41800;

        let cookie = CookiePacket::create(source_ip, source_port, &secret1);
        let payload = build_key_exchange_payload(&identity, &kem_pubkey, &cookie);
        let announced_ipv6 = identity.ipv6().octets();

        assert!(verify_and_extract_pubkey(
            &payload,
            &announced_ipv6,
            source_ip,
            source_port,
            &secret2,
        ).is_err());
    }

    #[test]
    fn test_key_exchange_ipv6_mismatch() {
        let identity = Identity::generate();
        let kem_pubkey = vec![0u8; crate::transport::ML_KEM_1024_PUBLIC_KEY_SIZE];
        let secret = [0xAB; 32];
        let source_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let source_port = 41800;

        let cookie = CookiePacket::create(source_ip, source_port, &secret);
        let payload = build_key_exchange_payload(&identity, &kem_pubkey, &cookie);

        // Use wrong IPv6
        let wrong_ipv6 = [0xFF; 16];
        assert!(verify_and_extract_pubkey(
            &payload,
            &wrong_ipv6,
            source_ip,
            source_port,
            &secret,
        ).is_err());
    }

    #[tokio::test]
    async fn test_full_discovery_flow() {
        // Create two identities
        let alice_identity = Arc::new(Identity::generate());
        let bob_identity = Arc::new(Identity::generate());

        // Create UDP sockets on localhost
        let alice_socket = Arc::new(
            UdpSocket::bind("127.0.0.1:0").await.expect("alice bind"),
        );
        let bob_socket = Arc::new(
            UdpSocket::bind("127.0.0.1:0").await.expect("bob bind"),
        );
        let alice_addr = alice_socket.local_addr().expect("alice addr");
        let bob_addr = bob_socket.local_addr().expect("bob addr");

        // Bob runs a discovery responder
        let bob_responder = Arc::new(DiscoveryResponder::new(bob_socket.clone()));

        // Alice sends a spray packet to Bob
        let spray = SprayPacket::new(&alice_identity);
        let spray_bytes = spray.to_bytes();
        alice_socket.send_to(&spray_bytes, bob_addr).await.expect("send spray");

        // Bob receives and handles the spray
        let mut buf = [0u8; 2048];
        let (len, src) = bob_socket.recv_from(&mut buf).await.expect("bob recv");
        let action = bob_responder.handle_packet(&buf[..len], src).await.expect("bob handle");

        match action {
            DiscoveryAction::CookieSent { cookie, .. } => {
                // Alice receives the cookie
                let (len, _src) = alice_socket.recv_from(&mut buf).await.expect("alice recv cookie");
                let received_cookie = CookiePacket::from_bytes(&buf[..len]).expect("parse cookie");

                // Verify the cookie matches
                assert_eq!(received_cookie.nonce, cookie.nonce);

                // Alice builds and sends the key exchange payload (fragmented)
                let alice_kem_pubkey = vec![0u8; crate::transport::ML_KEM_1024_PUBLIC_KEY_SIZE];
                let payload = build_key_exchange_payload(&alice_identity, &alice_kem_pubkey, &received_cookie);
                let fragments = fragment_payload(&payload, 1);

                for frag in &fragments {
                    let frag_bytes = frag.to_bytes();
                    alice_socket.send_to(&frag_bytes, bob_addr).await.expect("send frag");
                }

                // Bob receives all fragments
                let mut verified = false;
                for _ in 0..fragments.len() {
                    let (len, src) = bob_socket.recv_from(&mut buf).await.expect("bob recv frag");
                    let action = bob_responder.handle_packet(&buf[..len], src).await.expect("bob handle frag");
                    if let DiscoveryAction::IdentityVerified { public_key, kem_public_key, ipv6, .. } = action {
                        assert_eq!(public_key, alice_identity.public_key());
                        assert_eq!(kem_public_key, alice_kem_pubkey);
                        assert_eq!(ipv6, alice_identity.ipv6());
                        verified = true;
                    }
                }
                assert!(verified, "identity should be verified");
            }
            _ => panic!("expected CookieSent action"),
        }
    }
}
