//! LAN: TUN interface + IPv6 routing between hosts over the encrypted transport.
//!
//! Architecture:
//! ```text
//! Application → OS Network Stack → TUN Interface → LanRouter → PqTransport → UDP → Internet
//! Internet → UDP → PqTransport → LanRouter → TUN Interface → OS Network Stack → Application
//! ```
//!
//! Each host has an IPv6 address derived from its ML-DSA-87 identity.
//! The PeerTable maps destination IPv6 addresses to peer endpoints + transport states.

use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};
use thiserror::Error;

use crate::transport::PqTransport;

#[derive(Debug, Error)]
pub enum LanError {
    #[error("peer not found for IPv6 {0}")]
    PeerNotFound(Ipv6Addr),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("tun error: {0}")]
    Tun(String),
    #[error("invalid IPv6 packet")]
    InvalidPacket,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Information about a connected peer.
#[derive(Clone)]
pub struct PeerInfo {
    /// The peer's IPv6 address (derived from their ML-DSA-87 public key).
    pub ipv6: Ipv6Addr,
    /// The peer's public UDP endpoint.
    pub endpoint: SocketAddr,
    /// The peer's ML-DSA-87 public key.
    pub public_key: Vec<u8>,
    /// The peer's ML-KEM-1024 static public key.
    pub kem_public_key: Vec<u8>,
}

/// A connected peer with an active encrypted transport.
pub struct Peer {
    pub info: PeerInfo,
    pub transport: Mutex<PqTransport>,
}

/// Maps IPv6 addresses to connected peers.
///
/// This is the routing table for the overlay LAN.
pub struct PeerTable {
    peers: RwLock<HashMap<Ipv6Addr, Arc<Peer>>>,
}

impl PeerTable {
    pub fn new() -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
        }
    }

    /// Add a peer to the routing table.
    pub async fn add_peer(&self, info: PeerInfo, transport: PqTransport) {
        let peer = Arc::new(Peer {
            info: info.clone(),
            transport: Mutex::new(transport),
        });
        let mut peers = self.peers.write().await;
        peers.insert(info.ipv6, peer);
    }

    /// Remove a peer from the routing table.
    pub async fn remove_peer(&self, ipv6: &Ipv6Addr) -> bool {
        let mut peers = self.peers.write().await;
        peers.remove(ipv6).is_some()
    }

    /// Look up a peer by IPv6 address.
    pub async fn lookup(&self, ipv6: &Ipv6Addr) -> Option<Arc<Peer>> {
        let peers = self.peers.read().await;
        peers.get(ipv6).cloned()
    }

    /// Get all connected peers.
    pub async fn all_peers(&self) -> Vec<PeerInfo> {
        let peers = self.peers.read().await;
        peers.values().map(|p| p.info.clone()).collect()
    }

    /// Get the number of connected peers.
    pub async fn peer_count(&self) -> usize {
        let peers = self.peers.read().await;
        peers.len()
    }
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract the destination IPv6 address from an IPv6 packet.
///
/// IPv6 header format (40 bytes):
/// - Version/Traffic Class/Flow Label: 4 bytes
/// - Payload Length: 2 bytes
/// - Next Header: 1 byte
/// - Hop Limit: 1 byte
/// - Source Address: 16 bytes (offset 8)
/// - Destination Address: 16 bytes (offset 24)
pub fn extract_dest_ipv6(packet: &[u8]) -> Result<Ipv6Addr, LanError> {
    if packet.len() < 40 {
        return Err(LanError::InvalidPacket);
    }
    // Check version (first 4 bits should be 6)
    if packet[0] >> 4 != 6 {
        return Err(LanError::InvalidPacket);
    }
    let mut dest = [0u8; 16];
    dest.copy_from_slice(&packet[24..40]);
    Ok(Ipv6Addr::from(dest))
}

/// Extract the source IPv6 address from an IPv6 packet.
pub fn extract_src_ipv6(packet: &[u8]) -> Result<Ipv6Addr, LanError> {
    if packet.len() < 40 {
        return Err(LanError::InvalidPacket);
    }
    if packet[0] >> 4 != 6 {
        return Err(LanError::InvalidPacket);
    }
    let mut src = [0u8; 16];
    src.copy_from_slice(&packet[8..24]);
    Ok(Ipv6Addr::from(src))
}

/// The LAN router: routes IPv6 packets between the TUN interface and
/// encrypted transports to peers.
///
/// This struct contains the routing logic but not the actual I/O.
/// The caller is responsible for reading from TUN/UDP and calling the
/// appropriate methods.
pub struct LanRouter {
    /// Our own IPv6 address.
    local_ipv6: Ipv6Addr,
    /// The peer routing table.
    peer_table: Arc<PeerTable>,
}

impl LanRouter {
    pub fn new(local_ipv6: Ipv6Addr, peer_table: Arc<PeerTable>) -> Self {
        Self {
            local_ipv6,
            peer_table,
        }
    }

    /// Get our local IPv6 address.
    pub fn local_ipv6(&self) -> Ipv6Addr {
        self.local_ipv6
    }

    /// Get a reference to the peer table.
    pub fn peer_table(&self) -> Arc<PeerTable> {
        Arc::clone(&self.peer_table)
    }

    /// Route an outbound IPv6 packet from the TUN interface.
    ///
    /// Looks up the destination IPv6 in the peer table, encrypts the packet
    /// using the peer's transport, and returns the encrypted bytes + endpoint.
    ///
    /// Returns `None` if the packet is destined for ourselves.
    pub async fn route_outbound(
        &self,
        packet: &[u8],
    ) -> Result<Option<(SocketAddr, Vec<u8>)>, LanError> {
        let dest = extract_dest_ipv6(packet)?;

        // Don't route packets destined for ourselves
        if dest == self.local_ipv6 {
            return Ok(None);
        }

        let peer = self
            .peer_table
            .lookup(&dest)
            .await
            .ok_or(LanError::PeerNotFound(dest))?;

        let mut transport = peer.transport.lock().await;
        let mut buf = vec![0u8; packet.len() + 64]; // overhead for encryption tag
        let n = transport
            .send(packet, &mut buf)
            .map_err(|e| LanError::Transport(e.to_string()))?;
        buf.truncate(n);

        Ok(Some((peer.info.endpoint, buf)))
    }

    /// Route an inbound encrypted packet from the UDP socket.
    ///
    /// Finds the peer by source address, decrypts the packet, and returns
    /// the plaintext IPv6 packet for writing to the TUN interface.
    pub async fn route_inbound(
        &self,
        source: SocketAddr,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, LanError> {
        // Find the peer by endpoint address
        let peers = self.peer_table.all_peers().await;
        let peer_info = peers
            .iter()
            .find(|p| p.endpoint == source)
            .ok_or(LanError::PeerNotFound(Ipv6Addr::UNSPECIFIED))?;

        let peer = self
            .peer_table
            .lookup(&peer_info.ipv6)
            .await
            .ok_or(LanError::PeerNotFound(peer_info.ipv6))?;

        let mut transport = peer.transport.lock().await;
        let mut buf = vec![0u8; ciphertext.len()];
        let n = transport
            .receive(ciphertext, &mut buf)
            .map_err(|e| LanError::Transport(e.to_string()))?;
        buf.truncate(n);

        Ok(buf)
    }
}

/// Configuration for the TUN device.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Name of the TUN interface (e.g., "connettilo0").
    pub name: String,
    /// Our IPv6 address (derived from identity).
    pub ipv6: Ipv6Addr,
    /// MTU for the interface.
    pub mtu: u16,
}

impl TunConfig {
    pub fn new(name: &str, ipv6: Ipv6Addr) -> Self {
        Self {
            name: name.to_string(),
            ipv6,
            mtu: 1400, // Leave room for encryption overhead
        }
    }
}

/// Manages the TUN network interface.
///
/// On Linux, this creates a TUN device via /dev/net/tun.
/// Requires root or CAP_NET_ADMIN capability.
pub struct TunManager {
    config: TunConfig,
}

impl TunManager {
    pub fn new(config: TunConfig) -> Self {
        Self { config }
    }

    /// Create and configure the TUN device.
    ///
    /// On Linux:
    /// 1. Creates a TUN device using the `tun` crate (sync)
    /// 2. Configures IPv6 address, MTU, and routes using the `ip` command
    /// 3. Converts to async for tokio I/O
    ///
    /// Requires root or CAP_NET_ADMIN.
    #[cfg(target_os = "linux")]
    pub fn create(&self) -> Result<RealTunDevice, LanError> {
        use tun::Configuration;
        use tun::AbstractDevice;

        // Step 1: Create the TUN device (sync, to get the name)
        let mut config = Configuration::default();
        config.platform_config(|c| {
            c.ensure_root_privileges(true);
        });

        let dev = tun::create(&config)
            .map_err(|e| LanError::Tun(format!("failed to create TUN: {}", e)))?;

        let name = dev.tun_name()
            .map_err(|e| LanError::Tun(format!("get name: {}", e)))?;

        // Step 2: Configure IPv6 using the `ip` command
        self.configure_ipv6(&name)?;

        // Step 3: Convert to async
        let async_dev = tun::AsyncDevice::new(dev)
            .map_err(|e| LanError::Tun(format!("async conversion: {}", e)))?;

        Ok(RealTunDevice {
            dev: async_dev,
            name,
            mtu: self.config.mtu,
        })
    }

    /// Configure IPv6 address, MTU, and bring the interface up using `ip` command.
    #[cfg(target_os = "linux")]
    fn configure_ipv6(&self, name: &str) -> Result<(), LanError> {
        use std::process::Command;

        let ipv6 = self.config.ipv6.to_string();
        let mtu = self.config.mtu.to_string();

        // Assign IPv6 address
        let output = Command::new("ip")
            .args(["-6", "addr", "add", &format!("{}/64", ipv6), "dev", name])
            .output()
            .map_err(|e| LanError::Tun(format!("ip addr add: {}", e)))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Ignore "File exists" errors (address already assigned)
            if !stderr.contains("File exists") {
                return Err(LanError::Tun(format!("ip addr add failed: {}", stderr)));
            }
        }

        // Set MTU
        let output = Command::new("ip")
            .args(["link", "set", "dev", name, "mtu", &mtu])
            .output()
            .map_err(|e| LanError::Tun(format!("ip link set mtu: {}", e)))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(LanError::Tun(format!("ip link set mtu failed: {}", stderr)));
        }

        // Bring interface up
        let output = Command::new("ip")
            .args(["link", "set", "dev", name, "up"])
            .output()
            .map_err(|e| LanError::Tun(format!("ip link set up: {}", e)))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(LanError::Tun(format!("ip link set up failed: {}", stderr)));
        }

        Ok(())
    }

    /// Add a route for a peer's IPv6 address through the TUN interface.
    #[cfg(target_os = "linux")]
    pub fn add_peer_route(&self, name: &str, peer_ipv6: &Ipv6Addr) -> Result<(), LanError> {
        use std::process::Command;

        let output = Command::new("ip")
            .args(["-6", "route", "add", &format!("{}/128", peer_ipv6), "dev", name])
            .output()
            .map_err(|e| LanError::Tun(format!("ip route add: {}", e)))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Ignore "File exists" errors
            if !stderr.contains("File exists") {
                return Err(LanError::Tun(format!("ip route add failed: {}", stderr)));
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn create(&self) -> Result<RealTunDevice, LanError> {
        Err(LanError::Tun("TUN device only supported on Linux".into()))
    }

    /// Get the TUN configuration.
    pub fn config(&self) -> &TunConfig {
        &self.config
    }
}

/// Add a route for a peer's IPv6 address through a TUN interface.
///
/// Uses the `ip` command. Requires root or CAP_NET_ADMIN.
#[cfg(target_os = "linux")]
pub fn add_tun_route(tun_name: &str, peer_ipv6: &Ipv6Addr) -> Result<(), LanError> {
    use std::process::Command;

    let output = Command::new("ip")
        .args(["-6", "route", "add", &format!("{}/128", peer_ipv6), "dev", tun_name])
        .output()
        .map_err(|e| LanError::Tun(format!("ip route add: {}", e)))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Ignore "File exists" errors
        if !stderr.contains("File exists") {
            return Err(LanError::Tun(format!("ip route add failed: {}", stderr)));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn add_tun_route(_tun_name: &str, _peer_ipv6: &Ipv6Addr) -> Result<(), LanError> {
    Ok(())
}

/// A real TUN device backed by the `tun` crate.
#[cfg(target_os = "linux")]
pub struct RealTunDevice {
    dev: tun::AsyncDevice,
    name: String,
    mtu: u16,
}

#[cfg(target_os = "linux")]
impl RealTunDevice {
    /// Get the interface name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Read a packet from the TUN interface (outbound, from OS to peer).
    pub async fn read(&mut self, buf: &mut [u8]) -> Result<usize, LanError> {
        use tokio::io::AsyncReadExt;
        self.dev
            .read(buf)
            .await
            .map_err(|e| LanError::Tun(format!("read failed: {}", e)))
    }

    /// Write a packet to the TUN interface (inbound, from peer to OS).
    pub async fn write(&mut self, packet: &[u8]) -> Result<(), LanError> {
        use tokio::io::AsyncWriteExt;
        self.dev
            .write_all(packet)
            .await
            .map_err(|e| LanError::Tun(format!("write failed: {}", e)))
    }

    /// Get the MTU of the device.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }
}

#[cfg(not(target_os = "linux"))]
pub struct RealTunDevice;

/// A TUN device for reading and writing IPv6 packets.
///
/// This is an abstraction over the actual TUN interface.
/// The mock implementation is used for testing.
pub struct TunDevice {
    /// Channel for receiving packets from the OS (to be sent to peers).
    pub outbound_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    /// Channel for sending packets to the OS (received from peers).
    pub inbound_tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

impl TunDevice {
    /// Create a mock TUN device for testing.
    ///
    /// Returns the device and the test-side handles for injecting/extracting packets.
    pub fn mock() -> (Self, tokio::sync::mpsc::Sender<Vec<u8>>, tokio::sync::mpsc::Receiver<Vec<u8>>) {
        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(100);
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(100);
        (
            Self {
                outbound_rx,
                inbound_tx,
            },
            outbound_tx,
            inbound_rx,
        )
    }

    /// Read a packet from the TUN interface (outbound, to be sent to a peer).
    pub async fn read(&mut self) -> Option<Vec<u8>> {
        self.outbound_rx.recv().await
    }

    /// Write a packet to the TUN interface (inbound, from a peer).
    pub async fn write(&self, packet: Vec<u8>) -> Result<(), LanError> {
        self.inbound_tx
            .send(packet)
            .await
            .map_err(|_| LanError::Tun("channel closed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::transport::{generate_static_keypair, static_public_key_bytes, Initiator, Responder};

    /// Helper: create a connected pair of transports for testing.
    async fn create_transport_pair() -> (PqTransport, PqTransport) {
        let alice_static = generate_static_keypair().expect("alice keygen");
        let bob_static = generate_static_keypair().expect("bob keygen");
        let bob_pubkey = static_public_key_bytes(&bob_static);

        let mut alice = Initiator::new(alice_static, &bob_pubkey).expect("alice init");
        let mut bob = Responder::new(bob_static).expect("bob init");

        let mut msg1 = [0u8; 65535];
        let n1 = alice.write_message_1(&mut msg1).expect("alice msg1");
        bob.read_message_1(&msg1[..n1]).expect("bob read msg1");

        let mut msg2 = [0u8; 65535];
        let (n2, bob_transport) = bob.write_message_2_and_finalize(&mut msg2).expect("bob msg2");
        let alice_transport = alice.read_message_2_and_finalize(&msg2[..n2]).expect("alice finalize");

        (alice_transport, bob_transport)
    }

    /// Helper: create a minimal IPv6 packet.
    fn make_ipv6_packet(src: Ipv6Addr, dest: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + payload.len()];
        packet[0] = 0x60; // Version 6
        let payload_len = (payload.len() as u16).to_be_bytes();
        packet[4..6].copy_from_slice(&payload_len);
        packet[6] = 59; // Next header: no next header
        packet[7] = 64; // Hop limit
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dest.octets());
        packet[40..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn test_extract_dest_ipv6() {
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dest: Ipv6Addr = "fd00::2".parse().unwrap();
        let packet = make_ipv6_packet(src, dest, b"hello");

        let extracted = extract_dest_ipv6(&packet).expect("extract failed");
        assert_eq!(extracted, dest);
    }

    #[test]
    fn test_extract_src_ipv6() {
        let src: Ipv6Addr = "fd00::1".parse().unwrap();
        let dest: Ipv6Addr = "fd00::2".parse().unwrap();
        let packet = make_ipv6_packet(src, dest, b"hello");

        let extracted = extract_src_ipv6(&packet).expect("extract failed");
        assert_eq!(extracted, src);
    }

    #[test]
    fn test_extract_ipv6_invalid_version() {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x40; // Version 4, not 6
        assert!(extract_dest_ipv6(&packet).is_err());
    }

    #[test]
    fn test_extract_ipv6_too_short() {
        let packet = vec![0u8; 20];
        assert!(extract_dest_ipv6(&packet).is_err());
    }

    #[tokio::test]
    async fn test_peer_table_add_lookup_remove() {
        let table = PeerTable::new();
        let ipv6: Ipv6Addr = "fd00::1".parse().unwrap();
        let endpoint: SocketAddr = "127.0.0.1:41800".parse().unwrap();

        let info = PeerInfo {
            ipv6,
            endpoint,
            public_key: vec![0u8; 2592],
            kem_public_key: vec![0u8; 1568],
        };

        let (transport, _) = create_transport_pair().await;
        table.add_peer(info.clone(), transport).await;

        assert_eq!(table.peer_count().await, 1);

        let peer = table.lookup(&ipv6).await.expect("peer not found");
        assert_eq!(peer.info.ipv6, ipv6);
        assert_eq!(peer.info.endpoint, endpoint);

        assert!(table.remove_peer(&ipv6).await);
        assert_eq!(table.peer_count().await, 0);
        assert!(table.lookup(&ipv6).await.is_none());
    }

    #[tokio::test]
    async fn test_lan_router_outbound() {
        let alice_identity = Identity::generate();
        let bob_identity = Identity::generate();
        let alice_ipv6 = alice_identity.ipv6();
        let bob_ipv6 = bob_identity.ipv6();

        let table = Arc::new(PeerTable::new());
        let router = LanRouter::new(alice_ipv6, Arc::clone(&table));

        // Add Bob as a peer
        let (alice_transport, _bob_transport) = create_transport_pair().await;
        let bob_endpoint: SocketAddr = "127.0.0.1:41801".parse().unwrap();
        table
            .add_peer(
                PeerInfo {
                    ipv6: bob_ipv6,
                    endpoint: bob_endpoint,
                    public_key: bob_identity.public_key(),
                    kem_public_key: vec![0u8; 1568],
                },
                alice_transport,
            )
            .await;

        // Create a packet from Alice to Bob
        let packet = make_ipv6_packet(alice_ipv6, bob_ipv6, b"hello bob");

        // Route it
        let result = router.route_outbound(&packet).await.expect("route failed");
        assert!(result.is_some());
        let (endpoint, encrypted) = result.unwrap();
        assert_eq!(endpoint, bob_endpoint);
        assert!(!encrypted.is_empty());
        // Encrypted packet should be larger than plaintext (tag overhead)
        assert!(encrypted.len() > packet.len());
    }

    #[tokio::test]
    async fn test_lan_router_outbound_self() {
        let identity = Identity::generate();
        let ipv6 = identity.ipv6();

        let table = Arc::new(PeerTable::new());
        let router = LanRouter::new(ipv6, Arc::clone(&table));

        // Packet destined for ourselves
        let packet = make_ipv6_packet(ipv6, ipv6, b"self");
        let result = router.route_outbound(&packet).await.expect("route failed");
        assert!(result.is_none(), "self-destined packets should not be routed");
    }

    #[tokio::test]
    async fn test_lan_router_outbound_unknown_peer() {
        let alice_identity = Identity::generate();
        let unknown_ipv6: Ipv6Addr = "fd00::dead:beef".parse().unwrap();

        let table = Arc::new(PeerTable::new());
        let router = LanRouter::new(alice_identity.ipv6(), Arc::clone(&table));

        let packet = make_ipv6_packet(alice_identity.ipv6(), unknown_ipv6, b"hello");
        assert!(router.route_outbound(&packet).await.is_err());
    }

    #[tokio::test]
    async fn test_lan_router_roundtrip() {
        let alice_identity = Identity::generate();
        let bob_identity = Identity::generate();
        let alice_ipv6 = alice_identity.ipv6();
        let bob_ipv6 = bob_identity.ipv6();

        // Create transport pair
        let (alice_transport, bob_transport) = create_transport_pair().await;

        // Alice's router
        let alice_table = Arc::new(PeerTable::new());
        let alice_router = LanRouter::new(alice_ipv6, Arc::clone(&alice_table));
        let bob_endpoint: SocketAddr = "127.0.0.1:41801".parse().unwrap();
        alice_table
            .add_peer(
                PeerInfo {
                    ipv6: bob_ipv6,
                    endpoint: bob_endpoint,
                    public_key: bob_identity.public_key(),
                    kem_public_key: vec![0u8; 1568],
                },
                alice_transport,
            )
            .await;

        // Bob's router
        let bob_table = Arc::new(PeerTable::new());
        let bob_router = LanRouter::new(bob_ipv6, Arc::clone(&bob_table));
        let alice_endpoint: SocketAddr = "127.0.0.1:41800".parse().unwrap();
        bob_table
            .add_peer(
                PeerInfo {
                    ipv6: alice_ipv6,
                    endpoint: alice_endpoint,
                    public_key: alice_identity.public_key(),
                    kem_public_key: vec![0u8; 1568],
                },
                bob_transport,
            )
            .await;

        // Alice sends a packet to Bob
        let original_packet = make_ipv6_packet(alice_ipv6, bob_ipv6, b"hello from alice");
        let result = alice_router
            .route_outbound(&original_packet)
            .await
            .expect("alice route failed");
        let (_, encrypted) = result.expect("no route");

        // Bob receives and decrypts
        let decrypted = bob_router
            .route_inbound(alice_endpoint, &encrypted)
            .await
            .expect("bob inbound failed");

        assert_eq!(decrypted, original_packet, "roundtrip should preserve packet");
    }

    #[tokio::test]
    async fn test_tun_device_mock() {
        let (mut device, outbound_tx, mut inbound_rx) = TunDevice::mock();

        // Simulate OS sending a packet to the TUN (outbound)
        let packet = make_ipv6_packet(
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            b"test",
        );
        outbound_tx.send(packet.clone()).await.expect("send failed");

        // Read from device
        let received = device.read().await.expect("read failed");
        assert_eq!(received, packet);

        // Simulate writing a packet to the OS (inbound)
        let inbound_packet = make_ipv6_packet(
            "fd00::2".parse().unwrap(),
            "fd00::1".parse().unwrap(),
            b"reply",
        );
        device.write(inbound_packet.clone()).await.expect("write failed");

        // Read from the OS side
        let os_received = inbound_rx.recv().await.expect("os recv failed");
        assert_eq!(os_received, inbound_packet);
    }

    #[test]
    fn test_tun_config() {
        let ipv6: Ipv6Addr = "fd00::1".parse().unwrap();
        let config = TunConfig::new("connettilo0", ipv6);
        assert_eq!(config.name, "connettilo0");
        assert_eq!(config.ipv6, ipv6);
        assert_eq!(config.mtu, 1400);
    }
}
