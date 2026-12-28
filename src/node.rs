//! Node logic: serve, connect, and discover commands.
//!
//! Ties together all modules (identity, transport, nat, discovery, lan)
//! into a running connettilo node.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::discovery::{
    build_key_exchange_payload, fragment_payload, CookiePacket, DiscoveryAction,
    DiscoveryResponder, SprayPacket, SpraySender,
};
use crate::identity::Identity;
use crate::lan::{add_tun_route, LanRouter, PeerInfo, PeerTable, TunConfig, TunManager};
use crate::nat::NatTraversal;
use crate::transport::{
    generate_static_keypair, static_keypair_from_bytes, static_public_key_bytes,
    static_secret_key_bytes, Initiator, Responder, StaticKeyPair,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("identity error: {0}")]
    Identity(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("discovery error: {0}")]
    Discovery(String),
    #[error("nat error: {0}")]
    Nat(String),
    #[error("key file not found: {0}")]
    KeyNotFound(PathBuf),
    #[error("invalid key file: {0}")]
    InvalidKey(String),
    #[error("connection timeout")]
    Timeout,
    #[error("handshake failed: {0}")]
    HandshakeFailed(String),
}

/// Key material stored on disk.
pub struct NodeKeys {
    /// ML-DSA-87 identity (32-byte seed).
    pub identity: Identity,
    /// ML-KEM-1024 static keypair for Noise handshake.
    pub static_key: StaticKeyPair,
}

impl NodeKeys {
    /// Generate new key material and save to disk.
    pub fn generate_and_save(dir: &Path) -> Result<Self, NodeError> {
        std::fs::create_dir_all(dir)?;

        // Generate ML-DSA-87 identity
        let identity = Identity::generate();
        let seed_path = dir.join("connettilo.seed");
        std::fs::write(&seed_path, identity.seed())?;

        // Generate ML-KEM-1024 static keypair
        let static_key = generate_static_keypair()
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let kem_pub_path = dir.join("connettilo.kem.pub");
        let kem_sec_path = dir.join("connettilo.kem.sec");
        std::fs::write(&kem_pub_path, static_public_key_bytes(&static_key))?;
        std::fs::write(&kem_sec_path, static_secret_key_bytes(&static_key))?;

        // Also save the ML-DSA public key for sharing
        let pub_path = dir.join("connettilo.pub");
        std::fs::write(&pub_path, identity.public_key())?;

        Ok(Self { identity, static_key })
    }

    /// Load key material from disk.
    pub fn load(dir: &Path) -> Result<Self, NodeError> {
        let seed_path = dir.join("connettilo.seed");
        let kem_pub_path = dir.join("connettilo.kem.pub");
        let kem_sec_path = dir.join("connettilo.kem.sec");

        if !seed_path.exists() {
            return Err(NodeError::KeyNotFound(seed_path));
        }
        if !kem_pub_path.exists() {
            return Err(NodeError::KeyNotFound(kem_pub_path));
        }
        if !kem_sec_path.exists() {
            return Err(NodeError::KeyNotFound(kem_sec_path));
        }

        let seed = std::fs::read(&seed_path)?;
        let identity = Identity::from_seed(&seed)
            .map_err(|e| NodeError::Identity(e.to_string()))?;

        let kem_pub = std::fs::read(&kem_pub_path)?;
        let kem_sec = std::fs::read(&kem_sec_path)?;
        let static_key = static_keypair_from_bytes(&kem_pub, &kem_sec)
            .map_err(|e| NodeError::Transport(e.to_string()))?;

        Ok(Self { identity, static_key })
    }

    /// Get the ML-KEM static public key bytes (for sharing with peers).
    pub fn static_public_key(&self) -> Vec<u8> {
        static_public_key_bytes(&self.static_key)
    }
}

/// A running connettilo node.
pub struct Node {
    pub keys: NodeKeys,
    pub socket: Arc<UdpSocket>,
    pub nat: Arc<NatTraversal>,
    pub peer_table: Arc<PeerTable>,
    pub router: Arc<LanRouter>,
    pub port: u16,
}

impl Node {
    /// Create a new node with the given keys, bound to the given port.
    pub async fn new(keys: NodeKeys, port: u16) -> Result<Self, NodeError> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);

        let nat = Arc::new(
            NatTraversal::from_socket(Arc::clone(&socket))
                .map_err(|e| NodeError::Nat(e.to_string()))?,
        );

        let peer_table = Arc::new(PeerTable::new());
        let router = Arc::new(LanRouter::new(
            keys.identity.ipv6(),
            Arc::clone(&peer_table),
        ));

        Ok(Self {
            keys,
            socket,
            nat,
            peer_table,
            router,
            port,
        })
    }

    /// Get our IPv6 address.
    pub fn ipv6(&self) -> std::net::Ipv6Addr {
        self.keys.identity.ipv6()
    }

    /// Get our ML-KEM static public key bytes.
    pub fn static_public_key(&self) -> Vec<u8> {
        self.keys.static_public_key()
    }
}

/// A pending handshake: identity verified, waiting for Noise handshake msg 1.
struct PendingHandshake {
    peer_info: PeerInfo,
    responder: Responder,
}

/// Run as a responder: listen for spray packets, handle discovery, and
/// complete PQ Noise handshakes with verified peers.
pub async fn serve(node: Arc<Node>) -> Result<(), NodeError> {
    println!("connettilo serve");
    println!("  IPv6:       {}", node.ipv6());
    println!("  Port:       {}", node.port);
    println!("  Pubkey:     {} bytes", node.keys.identity.public_key().len());
    println!("  KEM pubkey: {} bytes", node.static_public_key().len());
    println!();
    println!("Share your KEM public key with peers so they can connect:");
    println!("  {}", hex::encode(&node.static_public_key()[..32]));
    println!("  ...");
    println!();
    println!("Listening...");

    let discovery = Arc::new(DiscoveryResponder::new(Arc::clone(&node.socket)));
    let pending: Arc<Mutex<HashMap<SocketAddr, PendingHandshake>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buf = [0u8; 65535];

    loop {
        let (len, source) = node.socket.recv_from(&mut buf).await?;
        let data = &buf[..len];

        if data.is_empty() {
            continue;
        }

        // Discovery packet?
        if data[0] == 0xD1 {
            match discovery.handle_packet(data, source).await {
                Ok(DiscoveryAction::CookieSent { .. }) => {
                    println!("  [{}] Spray from {} -> cookie sent", now_str(), source);
                }
                Ok(DiscoveryAction::FragmentReceived) => {}
                Ok(DiscoveryAction::IdentityVerified {
                    source,
                    public_key,
                    ipv6,
                }) => {
                    println!(
                        "  [{}] Identity verified: {} ({})",
                        now_str(),
                        ipv6,
                        source
                    );

                    // Create a Noise responder with our persistent static KEM key.
                    // The initiator will send handshake msg 1 next.
                    let responder = match Responder::new(node.keys.static_key.clone()) {
                        Ok(r) => r,
                        Err(e) => {
                            println!("  [{}] Handshake init failed: {}", now_str(), e);
                            continue;
                        }
                    };

                    let info = PeerInfo {
                        ipv6,
                        endpoint: source,
                        public_key,
                    };

                    let mut p = pending.lock().await;
                    p.insert(source, PendingHandshake {
                        peer_info: info,
                        responder,
                    });
                    println!("  [{}] Awaiting handshake from {}", now_str(), source);
                }
                Err(_) => {}
            }
            continue;
        }

        // Check if this is from a pending handshake peer
        let mut p = pending.lock().await;
        if let Some(pending_hs) = p.remove(&source) {
            let PendingHandshake { peer_info, mut responder } = pending_hs;

            // This should be Noise handshake message 1
            match responder.read_message_1(data) {
                Ok(()) => {
                    println!("  [{}] Handshake msg 1 from {}", now_str(), source);

                    // Send handshake message 2 and finalize
                    let mut hs_buf = [0u8; 65535];
                    match responder.write_message_2_and_finalize(&mut hs_buf) {
                        Ok((n2, transport)) => {
                            drop(p); // Release lock before async send
                            if let Err(e) = node.socket.send_to(&hs_buf[..n2], source).await {
                                println!("  [{}] Failed to send msg 2: {}", now_str(), e);
                                continue;
                            }
                            println!(
                                "  [{}] Handshake msg 2 sent ({} bytes)",
                                now_str(),
                                n2
                            );

                            // Exchange identity (IPv6 + ML-DSA pubkey)
                            let mut transport = transport;
                            match exchange_identity(
                                &node.socket,
                                &mut transport,
                                &node.ipv6(),
                                &node.keys.identity.public_key(),
                                source,
                                true, // responder: send first
                            ).await {
                                Ok((peer_ipv6, peer_pubkey)) => {
                                    println!(
                                        "  [{}] Handshake complete! Peer IPv6: {}",
                                        now_str(),
                                        peer_ipv6
                                    );
                                    let info = PeerInfo {
                                        ipv6: peer_ipv6,
                                        endpoint: source,
                                        public_key: peer_pubkey,
                                    };
                                    node.peer_table
                                        .add_peer(info, transport)
                                        .await;
                                    println!(
                                        "  [{}] Peer added to routing table",
                                        now_str()
                                    );
                                }
                                Err(e) => {
                                    println!("  [{}] Identity exchange failed: {}", now_str(), e);
                                }
                            }
                        }
                        Err(e) => {
                            println!("  [{}] Handshake finalize failed: {}", now_str(), e);
                        }
                    }
                }
                Err(e) => {
                    println!("  [{}] Handshake msg 1 failed: {}", now_str(), e);
                    // Put the responder back for retry
                    p.insert(source, PendingHandshake {
                        peer_info,
                        responder,
                    });
                }
            }
        }
    }
}

/// Connect to a specific peer: spray -> cookie -> key exchange -> handshake.
pub async fn connect(
    node: Arc<Node>,
    peer_ip: IpAddr,
    peer_port: u16,
    peer_kem_pubkey: &[u8],
) -> Result<(), NodeError> {
    let peer_addr = SocketAddr::new(peer_ip, peer_port);

    println!("connettilo connect");
    println!("  Our IPv6:   {}", node.ipv6());
    println!("  Peer:       {}", peer_addr);
    println!();

    // Phase 1: Send spray packet
    println!("  [{}] Phase 1: Sending spray...", now_str());
    let spray = SprayPacket::new(&node.keys.identity);
    let spray_bytes = spray.to_bytes();
    node.socket.send_to(&spray_bytes, peer_addr).await?;

    // Phase 2: Wait for cookie
    println!("  [{}] Phase 2: Waiting for cookie...", now_str());
    let mut buf = [0u8; 65535];
    let cookie = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (len, src) = node.socket.recv_from(&mut buf).await?;
            if src != peer_addr {
                continue;
            }
            if len >= 2 && buf[0] == 0xD1 && buf[1] == 0x02 {
                return Ok(CookiePacket::from_bytes(&buf[..len]));
            }
        }
    })
    .await
    .map_err(|_| NodeError::Timeout)?
    .map_err(|e: std::io::Error| NodeError::Io(e))?
    .map_err(|e| NodeError::Discovery(e.to_string()))?;
    println!("  [{}] Cookie received", now_str());

    // Phase 3: Send fragmented key exchange
    println!("  [{}] Phase 3: Sending key exchange...", now_str());
    let payload = build_key_exchange_payload(&node.keys.identity, &cookie);
    let fragments = fragment_payload(&payload, rand::random::<u16>());
    println!("  [{}] Sending {} fragments...", now_str(), fragments.len());

    for frag in &fragments {
        let frag_bytes = frag.to_bytes();
        node.socket.send_to(&frag_bytes, peer_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    println!("  [{}] Key exchange sent", now_str());

    // Phase 4: PQ Noise handshake (using our persistent static KEM key)
    println!("  [{}] Phase 4: PQ Noise handshake...", now_str());

    let mut initiator = Initiator::new(
        node.keys.static_key.clone(),
        peer_kem_pubkey,
    )
    .map_err(|e| NodeError::Transport(e.to_string()))?;

    // Send handshake message 1
    let mut hs_buf = [0u8; 65535];
    let n1 = initiator
        .write_message_1(&mut hs_buf)
        .map_err(|e| NodeError::Transport(e.to_string()))?;
    node.socket.send_to(&hs_buf[..n1], peer_addr).await?;
    println!("  [{}] Handshake msg 1 sent ({} bytes)", now_str(), n1);

    // Wait for handshake message 2
    let n2 = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (len, src) = node.socket.recv_from(&mut buf).await?;
            if src == peer_addr && len > 0 && buf[0] != 0xD1 {
                return Ok(len);
            }
        }
    })
    .await
    .map_err(|_| NodeError::Timeout)?
    .map_err(|e: std::io::Error| NodeError::Io(e))?;

    let mut transport = initiator
        .read_message_2_and_finalize(&buf[..n2])
        .map_err(|e| NodeError::HandshakeFailed(e.to_string()))?;

    println!("  [{}] Handshake complete!", now_str());

    // Exchange identity (IPv6 + ML-DSA pubkey) over encrypted channel
    println!("  [{}] Exchanging identity...", now_str());
    let (peer_ipv6, peer_pubkey) = exchange_identity(
        &node.socket,
        &mut transport,
        &node.ipv6(),
        &node.keys.identity.public_key(),
        peer_addr,
        false, // initiator: receive first
    )
    .await?;

    println!("  [{}] Peer IPv6: {}", now_str(), peer_ipv6);
    println!();
    println!("Connected! Encrypted channel established.");
    println!("  Our IPv6:  {}", node.ipv6());
    println!("  Peer IPv6: {}", peer_ipv6);
    println!("  Transport: PQ Noise_IK (ML-KEM-1024 + ChaCha20-Poly1305)");

    // Add peer to routing table
    let info = PeerInfo {
        ipv6: peer_ipv6,
        endpoint: peer_addr,
        public_key: peer_pubkey,
    };
    node.peer_table.add_peer(info, transport).await;

    println!();
    println!("Press Ctrl+C to disconnect.");

    // Keep alive loop
    loop {
        tokio::time::sleep(Duration::from_secs(25)).await;
        node.nat
            .send_keepalive(peer_addr)
            .await
            .map_err(|e| NodeError::Nat(e.to_string()))?;
    }
}

/// Run the spray sender to announce presence to target ranges.
pub async fn discover(node: Arc<Node>, interval_secs: u64, subnets: &[&str]) -> Result<(), NodeError> {
    println!("connettilo discover");
    println!("  IPv6:     {}", node.ipv6());
    println!("  Interval: {}s", interval_secs);
    println!("  Subnets:  {:?}", subnets);
    println!();

    let sender = SpraySender::new(
        Arc::clone(&node.socket),
        Arc::new(node.keys.identity.clone()),
        node.port,
        Duration::from_secs(interval_secs),
        subnets,
    );

    println!("Spray targets: {} addresses", sender.targets().len());
    println!("Starting spray cycles...");
    println!();

    sender.run().await;
    Ok(())
}

/// Show node status.
pub async fn status(node: &Node) -> Result<(), NodeError> {
    println!("connettilo status");
    println!("  IPv6:       {}", node.ipv6());
    println!("  Port:       {}", node.port);
    println!("  Peers:      {}", node.peer_table.peer_count().await);
    println!();

    let peers = node.peer_table.all_peers().await;
    if peers.is_empty() {
        println!("No connected peers.");
    } else {
        println!("Connected peers:");
        for peer in &peers {
            println!("  {} ({})", peer.ipv6, peer.endpoint);
        }
    }

    Ok(())
}

/// Exchange identity (IPv6 + ML-DSA public key) over an encrypted transport.
///
/// Message format: [IPv6(16) + ML-DSA-87 pubkey(2592)] = 2608 bytes.
///
/// If `is_responder` is true, sends first then receives.
/// If `is_responder` is false, receives first then sends.
///
/// Returns the peer's (IPv6, ML-DSA public key).
async fn exchange_identity(
    socket: &UdpSocket,
    transport: &mut crate::transport::PqTransport,
    our_ipv6: &std::net::Ipv6Addr,
    our_pubkey: &[u8],
    peer_addr: SocketAddr,
    is_responder: bool,
) -> Result<(std::net::Ipv6Addr, Vec<u8>), NodeError> {
    const IDENTITY_SIZE: usize = 16 + 2592; // IPv6 + ML-DSA-87 pubkey

    let mut buf = vec![0u8; 65535];
    let mut send_buf = vec![0u8; IDENTITY_SIZE + 64];

    // Build our identity message
    let mut identity_msg = Vec::with_capacity(IDENTITY_SIZE);
    identity_msg.extend_from_slice(&our_ipv6.octets());
    identity_msg.extend_from_slice(our_pubkey);

    async fn send_identity(
        socket: &UdpSocket,
        transport: &mut crate::transport::PqTransport,
        msg: &[u8],
        send_buf: &mut [u8],
        peer_addr: SocketAddr,
    ) -> Result<(), NodeError> {
        let n = transport
            .send(msg, send_buf)
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        socket.send_to(&send_buf[..n], peer_addr).await?;
        Ok(())
    }

    async fn recv_identity(
        socket: &UdpSocket,
        transport: &mut crate::transport::PqTransport,
        buf: &mut [u8],
        _peer_addr: SocketAddr,
    ) -> Result<(std::net::Ipv6Addr, Vec<u8>), NodeError> {
        let (n, _src) = tokio::time::timeout(
            Duration::from_secs(5),
            socket.recv_from(buf),
        )
        .await
        .map_err(|_| NodeError::Timeout)?
        .map_err(|e: std::io::Error| NodeError::Io(e))?;

        let mut dec_buf = vec![0u8; IDENTITY_SIZE + 64];
        let dn = transport
            .receive(&buf[..n], &mut dec_buf)
            .map_err(|e| NodeError::Transport(e.to_string()))?;

        if dn < IDENTITY_SIZE {
            return Err(NodeError::HandshakeFailed("identity message too short".into()));
        }

        let ipv6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&dec_buf[..16]).unwrap());
        let pubkey = dec_buf[16..16 + 2592].to_vec();
        Ok((ipv6, pubkey))
    }

    if is_responder {
        send_identity(socket, transport, &identity_msg, &mut send_buf, peer_addr).await?;
        recv_identity(socket, transport, &mut buf, peer_addr).await
    } else {
        let result = recv_identity(socket, transport, &mut buf, peer_addr).await?;
        send_identity(socket, transport, &identity_msg, &mut send_buf, peer_addr).await?;
        Ok(result)
    }
}

/// Configuration for an outgoing peer connection.
#[derive(Debug, Clone)]
pub struct PeerConfig {
    /// Peer's socket address (IP:port).
    pub addr: SocketAddr,
    /// Peer's ML-KEM-1024 static public key.
    pub kem_pubkey: Vec<u8>,
}

/// Connect to a peer and optionally add a TUN route.
///
/// This is the reusable connection logic used by both the `connect` CLI command
/// and the `run` command's outgoing peer connections.
///
/// Returns after the encrypted channel is established and the peer is added
/// to the routing table. Does NOT enter a keep-alive loop.
pub async fn connect_to_peer(
    node: Arc<Node>,
    peer_addr: SocketAddr,
    peer_kem_pubkey: &[u8],
    tun_name: Option<&str>,
) -> Result<(), NodeError> {
    println!("  [{}] Connecting to {}...", now_str(), peer_addr);

    // Phase 1: Send spray packet
    let spray = SprayPacket::new(&node.keys.identity);
    node.socket.send_to(&spray.to_bytes(), peer_addr).await?;

    // Phase 2: Wait for cookie
    let mut buf = [0u8; 65535];
    let cookie = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (len, src) = node.socket.recv_from(&mut buf).await?;
            if src != peer_addr {
                continue;
            }
            if len >= 2 && buf[0] == 0xD1 && buf[1] == 0x02 {
                return Ok(CookiePacket::from_bytes(&buf[..len]));
            }
        }
    })
    .await
    .map_err(|_| NodeError::Timeout)?
    .map_err(|e: std::io::Error| NodeError::Io(e))?
    .map_err(|e| NodeError::Discovery(e.to_string()))?;

    // Phase 3: Send fragmented key exchange
    let payload = build_key_exchange_payload(&node.keys.identity, &cookie);
    let fragments = fragment_payload(&payload, rand::random::<u16>());
    for frag in &fragments {
        node.socket.send_to(&frag.to_bytes(), peer_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Phase 4: PQ Noise handshake
    let mut initiator = Initiator::new(
        node.keys.static_key.clone(),
        peer_kem_pubkey,
    )
    .map_err(|e| NodeError::Transport(e.to_string()))?;

    let mut hs_buf = [0u8; 65535];
    let n1 = initiator
        .write_message_1(&mut hs_buf)
        .map_err(|e| NodeError::Transport(e.to_string()))?;
    node.socket.send_to(&hs_buf[..n1], peer_addr).await?;

    // Wait for handshake message 2
    let n2 = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (len, src) = node.socket.recv_from(&mut buf).await?;
            if src == peer_addr && len > 0 && buf[0] != 0xD1 {
                return Ok(len);
            }
        }
    })
    .await
    .map_err(|_| NodeError::Timeout)?
    .map_err(|e: std::io::Error| NodeError::Io(e))?;

    let mut transport = initiator
        .read_message_2_and_finalize(&buf[..n2])
        .map_err(|e| NodeError::HandshakeFailed(e.to_string()))?;

    // Exchange identity (IPv6 + ML-DSA pubkey) over encrypted channel
    let (peer_ipv6, peer_pubkey) = exchange_identity(
        &node.socket,
        &mut transport,
        &node.ipv6(),
        &node.keys.identity.public_key(),
        peer_addr,
        false, // initiator: receive first, then send
    )
    .await?;

    println!("  [{}] Connected to {} (IPv6: {})", now_str(), peer_addr, peer_ipv6);

    // Add peer to routing table
    let info = PeerInfo {
        ipv6: peer_ipv6,
        endpoint: peer_addr,
        public_key: peer_pubkey,
    };
    node.peer_table.add_peer(info, transport).await;

    // Add TUN route if requested
    if let Some(name) = tun_name {
        if let Err(e) = add_tun_route(name, &peer_ipv6) {
            println!("  [{}] Failed to add route: {}", now_str(), e);
        } else {
            println!("  [{}] Route added for {}", now_str(), peer_ipv6);
        }
    }

    Ok(())
}

/// Run a full connettilo node: TUN device + discovery + data plane.
///
/// This combines:
/// - TUN interface creation and configuration
/// - Discovery responder (spray, cookie, key exchange)
/// - PQ Noise handshake handling
/// - Data plane: TUN ↔ UDP packet forwarding through encrypted transports
/// - Outgoing connections to specified peers
/// - Automatic TUN route addition for connected peers
///
/// Requires root or CAP_NET_ADMIN for TUN device creation.
#[cfg(target_os = "linux")]
pub async fn run(node: Arc<Node>, peers: Vec<PeerConfig>, spray_interval_secs: u64, enable_spray: bool, subnets: &[&str]) -> Result<(), NodeError> {
    println!("connettilo run");
    println!("  IPv6:       {}", node.ipv6());
    println!("  Port:       {}", node.port);
    println!();

    // Step 1: Create TUN device
    println!("  [{}] Creating TUN device...", now_str());
    let tun_config = TunConfig::new("connettilo0", node.ipv6());
    let tun_manager = TunManager::new(tun_config);
    let mut tun = match tun_manager.create() {
        Ok(t) => {
            println!("  [{}] TUN device created: {}", now_str(), t.name());
            t
        }
        Err(e) => {
            println!("  [{}] Failed to create TUN: {}", now_str(), e);
            println!();
            println!("  TUN device creation requires root. Try:");
            println!("    sudo {}", std::env::args().collect::<Vec<_>>().join(" "));
            return Err(NodeError::Nat(e.to_string()));
        }
    };

    let tun_name = tun.name().to_string();
    let mtu = tun.mtu() as usize;
    println!("  [{}] MTU: {}", now_str(), mtu);
    println!();

    // Step 2: Start spray sender for automatic peer discovery (default)
    if enable_spray {
        println!("  [{}] Starting spray sender (interval: {}s)...", now_str(), spray_interval_secs);
        let spray_sender = SpraySender::new(
            Arc::clone(&node.socket),
            Arc::new(node.keys.identity.clone()),
            node.port,
            Duration::from_secs(spray_interval_secs),
            subnets,
        );
        println!("  [{}] Spray targets: {} addresses", now_str(), spray_sender.targets().len());
        tokio::spawn(async move {
            spray_sender.run().await;
        });
        println!();
    }

    // Step 3: Connect to specified peers (outgoing, optional)
    for peer_config in &peers {
        println!("  [{}] Connecting to peer {}...", now_str(), peer_config.addr);
        let node_clone = Arc::clone(&node);
        let tun_name_clone = tun_name.clone();
        let peer_addr = peer_config.addr;
        let peer_kem = peer_config.kem_pubkey.clone();
        tokio::spawn(async move {
            if let Err(e) = connect_to_peer(node_clone, peer_addr, &peer_kem, Some(&tun_name_clone)).await {
                println!("  [{}] Failed to connect to {}: {}", now_str(), peer_addr, e);
            }
        });
    }

    if !peers.is_empty() {
        println!();
    }

    println!("  [{}] Starting data plane...", now_str());
    println!();

    // Step 3: Shared state for the data plane
    let discovery = Arc::new(DiscoveryResponder::new(Arc::clone(&node.socket)));
    let pending: Arc<Mutex<HashMap<SocketAddr, PendingHandshake>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Channel for packets from UDP to TUN
    let (tun_tx, mut tun_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(100);

    // Step 4: UDP → TUN task (inbound packets)
    let node_udp = Arc::clone(&node);
    let discovery_udp = Arc::clone(&discovery);
    let pending_udp = Arc::clone(&pending);
    let tun_tx_udp = tun_tx.clone();
    let tun_name_udp = tun_name.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (len, source) = match node_udp.socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let data = &buf[..len];

            if data.is_empty() {
                continue;
            }

            // Discovery packet?
            if data[0] == 0xD1 {
                if let Ok(action) = discovery_udp.handle_packet(data, source).await {
                    match action {
                        DiscoveryAction::CookieSent { .. } => {
                            println!("  [{}] Spray from {} -> cookie sent", now_str(), source);
                        }
                        DiscoveryAction::FragmentReceived => {}
                        DiscoveryAction::IdentityVerified {
                            public_key,
                            ipv6,
                            ..
                        } => {
                            println!("  [{}] Identity verified: {} ({})", now_str(), ipv6, source);
                            if let Ok(responder) = Responder::new(node_udp.keys.static_key.clone()) {
                                let info = PeerInfo {
                                    ipv6,
                                    endpoint: source,
                                    public_key,
                                };
                                let mut p = pending_udp.lock().await;
                                p.insert(source, PendingHandshake { peer_info: info, responder });
                                println!("  [{}] Awaiting handshake from {}", now_str(), source);
                            }
                        }
                    }
                }
                continue;
            }

            // Check pending handshake
            let mut p = pending_udp.lock().await;
            if let Some(pending_hs) = p.remove(&source) {
                let PendingHandshake { peer_info, mut responder } = pending_hs;
                if responder.read_message_1(data).is_ok() {
                    let mut hs_buf = vec![0u8; 65535];
                    if let Ok((n2, mut transport)) = responder.write_message_2_and_finalize(&mut hs_buf) {
                        drop(p);
                        let _ = node_udp.socket.send_to(&hs_buf[..n2], source).await;
                        println!("  [{}] Handshake msg 2 sent to {}", now_str(), source);

                        // Exchange identity (IPv6 + ML-DSA pubkey)
                        match exchange_identity(
                            &node_udp.socket,
                            &mut transport,
                            &node_udp.ipv6(),
                            &node_udp.keys.identity.public_key(),
                            source,
                            true, // responder: send first, then receive
                        ).await {
                            Ok((peer_ipv6, peer_pubkey)) => {
                                println!("  [{}] Handshake complete! Peer: {}", now_str(), peer_ipv6);
                                let info = PeerInfo {
                                    ipv6: peer_ipv6,
                                    endpoint: source,
                                    public_key: peer_pubkey,
                                };
                                node_udp.peer_table.add_peer(info, transport).await;
                                // Add TUN route for this peer
                                if let Err(e) = add_tun_route(&tun_name_udp, &peer_ipv6) {
                                    println!("  [{}] Failed to add route: {}", now_str(), e);
                                } else {
                                    println!("  [{}] Route added for {}", now_str(), peer_ipv6);
                                }
                                println!("  [{}] Peer added to routing table", now_str());
                            }
                            Err(e) => {
                                println!("  [{}] Identity exchange failed: {}", now_str(), e);
                            }
                        }
                    }
                } else {
                    p.insert(source, PendingHandshake { peer_info, responder });
                }
                continue;
            }
            drop(p);

            // Established peer? Route inbound
            let peers = node_udp.peer_table.all_peers().await;
            if peers.iter().any(|p| p.endpoint == source) {
                match node_udp.router.route_inbound(source, data).await {
                    Ok(plaintext) => {
                        let _ = tun_tx_udp.send(plaintext).await;
                    }
                    Err(_) => {}
                }
            }
        }
    });

    // Step 5: TUN task (handles both read from TUN and write to TUN)
    let node_tun = Arc::clone(&node);
    let tun_task = tokio::spawn(async move {
        let mut read_buf = vec![0u8; mtu + 64];
        loop {
            tokio::select! {
                // Read from TUN → route outbound → send via UDP
                result = tun.read(&mut read_buf) => {
                    match result {
                        Ok(n) => {
                            let packet = &read_buf[..n];
                            match node_tun.router.route_outbound(packet).await {
                                Ok(Some((endpoint, encrypted))) => {
                                    let _ = node_tun.socket.send_to(&encrypted, endpoint).await;
                                }
                                Ok(None) => {}
                                Err(_) => {}
                            }
                        }
                        Err(_) => break,
                    }
                }
                // Write to TUN ← from channel (inbound packets from peers)
                Some(packet) = tun_rx.recv() => {
                    let _ = tun.write(&packet).await;
                }
            }
        }
    });

    println!("  [{}] Data plane running. Press Ctrl+C to stop.", now_str());

    // Wait for any task to finish
    tokio::select! {
        _ = udp_task => {},
        _ = tun_task => {},
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub async fn run(_node: Arc<Node>, _peers: Vec<PeerConfig>, _spray_interval_secs: u64, _enable_spray: bool, _subnets: &[&str]) -> Result<(), NodeError> {
    Err(NodeError::Nat("TUN device only supported on Linux".into()))
}

fn now_str() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    format!("{:>8}", secs % 100000)
}
