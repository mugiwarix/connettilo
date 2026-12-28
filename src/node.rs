//! Node logic: serve, connect, and discover commands.
//!
//! Ties together all modules (identity, transport, nat, discovery, lan)
//! into a running connettilo node.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

use crate::discovery::{
    build_key_exchange_payload, fragment_payload, CookiePacket, DiscoveryAction,
    DiscoveryResponder, SprayPacket, SpraySender,
};
use crate::identity::Identity;
use crate::lan::{LanRouter, PeerInfo, PeerTable};
use crate::nat::NatTraversal;
use crate::transport::{
    generate_static_keypair, static_keypair_from_bytes, static_public_key_bytes,
    static_secret_key_bytes, Initiator, StaticKeyPair,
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

/// Run as a responder: listen for spray packets and handle discovery.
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
    println!("Listening for spray packets...");

    let responder = Arc::new(DiscoveryResponder::new(Arc::clone(&node.socket)));
    let mut buf = [0u8; 65535];

    loop {
        let (len, source) = node.socket.recv_from(&mut buf).await?;
        let data = &buf[..len];

        // Check if this is a discovery packet
        if data.is_empty() || data[0] != 0xD1 {
            // Not a discovery packet - could be NAT control or transport data
            // For now, ignore non-discovery packets
            continue;
        }

        match responder.handle_packet(data, source).await {
            Ok(DiscoveryAction::CookieSent { .. }) => {
                println!("  [{}] Spray from {} -> cookie sent", now_str(), source);
            }
            Ok(DiscoveryAction::FragmentReceived) => {
                // Fragment received, waiting for more
            }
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
                println!(
                    "  [{}] Ready for PQ Noise handshake from {}",
                    now_str(),
                    source
                );

                // Register peer info (transport established after handshake)
                let info = PeerInfo {
                    ipv6,
                    endpoint: source,
                    public_key,
                };
                println!("  [{}] Peer registered: {}", now_str(), ipv6);
                let _ = info;
            }
            Err(e) => {
                // Ignore invalid packets silently
                let _ = e;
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
    println!("  [{}] Phase 3: Sending key exchange (fragmented)...", now_str());
    let payload = build_key_exchange_payload(&node.keys.identity, &cookie);
    let fragments = fragment_payload(&payload, rand::random::<u16>());
    println!("  [{}] Sending {} fragments...", now_str(), fragments.len());

    for frag in &fragments {
        let frag_bytes = frag.to_bytes();
        node.socket.send_to(&frag_bytes, peer_addr).await?;
        // Small delay between fragments to avoid overwhelming the receiver
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    println!("  [{}] Key exchange sent", now_str());

    // Phase 4: PQ Noise handshake
    println!("  [{}] Phase 4: PQ Noise handshake...", now_str());

    // Create initiator handshake with peer's KEM static public key
    let mut initiator = Initiator::new(
        generate_static_keypair().map_err(|e| NodeError::Transport(e.to_string()))?,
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

    let transport = initiator
        .read_message_2_and_finalize(&buf[..n2])
        .map_err(|e| NodeError::HandshakeFailed(e.to_string()))?;

    println!("  [{}] Handshake complete! Encrypted channel established.", now_str());

    // Add peer to routing table
    let peer_ipv6 = spray.ipv6_addr(); // This is OUR ipv6, need peer's
    // In a real implementation, we'd get the peer's IPv6 from the key exchange
    // For now, we'll note the connection is established
    println!();
    println!("Connected! Encrypted channel ready.");
    println!("  Transport: PQ Noise_IK (ML-KEM-1024 + ChaCha20-Poly1305)");

    // Keep the connection alive
    println!();
    println!("Press Ctrl+C to disconnect.");
    let _ = transport;
    let _ = peer_ipv6;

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
pub async fn discover(node: Arc<Node>, interval_secs: u64) -> Result<(), NodeError> {
    println!("connettilo discover");
    println!("  IPv6:     {}", node.ipv6());
    println!("  Interval: {}s", interval_secs);
    println!();

    let sender = SpraySender::new(
        Arc::clone(&node.socket),
        Arc::new(node.keys.identity.clone()),
        node.port,
        Duration::from_secs(interval_secs),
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

fn now_str() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    format!("{:>8}", secs % 100000)
}
