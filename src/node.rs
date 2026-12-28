//! Node logic: symmetric P2P node with auto-discovery.
//!
//! Each node is indistinguishable: it sprays for discovery, responds to
//! sprays, initiates key exchange on cookie receipt, and completes handshakes.
//! Configuration comes from a YAML file (subnets, accepted keys).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::config::Config;
use crate::discovery::{
    build_key_exchange_payload, fragment_payload, CookiePacket, DiscoveryAction,
    DiscoveryResponder, SprayPacket, SpraySender, KEY_EXCHANGE_TYPE, VERSION,
};
use crate::nat::{NatTraversal, DEFAULT_PORT};
use crate::identity::Identity;
use crate::lan::{PeerInfo, PeerTable, LanRouter};
use crate::transport::{
    generate_static_keypair, static_keypair_from_bytes, static_public_key_bytes,
    static_secret_key_bytes, Initiator, Responder, StaticKeyPair, PqTransport,
    ML_KEM_1024_PUBLIC_KEY_SIZE,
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

/// Packet type byte for KEM pubkey exchange (sent after key exchange verification).
const KEM_PUBKEY_MAGIC: u8 = 0xD2;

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

        let identity = Identity::generate();
        let seed_path = dir.join("connettilo.seed");
        std::fs::write(&seed_path, identity.seed())?;

        let static_key = generate_static_keypair()
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let kem_pub_path = dir.join("connettilo.kem.pub");
        let kem_sec_path = dir.join("connettilo.kem.sec");
        std::fs::write(&kem_pub_path, static_public_key_bytes(&static_key))?;
        std::fs::write(&kem_sec_path, static_secret_key_bytes(&static_key))?;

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

    /// Get the ML-KEM static public key bytes.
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
    pub fn ipv6(&self) -> Ipv6Addr {
        self.keys.identity.ipv6()
    }

    /// Get our ML-KEM static public key bytes.
    pub fn static_public_key(&self) -> Vec<u8> {
        self.keys.static_public_key()
    }
}

/// State for a peer connection in progress.
struct PeerState {
    /// Peer's IPv6 (from spray or key exchange)
    ipv6: Option<Ipv6Addr>,
    /// Peer's ML-DSA public key (from key exchange)
    ml_dsa_pubkey: Option<Vec<u8>>,
    /// Peer's ML-KEM public key (from key exchange or KEM pubkey packet)
    kem_pubkey: Option<Vec<u8>>,
    /// Our role: true if we are the initiator
    is_initiator: bool,
    /// Responder state (if we are the responder)
    responder: Option<Responder>,
    /// Initiator state (if we are the initiator)
    initiator: Option<Initiator>,
}

impl PeerState {
    fn new() -> Self {
        Self {
            ipv6: None,
            ml_dsa_pubkey: None,
            kem_pubkey: None,
            is_initiator: false,
            responder: None,
            initiator: None,
        }
    }
}

/// Run the symmetric node: spray + respond + initiate + handshake.
pub async fn run_node(node: Arc<Node>, config: Config) -> Result<(), NodeError> {
    let our_ipv6 = node.ipv6();
    let our_kem_pubkey = node.static_public_key();

    println!("  Our KEM pubkey (hex, first 64): {}", &hex::encode(&our_kem_pubkey)[..64]);
    println!();

    // Try UPnP port mapping if enabled
    if config.upnp {
        let port = config.port;
        tokio::spawn(async move {
            if let Err(e) = run_upnp_mapping(port).await {
                eprintln!("  [upnp] {}", e);
            }
        });
    }

    // Start spray sender if subnets are configured
    if !config.subnets.is_empty() && config.spray_interval > 0 {
        let subnet_refs: Vec<&str> = config.subnets.iter().map(|s| s.as_str()).collect();
        let spray_sender = SpraySender::new(
            Arc::clone(&node.socket),
            Arc::new(node.keys.identity.clone()),
            DEFAULT_PORT,
            Duration::from_secs(config.spray_interval),
            &subnet_refs,
            config.concurrency,
        );
        println!("  Spray targets: {} addresses", spray_sender.targets().len());
        tokio::spawn(async move {
            spray_sender.run().await;
        });
        println!();
    }

    let discovery = Arc::new(DiscoveryResponder::new(Arc::clone(&node.socket)));

    // Per-peer state machine
    let peer_states: Arc<Mutex<HashMap<SocketAddr, PeerState>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Endpoints with established connections (skip re-discovery)
    let connected_endpoints: Arc<Mutex<std::collections::HashSet<SocketAddr>>> =
        Arc::new(Mutex::new(std::collections::HashSet::new()));

    // IPv6 addresses with established connections (skip re-discovery via different endpoints)
    let connected_ipv6s: Arc<Mutex<std::collections::HashSet<Ipv6Addr>>> =
        Arc::new(Mutex::new(std::collections::HashSet::new()));

    // IPv6 addresses with handshakes in progress (prevent parallel handshakes)
    let pending_ipv6s: Arc<Mutex<std::collections::HashSet<Ipv6Addr>>> =
        Arc::new(Mutex::new(std::collections::HashSet::new()));

    // Endpoints learned via gossip (targeted spray candidates)
    let gossiped_endpoints: Arc<Mutex<std::collections::HashSet<SocketAddr>>> =
        Arc::new(Mutex::new(std::collections::HashSet::new()));

    // Targeted spray task: periodically spray to gossiped endpoints
    {
        let socket = Arc::clone(&node.socket);
        let identity = Arc::new(node.keys.identity.clone());
        let gossiped = Arc::clone(&gossiped_endpoints);
        let connected = Arc::clone(&connected_endpoints);

        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;

                let targets: Vec<SocketAddr> = {
                    let gossip_set = gossiped.lock().await;
                    let conn_set = connected.lock().await;
                    gossip_set.iter()
                        .filter(|ep| !conn_set.contains(ep))
                        .cloned()
                        .collect()
                };

                if targets.is_empty() {
                    continue;
                }

                let packet = SprayPacket::new(&identity);
                let bytes = packet.to_bytes();

                for target in &targets {
                    // Send directly to the gossiped endpoint (IP + port)
                    let _ = socket.send_to(&bytes, *target).await;
                }
            }
        });
    }

    println!("Listening on port {}...", node.port);
    println!();

    let mut buf = [0u8; 65535];

    loop {
        let (len, source) = match node.socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("Recv error: {}", e);
                continue;
            }
        };
        let data = &buf[..len];

        if data.is_empty() {
            continue;
        }

        // KEM pubkey packet?
        if data[0] == KEM_PUBKEY_MAGIC && data.len() == 1 + ML_KEM_1024_PUBLIC_KEY_SIZE {
            handle_kem_pubkey_packet(&node, source, &data[1..], &peer_states, &config).await;
            continue;
        }

        // Discovery packet?
        if data[0] == 0xD1 && data.len() >= 2 {
            match data[1] {
                // === Spray packet: we are the RESPONDER ===
                VERSION => {
                    if let Ok(spray) = SprayPacket::from_bytes(data) {
                        let sender_ipv6 = Ipv6Addr::from(spray.ipv6);

                        // Skip self-sprays (our own IPv6 in the spray packet)
                        if sender_ipv6 == our_ipv6 {
                            continue;
                        }

                        // Skip already-connected peers (by endpoint or IPv6)
                        {
                            let connected = connected_endpoints.lock().await;
                            if connected.contains(&source) {
                                continue;
                            }
                        }
                        {
                            let connected_v6 = connected_ipv6s.lock().await;
                            if connected_v6.contains(&sender_ipv6) {
                                continue;
                            }
                        }
                        {
                            let pending = pending_ipv6s.lock().await;
                            if pending.contains(&sender_ipv6) {
                                continue;
                            }
                        }

                        // Record peer's IPv6
                        {
                            let mut states = peer_states.lock().await;
                            let state = states.entry(source).or_insert_with(PeerState::new);
                            state.ipv6 = Some(sender_ipv6);
                        }

                        match discovery.handle_packet(data, source).await {
                            Ok(DiscoveryAction::CookieSent { .. }) => {
                                println!("  [{}] Spray from {} -> cookie sent", now_str(), source);
                            }
                            Ok(_) => {}
                            Err(e) => {
                                eprintln!("  [{}] Spray error from {}: {}", now_str(), source, e);
                            }
                        }
                    }
                }

                // === Cookie packet: we are the INITIATOR ===
                CookiePacket::TYPE => {
                    // Skip already-connected peers (by endpoint)
                    {
                        let connected = connected_endpoints.lock().await;
                        if connected.contains(&source) {
                            continue;
                        }
                    }
                    // Skip if we know this peer's IPv6 and it's already connected
                    {
                        let states = peer_states.lock().await;
                        if let Some(state) = states.get(&source) {
                            if let Some(ipv6) = state.ipv6 {
                                let connected_v6 = connected_ipv6s.lock().await;
                                if connected_v6.contains(&ipv6) {
                                    continue;
                                }
                            }
                        }
                    }

                    if let Ok(cookie) = CookiePacket::from_bytes(data) {
                        // Tie-breaking: if we know the peer's IPv6, compare
                        let should_initiate = {
                            let states = peer_states.lock().await;
                            match states.get(&source).and_then(|s| s.ipv6) {
                                Some(peer_ipv6) => our_ipv6 < peer_ipv6,
                                None => true,
                            }
                        };

                        if should_initiate {
                            println!("  [{}] Cookie from {} -> initiating", now_str(), source);
                            if let Err(e) = initiate_key_exchange(
                                &node, source, &cookie, &our_kem_pubkey, &peer_states,
                            ).await {
                                eprintln!("  [{}] Init failed: {}", now_str(), e);
                            }
                        } else {
                            println!("  [{}] Cookie from {} -> yielding", now_str(), source);
                        }
                    }
                }

                // === Key exchange fragment: we are the RESPONDER ===
                KEY_EXCHANGE_TYPE => {
                    // Skip already-connected peers
                    {
                        let connected = connected_endpoints.lock().await;
                        if connected.contains(&source) {
                            continue;
                        }
                    }

                    match discovery.handle_packet(data, source).await {
                        Ok(DiscoveryAction::IdentityVerified {
                            source,
                            public_key,
                            kem_public_key,
                            ipv6,
                        }) => {
                            if !config.is_key_accepted(&public_key) {
                                println!("  [{}] REJECTED {} (not in allowlist)", now_str(), source);
                                continue;
                            }

                            // Skip if handshake already in progress or completed for this IPv6
                            {
                                let pending = pending_ipv6s.lock().await;
                                if pending.contains(&ipv6) {
                                    continue;
                                }
                            }
                            {
                                let connected_v6 = connected_ipv6s.lock().await;
                                if connected_v6.contains(&ipv6) {
                                    continue;
                                }
                            }

                            // Mark as pending
                            pending_ipv6s.lock().await.insert(ipv6);

                            println!("  [{}] Identity verified: {} ({})", now_str(), ipv6, source);

                            // Create responder for the Noise handshake
                            let responder = match Responder::new(node.keys.static_key.clone()) {
                                Ok(r) => r,
                                Err(e) => {
                                    eprintln!("  [{}] Responder creation failed: {}", now_str(), e);
                                    pending_ipv6s.lock().await.remove(&ipv6);
                                    continue;
                                }
                            };

                            // Store peer info and responder
                            {
                                let mut states = peer_states.lock().await;
                                let state = states.entry(source).or_insert_with(PeerState::new);
                                state.ipv6 = Some(ipv6);
                                state.ml_dsa_pubkey = Some(public_key.clone());
                                state.kem_pubkey = Some(kem_public_key.clone());
                                state.is_initiator = false;
                                state.responder = Some(responder);
                            }

                            // Send our KEM pubkey so the initiator can start the handshake
                            if let Err(e) = send_kem_pubkey(&node, source, &our_kem_pubkey).await {
                                eprintln!("  [{}] Failed to send KEM pubkey: {}", now_str(), e);
                            }
                        }
                        Ok(DiscoveryAction::FragmentReceived) => {}
                        Ok(_) => {}
                        Err(_) => {}
                    }
                }

                _ => {}
            }
        } else {
            // === Handshake message (non-discovery, non-KEM-pubkey) ===
            handle_handshake_message(&node, source, data, &peer_states, &connected_endpoints, &connected_ipv6s, &pending_ipv6s, &gossiped_endpoints, &config).await;
        }
    }
}

/// Send our KEM pubkey to the peer (after verifying their identity).
async fn send_kem_pubkey(
    node: &Arc<Node>,
    peer_addr: SocketAddr,
    kem_pubkey: &[u8],
) -> Result<(), NodeError> {
    let mut packet = Vec::with_capacity(1 + kem_pubkey.len());
    packet.push(KEM_PUBKEY_MAGIC);
    packet.extend_from_slice(kem_pubkey);
    node.socket.send_to(&packet, peer_addr).await?;
    Ok(())
}

/// Handle a KEM pubkey packet from a peer.
async fn handle_kem_pubkey_packet(
    node: &Arc<Node>,
    source: SocketAddr,
    kem_pubkey: &[u8],
    peer_states: &Arc<Mutex<HashMap<SocketAddr, PeerState>>>,
    config: &Config,
) {
    let mut states = peer_states.lock().await;
    let state = match states.get_mut(&source) {
        Some(s) => s,
        None => return,
    };

    state.kem_pubkey = Some(kem_pubkey.to_vec());

    // If we are the initiator and have the peer's KEM pubkey, start the handshake
    if state.is_initiator && state.initiator.is_none() {
        let peer_kem = kem_pubkey.to_vec();
        drop(states);

        println!("  [{}] Got KEM pubkey from {} -> starting handshake", now_str(), source);

        let initiator = match Initiator::new(
            node.keys.static_key.clone(),
            &peer_kem,
        ) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("  [{}] Initiator creation failed: {}", now_str(), e);
                return;
            }
        };

        let mut hs_buf = [0u8; 65535];
        let mut initiator = initiator;
        match initiator.write_message_1(&mut hs_buf) {
            Ok(n1) => {
                if let Err(e) = node.socket.send_to(&hs_buf[..n1], source).await {
                    eprintln!("  [{}] Failed to send handshake msg 1: {}", now_str(), e);
                    return;
                }
                println!("  [{}] Handshake msg 1 sent ({} bytes)", now_str(), n1);

                // Store initiator for when msg 2 arrives
                let mut states = peer_states.lock().await;
                if let Some(state) = states.get_mut(&source) {
                    state.initiator = Some(initiator);
                }
            }
            Err(e) => {
                eprintln!("  [{}] Handshake msg 1 failed: {}", now_str(), e);
            }
        }
    }
}

/// Initiate key exchange after receiving a cookie (initiator role).
async fn initiate_key_exchange(
    node: &Arc<Node>,
    peer_addr: SocketAddr,
    cookie: &CookiePacket,
    our_kem_pubkey: &[u8],
    peer_states: &Arc<Mutex<HashMap<SocketAddr, PeerState>>>,
) -> Result<(), NodeError> {
    let payload = build_key_exchange_payload(&node.keys.identity, our_kem_pubkey, cookie);
    let fragments = fragment_payload(&payload, rand::random::<u16>());

    for frag in &fragments {
        let frag_bytes = frag.to_bytes();
        node.socket.send_to(&frag_bytes, peer_addr).await?;
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    println!("  [{}] Sent {} key exchange fragments to {}", now_str(), fragments.len(), peer_addr);

    // Mark ourselves as initiator
    {
        let mut states = peer_states.lock().await;
        let state = states.entry(peer_addr).or_insert_with(PeerState::new);
        state.is_initiator = true;
    }

    Ok(())
}

/// Handle a handshake message (non-discovery packet).
async fn handle_handshake_message(
    node: &Arc<Node>,
    source: SocketAddr,
    data: &[u8],
    peer_states: &Arc<Mutex<HashMap<SocketAddr, PeerState>>>,
    connected_endpoints: &Arc<Mutex<std::collections::HashSet<SocketAddr>>>,
    connected_ipv6s: &Arc<Mutex<std::collections::HashSet<Ipv6Addr>>>,
    pending_ipv6s: &Arc<Mutex<std::collections::HashSet<Ipv6Addr>>>,
    gossiped_endpoints: &Arc<Mutex<std::collections::HashSet<SocketAddr>>>,
    config: &Config,
) {
    let mut states = peer_states.lock().await;
    let state = match states.get_mut(&source) {
        Some(s) => s,
        None => return,
    };

    // Responder role: received handshake msg 1
    if let Some(mut responder) = state.responder.take() {
        drop(states);

        println!("  [{}] Handshake msg 1 from {}", now_str(), source);

        if let Err(e) = responder.read_message_1(data) {
            eprintln!("  [{}] Handshake msg 1 read failed: {}", now_str(), e);
            return;
        }

        let mut hs_buf = [0u8; 65535];
        match responder.write_message_2_and_finalize(&mut hs_buf) {
            Ok((n2, transport)) => {
                if let Err(e) = node.socket.send_to(&hs_buf[..n2], source).await {
                    eprintln!("  [{}] Failed to send handshake msg 2: {}", now_str(), e);
                    return;
                }
                println!("  [{}] Handshake msg 2 sent ({} bytes)", now_str(), n2);

                // Exchange identity over encrypted channel
                finish_handshake(node, source, transport, true, peer_states, connected_endpoints, connected_ipv6s, pending_ipv6s, gossiped_endpoints, config).await;
            }
            Err(e) => {
                eprintln!("  [{}] Handshake msg 2 failed: {}", now_str(), e);
            }
        }
        return;
    }

    // Initiator role: received handshake msg 2
    if let Some(initiator) = state.initiator.take() {
        drop(states);

        println!("  [{}] Handshake msg 2 from {}", now_str(), source);

        match initiator.read_message_2_and_finalize(data) {
            Ok(transport) => {
                println!("  [{}] Handshake complete!", now_str());
                finish_handshake(node, source, transport, false, peer_states, connected_endpoints, connected_ipv6s, pending_ipv6s, gossiped_endpoints, config).await;
            }
            Err(e) => {
                eprintln!("  [{}] Handshake msg 2 read failed: {}", now_str(), e);
            }
        }
        return;
    }
}

/// A gossip entry: a hint about a peer's IPv6 and endpoint.
#[derive(Debug, Clone)]
struct GossipEntry {
    ipv6: Ipv6Addr,
    endpoint: SocketAddr,
}

/// Encode a list of gossip entries to bytes.
/// Format: [count(2) + entries...]
/// entry: [ipv6(16) + is_ipv6(1) + addr(4|16) + port(2)]
fn encode_gossip(entries: &[GossipEntry]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    for entry in entries {
        buf.extend_from_slice(&entry.ipv6.octets());
        match entry.endpoint {
            SocketAddr::V4(addr) => {
                buf.push(0x04); // IPv4 marker
                buf.extend_from_slice(&addr.ip().octets());
                buf.extend_from_slice(&addr.port().to_be_bytes());
            }
            SocketAddr::V6(addr) => {
                buf.push(0x06); // IPv6 marker
                buf.extend_from_slice(&addr.ip().octets());
                buf.extend_from_slice(&addr.port().to_be_bytes());
            }
        }
    }
    buf
}

/// Decode gossip entries from bytes.
fn decode_gossip(data: &[u8]) -> Result<Vec<GossipEntry>, NodeError> {
    if data.len() < 2 {
        return Err(NodeError::Discovery("gossip data too short".into()));
    }
    let count = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut entries = Vec::with_capacity(count);
    let mut offset = 2;

    for _ in 0..count {
        if offset + 16 + 1 > data.len() {
            return Err(NodeError::Discovery("gossip entry truncated".into()));
        }
        let ipv6 = Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset..offset + 16]).unwrap());
        offset += 16;

        let is_ipv6 = data[offset];
        offset += 1;

        let endpoint = if is_ipv6 == 0x04 {
            if offset + 4 + 2 > data.len() {
                return Err(NodeError::Discovery("gossip IPv4 entry truncated".into()));
            }
            let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&data[offset..offset + 4]).unwrap());
            offset += 4;
            let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
            offset += 2;
            SocketAddr::new(IpAddr::V4(ip), port)
        } else if is_ipv6 == 0x06 {
            if offset + 16 + 2 > data.len() {
                return Err(NodeError::Discovery("gossip IPv6 entry truncated".into()));
            }
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&data[offset..offset + 16]).unwrap());
            offset += 16;
            let port = u16::from_be_bytes([data[offset], data[offset + 1]]);
            offset += 2;
            SocketAddr::new(IpAddr::V6(ip), port)
        } else {
            return Err(NodeError::Discovery("invalid gossip address type".into()));
        };

        entries.push(GossipEntry { ipv6, endpoint });
    }

    Ok(entries)
}

/// Exchange gossip (peer endpoint hints) over the encrypted transport.
/// Both sides send their known peers, then receive the other's list.
async fn exchange_gossip(
    socket: &UdpSocket,
    transport: &mut PqTransport,
    peer_addr: SocketAddr,
    our_peers: Vec<GossipEntry>,
    is_responder: bool,
) -> Result<Vec<GossipEntry>, NodeError> {
    const MAX_GOSSIP_SIZE: usize = 65535;

    let send_data = encode_gossip(&our_peers);
    let mut send_buf = vec![0u8; MAX_GOSSIP_SIZE];
    let mut recv_buf = vec![0u8; 65535];

    async fn send_gossip(
        socket: &UdpSocket,
        transport: &mut PqTransport,
        data: &[u8],
        send_buf: &mut [u8],
        peer_addr: SocketAddr,
    ) -> Result<(), NodeError> {
        let n = transport
            .send(data, send_buf)
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        socket.send_to(&send_buf[..n], peer_addr).await?;
        Ok(())
    }

    async fn recv_gossip(
        socket: &UdpSocket,
        transport: &mut PqTransport,
        recv_buf: &mut [u8],
    ) -> Result<Vec<GossipEntry>, NodeError> {
        let (n, _src) = tokio::time::timeout(
            Duration::from_secs(5),
            socket.recv_from(recv_buf),
        )
        .await
        .map_err(|_| NodeError::Timeout)?
        .map_err(|e: std::io::Error| NodeError::Io(e))?;

        let mut dec_buf = vec![0u8; MAX_GOSSIP_SIZE];
        let dn = transport
            .receive(&recv_buf[..n], &mut dec_buf)
            .map_err(|e| NodeError::Transport(e.to_string()))?;

        decode_gossip(&dec_buf[..dn])
    }

    if is_responder {
        send_gossip(socket, transport, &send_data, &mut send_buf, peer_addr).await?;
        recv_gossip(socket, transport, &mut recv_buf).await
    } else {
        let result = recv_gossip(socket, transport, &mut recv_buf).await?;
        send_gossip(socket, transport, &send_data, &mut send_buf, peer_addr).await?;
        Ok(result)
    }
}

/// Complete the handshake: exchange identity, check allowlist, add peer, exchange gossip.
async fn finish_handshake(
    node: &Arc<Node>,
    source: SocketAddr,
    mut transport: PqTransport,
    is_responder: bool,
    peer_states: &Arc<Mutex<HashMap<SocketAddr, PeerState>>>,
    connected_endpoints: &Arc<Mutex<std::collections::HashSet<SocketAddr>>>,
    connected_ipv6s: &Arc<Mutex<std::collections::HashSet<Ipv6Addr>>>,
    pending_ipv6s: &Arc<Mutex<std::collections::HashSet<Ipv6Addr>>>,
    gossiped_endpoints: &Arc<Mutex<std::collections::HashSet<SocketAddr>>>,
    config: &Config,
) {
    match exchange_identity(
        &node.socket,
        &mut transport,
        &node.ipv6(),
        &node.keys.identity.public_key(),
        source,
        is_responder,
    ).await {
        Ok((peer_ipv6, peer_pubkey)) => {
            if !config.is_key_accepted(&peer_pubkey) {
                println!("  [{}] REJECTED {} after handshake (not in allowlist)", now_str(), source);
                pending_ipv6s.lock().await.remove(&peer_ipv6);
                return;
            }

            println!("  [{}] Connected to {} ({})", now_str(), peer_ipv6, source);

            // Move from pending to connected
            pending_ipv6s.lock().await.remove(&peer_ipv6);
            connected_endpoints.lock().await.insert(source);
            connected_ipv6s.lock().await.insert(peer_ipv6);

            // Exchange gossip: share known peer endpoints
            let mut our_peers: Vec<GossipEntry> = {
                let peers = node.peer_table.all_peers().await;
                peers.iter().map(|p| GossipEntry {
                    ipv6: p.ipv6,
                    endpoint: p.endpoint,
                }).collect()
            };
            // Include the peer we just connected to
            our_peers.push(GossipEntry {
                ipv6: peer_ipv6,
                endpoint: source,
            });

            match exchange_gossip(
                &node.socket,
                &mut transport,
                source,
                our_peers,
                is_responder,
            ).await {
                Ok(gossiped) => {
                    println!("  [{}] Gossip exchange with {}: received {} entr(ies)", now_str(), source, gossiped.len());
                    if !gossiped.is_empty() {
                        let mut gossip_set = gossiped_endpoints.lock().await;
                        for entry in &gossiped {
                            // Skip ourselves and already-connected peers
                            if entry.ipv6 == node.ipv6() {
                                continue;
                            }
                            if connected_ipv6s.lock().await.contains(&entry.ipv6) {
                                continue;
                            }
                            gossip_set.insert(entry.endpoint);
                            println!("  [{}]   Learned: {} at {}", now_str(), entry.ipv6, entry.endpoint);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("  [{}] Gossip exchange failed: {}", now_str(), e);
                }
            }

            // Get peer's KEM pubkey from state
            let kem_pubkey = {
                let states = peer_states.lock().await;
                states.get(&source).and_then(|s| s.kem_pubkey.clone()).unwrap_or_default()
            };

            let peer_info = PeerInfo {
                ipv6: peer_ipv6,
                endpoint: source,
                public_key: peer_pubkey,
                kem_public_key: kem_pubkey,
            };

            node.peer_table.add_peer(peer_info, transport).await;

            // Clean up state
            peer_states.lock().await.remove(&source);
        }
        Err(e) => {
            eprintln!("  [{}] Identity exchange failed: {}", now_str(), e);
            // Remove from pending on failure
            let states = peer_states.lock().await;
            if let Some(state) = states.get(&source) {
                if let Some(ipv6) = state.ipv6 {
                    pending_ipv6s.lock().await.remove(&ipv6);
                }
            }
        }
    }
}

/// Exchange identity (IPv6 + ML-DSA public key) over an encrypted transport.
async fn exchange_identity(
    socket: &UdpSocket,
    transport: &mut PqTransport,
    our_ipv6: &Ipv6Addr,
    our_pubkey: &[u8],
    peer_addr: SocketAddr,
    is_responder: bool,
) -> Result<(Ipv6Addr, Vec<u8>), NodeError> {
    const IDENTITY_SIZE: usize = 16 + 2592;
    const BUFFER_SIZE: usize = 8192; // Generous buffer for Noise/ChaCha20 overhead

    let mut buf = vec![0u8; 65535];
    let mut send_buf = vec![0u8; BUFFER_SIZE];

    let mut identity_msg = Vec::with_capacity(IDENTITY_SIZE);
    identity_msg.extend_from_slice(&our_ipv6.octets());
    identity_msg.extend_from_slice(our_pubkey);

    async fn send_identity(
        socket: &UdpSocket,
        transport: &mut PqTransport,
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
        transport: &mut PqTransport,
        buf: &mut [u8],
    ) -> Result<(Ipv6Addr, Vec<u8>), NodeError> {
        let (n, _src) = tokio::time::timeout(
            Duration::from_secs(5),
            socket.recv_from(buf),
        )
        .await
        .map_err(|_| NodeError::Timeout)?
        .map_err(|e: std::io::Error| NodeError::Io(e))?;

        let mut dec_buf = vec![0u8; BUFFER_SIZE];
        let dn = transport
            .receive(&buf[..n], &mut dec_buf)
            .map_err(|e| NodeError::Transport(e.to_string()))?;

        if dn < IDENTITY_SIZE {
            return Err(NodeError::HandshakeFailed("identity message too short".into()));
        }

        let ipv6 = Ipv6Addr::from(<[u8; 16]>::try_from(&dec_buf[..16]).unwrap());
        let pubkey = dec_buf[16..16 + 2592].to_vec();
        Ok((ipv6, pubkey))
    }

    if is_responder {
        send_identity(socket, transport, &identity_msg, &mut send_buf, peer_addr).await?;
        recv_identity(socket, transport, &mut buf).await
    } else {
        let result = recv_identity(socket, transport, &mut buf).await?;
        send_identity(socket, transport, &identity_msg, &mut send_buf, peer_addr).await?;
        Ok(result)
    }
}

fn now_str() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    format!("{:>8}", secs % 100000)
}

/// Run UPnP port mapping with periodic renewal.
///
/// Discovers a UPnP IGD on the local network, maps the connettilo port,
/// and renews the lease before it expires.
async fn run_upnp_mapping(port: u16) -> Result<(), String> {
    use crate::upnp;

    // Get local IP address by connecting to a public DNS server
    let local_ip = {
        let socket = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
        socket.connect("8.8.8.8:80").await.map_err(|e| e.to_string())?;
        match socket.local_addr().map_err(|e| e.to_string())?.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => return Err("UPnP requires IPv4".into()),
        }
    };

    println!("  [upnp] Discovering IGD on local network (local IP: {})...", local_ip);

    const LEASE_DURATION: u32 = 3600; // 1 hour
    const RENEW_INTERVAL: u64 = 1800; // Renew every 30 minutes

    loop {
        match upnp::try_map_port(port, local_ip, LEASE_DURATION).await {
            Ok((_device, external_ip)) => {
                println!("  [upnp] Port {} mapped! External IP: {}:{}", port, external_ip, port);
                println!("  [upnp] Peers can reach you at {}:{}", external_ip, port);
            }
            Err(e) => {
                eprintln!("  [upnp] Mapping failed: {}", e);
                // Retry less aggressively on failure
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }
        }

        // Wait before renewing
        tokio::time::sleep(Duration::from_secs(RENEW_INTERVAL)).await;
        println!("  [upnp] Renewing port mapping...");
    }
}