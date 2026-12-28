//! Integration tests: full end-to-end flow between two connettilo nodes.
//!
//! Tests the complete pipeline:
//! 1. Key generation (ML-DSA-87 + ML-KEM-1024)
//! 2. Discovery (spray -> cookie -> fragmented key exchange)
//! 3. PQ Noise handshake
//! 4. Encrypted IPv6 exchange
//! 5. Peer table population
//! 6. Encrypted message exchange through LanRouter

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

use connettilo::discovery::{
    build_key_exchange_payload, fragment_payload, CookiePacket, DiscoveryAction,
    DiscoveryResponder, FragmentReassembler, SprayPacket,
};
use connettilo::identity::Identity;
use connettilo::lan::{LanRouter, PeerInfo, PeerTable};
use connettilo::transport::{
    generate_static_keypair, static_public_key_bytes, Initiator, Responder,
};

/// Helper: create a minimal IPv6 packet for testing.
fn make_ipv6_packet(src: std::net::Ipv6Addr, dest: std::net::Ipv6Addr, payload: &[u8]) -> Vec<u8> {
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

/// Wait for a cookie packet from a specific address.
async fn wait_for_cookie(
    socket: &UdpSocket,
    from: SocketAddr,
    buf: &mut [u8],
) -> Result<CookiePacket, String> {
    loop {
        let (len, src) = socket.recv_from(buf).await.map_err(|e| e.to_string())?;
        if src == from && len >= 2 && buf[0] == 0xD1 && buf[1] == 0x02 {
            return CookiePacket::from_bytes(&buf[..len]).map_err(|e| e.to_string());
        }
    }
}

/// Wait for a non-discovery packet from a specific address.
async fn wait_for_handshake_response(
    socket: &UdpSocket,
    from: SocketAddr,
    buf: &mut [u8],
) -> Result<usize, String> {
    loop {
        let (len, src) = socket.recv_from(buf).await.map_err(|e| e.to_string())?;
        if src == from && len > 0 && buf[0] != 0xD1 {
            return Ok(len);
        }
    }
}

/// Full end-to-end test: two nodes discover each other, complete handshake,
/// exchange IPv6 addresses, and communicate through the encrypted channel.
#[tokio::test]
async fn test_full_end_to_end_connection() {
    // === Setup: Create two identities and static keys ===
    let alice_identity = Arc::new(Identity::generate());
    let bob_identity = Arc::new(Identity::generate());
    let alice_static = generate_static_keypair().expect("alice static keygen");
    let bob_static = generate_static_keypair().expect("bob static keygen");
    let bob_kem_pubkey = static_public_key_bytes(&bob_static);

    let alice_ipv6 = alice_identity.ipv6();
    let bob_ipv6 = bob_identity.ipv6();

    // === Setup: Create UDP sockets ===
    let alice_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("alice bind"));
    let bob_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bob bind"));
    let alice_addr = alice_socket.local_addr().expect("alice addr");
    let bob_addr = bob_socket.local_addr().expect("bob addr");

    // === Setup: Create peer tables and routers ===
    let alice_peers = Arc::new(PeerTable::new());
    let bob_peers = Arc::new(PeerTable::new());
    let alice_router = Arc::new(LanRouter::new(alice_ipv6, Arc::clone(&alice_peers)));
    let bob_router = Arc::new(LanRouter::new(bob_ipv6, Arc::clone(&bob_peers)));

    // === Bob: Start discovery responder + handshake handler ===
    let bob_discovery = Arc::new(DiscoveryResponder::new(Arc::clone(&bob_socket)));
    let bob_socket_clone = Arc::clone(&bob_socket);
    let bob_peers_clone = Arc::clone(&bob_peers);
    let bob_static_clone = bob_static.clone();

    let bob_handle = tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        let mut pending: Option<(PeerInfo, Responder)> = None;

        for _ in 0..30 {
            let recv = tokio::time::timeout(
                Duration::from_secs(5),
                bob_socket_clone.recv_from(&mut buf),
            )
            .await;

            let (len, source) = match recv {
                Ok(Ok((l, s))) => (l, s),
                _ => break,
            };
            let data = &buf[..len];

            if data.is_empty() {
                continue;
            }

            if data[0] == 0xD1 {
                if let Ok(action) = bob_discovery.handle_packet(data, source).await {
                    if let DiscoveryAction::IdentityVerified {
                        public_key,
                        ipv6,
                        ..
                    } = action
                    {
                        if let Ok(responder) = Responder::new(bob_static_clone.clone()) {
                            pending = Some((
                                PeerInfo {
                                    ipv6,
                                    endpoint: source,
                                    public_key,
                                },
                                responder,
                            ));
                        }
                    }
                }
                continue;
            }

            if let Some((peer_info, mut responder)) = pending.take() {
                if responder.read_message_1(data).is_ok() {
                    let mut hs_buf = [0u8; 65535];
                    if let Ok((n2, mut transport)) =
                        responder.write_message_2_and_finalize(&mut hs_buf)
                    {
                        let _ = bob_socket_clone.send_to(&hs_buf[..n2], source).await;

                        // Send Bob's IPv6 over encrypted channel
                        let mut msg_buf = [0u8; 256];
                        if let Ok(n) = transport.send(&bob_ipv6.octets(), &mut msg_buf) {
                            let _ = bob_socket_clone.send_to(&msg_buf[..n], source).await;
                        }

                        // Receive Alice's IPv6
                        if let Ok(Ok((n, _))) = tokio::time::timeout(
                            Duration::from_secs(3),
                            bob_socket_clone.recv_from(&mut buf),
                        )
                        .await
                        {
                            let mut dec_buf = [0u8; 256];
                            if let Ok(dn) = transport.receive(&buf[..n], &mut dec_buf) {
                                if dn == 16 {
                                    let peer_ipv6 = std::net::Ipv6Addr::from(
                                        <[u8; 16]>::try_from(&dec_buf[..16]).unwrap(),
                                    );
                                    let info = PeerInfo {
                                        ipv6: peer_ipv6,
                                        endpoint: source,
                                        public_key: peer_info.public_key,
                                    };
                                    bob_peers_clone.add_peer(info, transport).await;
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    // === Alice: Run the connect flow ===
    let mut buf = [0u8; 65535];

    // Phase 1: Spray
    let spray = SprayPacket::new(&alice_identity);
    alice_socket
        .send_to(&spray.to_bytes(), bob_addr)
        .await
        .expect("send spray");

    // Phase 2: Wait for cookie
    let cookie = tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_cookie(&alice_socket, bob_addr, &mut buf),
    )
    .await
    .expect("cookie timeout")
    .expect("cookie recv");

    // Phase 3: Send fragmented key exchange
    let payload = build_key_exchange_payload(&alice_identity, &cookie);
    let fragments = fragment_payload(&payload, 12345);
    for frag in &fragments {
        alice_socket
            .send_to(&frag.to_bytes(), bob_addr)
            .await
            .expect("send fragment");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Phase 4: PQ Noise handshake
    let mut initiator =
        Initiator::new(alice_static, &bob_kem_pubkey).expect("initiator new");
    let mut hs_buf = [0u8; 65535];
    let n1 = initiator.write_message_1(&mut hs_buf).expect("write msg 1");
    alice_socket
        .send_to(&hs_buf[..n1], bob_addr)
        .await
        .expect("send hs msg 1");

    // Wait for handshake msg 2
    let n2 = tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_handshake_response(&alice_socket, bob_addr, &mut buf),
    )
    .await
    .expect("hs msg 2 timeout")
    .expect("hs msg 2 recv");

    let mut alice_transport = initiator
        .read_message_2_and_finalize(&buf[..n2])
        .expect("finalize handshake");

    // Exchange IPv6: receive Bob's
    let (n, _) = tokio::time::timeout(
        Duration::from_secs(3),
        alice_socket.recv_from(&mut buf),
    )
    .await
    .expect("ipv6 recv timeout")
    .expect("ipv6 recv");

    let mut dec_buf = [0u8; 256];
    let dn = alice_transport
        .receive(&buf[..n], &mut dec_buf)
        .expect("decrypt ipv6");
    assert_eq!(dn, 16, "expected 16-byte IPv6");
    let received_bob_ipv6 =
        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&dec_buf[..16]).unwrap());
    assert_eq!(received_bob_ipv6, bob_ipv6, "Bob's IPv6 should match");

    // Send Alice's IPv6
    let mut msg_buf = [0u8; 256];
    let n = alice_transport
        .send(&alice_ipv6.octets(), &mut msg_buf)
        .expect("send ipv6");
    alice_socket
        .send_to(&msg_buf[..n], bob_addr)
        .await
        .expect("send ipv6 packet");

    // Add Bob to Alice's peer table
    alice_peers
        .add_peer(
            PeerInfo {
                ipv6: bob_ipv6,
                endpoint: bob_addr,
                public_key: bob_identity.public_key(),
            },
            alice_transport,
        )
        .await;

    // === Verify: Both peer tables should have each other ===
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert_eq!(alice_peers.peer_count().await, 1, "Alice should have 1 peer");
    assert_eq!(bob_peers.peer_count().await, 1, "Bob should have 1 peer");

    let alice_peer_list = alice_peers.all_peers().await;
    assert_eq!(alice_peer_list[0].ipv6, bob_ipv6, "Alice's peer should be Bob");

    let bob_peer_list = bob_peers.all_peers().await;
    assert_eq!(bob_peer_list[0].ipv6, alice_ipv6, "Bob's peer should be Alice");

    // === Test: Encrypted message through LanRouter ===
    let test_payload = b"Hello from Alice to Bob over encrypted LAN!";
    let packet = make_ipv6_packet(alice_ipv6, bob_ipv6, test_payload);

    // Alice routes outbound
    let result = alice_router
        .route_outbound(&packet)
        .await
        .expect("alice route outbound");
    assert!(result.is_some(), "should have a route to Bob");
    let (endpoint, encrypted) = result.unwrap();
    assert_eq!(endpoint, bob_addr, "endpoint should be Bob's address");

    // Bob routes inbound
    let decrypted = bob_router
        .route_inbound(alice_addr, &encrypted)
        .await
        .expect("bob route inbound");
    assert_eq!(decrypted, packet, "decrypted packet should match original");

    let extracted_payload = &decrypted[40..];
    assert_eq!(extracted_payload, test_payload, "payload should match");

    // Cleanup
    bob_handle.abort();
}

/// Test that initiator creation succeeds even with wrong KEM key
/// (verification happens during handshake, tested at transport level).
#[tokio::test]
async fn test_initiator_creation_with_wrong_kem_key() {
    let alice_static = generate_static_keypair().expect("alice static");
    let wrong_static = generate_static_keypair().expect("wrong static");
    let wrong_kem_pubkey = static_public_key_bytes(&wrong_static);

    let result = Initiator::new(alice_static, &wrong_kem_pubkey);
    assert!(result.is_ok(), "initiator creation should succeed");
}

/// Test spray target generation.
#[test]
fn test_spray_targets_count() {
    let targets = connettilo::discovery::generate_spray_targets(connettilo::discovery::DEFAULT_SPRAY_TARGETS);
    assert_eq!(
        targets.len(),
        508,
        "expected 508 spray targets (2x /24 minus network+broadcast)"
    );
}

/// Test IPv6 derivation determinism.
#[test]
fn test_ipv6_deterministic() {
    let identity = Identity::generate();
    let seed = identity.seed();
    let identity2 = Identity::from_seed(&seed).expect("from seed");
    assert_eq!(identity.ipv6(), identity2.ipv6());
    assert_eq!(identity.public_key(), identity2.public_key());
}

/// Test cookie validation.
#[test]
fn test_cookie_validation() {
    let secret = [0xAB; 32];
    let source_ip: IpAddr = "203.0.113.5".parse().unwrap();
    let source_port = 41800;

    let cookie = CookiePacket::create(source_ip, source_port, &secret);
    assert!(cookie.validate(source_ip, source_port, &secret).is_ok());

    let wrong_secret = [0xCD; 32];
    assert!(cookie.validate(source_ip, source_port, &wrong_secret).is_err());

    let wrong_ip: IpAddr = "203.0.113.6".parse().unwrap();
    assert!(cookie.validate(wrong_ip, source_port, &secret).is_err());
}

/// Test fragment reassembly.
#[test]
fn test_fragment_reassembly() {
    let payload: Vec<u8> = (0..7000).map(|i| (i % 256) as u8).collect();
    let fragments = fragment_payload(&payload, 42);

    assert!(fragments.len() >= 5, "should have at least 5 fragments");

    let mut reassembler = FragmentReassembler::new(42, fragments.len() as u16).expect("new failed");

    let mut result = None;
    for frag in fragments {
        if let Some(data) = reassembler.add_fragment(frag).expect("add fragment") {
            result = Some(data);
        }
    }

    let reassembled = result.expect("reassembly should complete");
    assert_eq!(reassembled, payload, "reassembled payload should match");
}
