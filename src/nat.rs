//! NAT traversal: endpoint mapping, UDP hole punching, and keep-alives.
//!
//! Implements:
//! - STUN-like endpoint mapping: discover your public IP:port as seen by peers
//! - UDP hole punching: both sides send packets to open NAT mappings
//! - Keep-alives: periodic packets (~25s) to maintain NAT mappings
//!
//! Fixed UDP port: 41800 (configurable).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::interval;
use thiserror::Error;

/// Default UDP port for connettilo.
pub const DEFAULT_PORT: u16 = 41800;

/// Default keep-alive interval (25 seconds).
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Magic bytes for connettilo NAT control packets.
const MAGIC: [u8; 2] = [0xC0, 0x11];

/// Packet types for NAT control messages.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatPacketType {
    /// Request: "what endpoint do you see me at?"
    MappingRequest = 0x01,
    /// Response: "you appear at IP:port"
    MappingResponse = 0x02,
    /// Hole punch packet (opens NAT mapping)
    HolePunch = 0x03,
    /// Keep-alive packet (maintains NAT mapping)
    KeepAlive = 0x04,
}

impl TryFrom<u8> for NatPacketType {
    type Error = NatError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::MappingRequest),
            0x02 => Ok(Self::MappingResponse),
            0x03 => Ok(Self::HolePunch),
            0x04 => Ok(Self::KeepAlive),
            _ => Err(NatError::InvalidPacketType(v)),
        }
    }
}

#[derive(Debug, Error)]
pub enum NatError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid packet type: {0}")]
    InvalidPacketType(u8),
    #[error("invalid magic bytes")]
    InvalidMagic,
    #[error("packet too short")]
    PacketTooShort,
    #[error("timeout waiting for response")]
    Timeout,
    #[error("invalid address format")]
    InvalidAddress,
}

/// A NAT control packet.
#[derive(Debug, Clone)]
pub enum NatPacket {
    /// Mapping request with a nonce for matching responses.
    MappingRequest { nonce: u64 },
    /// Mapping response with the nonce and the observed endpoint.
    MappingResponse { nonce: u64, observed: SocketAddr },
    /// Hole punch packet with a nonce.
    HolePunch { nonce: u64 },
    /// Keep-alive packet with a nonce.
    KeepAlive { nonce: u64 },
}

impl NatPacket {
    /// Serialize the packet to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&MAGIC);
        match self {
            NatPacket::MappingRequest { nonce } => {
                buf.push(NatPacketType::MappingRequest as u8);
                buf.extend_from_slice(&nonce.to_be_bytes());
            }
            NatPacket::MappingResponse { nonce, observed } => {
                buf.push(NatPacketType::MappingResponse as u8);
                buf.extend_from_slice(&nonce.to_be_bytes());
                match observed {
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
            NatPacket::HolePunch { nonce } => {
                buf.push(NatPacketType::HolePunch as u8);
                buf.extend_from_slice(&nonce.to_be_bytes());
            }
            NatPacket::KeepAlive { nonce } => {
                buf.push(NatPacketType::KeepAlive as u8);
                buf.extend_from_slice(&nonce.to_be_bytes());
            }
        }
        buf
    }

    /// Parse a packet from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, NatError> {
        if data.len() < 3 {
            return Err(NatError::PacketTooShort);
        }
        if data[0..2] != MAGIC {
            return Err(NatError::InvalidMagic);
        }
        let packet_type = NatPacketType::try_from(data[2])?;
        match packet_type {
            NatPacketType::MappingRequest => {
                if data.len() < 11 {
                    return Err(NatError::PacketTooShort);
                }
                let nonce = u64::from_be_bytes(data[3..11].try_into().unwrap());
                Ok(NatPacket::MappingRequest { nonce })
            }
            NatPacketType::MappingResponse => {
                if data.len() < 12 {
                    return Err(NatError::PacketTooShort);
                }
                let nonce = u64::from_be_bytes(data[3..11].try_into().unwrap());
                let ip_marker = data[11];
                match ip_marker {
                    0x04 => {
                        if data.len() < 18 {
                            return Err(NatError::PacketTooShort);
                        }
                        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&data[12..16]).unwrap());
                        let port = u16::from_be_bytes(data[16..18].try_into().unwrap());
                        Ok(NatPacket::MappingResponse {
                            nonce,
                            observed: SocketAddr::new(IpAddr::V4(ip), port),
                        })
                    }
                    0x06 => {
                        if data.len() < 30 {
                            return Err(NatError::PacketTooShort);
                        }
                        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&data[12..28]).unwrap());
                        let port = u16::from_be_bytes(data[28..30].try_into().unwrap());
                        Ok(NatPacket::MappingResponse {
                            nonce,
                            observed: SocketAddr::new(IpAddr::V6(ip), port),
                        })
                    }
                    _ => Err(NatError::InvalidAddress),
                }
            }
            NatPacketType::HolePunch => {
                if data.len() < 11 {
                    return Err(NatError::PacketTooShort);
                }
                let nonce = u64::from_be_bytes(data[3..11].try_into().unwrap());
                Ok(NatPacket::HolePunch { nonce })
            }
            NatPacketType::KeepAlive => {
                if data.len() < 11 {
                    return Err(NatError::PacketTooShort);
                }
                let nonce = u64::from_be_bytes(data[3..11].try_into().unwrap());
                Ok(NatPacket::KeepAlive { nonce })
            }
        }
    }
}

/// NAT traversal manager.
///
/// Handles endpoint mapping, hole punching, and keep-alives over a UDP socket.
pub struct NatTraversal {
    socket: Arc<UdpSocket>,
    local_addr: SocketAddr,
}

impl NatTraversal {
    /// Create a new NAT traversal manager bound to the given address.
    pub async fn bind(addr: SocketAddr) -> Result<Self, NatError> {
        let socket = UdpSocket::bind(addr).await?;
        let local_addr = socket.local_addr()?;
        Ok(Self {
            socket: Arc::new(socket),
            local_addr,
        })
    }

    /// Create a NAT traversal manager from an existing UDP socket.
    pub fn from_socket(socket: Arc<UdpSocket>) -> Result<Self, NatError> {
        let local_addr = socket.local_addr()?;
        Ok(Self {
            socket,
            local_addr,
        })
    }

    /// Create a new NAT traversal manager on the default port.
    pub async fn bind_default() -> Result<Self, NatError> {
        Self::bind(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            DEFAULT_PORT,
        ))
        .await
    }

    /// Get the local socket address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Get a reference to the underlying UDP socket.
    pub fn socket(&self) -> Arc<UdpSocket> {
        Arc::clone(&self.socket)
    }

    /// Discover your public endpoint as seen by a peer (STUN-like).
    ///
    /// Sends a MappingRequest to `peer_addr` and waits for a MappingResponse
    /// containing the endpoint the peer observed.
    pub async fn discover_public_endpoint(
        &self,
        peer_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<SocketAddr, NatError> {
        let nonce = rand::random::<u64>();
        let packet = NatPacket::MappingRequest { nonce };
        let bytes = packet.to_bytes();

        self.socket.send_to(&bytes, peer_addr).await?;

        let mut buf = [0u8; 2048];
        let recv = tokio::time::timeout(timeout, async {
            loop {
                let (len, src) = self.socket.recv_from(&mut buf).await?;
                if src != peer_addr {
                    continue;
                }
                if let Ok(NatPacket::MappingResponse { nonce: recv_nonce, observed }) =
                    NatPacket::from_bytes(&buf[..len])
                {
                    if recv_nonce == nonce {
                        return Ok(observed);
                    }
                }
            }
        })
        .await;

        match recv {
            Ok(result) => result,
            Err(_) => Err(NatError::Timeout),
        }
    }

    /// Respond to a mapping request from a peer.
    ///
    /// Should be called when a MappingRequest is received. Sends back a
    /// MappingResponse with the source address of the request.
    pub async fn handle_mapping_request(
        &self,
        nonce: u64,
        peer_addr: SocketAddr,
    ) -> Result<(), NatError> {
        let packet = NatPacket::MappingResponse {
            nonce,
            observed: peer_addr,
        };
        let bytes = packet.to_bytes();
        self.socket.send_to(&bytes, peer_addr).await?;
        Ok(())
    }

    /// Send a hole punch packet to a peer's endpoint.
    ///
    /// This creates/opens the local NAT mapping for that peer.
    pub async fn hole_punch(&self, peer_addr: SocketAddr) -> Result<(), NatError> {
        let nonce = rand::random::<u64>();
        let packet = NatPacket::HolePunch { nonce };
        let bytes = packet.to_bytes();
        self.socket.send_to(&bytes, peer_addr).await?;
        Ok(())
    }

    /// Send a keep-alive packet to a peer.
    pub async fn send_keepalive(&self, peer_addr: SocketAddr) -> Result<(), NatError> {
        let nonce = rand::random::<u64>();
        let packet = NatPacket::KeepAlive { nonce };
        let bytes = packet.to_bytes();
        self.socket.send_to(&bytes, peer_addr).await?;
        Ok(())
    }

    /// Start a keep-alive task that sends periodic packets to a peer.
    ///
    /// Returns a handle that can be used to stop the keep-alive task.
    pub fn start_keepalive(
        &self,
        peer_addr: SocketAddr,
        interval_duration: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let socket = Arc::clone(&self.socket);
        tokio::spawn(async move {
            let mut ticker = interval(interval_duration);
            loop {
                ticker.tick().await;
                let nonce = rand::random::<u64>();
                let packet = NatPacket::KeepAlive { nonce };
                let bytes = packet.to_bytes();
                let _ = socket.send_to(&bytes, peer_addr).await;
            }
        })
    }

    /// Send multiple hole punch packets to increase reliability.
    ///
    /// UDP hole punching often requires multiple packets since the first
    /// few may be dropped while the NAT mapping is being established.
    pub async fn hole_punch_burst(
        &self,
        peer_addr: SocketAddr,
        count: usize,
        delay: Duration,
    ) -> Result<(), NatError> {
        for _ in 0..count {
            self.hole_punch(peer_addr).await?;
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_packet_serialization_mapping_request() {
        let packet = NatPacket::MappingRequest { nonce: 0xDEADBEEFCAFEBABE };
        let bytes = packet.to_bytes();
        let parsed = NatPacket::from_bytes(&bytes).expect("parse failed");
        match parsed {
            NatPacket::MappingRequest { nonce } => {
                assert_eq!(nonce, 0xDEADBEEFCAFEBABE);
            }
            _ => panic!("wrong packet type"),
        }
    }

    #[test]
    fn test_packet_serialization_mapping_response_v4() {
        let observed: SocketAddr = "203.0.113.5:41800".parse().unwrap();
        let packet = NatPacket::MappingResponse {
            nonce: 12345,
            observed,
        };
        let bytes = packet.to_bytes();
        let parsed = NatPacket::from_bytes(&bytes).expect("parse failed");
        match parsed {
            NatPacket::MappingResponse { nonce, observed: obs } => {
                assert_eq!(nonce, 12345);
                assert_eq!(obs, observed);
            }
            _ => panic!("wrong packet type"),
        }
    }

    #[test]
    fn test_packet_serialization_mapping_response_v6() {
        let observed: SocketAddr = "[fd00::1]:41800".parse().unwrap();
        let packet = NatPacket::MappingResponse {
            nonce: 99999,
            observed,
        };
        let bytes = packet.to_bytes();
        let parsed = NatPacket::from_bytes(&bytes).expect("parse failed");
        match parsed {
            NatPacket::MappingResponse { nonce, observed: obs } => {
                assert_eq!(nonce, 99999);
                assert_eq!(obs, observed);
            }
            _ => panic!("wrong packet type"),
        }
    }

    #[test]
    fn test_packet_serialization_hole_punch() {
        let packet = NatPacket::HolePunch { nonce: 42 };
        let bytes = packet.to_bytes();
        let parsed = NatPacket::from_bytes(&bytes).expect("parse failed");
        match parsed {
            NatPacket::HolePunch { nonce } => assert_eq!(nonce, 42),
            _ => panic!("wrong packet type"),
        }
    }

    #[test]
    fn test_packet_serialization_keepalive() {
        let packet = NatPacket::KeepAlive { nonce: 777 };
        let bytes = packet.to_bytes();
        let parsed = NatPacket::from_bytes(&bytes).expect("parse failed");
        match parsed {
            NatPacket::KeepAlive { nonce } => assert_eq!(nonce, 777),
            _ => panic!("wrong packet type"),
        }
    }

    #[test]
    fn test_invalid_magic() {
        let data = [0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(NatPacket::from_bytes(&data).is_err());
    }

    #[test]
    fn test_packet_too_short() {
        let data = [0xC0, 0x11];
        assert!(NatPacket::from_bytes(&data).is_err());
    }

    #[tokio::test]
    async fn test_nat_traversal_bind() {
        let nat = NatTraversal::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind failed");
        assert!(nat.local_addr().port() > 0);
    }

    #[tokio::test]
    async fn test_endpoint_mapping() {
        // Create two NAT traversal instances on localhost
        let nat_a = NatTraversal::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind A failed");
        let nat_b = NatTraversal::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind B failed");

        let addr_a = nat_a.local_addr();
        let addr_b = nat_b.local_addr();

        // Spawn a task on B to handle mapping requests
        let nat_b_clone = NatTraversal {
            socket: nat_b.socket(),
            local_addr: addr_b,
        };
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (len, src) = nat_b_clone.socket.recv_from(&mut buf).await.unwrap();
            if let Ok(NatPacket::MappingRequest { nonce }) =
                NatPacket::from_bytes(&buf[..len])
            {
                nat_b_clone.handle_mapping_request(nonce, src).await.unwrap();
            }
        });

        // A discovers its public endpoint via B
        let discovered = nat_a
            .discover_public_endpoint(addr_b, Duration::from_secs(5))
            .await
            .expect("discovery failed");

        // The discovered address should be A's address as seen by B
        assert_eq!(discovered, addr_a);

        handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_hole_punch_and_keepalive() {
        let nat_a = NatTraversal::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind A failed");
        let nat_b = NatTraversal::bind("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind B failed");

        let addr_b = nat_b.local_addr();

        // A sends hole punch to B
        nat_a.hole_punch(addr_b).await.expect("hole punch failed");

        // B should receive it
        let mut buf = [0u8; 2048];
        let (len, _src) = tokio::time::timeout(
            Duration::from_secs(2),
            nat_b.socket().recv_from(&mut buf),
        )
        .await
        .expect("timeout")
        .expect("recv failed");

        let packet = NatPacket::from_bytes(&buf[..len]).expect("parse failed");
        match packet {
            NatPacket::HolePunch { .. } => {}
            _ => panic!("expected hole punch packet"),
        }

        // A sends keep-alive to B
        nat_a.send_keepalive(addr_b).await.expect("keepalive failed");

        let (len, _src) = tokio::time::timeout(
            Duration::from_secs(2),
            nat_b.socket().recv_from(&mut buf),
        )
        .await
        .expect("timeout")
        .expect("recv failed");

        let packet = NatPacket::from_bytes(&buf[..len]).expect("parse failed");
        match packet {
            NatPacket::KeepAlive { .. } => {}
            _ => panic!("expected keepalive packet"),
        }
    }
}
