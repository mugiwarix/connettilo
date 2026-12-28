# WHAT

I want to connect two or more hosts that are under NAT/CGNAT.
All traffic must be encrypted end-to-end: hostA-to-hostB traffic is readable only to A and B.
Connected hosts build a private LAN and have an IPv6 address each.
All hosts can reach each other in the LAN.
I don't want to manually open ports on router configuration page.
The hosts must be cryptographically identified by a private-public key pair.
The IPv6 must be derived from the cryptographic identity.

# HOW

## Identity and addressing

- Each host generates a long-term **ML-DSA-87** keypair; the public key IS the identity.
- IPv6 address = SHA-256(public key), first 16 bytes, with the first 7 bits forced
  to `1111110` so addresses always fall in `fc00::/7` (Unique Local Addresses).
  Same key -> same IPv6, on any network, no DHCP, no configuration.
- **Key sizes (ML-DSA-87):** public key ~2592 bytes, private key ~4896 bytes,
  signature ~4627 bytes.

## Peer discovery (decision: two-phase targeted spray)

Discovery uses a **two-phase approach** to avoid sending large PQ keys in spray
packets. Full keys are exchanged only after contact is established and
return-routability is verified.

### Phase 1: Spray (small packet, ~48 bytes)

Each host periodically sends UDP spray packets to targets on the fixed port.

- **Spray targets (decided):**
  - `62.19.189.0/24`
  - `151.218.243.0/24`
- **Packet format:**
  ```
  [magic(1) + version(1) + IPv6(16) + nonce(16) + timestamp(8) + reserved(6)]
  ```
- No signature (too large for MTU). The packet announces presence and the
  sender's derived IPv6 address.
- The spray doubles as hole-punch traffic: every packet sent opens/refreshes
  the local NAT mapping.

### Phase 2: Cookie exchange (~64 bytes)

When a host receives a spray packet, it responds with a cookie to verify
return-routability before sending any large data.

- **Cookie format:**
  ```
  [magic(1) + nonce(16) + HMAC-SHA256(32) + timestamp(8) + reserved(7)]
  ```
- The HMAC is computed over the nonce + timestamp + source IP, keyed with a
  secret known only to the responder.
- This prevents spoofed sprays from triggering large responses (amplification).

### Phase 3: Key exchange (fragmented, ~7KB)

After the cookie is echoed back, the initiator sends its full identity.

- **Sent only after cookie verification** — limits amplification risk.
- **Payload:** ML-DSA-87 public key (~2592B) + signature (~4627B) + cookie echo.
- **Fragmentation:** Application-level, split into ~1200B chunks with headers:
  ```
  [magic(1) + frag_id(2) + frag_index(2) + frag_total(2) + payload(~1193)]
  ```
- Receiver reassembles fragments, verifies the ML-DSA-87 signature, derives
  the IPv6 from the public key, and checks it matches the IPv6 from Phase 1.

### Phase 4: Encrypted handshake

With identity verified, both sides run the PQ Noise handshake to establish
the encrypted channel.

### Keep-alives

Once discovered, periodic keep-alive packets (~25 s) keep the NAT mapping alive.

### Safeguards (decided)

- **Non-public exclusions**: never spray RFC1918, loopback, link-local, multicast,
  or reserved ranges.
- **Cookie exchange**: gates all large responses. Critical given PQ packet sizes.
- **Rate limiting**: round-robin spray cycles. Each cycle sends one packet to
  each of the 512 targets in randomized order, then sleeps. Default cycle
  interval: **30 seconds** (~17 pkt/s sustained). Configurable.
- **LAN broadcast**: skipped. Discovery relies solely on the targeted spray.

Expected behavior (factual trade-offs, accepted by the author):

- Discovery is probabilistic within the target ranges. With only 512 target
  addresses, discovery time depends on how many connettilo nodes exist within
  those ranges.
- Works best when nodes are behind full-cone NATs: their public endpoint stays
  open while they spray, so one inbound packet suffices. Behind restricted or
  symmetric NAT, and with strict CGNAT filtering, unsolicited inbound is dropped
  and mutual-spray timing makes discovery very unlikely.

## NAT traversal

- Endpoint mapping (STUN-style): ask a peer "which IP:port do you see me at?"
  to learn your own public endpoint as seen from the internet.
- UDP hole punching: both hosts send packets to each other's endpoint
  (the discovery spray itself does this); the outbound mappings created by
  each NAT then let inbound traffic through.
- **Fixed UDP port: 41800** (decided, configurable).
- Decision: hole punch only. No relay fallback — pairs behind symmetric NAT
  or strict CGNAT may simply not connect.

## Encrypted transport

Decision: **full post-quantum** crypto built on the Noise framework via the
**`clatter`** crate (pure Rust, `no_std`, PQ extensions). No classical crypto.

- **Key encapsulation**: ML-KEM-1024 (FIPS 203). Replaces X25519.
- **Signatures**: ML-DSA-87 (FIPS 204). Replaces Ed25519.
- **Symmetric**: ChaCha20-Poly1305 (256-bit key, already quantum-resistant).
- **Hash**: SHA-256 (for IPv6 derivation and HMAC).
- Handshake pattern: PQ Noise_IK — the initiator knows the responder's static
  ML-KEM public key (exchanged in Phase 3). The KEM operation replaces the
  DH operation in the Noise pattern.
- All LAN traffic (the IPv6 packets themselves) flows inside the encrypted channel.

### Crate selection

| Need | Crate | Notes |
|------|-------|-------|
| PQ Noise framework | `clatter` | Pure Rust, no_std, ML-KEM support |
| ML-KEM-1024 | `ml-kem` or `pqcrypto-mlkem` | FIPS 203 |
| ML-DSA-87 | `ml-dsa` or `pqcrypto-dilithium` | FIPS 204 |
| SHA-256 | `sha2` | For IPv6 derivation |
| Async UDP | `tokio` | Runtime |

# LANGUAGE

RUST — tokio for async UDP, clatter for PQ Noise protocol, ml-kem / ml-dsa for
post-quantum primitives.
NIX - reproducible environment

# Milestones (proposed implementation order)

1. Identity: ML-DSA-87 keypair generation, IPv6 derivation from public key.
2. Encrypted transport: PQ Noise_IK handshake (ML-KEM-1024) + encrypted packet
   exchange between two hosts with manually exchanged endpoints.
3. NAT traversal: endpoint mapping + UDP hole punching + keep-alives.
4. Discovery: two-phase spray (Phase 1: small spray packet, Phase 2: cookie
   exchange, Phase 3: fragmented key exchange, Phase 4: handshake).
   Targets: 62.19.189.0/24, 151.218.243.0/24.
5. LAN: tun interface, IPv6 routing between hosts over the encrypted transport.

# Open points

- Fragment reassembly timeout and buffer limits for Phase 3.

---

## Configuration (v2 — symmetric nodes)

Nodes are configured via `~/.connettilo/config.yaml`:

```yaml
port: 41800              # UDP listen port
spray_interval: 5        # seconds between subnet spray cycles
concurrency: 64          # max concurrent UDP sends per cycle
subnets:                 # CIDR ranges to spray for discovery
  - 10.27.201.0/24
  - 151.218.236.0/22
accepted_keys:           # ML-DSA-87 pubkeys (hex) — allowlist
  - "hex-encoded-key..."
```

See `config.example.yaml` for a annotated template.

### Node behavior

- Single command: `connettilo` (no subcommands for serve/connect/discover)
- Symmetric: every node sprays, responds to sprays, and initiates on cookie receipt
- IPv6 tie-breaking prevents duplicate handshakes when both sides spray each other
- Allowlist: only accept peers whose ML-DSA-87 pubkey is in `accepted_keys`
- Gossip: after handshake, nodes exchange known peer endpoints over the encrypted channel
- Targeted spray: gossiped endpoints are sprayed directly every 5s (no subnet scan needed)
