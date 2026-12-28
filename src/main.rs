use clap::{Parser, Subcommand};
use connettilo::node::{self, Node, NodeKeys};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "connettilo")]
#[command(about = "Post-quantum encrypted P2P IPv6 LAN over NAT/CGNAT")]
#[command(version)]
struct Cli {
    /// Directory containing key files (default: ~/.connettilo)
    #[arg(short, long, default_value = "~/.connettilo")]
    keys: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new identity (ML-DSA-87 + ML-KEM-1024 keys)
    Keygen {
        /// Output directory for key files
        #[arg(short, long)]
        out: Option<PathBuf>,
    },

    /// Show the IPv6 address and public keys for an existing identity
    Show,

    /// Run as a responder: listen for spray packets and accept connections
    Serve {
        /// UDP port to listen on
        #[arg(short, long, default_value = "41800")]
        port: u16,
    },

    /// Run a full node: TUN device + discovery + data plane (requires root)
    Run {
        /// UDP port to listen on
        #[arg(short, long, default_value = "41800")]
        port: u16,

        /// Peer to connect to on startup: IP:PORT:KEM_PUBKEY_HEX
        /// Can be specified multiple times. Optional — spray discovery is the default.
        #[arg(long = "peer")]
        peers: Vec<String>,

        /// Spray cycle interval in seconds for automatic peer discovery
        #[arg(long, default_value = "30")]
        spray_interval: u64,

        /// Disable the spray sender (only accept incoming connections)
        #[arg(long)]
        no_spray: bool,

        /// Subnets to spray for peer discovery (CIDR notation, comma-separated)
        /// Example: --subnets 10.0.0.0/24,192.168.1.0/24
        #[arg(long, value_delimiter = ',')]
        subnets: Vec<String>,
    },

    /// Connect to a specific peer
    Connect {
        /// Peer's IP address
        peer_ip: IpAddr,

        /// Peer's UDP port
        #[arg(short, long, default_value = "41800")]
        port: u16,

        /// Peer's ML-KEM static public key (hex encoded)
        #[arg(short, long)]
        kem_key: String,

        /// Our UDP port
        #[arg(long, default_value = "41800")]
        local_port: u16,
    },

    /// Run the spray sender to announce presence to target ranges
    Discover {
        /// UDP port to send from
        #[arg(short, long, default_value = "41800")]
        port: u16,

        /// Spray cycle interval in seconds
        #[arg(short, long, default_value = "30")]
        interval: u64,

        /// Subnets to spray (CIDR notation, comma-separated)
        /// Example: --subnets 10.0.0.0/24,192.168.1.0/24
        #[arg(long, value_delimiter = ',')]
        subnets: Vec<String>,
    },

    /// Show node status and connected peers
    Status {
        /// UDP port
        #[arg(short, long, default_value = "41800")]
        port: u16,
    },
}

fn expand_path(path: &PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if s.starts_with("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(&s[2..]);
        }
    }
    path.clone()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let keys_dir = expand_path(&cli.keys);

    match cli.command {
        Commands::Keygen { out } => {
            let dir = out.map(|p| expand_path(&p)).unwrap_or(keys_dir);
            let keys = NodeKeys::generate_and_save(&dir)?;
            println!("Identity generated in {}", dir.display());
            println!();
            println!("  IPv6:       {}", keys.identity.ipv6());
            println!("  ML-DSA pk:  {} bytes", keys.identity.public_key().len());
            println!("  ML-DSA seed: {} bytes", keys.identity.seed().len());
            println!("  ML-KEM pk:  {} bytes", keys.static_public_key().len());
            println!();
            println!("Files:");
            println!("  {} (ML-DSA-87 seed)", dir.join("connettilo.seed").display());
            println!("  {} (ML-DSA-87 public key)", dir.join("connettilo.pub").display());
            println!("  {} (ML-KEM-1024 public key)", dir.join("connettilo.kem.pub").display());
            println!("  {} (ML-KEM-1024 secret key)", dir.join("connettilo.kem.sec").display());
            println!();
            println!("Share your ML-KEM public key with peers so they can connect:");
            println!("  connettilo show");
        }

        Commands::Show => {
            let keys = NodeKeys::load(&keys_dir)?;
            println!("IPv6:       {}", keys.identity.ipv6());
            println!("ML-DSA pk:  {} bytes", keys.identity.public_key().len());
            println!("ML-KEM pk:  {} bytes", keys.static_public_key().len());
            println!();
            println!("ML-KEM public key (hex, first 64 chars):");
            println!("  {}", &hex::encode(keys.static_public_key())[..64]);
            println!();
            println!("Full ML-KEM public key saved at:");
            println!("  {}", keys_dir.join("connettilo.kem.pub").display());
        }

        Commands::Serve { port } => {
            let keys = NodeKeys::load(&keys_dir)?;
            let node = Arc::new(Node::new(keys, port).await?);
            node::serve(node).await?;
        }

        Commands::Run { port, peers, spray_interval, no_spray, subnets } => {
            let keys = NodeKeys::load(&keys_dir)?;
            let node = Arc::new(Node::new(keys, port).await?);

            // Parse peer configs: IP:PORT:KEM_HEX
            let mut peer_configs = Vec::new();
            for peer_str in &peers {
                let parts: Vec<&str> = peer_str.splitn(3, ':').collect();
                if parts.len() != 3 {
                    eprintln!("Invalid peer format: {}. Expected IP:PORT:KEM_HEX", peer_str);
                    continue;
                }
                let ip: std::net::IpAddr = match parts[0].parse() {
                    Ok(ip) => ip,
                    Err(e) => {
                        eprintln!("Invalid IP in peer {}: {}", peer_str, e);
                        continue;
                    }
                };
                let peer_port: u16 = match parts[1].parse() {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Invalid port in peer {}: {}", peer_str, e);
                        continue;
                    }
                };
                let kem_pubkey = match hex::decode(parts[2]) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("Invalid KEM key in peer {}: {}", peer_str, e);
                        continue;
                    }
                };
                peer_configs.push(connettilo::node::PeerConfig {
                    addr: std::net::SocketAddr::new(ip, peer_port),
                    kem_pubkey,
                });
            }

            let subnet_refs: Vec<&str> = if subnets.is_empty() {
                connettilo::discovery::DEFAULT_SPRAY_TARGETS.to_vec()
            } else {
                subnets.iter().map(|s| s.as_str()).collect()
            };

            node::run(node, peer_configs, spray_interval, !no_spray, &subnet_refs).await?;
        }

        Commands::Connect {
            peer_ip,
            port,
            kem_key,
            local_port,
        } => {
            let keys = NodeKeys::load(&keys_dir)?;
            let node = Arc::new(Node::new(keys, local_port).await?);

            let kem_pubkey = hex::decode(&kem_key)
                .map_err(|e| format!("invalid hex KEM key: {}", e))?;

            node::connect(node, peer_ip, port, &kem_pubkey).await?;
        }

        Commands::Discover { port, interval, subnets } => {
            let keys = NodeKeys::load(&keys_dir)?;
            let node = Arc::new(Node::new(keys, port).await?);
            let subnet_refs: Vec<&str> = if subnets.is_empty() {
                connettilo::discovery::DEFAULT_SPRAY_TARGETS.to_vec()
            } else {
                subnets.iter().map(|s| s.as_str()).collect()
            };
            node::discover(node, interval, &subnet_refs).await?;
        }

        Commands::Status { port } => {
            let keys = NodeKeys::load(&keys_dir)?;
            let node = Node::new(keys, port).await?;
            node::status(&node).await?;
        }
    }

    Ok(())
}
