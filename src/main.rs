use clap::{Parser, Subcommand};
use connettilo::config::Config;
use connettilo::node::{self, Node, NodeKeys};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "connettilo")]
#[command(about = "Post-quantum encrypted P2P IPv6 LAN over NAT/CGNAT")]
#[command(version)]
struct Cli {
    /// Directory containing key files and config (default: ~/.connettilo)
    #[arg(short, long, default_value = "~/.connettilo")]
    keys: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new identity (ML-DSA-87 + ML-KEM-1024 keys)
    Keygen,

    /// Show the IPv6 address and public keys for an existing identity
    Show,

    /// Create a default config.yaml with example values
    Init,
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
        Some(Commands::Keygen) => {
            let keys = NodeKeys::generate_and_save(&keys_dir)?;
            println!("Identity generated in {}", keys_dir.display());
            println!();
            println!("  IPv6:       {}", keys.identity.ipv6());
            println!("  ML-DSA pk:  {} bytes", keys.identity.public_key().len());
            println!("  ML-DSA seed: {} bytes", keys.identity.seed().len());
            println!("  ML-KEM pk:  {} bytes", keys.static_public_key().len());
            println!();
            println!("Files:");
            println!("  {} (ML-DSA-87 seed)", keys_dir.join("connettilo.seed").display());
            println!("  {} (ML-DSA-87 public key)", keys_dir.join("connettilo.pub").display());
            println!("  {} (ML-KEM-1024 public key)", keys_dir.join("connettilo.kem.pub").display());
            println!("  {} (ML-KEM-1024 secret key)", keys_dir.join("connettilo.kem.sec").display());
            println!();
            println!("Next steps:");
            println!("  1. connettilo init     # create config.yaml");
            println!("  2. Edit config.yaml    # add subnets and accepted keys");
            println!("  3. connettilo          # start node");
        }

        Some(Commands::Show) => {
            let keys = NodeKeys::load(&keys_dir)?;
            println!("IPv6:       {}", keys.identity.ipv6());
            println!("ML-DSA pk:  {} bytes", keys.identity.public_key().len());
            println!("ML-KEM pk:  {} bytes", keys.static_public_key().len());
            println!();
            println!("ML-DSA public key (hex):");
            println!("  {}", hex::encode(keys.identity.public_key()));
            println!();
            println!("ML-KEM public key (hex):");
            println!("  {}", hex::encode(keys.static_public_key()));
        }

        Some(Commands::Init) => {
            let config_path = keys_dir.join("config.yaml");
            if config_path.exists() {
                eprintln!("Config already exists at {}", config_path.display());
                eprintln!("Delete it first if you want to regenerate.");
                std::process::exit(1);
            }
            let config = Config::example();
            config.save(&config_path)?;
            println!("Config written to {}", config_path.display());
            println!();
            println!("Edit this file to:");
            println!("  - Set subnets to spray for discovery");
            println!("  - Add accepted_keys (hex-encoded ML-DSA public keys)");
            println!();
            println!("Then run: connettilo");
        }

        None => {
            // Default: run the node. Auto-generate identity if missing.
            let keys = if keys_dir.join("connettilo.seed").exists() {
                NodeKeys::load(&keys_dir)?
            } else {
                println!("No identity found — generating new one in {}", keys_dir.display());
                let keys = NodeKeys::generate_and_save(&keys_dir)?;
                println!("  IPv6: {}", keys.identity.ipv6());
                println!("  ML-DSA pubkey (hex):");
                println!("  {}", hex::encode(keys.identity.public_key()));
                println!();
                println!("Share this pubkey with peers so they can add you to their allowlist.");
                println!();
                keys
            };

            let config = Config::load_or_default(&keys_dir)?;

            println!("connettilo node starting...");
            println!("  IPv6:       {}", keys.identity.ipv6());
            println!("  Port:       {}", config.port);
            println!("  Subnets:    {:?}", config.subnets);
            println!("  Interval:   {}s", config.spray_interval);
            println!("  Allowlist:  {} keys", config.accepted_keys.len());
            println!();

            let node = Arc::new(Node::new(keys, config.port).await?);
            node::run_node(node, config).await?;
        }
    }

    Ok(())
}