use clap::{Parser, Subcommand};
use connettilo::identity::Identity;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "connettilo")]
#[command(about = "Post-quantum encrypted P2P IPv6 LAN over NAT/CGNAT")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new identity (ML-DSA-87 keypair)
    Keygen {
        /// Output directory for key files
        #[arg(short, long, default_value = ".")]
        out: PathBuf,
    },
    /// Show the IPv6 address for an existing identity
    Show {
        /// Path to the seed file
        #[arg(short, long)]
        seed: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out } => {
            let id = Identity::generate();
            fs::create_dir_all(&out)?;

            let seed_path = out.join("connettilo.seed");
            let pub_path = out.join("connettilo.pub");

            fs::write(&seed_path, id.seed())?;
            fs::write(&pub_path, id.public_key())?;

            println!("Identity generated:");
            println!("  Seed:       {}", seed_path.display());
            println!("  Public key: {}", pub_path.display());
            println!("  IPv6:       {}", id.ipv6());
            println!("  Pubkey size: {} bytes", id.public_key().len());
            println!("  Seed size:   {} bytes", id.seed().len());
        }
        Commands::Show { seed } => {
            let seed_bytes = fs::read(&seed)?;
            let id = Identity::from_seed(&seed_bytes)?;
            println!("IPv6:       {}", id.ipv6());
            println!("Pubkey size: {} bytes", id.public_key().len());
            println!("Pubkey hex:  {}...", &hex::encode(&id.public_key()[..16]));
        }
    }

    Ok(())
}
