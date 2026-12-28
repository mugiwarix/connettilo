//! Node configuration loaded from YAML file.
//!
//! Config file location: ~/.connettilo/config.yaml
//!
//! Example:
//! ```yaml
//! port: 41800
//! spray_interval: 5
//! concurrency: 64
//! subnets:
//!   - 10.27.201.0/24
//!   - 151.218.236.0/22
//! accepted_keys:
//!   - "hex-encoded-ml-dsa-public-key..."
//!```

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yml::Error),
    #[error("config file not found: {0}")]
    NotFound(String),
    #[error("invalid hex key: {0}")]
    InvalidKey(String),
}

/// Node configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// UDP port to listen on (default: 41800)
    #[serde(default = "default_port")]
    pub port: u16,

    /// Spray cycle interval in seconds (default: 5)
    #[serde(default = "default_interval")]
    pub spray_interval: u64,

    /// Max concurrent UDP sends per spray cycle (default: 64)
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,

    /// Subnets to spray for peer discovery (CIDR notation)
    #[serde(default)]
    pub subnets: Vec<String>,

    /// Accepted ML-DSA-87 public keys (hex-encoded).
    /// Only peers whose identity public key matches one of these are accepted.
    /// If empty, all peers are accepted (open mode).
    #[serde(default)]
    pub accepted_keys: Vec<String>,

    /// Enable UPnP port mapping (default: true)
    #[serde(default = "default_upnp")]
    pub upnp: bool,
}

fn default_port() -> u16 {
    41800
}

fn default_interval() -> u64 {
    5
}

fn default_concurrency() -> usize {
    64
}

fn default_upnp() -> bool {
    true
}

impl Config {
    /// Load config from a YAML file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Err(ConfigError::NotFound(path.display().to_string()));
        }
        let content = std::fs::read_to_string(path)?;
        let config: Config = serde_yml::from_str(&content)?;
        Ok(config)
    }

    /// Load config from the default location (~/.connettilo/config.yaml).
    /// Returns a default config if the file doesn't exist.
    pub fn load_or_default(keys_dir: &Path) -> Result<Self, ConfigError> {
        let config_path = keys_dir.join("config.yaml");
        if config_path.exists() {
            Self::load(&config_path)
        } else {
            Ok(Self::default())
        }
    }

    /// Save config to a YAML file.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let content = serde_yml::to_string(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }

    /// Check if a public key is in the accepted list.
    /// Returns true if the list is empty (open mode) or if the key is found.
    pub fn is_key_accepted(&self, public_key: &[u8]) -> bool {
        if self.accepted_keys.is_empty() {
            return true; // Open mode: accept all
        }
        let hex_key = hex::encode(public_key);
        self.accepted_keys.iter().any(|k| k.eq_ignore_ascii_case(&hex_key))
    }

    /// Get accepted keys as a HashSet of lowercase hex strings for fast lookup.
    pub fn accepted_keys_set(&self) -> HashSet<String> {
        self.accepted_keys
            .iter()
            .map(|k| k.to_lowercase())
            .collect()
    }

    /// Create a default config with example values.
    pub fn example() -> Self {
        Self {
            port: 41800,
            spray_interval: 5,
            concurrency: 64,
            subnets: vec![
                "10.27.201.0/24".to_string(),
                "151.218.236.0/22".to_string(),
            ],
            accepted_keys: vec![],
            upnp: true,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            port: default_port(),
            spray_interval: default_interval(),
            concurrency: default_concurrency(),
            subnets: Vec::new(),
            accepted_keys: Vec::new(),
            upnp: default_upnp(),
        }
    }
}