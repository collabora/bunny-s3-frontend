use std::net::SocketAddr;

use clap::Parser;

/// Browse a Bunny storage zone and hand out signed CDN download links.
#[derive(Debug, Parser)]
pub struct Config {
    /// Storage zone name (also the S3 bucket and access key id).
    #[arg(long, env = "BUNNY_STORAGE")]
    pub storage: String,

    /// Storage zone password (the S3 secret key).
    #[arg(long, env = "BUNNY_STORAGE_KEY", hide_env_values = true)]
    pub key: String,

    /// Pull zone token authentication key, used to sign download URLs.
    #[arg(long, env = "BUNNY_TOKEN_KEY", hide_env_values = true)]
    pub token_key: String,

    /// S3 endpoint of the storage zone's region.
    #[arg(long, env = "BUNNY_S3_ENDPOINT", default_value = "https://de-s3.storage.bunnycdn.com")]
    pub s3_endpoint: String,

    /// S3 region name.
    #[arg(long, env = "BUNNY_REGION", default_value = "de")]
    pub region: String,

    /// Base URL of the pull zone. Defaults to https://<storage>.b-cdn.net.
    #[arg(long, env = "BUNNY_CDN_BASE")]
    pub cdn_base: Option<String>,

    /// Lifetime of signed download links, in seconds.
    #[arg(long, env = "BUNNY_LINK_TTL", default_value_t = 3600)]
    pub link_ttl: i64,

    /// Address to listen on.
    #[arg(long, env = "LISTEN", default_value = "127.0.0.1:3000")]
    pub listen: SocketAddr,
}

impl Config {
    pub fn cdn_base(&self) -> String {
        self.cdn_base
            .clone()
            .unwrap_or_else(|| format!("https://{}.b-cdn.net", self.storage))
            .trim_end_matches('/')
            .to_string()
    }
}
