use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::Context;
use clap::Parser;
use serde::Deserialize;
use url::Url;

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
    #[arg(
        long,
        env = "BUNNY_S3_ENDPOINT",
        default_value = "https://de-s3.storage.bunnycdn.com"
    )]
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

    /// TOML file listing the Keycloak realms users can sign in with.
    /// Required unless --no-auth is given.
    #[arg(long, env = "REALMS_FILE", required_unless_present = "no_auth")]
    pub realms: Option<PathBuf>,

    /// Run WITHOUT any login, for local testing only. Anyone who can reach
    /// the service can browse and download. Deliberately has no environment
    /// variable, can't be combined with --realms, and is refused unless
    /// --listen is a loopback address.
    #[arg(long, conflicts_with = "realms", env = "NO_AUTHENTICATION")]
    pub no_auth: bool,

    /// URL the service is reached at, e.g. https://files.example. Used for
    /// the OIDC redirect URI; https also marks cookies Secure.
    #[arg(long, env = "PUBLIC_URL", default_value = "http://localhost:3000")]
    pub public_url: Url,

    /// Secret (at least 32 characters) that session cookies are encrypted
    /// with. If unset, a random one is generated and sessions don't survive
    /// a restart.
    #[arg(long, env = "COOKIE_KEY", hide_env_values = true)]
    pub cookie_key: Option<String>,

    /// How long a login lasts, in seconds.
    #[arg(long, env = "SESSION_TTL", default_value_t = 8 * 3600)]
    pub session_ttl: i64,
}

/// One `[[realm]]` entry of the realms file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RealmConfig {
    /// Short name used in URLs (`/login/<id>`).
    pub id: String,
    /// Name shown on the sign-in page.
    pub label: String,
    /// Issuer URL, e.g. https://kc.example/realms/staff.
    pub issuer: String,
    pub client_id: String,
    /// Absent for a public client.
    pub client_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RealmsFile {
    realm: Vec<RealmConfig>,
}

pub fn parse_realms(text: &str) -> anyhow::Result<Vec<RealmConfig>> {
    let realms = toml::from_str::<RealmsFile>(text)?.realm;
    anyhow::ensure!(!realms.is_empty(), "no [[realm]] entries");
    let mut seen = std::collections::HashSet::new();
    for r in &realms {
        anyhow::ensure!(
            !r.id.is_empty()
                && r.id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "realm id {:?} must be non-empty and only contain letters, digits, '-' and '_'",
            r.id
        );
        anyhow::ensure!(seen.insert(&r.id), "duplicate realm id {:?}", r.id);
    }
    Ok(realms)
}

pub fn load_realms(path: &Path) -> anyhow::Result<Vec<RealmConfig>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    parse_realms(&text).with_context(|| format!("parsing {}", path.display()))
}

impl Config {
    /// Checks clap can't express. Currently: --no-auth only on loopback.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.no_auth || self.listen.ip().is_loopback(),
            "--no-auth is only allowed with a loopback --listen address (got {})",
            self.listen
        );
        Ok(())
    }

    pub fn cdn_base(&self) -> String {
        self.cdn_base
            .clone()
            .unwrap_or_else(|| format!("https://{}.b-cdn.net", self.storage))
            .trim_end_matches('/')
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Config, clap::Error> {
        let base = [
            "bunny-test",
            "--storage",
            "s",
            "--key",
            "k",
            "--token-key",
            "t",
        ];
        Config::try_parse_from(base.iter().chain(args))
    }

    #[test]
    fn auth_must_be_chosen_explicitly() {
        // Guard against REALMS_FILE leaking in from the test environment.
        if std::env::var_os("REALMS_FILE").is_some() {
            return;
        }
        assert!(parse(&[]).is_err(), "neither realms nor --no-auth");
        assert!(parse(&["--no-auth", "--realms", "r.toml"]).is_err(), "both");
        assert!(parse(&["--realms", "r.toml"]).unwrap().validate().is_ok());

        let local = parse(&["--no-auth"]).unwrap();
        assert!(local.no_auth && local.validate().is_ok());
        let v6 = parse(&["--no-auth", "--listen", "[::1]:3000"]).unwrap();
        assert!(v6.validate().is_ok());
        let public = parse(&["--no-auth", "--listen", "0.0.0.0:3000"]).unwrap();
        assert!(public.validate().is_err());
    }

    #[test]
    fn realms_file() {
        let realms = parse_realms(
            r#"
            [[realm]]
            id = "staff"
            label = "Staff"
            issuer = "https://kc.example/realms/staff"
            client_id = "files"
            client_secret = "s3cret"

            [[realm]]
            id = "guests"
            label = "Guests"
            issuer = "https://kc.example/realms/guests"
            client_id = "files"
            "#,
        )
        .unwrap();
        assert_eq!(realms.len(), 2);
        assert_eq!(realms[0].client_secret.as_deref(), Some("s3cret"));
        assert_eq!(realms[1].client_secret, None);
    }

    #[test]
    fn realms_file_rejects_bad_input() {
        let one = |id: &str| {
            format!(
                "[[realm]]\nid = \"{id}\"\nlabel = \"x\"\nissuer = \"https://i\"\nclient_id = \"c\"\n"
            )
        };
        assert!(parse_realms("").is_err());
        assert!(parse_realms(&one("a/b")).is_err());
        assert!(parse_realms(&one("")).is_err());
        assert!(parse_realms(&format!("{}{}", one("a"), one("a"))).is_err());
        assert!(parse_realms(&format!("{}typo = 1\n", one("a"))).is_err());
    }
}
