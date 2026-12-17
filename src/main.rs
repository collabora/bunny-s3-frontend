use anyhow::Context;
use clap::Parser;
use tokio::net::TcpListener;
use topcoat::cookie::Key;

mod auth;
mod bunny;
mod config;
mod routes;
mod store;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let config = config::Config::parse();
    config.validate()?;

    let cookie_key = match &config.cookie_key {
        Some(secret) => {
            anyhow::ensure!(
                secret.len() >= 32,
                "COOKIE_KEY must be at least 32 characters"
            );
            Key::derive_from(secret.as_bytes())
        }
        None => {
            if !config.no_auth {
                tracing::warn!("COOKIE_KEY not set: using a random key, sessions end on restart");
            }
            Key::generate()
        }
    };

    let auth = match &config.realms {
        Some(path) if !config.no_auth => {
            let realms = config::load_realms(path)?;
            let realms = auth::Realms::discover(realms, &config.public_url)
                .await
                .context("setting up realms")?;
            let settings = auth::AuthSettings {
                public_url: config.public_url.clone(),
                session_ttl: config.session_ttl,
            };
            Some((realms, settings))
        }
        _ => {
            // clap guarantees exactly one of --realms / --no-auth.
            assert!(config.no_auth);
            tracing::warn!(
                "AUTHENTICATION DISABLED (--no-auth): anyone who can reach this server can browse and download"
            );
            None
        }
    };

    let store = store::Store::new(&config)?;
    let router = routes::router(store, auth, cookie_key);

    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!(
        "listening on http://{} (public URL {})",
        config.listen,
        config.public_url
    );
    topcoat::serve(listener, router).await?;
    Ok(())
}
