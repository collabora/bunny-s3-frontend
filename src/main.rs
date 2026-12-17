use clap::Parser;
use tokio::net::TcpListener;

mod bunny;
mod config;
mod routes;
mod store;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let config = config::Config::parse();

    let store = store::Store::new(&config)?;
    let router = routes::router(store);

    let listener = TcpListener::bind(config.listen).await?;
    tracing::info!("listening on http://{}", config.listen);
    topcoat::serve(listener, router).await?;
    Ok(())
}
