//! Local Axum example wiring `datadeft-magic-link-service`, `datadeft-magic-link-axum`,
//! the in-memory fakes from `datadeft-magic-link-aws` (default, SDK-free build), and
//! the PoW crates together.
//!
//! This binary is intentionally local-development only. It uses the
//! crate-shipped in-memory fakes for storage/rate limiting/outbox, generates
//! fresh development secrets at startup, and exposes a
//! `/dev/latest-magic-link` helper instead of sending email.

mod dev;
mod local;
mod magic_link;
mod pow;
mod redirect_mode;
mod routes;
mod session;
mod state;
mod util;

use std::error::Error;
use std::net::SocketAddr;

use datadeft_magic_link_aws::FakeDynamoDbAuthStore;

use self::local::build_state;
use self::routes::app;

#[cfg(test)]
use self::{
    session::logout,
    state::{AppState, LocalClock},
};

type AuthStore = FakeDynamoDbAuthStore;

const LOCAL_ORIGIN: &str = "http://127.0.0.1:3000";
const LISTEN_ADDR: &str = "127.0.0.1:3000";

#[tokio::main]
async fn main() -> AppResult<()> {
    tracing_subscriber::fmt().init();
    let app = app(build_state()?);
    let addr: SocketAddr = LISTEN_ADDR.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!("local example listening on {LOCAL_ORIGIN}");
    axum::serve(listener, app).await?;
    Ok(())
}

type AppResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod tests;
