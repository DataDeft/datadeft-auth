//! Loopback-only test fixture. Not the standalone demo entry point.

#[path = "../src/dev.rs"]
mod dev;
#[path = "../src/magic_link.rs"]
mod magic_link;
#[path = "../src/pow.rs"]
mod pow;
#[path = "../src/redirect_mode.rs"]
mod redirect_mode;
#[path = "../src/routes.rs"]
mod routes;
#[path = "../src/session.rs"]
mod session;
#[path = "../src/state.rs"]
mod state;
#[path = "../src/util.rs"]
mod util;

use std::{env, error::Error, fs};

use aws_sdk_dynamodb::config::{Credentials, Region, retry::RetryConfig};
use datadeft_magic_link_aws::{DynamoDbAuthStore, LoadedAuthSecrets};

type AppResult<T> = Result<T, Box<dyn Error + Send + Sync>>;
type AuthStore = DynamoDbAuthStore;

#[tokio::main]
async fn main() -> AppResult<()> {
    let endpoint = env::var("DYNAMODB_LOCAL_ENDPOINT")?;
    let origin = env::var("DD_BROWSER_ORIGIN")?;
    for address in [&endpoint, &origin] {
        let loopback = address
            .strip_prefix("http://127.0.0.1:")
            .and_then(|port| port.parse::<u16>().ok());
        if !matches!(loopback, Some(1..)) {
            return Err("expected an IPv4 loopback test endpoint".into());
        }
    }
    let table = env::var("DD_BROWSER_TABLE")?;
    let document = fs::read_to_string(env::var_os("DD_BROWSER_ACTIVE").ok_or("missing document")?)?;
    let previous = env::var_os("DD_BROWSER_PREVIOUS")
        .map(fs::read_to_string)
        .transpose()?;
    let keys = LoadedAuthSecrets::from_json(&document, previous.as_deref())
        .map_err(|_| "invalid synthetic key document")?;
    let config = aws_sdk_dynamodb::Config::builder()
        .behavior_version_latest()
        .region(Region::new("eu-central-1"))
        .credentials_provider(Credentials::new(
            "local",
            "local",
            None,
            None,
            "browser-fixture",
        ))
        // The test observes service retries, not SDK transport retries.
        .retry_config(RetryConfig::disabled())
        .endpoint_url(endpoint)
        .build();
    let client = aws_sdk_dynamodb::Client::from_conf(config);
    let state = state::build_state_with(keys, origin, 2, 4, |key, previous| {
        let store = DynamoDbAuthStore::new(client, table, key);
        match previous {
            Some(previous) => store.with_previous_storage_hmac_key(previous),
            None => store,
        }
    })?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    println!("ready {}", listener.local_addr()?.port());
    axum::serve(listener, routes::app(state)).await?;
    Ok(())
}
