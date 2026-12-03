//! Standalone demo setup. No external dependencies or persistent state.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use datadeft_magic_link_aws::{FakeDynamoDbAuthStore, LoadedAuthSecrets};
#[cfg(test)]
use datadeft_pow_core::PowProofCookie;
use rand_core::{OsRng, RngCore};

use super::state::{AppState, SetupError, build_state_with};
use super::util::current_unix;
use super::{AppResult, LOCAL_ORIGIN};

pub(super) fn build_state() -> AppResult<AppState> {
    let now = current_unix().map_err(|_| SetupError("system clock before unix epoch"))?;
    let secrets = LoadedAuthSecrets::from_json(&development_secret_document(now)?, None)
        .map_err(|_| SetupError("invalid development secret document"))?;
    build_state_with(secrets, LOCAL_ORIGIN.into(), 3, 5, |key, _| {
        FakeDynamoDbAuthStore::new(key)
    })
}

/// A secret document shaped like the production one (docs/security.md, "Auth
/// secret document"), with an independent random key per field.
fn development_secret_document(now_unix: u64) -> AppResult<String> {
    let mint_until = now_unix
        .checked_add(90 * 24 * 60 * 60)
        .ok_or(SetupError("development key mint window overflow"))?;
    // Covers the longest purpose lifetime (the 30-day session) plus a day.
    let verify_until = mint_until
        .checked_add(31 * 24 * 60 * 60)
        .ok_or(SetupError("development key verify window overflow"))?;
    let key = || random_32().map(|bytes| STANDARD.encode(bytes));
    Ok(serde_json::json!({
        "kid": "dev-active",
        "mint_until_unix": mint_until,
        "verify_until_unix": verify_until,
        "magic_link_lookup_hmac_b64": key()?,
        "storage_hmac_b64": key()?,
        "session_cookie_root_b64": key()?,
        "magic_link_confirm_cookie_root_b64": key()?,
        "pow_challenge_secret_b64": key()?,
        "pow_proof_cookie_root_b64": key()?,
    })
    .to_string())
}

fn random_32() -> AppResult<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| SetupError("operating-system randomness unavailable"))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets_with_kid(kid: &str) -> LoadedAuthSecrets {
        let mut document: serde_json::Value =
            serde_json::from_str(&development_secret_document(1_000).expect("document"))
                .expect("json");
        document["kid"] = serde_json::Value::from(kid);
        LoadedAuthSecrets::from_json(&document.to_string(), None).expect("loaded")
    }

    /// Pins the aws crate's documented 12-byte `kid` limit against the real
    /// proof-cookie purpose; the aws crate itself only tests a mirror of it.
    #[test]
    fn the_real_pow_proof_cookie_takes_a_kid_of_at_most_twelve_bytes() {
        assert!(
            secrets_with_kid("abcdefghijkl")
                .pow_proof_keyring::<PowProofCookie>()
                .is_ok()
        );
        assert!(
            secrets_with_kid("abcdefghijklm")
                .pow_proof_keyring::<PowProofCookie>()
                .is_err()
        );
    }
}
