//! App state, the development clock, keys, and startup errors.

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use datadeft_magic_link_aws::{FakeMagicLinkOutbox, LoadedAuthSecrets, StorageHmacKey};
use datadeft_magic_link_axum::{
    ConfirmCookieConfig, MagicLinkScannerFlowConfig, SameOriginPostConfig, SameOriginRedirect,
    SessionCookieConfig,
};
use datadeft_magic_link_service::{
    Clock, CountryPolicy, DependencyError, KeyRing, LocaleAllowlist, LookupHmacKey,
    MagicLinkConfirmCookie, MagicLinkFlowService, MagicLinkServiceConfig, SessionCookie,
};
use datadeft_pow_axum::{
    DEFAULT_POW_CHALLENGE_MAX_AGE_SECS, PowPolicy, PowProofCookieConfig, ProofBudgetPolicy,
};
use datadeft_pow_core::{PowProofCookie, PowSecret};
use rand_core::OsRng;

use super::util::current_unix;
use super::{AppResult, AuthStore};

#[derive(Debug)]
pub(super) struct SetupError(pub(super) &'static str);

impl fmt::Display for SetupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Error for SetupError {}

#[derive(Clone)]
pub(super) struct AppState {
    pub(super) auth: Arc<AuthStore>,
    pub(super) origin: String,
    pub(super) outbox: FakeMagicLinkOutbox,
    pub(super) config: MagicLinkServiceConfig,
    pub(super) http_config: Arc<MagicLinkScannerFlowConfig>,
    pub(super) lookup_hmac_key: Arc<LookupHmacKey>,
    pub(super) previous_lookup_hmac_key: Option<Arc<LookupHmacKey>>,
    pub(super) confirm_keyring: Arc<KeyRing<MagicLinkConfirmCookie>>,
    pub(super) session_keyring: Arc<KeyRing<SessionCookie>>,
    pub(super) pow_secret: Arc<PowSecret>,
    pub(super) previous_pow_secret: Option<Arc<PowSecret>>,
    pub(super) pow_policy: PowPolicy,
    pub(super) pow_proof_keyring: Arc<KeyRing<PowProofCookie>>,
    pub(super) pow_cookie: PowProofCookieConfig,
    pub(super) proof_budget: ProofBudgetPolicy,
}

impl AppState {
    /// The flow service over this app's store, keys, and config.
    pub(super) fn flow_service<'a>(
        &'a self,
        rng: &'a mut OsRng,
    ) -> MagicLinkFlowService<'a, AuthStore, AuthStore, AuthStore, LocalClock, OsRng> {
        MagicLinkFlowService {
            authentication: self.auth.as_ref(),
            sessions: self.auth.as_ref(),
            limiter: self.auth.as_ref(),
            clock: &LocalClock,
            rng,
            lookup_hmac_key: self.lookup_hmac_key.as_ref(),
            previous_lookup_hmac_key: self.previous_lookup_hmac_key.as_deref(),
            confirm_keyring: self.confirm_keyring.as_ref(),
            session_keyring: self.session_keyring.as_ref(),
            config: &self.config,
        }
    }
}

/// Wall clock for the example. The library never reads the clock itself. The
/// application supplies it.
pub(super) struct LocalClock;

impl Clock for LocalClock {
    fn now_unix(&self) -> Result<u64, DependencyError> {
        current_unix()
    }
}

pub(super) fn build_state_with(
    secrets: LoadedAuthSecrets,
    origin: String,
    difficulty: u8,
    per_solve: u32,
    store: impl FnOnce(StorageHmacKey, Option<StorageHmacKey>) -> AuthStore,
) -> AppResult<AppState> {
    let mut config = MagicLinkServiceConfig::new("example-terms-v1", "example-privacy-v1");
    // Emails go out in English or Hungarian; a request's `locale` hint picks
    // one, anything else gets English (CeleraTax #5).
    config.locales = Some(
        LocaleAllowlist::new("en", ["hu"]).map_err(|_| SetupError("invalid locale allowlist"))?,
    );
    // Sessions move between EU countries and stay exact elsewhere (CeleraTax #6).
    config.country_policy = CountryPolicy::eu27();
    config.validate()?;

    // Built at startup so a `kid` too long for the proof cookie fails here.
    let pow_proof_keyring = secrets
        .pow_proof_keyring::<PowProofCookie>()
        .map_err(|_| SetupError("invalid PoW proof-cookie keyring"))?;
    let pow_secret = Arc::new(PowSecret::new(*secrets.pow_challenge_secret.as_bytes()));
    // Verify-only during a rotation, for challenges minted just before the roll.
    let previous_pow_secret = secrets
        .previous_pow_challenge_secret
        .as_ref()
        .map(|secret| Arc::new(PowSecret::new(*secret.as_bytes())));
    let LoadedAuthSecrets {
        lookup_hmac_key,
        storage_hmac_key,
        previous_lookup_hmac_key,
        previous_storage_hmac_key,
        confirm_keyring,
        session_keyring,
        ..
    } = secrets;

    let session_cookie = SessionCookieConfig::insecure_local(&config)?;
    let http_config = MagicLinkScannerFlowConfig::new(
        SameOriginRedirect::parse("/auth/magic-link/consume")
            .map_err(|_| SetupError("invalid magic-link POST action"))?,
        SameOriginPostConfig::parse(&origin)?,
        session_cookie,
        ConfirmCookieConfig::insecure_local_defaults(),
    )?
    // Redirect landing mode: the confirm cookie (`Path=/auth`) covers the
    // flow-state route and the POST action.
    .with_redirect_landing(
        SameOriginRedirect::parse("/auth/magic-link/confirm")
            .map_err(|_| SetupError("invalid confirm page"))?,
        SameOriginRedirect::parse("/auth/magic-link/flow-state")
            .map_err(|_| SetupError("invalid flow-state route"))?,
    )?;

    Ok(AppState {
        auth: Arc::new(store(storage_hmac_key, previous_storage_hmac_key)),
        origin,
        outbox: FakeMagicLinkOutbox::default(),
        config,
        http_config: Arc::new(http_config),
        lookup_hmac_key: Arc::new(lookup_hmac_key),
        previous_lookup_hmac_key: previous_lookup_hmac_key.map(Arc::new),
        confirm_keyring: Arc::new(confirm_keyring),
        session_keyring: Arc::new(session_keyring),
        pow_secret,
        previous_pow_secret,
        pow_policy: PowPolicy::new(difficulty, DEFAULT_POW_CHALLENGE_MAX_AGE_SECS)
            .map_err(|_| SetupError("invalid PoW policy"))?,
        pow_proof_keyring: Arc::new(pow_proof_keyring),
        // Local HTTP: no `Secure`. Production uses `secure_defaults()`.
        pow_cookie: PowProofCookieConfig::insecure_local_defaults(),
        // Each solve buys this many magic-link requests over its lifetime
        // (CeleraTax #8).
        proof_budget: ProofBudgetPolicy::new(per_solve)
            .map_err(|_| SetupError("invalid PoW budget"))?,
    })
}
