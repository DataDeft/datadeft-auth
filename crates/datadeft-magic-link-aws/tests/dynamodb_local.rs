//! Integration tests against DynamoDB Local: the real condition expressions,
//! transactions, and cancellation reasons, which the in-memory fake only
//! mirrors. Run with `mise run dynamodb-local-test` (starts the container);
//! a plain `cargo test` skips them.
#![cfg(feature = "aws")]

use aws_sdk_dynamodb::Client;
use aws_sdk_dynamodb::config::{Credentials, Region};
use aws_sdk_dynamodb::types::{
    AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
};
use datadeft_auth_token_core::test_support::test_keyring;
use datadeft_magic_link_aws::{DynamoDbAuthStore, FakeMagicLinkOutbox, StorageHmacKey};
use datadeft_magic_link_core::{MagicLinkToken, selector_lookup_hmac, verifier_hash};
use datadeft_magic_link_service::{
    AdminActor, AuthAdminService, AuthenticationAttemptId, BeginMagicLinkLandingCommand, Clock,
    CommitMagicLinkAuthentication, CommitMagicLinkAuthenticationError, ConfirmMagicLinkFlowCommand,
    ConfirmMagicLinkFlowOutcome, DependencyError, KeyRing, LookupHmacKey,
    MagicLinkAuthenticationExpectation, MagicLinkAuthenticationRepository,
    MagicLinkAuthenticationUser, MagicLinkConfirmCookie, MagicLinkFlowService, MagicLinkRecord,
    MagicLinkRepository, MagicLinkRequestService, MagicLinkServiceConfig, NormalizedEmail,
    RateLimitDecision, RateLimitKey, RateLimiter, RequestMagicLinkCommand, SessionCookie,
    SessionId, SessionRepository, UserId, validate_session,
};
use rand_core::{OsRng, RngCore};

#[path = "support/elixir_races.rs"]
mod elixir_races;

/// DynamoDB treats the attempt id (the transaction's `ClientRequestToken`) as
/// idempotent across the whole account for 10 minutes, so every id here is
/// random, as in production.
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

struct WallClock;

impl Clock for WallClock {
    fn now_unix(&self) -> Result<u64, DependencyError> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|_| DependencyError::Internal)
    }
}

fn now() -> u64 {
    WallClock.now_unix().expect("clock")
}

async fn client() -> Client {
    let endpoint = std::env::var("DYNAMODB_LOCAL_ENDPOINT")
        .unwrap_or_else(|_| "http://localhost:18000".to_owned());
    let config = aws_sdk_dynamodb::Config::builder()
        .behavior_version_latest()
        .region(Region::new("eu-central-1"))
        .credentials_provider(Credentials::new(
            "local",
            "local",
            None,
            None,
            "dynamodb-local",
        ))
        .endpoint_url(endpoint)
        .build();
    Client::from_conf(config)
}

/// A fresh table per test: the library's single-table layout (`pk`, `sk`).
async fn table(client: &Client, name: &str) -> String {
    let table = format!("{name}-{}", now());
    let attribute = |name: &str| {
        AttributeDefinition::builder()
            .attribute_name(name)
            .attribute_type(ScalarAttributeType::S)
            .build()
            .expect("attribute")
    };
    let key = |name: &str, kind| {
        KeySchemaElement::builder()
            .attribute_name(name)
            .key_type(kind)
            .build()
            .expect("key")
    };
    client
        .create_table()
        .table_name(&table)
        .attribute_definitions(attribute("pk"))
        .attribute_definitions(attribute("sk"))
        .key_schema(key("pk", KeyType::Hash))
        .key_schema(key("sk", KeyType::Range))
        .billing_mode(BillingMode::PayPerRequest)
        .send()
        .await
        .expect("create table (is DynamoDB Local running?)");
    table
}

struct Keys {
    lookup: LookupHmacKey,
    confirm: KeyRing<MagicLinkConfirmCookie>,
    session: KeyRing<SessionCookie>,
    config: MagicLinkServiceConfig,
}

fn keys() -> Keys {
    Keys {
        lookup: LookupHmacKey::new([0x41; 32]),
        confirm: test_keyring(0x42, "flow"),
        session: test_keyring(0x43, "session"),
        config: MagicLinkServiceConfig::new("terms-v1", "privacy-v1"),
    }
}

/// Request a link, land, and confirm, all against `store`.
async fn login(
    store: &DynamoDbAuthStore,
    keys: &Keys,
    rng: &mut OsRng,
    email: &str,
) -> ConfirmMagicLinkFlowOutcome {
    let outbox = FakeMagicLinkOutbox::default();
    MagicLinkRequestService {
        magic_links: store,
        limiter: store,
        outbox: &outbox,
        clock: &WallClock,
        rng: &mut *rng,
        lookup_hmac_key: &keys.lookup,
        config: &keys.config,
    }
    .request_magic_link(RequestMagicLinkCommand::new(
        NormalizedEmail::from_normalized(email).expect("email"),
        true,
        true,
    ))
    .await
    .expect("request link");
    let token = outbox
        .recorded()
        .expect("outbox")
        .last()
        .expect("email sent")
        .token
        .as_secret_value()
        .to_string();

    let mut flow = MagicLinkFlowService {
        authentication: store,
        sessions: store,
        limiter: store,
        clock: &WallClock,
        rng: &mut *rng,
        lookup_hmac_key: &keys.lookup,
        previous_lookup_hmac_key: None,
        confirm_keyring: &keys.confirm,
        session_keyring: &keys.session,
        config: &keys.config,
    };
    let landing = flow
        .begin_magic_link_landing(BeginMagicLinkLandingCommand::new(token))
        .await
        .expect("landing");
    flow.confirm_magic_link_flow(
        ConfirmMagicLinkFlowCommand::new(
            landing.confirm_cookie_value().to_owned(),
            landing.confirmation_value().to_owned(),
            None,
        )
        .expect("confirm command"),
    )
    .await
    .expect("confirm")
}

async fn session_is_valid(store: &DynamoDbAuthStore, keys: &Keys, cookie: &str) -> bool {
    validate_session(cookie, None, &keys.session, store, &WallClock, &keys.config)
        .await
        .is_ok()
}

#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn login_logout_and_relogin_against_dynamodb() {
    let client = client().await;
    let store = DynamoDbAuthStore::new(
        client.clone(),
        table(&client, "flow").await,
        StorageHmacKey::new([0x31; 32]),
    );
    let keys = keys();
    let mut rng = OsRng;

    let first = login(&store, &keys, &mut rng, "flow@example.test").await;
    let first = first.authentication();
    assert!(first.user_created());
    assert!(session_is_valid(&store, &keys, first.session_cookie_value()).await);

    let second = login(&store, &keys, &mut rng, "flow@example.test").await;
    assert!(
        !second.authentication().user_created(),
        "existing user found"
    );
    assert_eq!(second.authentication().user_id(), first.user_id());
}

/// The per-solve PoW budget's storage: one counter per key for its whole
/// lifetime, never refilled by a window boundary, and independent of the
/// windowed counter of the same key.
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn lifetime_limit_never_refills_against_dynamodb() {
    let client = client().await;
    let store = DynamoDbAuthStore::new(
        client.clone(),
        table(&client, "lifetime").await,
        StorageHmacKey::new([0x31; 32]),
    );
    let key = RateLimitKey::parse(&format!("pow:{}", random_hex(32))).expect("key");
    let expires = 2_000_000_000;
    let mut decisions = Vec::new();
    for now in [1_000_000_000, 1_000_003_600, 1_000_007_200, 1_000_086_400] {
        decisions.push(
            store
                .check_lifetime_limit(&key, 3, expires, now)
                .await
                .expect("spend"),
        );
    }
    assert_eq!(
        decisions,
        [
            RateLimitDecision::Allowed,
            RateLimitDecision::Allowed,
            RateLimitDecision::Allowed,
            RateLimitDecision::Denied,
        ]
    );
    assert_eq!(
        store
            .check_rate_limit(&key, 1, 60, 1_000_000_000)
            .await
            .expect("windowed"),
        RateLimitDecision::Allowed
    );
}

#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn rolling_rotation_keeps_one_account() {
    let client = client().await;
    let table = table(&client, "rotation").await;
    let old_node = DynamoDbAuthStore::new(
        client.clone(),
        table.clone(),
        StorageHmacKey::new([0x31; 32]),
    );
    let new_node = DynamoDbAuthStore::new(client.clone(), table, StorageHmacKey::new([0x32; 32]))
        .with_previous_storage_hmac_key(StorageHmacKey::new([0x31; 32]));
    let keys = keys();
    let mut rng = OsRng;

    let signup = login(&new_node, &keys, &mut rng, "rotate@example.test").await;
    let again = login(&old_node, &keys, &mut rng, "rotate@example.test").await;
    assert!(signup.authentication().user_created());
    assert!(
        !again.authentication().user_created(),
        "old node finds the account"
    );
    assert_eq!(
        again.authentication().user_id(),
        signup.authentication().user_id()
    );
}

/// A commit command for a fresh magic-link record, stored first.
/// A previous storage key equal to the current one is dropped. Kept, a
/// sign-up would put the same email row twice in one transaction, which
/// DynamoDB refuses for every new user.
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn a_previous_key_equal_to_the_current_one_still_signs_up() {
    let client = client().await;
    let table = table(&client, "samekey").await;
    let store = DynamoDbAuthStore::new(client, table, StorageHmacKey::new([0x31; 32]))
        .with_previous_storage_hmac_key(StorageHmacKey::new([0x31; 32]));
    let keys = keys();
    let mut rng = OsRng;

    let signup = login(&store, &keys, &mut rng, "same-key@example.test").await;
    let again = login(&store, &keys, &mut rng, "same-key@example.test").await;
    assert!(signup.authentication().user_created());
    assert_eq!(
        again.authentication().user_id(),
        signup.authentication().user_id()
    );
}

async fn seeded_commit(
    store: &DynamoDbAuthStore,
    rng: &mut OsRng,
    email: &str,
    user: &str,
    attempt: &str,
    session: &str,
) -> CommitMagicLinkAuthentication {
    let lookup = LookupHmacKey::new([0x41; 32]);
    let token = MagicLinkToken::generate(rng).expect("token");
    let selector = selector_lookup_hmac(&lookup, token.selector()).expect("selector");
    let at = now();
    let record = MagicLinkRecord {
        selector_lookup_hmac: selector.clone(),
        email: NormalizedEmail::from_normalized(email).expect("email"),
        verifier_hash: verifier_hash(&lookup, token.verifier()).expect("verifier"),
        expires_at_unix: at + 600,
        consumed_at_unix: None,
        terms_version: "terms-v1".to_owned(),
        privacy_version: "privacy-v1".to_owned(),
        consented_at_unix: at,
    };
    store
        .put_magic_link_if_absent(record.clone())
        .await
        .expect("seed link");
    CommitMagicLinkAuthentication {
        magic_link: MagicLinkAuthenticationExpectation {
            selector_lookup_hmac: selector,
            email: record.email.clone(),
            expires_at_unix: record.expires_at_unix,
            terms_version: record.terms_version.clone(),
            privacy_version: record.privacy_version.clone(),
            consented_at_unix: record.consented_at_unix,
        },
        now_unix: at,
        attempt_id: AuthenticationAttemptId::parse(attempt).expect("attempt"),
        user: MagicLinkAuthenticationUser::Create {
            user_id: UserId::parse(user).expect("user"),
        },
        session_id: SessionId::parse(session).expect("session"),
        session_expires_at_unix: at + 3_600,
    }
}

/// Cancelled creates classify by the real cancellation reasons, both with the
/// five-action transaction and with the six actions a rotation adds (the
/// previous-key email row). A regression once mapped every six-action
/// cancellation to `Internal`.
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn cancelled_creates_classify_by_reason_with_and_without_rotation() {
    let client = client().await;
    for rotating in [false, true] {
        let mut store = DynamoDbAuthStore::new(
            client.clone(),
            table(&client, if rotating { "cancel-rot" } else { "cancel" }).await,
            StorageHmacKey::new([0x32; 32]),
        );
        if rotating {
            store = store.with_previous_storage_hmac_key(StorageHmacKey::new([0x31; 32]));
        }
        let mut rng = OsRng;

        let (user_1, user_2) = (
            format!("usr-{}", random_hex(16)),
            format!("usr-{}", random_hex(16)),
        );
        let first = seeded_commit(
            &store,
            &mut rng,
            "race@example.test",
            &user_1,
            &format!("aid-{}", random_hex(16)),
            &format!("sid-{}", random_hex(32)),
        )
        .await;
        store
            .commit_magic_link_authentication(&first)
            .await
            .expect("first create");

        // The same link again: the challenge condition fails.
        let replay = CommitMagicLinkAuthentication {
            attempt_id: AuthenticationAttemptId::parse(&format!("aid-{}", random_hex(16)))
                .expect("attempt"),
            session_id: SessionId::parse(&format!("sid-{}", random_hex(32))).expect("session"),
            ..first.clone()
        };
        assert_eq!(
            store
                .commit_magic_link_authentication(&replay)
                .await
                .unwrap_err(),
            CommitMagicLinkAuthenticationError::Rejected,
            "replayed link, rotating = {rotating}"
        );

        // A second link for the same new email, racing to create another user:
        // the email-row condition fails.
        let racing = seeded_commit(
            &store,
            &mut rng,
            "race@example.test",
            &user_2,
            &format!("aid-{}", random_hex(16)),
            &format!("sid-{}", random_hex(32)),
        )
        .await;
        assert_eq!(
            store
                .commit_magic_link_authentication(&racing)
                .await
                .unwrap_err(),
            CommitMagicLinkAuthenticationError::UserConflict,
            "racing create, rotating = {rotating}"
        );
    }
}

/// Disable ends every session; enable revokes first and lets a new login in.
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn disable_and_enable_against_dynamodb() {
    let client = client().await;
    let store = DynamoDbAuthStore::new(
        client.clone(),
        table(&client, "admin").await,
        StorageHmacKey::new([0x31; 32]),
    );
    let keys = keys();
    let mut rng = OsRng;

    let login_one = login(&store, &keys, &mut rng, "admin@example.test").await;
    let user = login_one.authentication().user_id().clone();
    let old_cookie = login_one.authentication().session_cookie_value().to_owned();
    assert!(session_is_valid(&store, &keys, &old_cookie).await);

    let actor = AdminActor::new("ops", None).expect("actor");
    let mut admin = AuthAdminService {
        admin: &store,
        clock: &WallClock,
        rng: &mut rng,
    };
    let revoked = admin.disable_user(&user, &actor).await.expect("disable");
    assert_eq!(revoked, 1);
    assert!(
        !session_is_valid(&store, &keys, &old_cookie).await,
        "disabled"
    );
    assert_eq!(
        admin
            .disable_user(&user, &actor)
            .await
            .expect("repeat disable"),
        0
    );

    admin.enable_user(&user, &actor).await.expect("enable");
    assert!(
        !session_is_valid(&store, &keys, &old_cookie).await,
        "old session stays dead"
    );

    // The cutoff is inclusive: a login right after the enable, usually in the
    // same second, works.
    let login_two = login(&store, &keys, &mut rng, "admin@example.test").await;
    assert_eq!(login_two.authentication().user_id(), &user);
    assert!(
        session_is_valid(
            &store,
            &keys,
            login_two.authentication().session_cookie_value()
        )
        .await
    );
}

/// ADM-F1 against the real condition expressions: an enable prepared from a
/// read that another admin has since overtaken is refused, and a disable is
/// unconditional (it bumps the version even on a disabled user).
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn a_stale_admin_write_is_refused_against_dynamodb() {
    use datadeft_magic_link_service::{AdminAction, AdminEvent, AdminEventId, AuthAdminRepository};

    let client = client().await;
    let store = DynamoDbAuthStore::new(
        client.clone(),
        table(&client, "adminrace").await,
        StorageHmacKey::new([0x31; 32]),
    );
    let keys = keys();
    let mut rng = OsRng;
    let user = login(&store, &keys, &mut rng, "race@example.test")
        .await
        .authentication()
        .user_id()
        .clone();
    let actor = AdminActor::new("ops", None).expect("actor");
    let mut admin = AuthAdminService {
        admin: &store,
        clock: &WallClock,
        rng: &mut rng,
    };
    admin.disable_user(&user, &actor).await.expect("disable");
    // A slow enable reads the disabled user here (version 1)...
    let stale = store.get_user(&user).await.expect("get").expect("user");
    assert_eq!((stale.disabled, stale.admin_version), (true, 1));
    // ...while another admin disables again: no flag change, a new version.
    admin.disable_user(&user, &actor).await.expect("re-disable");
    let fresh = store.get_user(&user).await.expect("get").expect("user");
    assert_eq!((fresh.disabled, fresh.admin_version), (true, 2));

    let stale_enable = AdminEvent {
        event_id: AdminEventId::parse(&format!("evt-{}", random_hex(16))).expect("id"),
        at_unix: now(),
        action: AdminAction::EnableUser,
        user_id: user.clone(),
        session: None,
        actor: actor.clone(),
    };
    assert_eq!(
        store
            .set_user_disabled_audited(&stale_enable, Some(stale.admin_version))
            .await,
        Err(DependencyError::ConditionalWriteFailed)
    );
    let after = store.get_user(&user).await.expect("get").expect("user");
    assert!(after.disabled, "the later disable holds");
    assert_eq!(after.admin_version, 2);
}

/// The per-solve budget under concurrency: two nodes (two stores on one
/// table) spending the same solve's budget at once never admit more than the
/// limit. DynamoDB's conditional update is the only coordination.
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn concurrent_lifetime_spends_never_exceed_the_limit() {
    use std::sync::Arc;

    let client = client().await;
    let table = table(&client, "budgetrace").await;
    let nodes = [
        Arc::new(DynamoDbAuthStore::new(
            client.clone(),
            table.clone(),
            StorageHmacKey::new([0x31; 32]),
        )),
        Arc::new(DynamoDbAuthStore::new(
            client,
            table,
            StorageHmacKey::new([0x31; 32]),
        )),
    ];
    let key = RateLimitKey::parse(&format!("pow:budget:{}", random_hex(32))).expect("key");
    let now = 1_000_000_000;
    let spends: Vec<_> = (0..20)
        .map(|index| {
            let store = Arc::clone(&nodes[index % 2]);
            let key = key.clone();
            async move {
                store
                    .check_lifetime_limit(&key, 5, now + 3_600, now)
                    .await
                    .expect("spend")
            }
        })
        .collect();
    let decisions = futures_join_all(spends).await;
    let allowed = decisions
        .iter()
        .filter(|decision| **decision == RateLimitDecision::Allowed)
        .count();
    assert_eq!(allowed, 5, "exactly the budget, across both nodes");
}

/// `join_all` without a futures dependency: spawn each spend on the runtime.
async fn futures_join_all<F>(futures: Vec<F>) -> Vec<F::Output>
where
    F: core::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futures.into_iter().map(tokio::spawn).collect();
    let mut outputs = Vec::with_capacity(handles.len());
    for handle in handles {
        outputs.push(handle.await.expect("task"));
    }
    outputs
}

/// A zero limit denies, like the fake: DynamoDB's condition alone would admit
/// the first use of an absent counter.
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn a_zero_limit_denies_against_dynamodb() {
    let client = client().await;
    let store = DynamoDbAuthStore::new(
        client.clone(),
        table(&client, "zerolimit").await,
        StorageHmacKey::new([0x31; 32]),
    );
    let key = RateLimitKey::parse(&format!("zero:{}", random_hex(8))).expect("key");
    let now = 1_000_000_000;
    assert_eq!(
        store
            .check_lifetime_limit(&key, 0, now + 60, now)
            .await
            .expect("lifetime"),
        RateLimitDecision::Denied
    );
    assert_eq!(
        store
            .check_rate_limit(&key, 0, 60, now)
            .await
            .expect("windowed"),
        RateLimitDecision::Denied
    );
}

/// Minimal cross-language glue: Elixir owns the disposable table and asserts
/// the combined results. All Rust writes go through the existing store.
#[tokio::test]
#[ignore = "mixed-language table: mise run dynamodb-compatibility-test"]
async fn shared_elixir_counters() {
    let client = client().await;
    let table = std::env::var("DD_AUTH_COMPATIBILITY_TABLE").expect("shared table");
    let old = DynamoDbAuthStore::new(
        client.clone(),
        table.clone(),
        StorageHmacKey::new([0x11; 32]),
    );
    let authentication = DynamoDbAuthStore::new(
        client.clone(),
        table.clone(),
        StorageHmacKey::new([0x33; 32]),
    )
    .with_previous_storage_hmac_key(StorageHmacKey::new([0x11; 32]));
    let rotated = DynamoDbAuthStore::new(client, table, StorageHmacKey::new([0x22; 32]));
    let lookup = LookupHmacKey::new([0x42; 32]);
    let elixir_token =
        MagicLinkToken::parse(&format!("mlv1.{}.{}", "ab".repeat(16), "cd".repeat(32)))
            .expect("fixture token");
    let elixir_record = old
        .find_magic_link_for_authentication(
            &selector_lookup_hmac(&lookup, elixir_token.selector()).expect("selector"),
        )
        .await
        .expect("read Elixir record")
        .expect("record exists");
    assert_eq!(elixir_record.email.as_str(), "elixir@example.test");
    assert_eq!(elixir_record.expires_at_unix, 200);
    assert_eq!(elixir_record.consumed_at_unix, Some(150));
    let elixir_user = old
        .find_user_for_authentication(&elixir_record.email)
        .await
        .expect("old-key account read")
        .expect("account");
    assert_eq!(
        elixir_user.user_id.as_str(),
        format!("usr-{}", "a".repeat(32))
    );
    let elixir_session = authentication
        .find_session(
            &SessionId::parse(&format!("sid-{}", "b".repeat(64))).expect("session id"),
            150,
        )
        .await
        .expect("Elixir session read")
        .expect("session");
    assert_eq!(elixir_session.user_id, elixir_user.user_id);
    authentication
        .revoke_session(&elixir_session.session_id, 160)
        .await
        .expect("Rust revokes Elixir session");
    assert!(elixir_record.verifier_hash.matches_hash_constant_time(
        &verifier_hash(&lookup, elixir_token.verifier()).expect("verifier")
    ));
    let rust_token =
        MagicLinkToken::parse(&format!("mlv1.{}.{}", "01".repeat(16), "02".repeat(32)))
            .expect("fixture token");
    old.put_magic_link_if_absent(MagicLinkRecord {
        selector_lookup_hmac: selector_lookup_hmac(&lookup, rust_token.selector())
            .expect("selector"),
        verifier_hash: verifier_hash(&lookup, rust_token.verifier()).expect("verifier"),
        email: NormalizedEmail::normalize("rust@example.test").expect("email"),
        expires_at_unix: 200,
        consumed_at_unix: None,
        terms_version: "terms-v1".into(),
        privacy_version: "privacy-v1".into(),
        consented_at_unix: 100,
    })
    .await
    .expect("write Rust record");

    let sequential = RateLimitKey::parse("pow:compatibility:sequential").expect("key");
    assert_eq!(
        rotated
            .check_lifetime_limit(&sequential, 3, 999, 100)
            .await
            .expect("spend"),
        RateLimitDecision::Allowed
    );
    let windowed = RateLimitKey::parse("req:compatibility").expect("key");
    assert_eq!(
        old.check_rate_limit(&windowed, 2, 60, 119)
            .await
            .expect("spend"),
        RateLimitDecision::Allowed
    );

    // Release both implementations together, rather than spending the whole
    // budget in one language while the other is still compiling/starting.
    let barrier = std::path::PathBuf::from(
        std::env::var("DD_AUTH_COMPATIBILITY_BARRIER").expect("barrier directory"),
    );
    let keys = keys();
    let outcome = login(&old, &keys, &mut OsRng, "shared@example.test").await;
    let session_id = outcome.authentication().session_id();
    std::fs::write(barrier.join("rust-session"), session_id.as_str())
        .expect("synthetic session fixture");
    std::fs::write(barrier.join("ready"), "ready").expect("signal ready");
    let start = std::time::Instant::now();
    while !barrier.join("release").exists() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "barrier timeout"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        old.find_session(session_id, now())
            .await
            .expect("read Rust session")
            .is_none(),
        "Rust sees Elixir revocation"
    );
    let authentication_result = authentication
        .commit_magic_link_authentication(&CommitMagicLinkAuthentication {
            magic_link: MagicLinkAuthenticationExpectation {
                selector_lookup_hmac: selector_lookup_hmac(&lookup, rust_token.selector())
                    .expect("selector"),
                email: NormalizedEmail::normalize("rust@example.test").expect("email"),
                expires_at_unix: 200,
                terms_version: "terms-v1".into(),
                privacy_version: "privacy-v1".into(),
                consented_at_unix: 100,
            },
            now_unix: 150,
            attempt_id: AuthenticationAttemptId::parse(&format!("aid-{}", random_hex(16)))
                .expect("attempt"),
            user: MagicLinkAuthenticationUser::Create {
                user_id: UserId::parse(&format!("usr-{}", "e".repeat(32))).expect("user"),
            },
            session_id: SessionId::parse(&format!("sid-{}", "f".repeat(64))).expect("session"),
            session_expires_at_unix: 300,
        })
        .await;
    let committed = match authentication_result {
        Ok(()) => 1,
        Err(
            CommitMagicLinkAuthenticationError::Rejected
            | CommitMagicLinkAuthenticationError::UserConflict
            | CommitMagicLinkAuthenticationError::DependencyUnavailable,
        ) => 0,
        Err(error) => panic!("unexpected commit result: {error:?}"),
    };
    println!("compatibility_rust_committed={committed}");
    // The canonical PoW budget key for the synthetic proof verified by Elixir.
    let race = RateLimitKey::parse(&format!("pow:budget:{}", "ab".repeat(32))).expect("key");
    let mut allowed = 0;
    for _ in 0..12 {
        if rotated
            .check_lifetime_limit(&race, 5, 200, 100)
            .await
            .expect("spend")
            == RateLimitDecision::Allowed
        {
            allowed += 1;
        }
    }
    println!("compatibility_rust_allowed={allowed}");

    // Populate an account through the real Rust login workflow; Elixir must
    // resolve the same authoritative profile, not infer identity from email.
    println!(
        "compatibility_user_id={}",
        outcome.authentication().user_id().as_str()
    );
    let dormant = login(&old, &keys, &mut OsRng, "dormant@example.test").await;
    println!(
        "compatibility_dormant_id={}",
        dormant.authentication().user_id().as_str()
    );

    elixir_races::distinct_links(&authentication, &lookup, &barrier).await;
    elixir_races::login_disable(&authentication, &lookup, &barrier, &elixir_user.user_id).await;
}

/// A storage-key rotation does not split or reset a lifetime budget: nodes on
/// the old and the new key share one counter.
#[tokio::test]
#[ignore = "needs DynamoDB Local: mise run dynamodb-local-test"]
async fn a_storage_key_rotation_keeps_one_lifetime_budget() {
    let client = client().await;
    let table = table(&client, "budgetrotation").await;
    let old_node = DynamoDbAuthStore::new(
        client.clone(),
        table.clone(),
        StorageHmacKey::new([0x31; 32]),
    );
    let new_node = DynamoDbAuthStore::new(client, table, StorageHmacKey::new([0x32; 32]))
        .with_previous_storage_hmac_key(StorageHmacKey::new([0x31; 32]));
    let key = RateLimitKey::parse(&format!("pow:budget:{}", random_hex(32))).expect("key");
    let now = 1_000_000_000;
    let mut allowed = 0;
    for store in [
        &old_node, &new_node, &old_node, &new_node, &old_node, &new_node,
    ] {
        if store
            .check_lifetime_limit(&key, 3, now + 3_600, now)
            .await
            .expect("spend")
            == RateLimitDecision::Allowed
        {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 3, "one budget across the rotation");
}
