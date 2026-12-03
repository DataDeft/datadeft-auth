//! Test-only, synthetic mixed-runtime races through the existing Rust adapter.

use std::path::Path;
use std::time::{Duration, Instant};

use datadeft_magic_link_aws::DynamoDbAuthStore;
use datadeft_magic_link_core::{MagicLinkToken, selector_lookup_hmac, verifier_hash};
use datadeft_magic_link_service::{
    AdminAction, AuthAdminService, AuthenticationAttemptId, CommitMagicLinkAuthentication,
    CommitMagicLinkAuthenticationError, LookupHmacKey, MagicLinkAuthenticationExpectation,
    MagicLinkAuthenticationRepository, MagicLinkAuthenticationUser, MagicLinkRecord,
    MagicLinkRepository, NormalizedEmail, SessionId, SessionRepository, UserId,
};
use rand_core::OsRng;

use super::{WallClock, random_hex};

async fn plan(
    store: &DynamoDbAuthStore,
    lookup: &LookupHmacKey,
    selector: &str,
    email: &str,
    user: MagicLinkAuthenticationUser,
    session_hex: &str,
) -> CommitMagicLinkAuthentication {
    let token = MagicLinkToken::parse(&format!("mlv1.{}.{}", selector.repeat(16), "08".repeat(32)))
        .expect("synthetic token");
    let selector_lookup_hmac = selector_lookup_hmac(lookup, token.selector()).expect("selector");
    let email = NormalizedEmail::from_normalized(email).expect("synthetic email");
    store
        .put_magic_link_if_absent(MagicLinkRecord {
            selector_lookup_hmac: selector_lookup_hmac.clone(),
            verifier_hash: verifier_hash(lookup, token.verifier()).expect("verifier"),
            email: email.clone(),
            expires_at_unix: 200,
            consumed_at_unix: None,
            terms_version: "terms-v1".into(),
            privacy_version: "privacy-v1".into(),
            consented_at_unix: 100,
        })
        .await
        .expect("seed fixture");
    CommitMagicLinkAuthentication {
        magic_link: MagicLinkAuthenticationExpectation {
            selector_lookup_hmac,
            email,
            expires_at_unix: 200,
            terms_version: "terms-v1".into(),
            privacy_version: "privacy-v1".into(),
            consented_at_unix: 100,
        },
        now_unix: 150,
        attempt_id: attempt(),
        user,
        session_id: SessionId::parse(&format!("sid-{}", session_hex.repeat(64)))
            .expect("synthetic session id"),
        session_expires_at_unix: 300,
    }
}

fn attempt() -> AuthenticationAttemptId {
    AuthenticationAttemptId::parse(&format!("aid-{}", random_hex(16))).expect("attempt")
}

fn signal(barrier: &Path, name: &str) {
    std::fs::write(barrier.join(name), []).expect("signal barrier");
}

fn wait(barrier: &Path, name: &str) {
    let start = Instant::now();
    while !barrier.join(name).exists() {
        assert!(start.elapsed() < Duration::from_secs(10), "barrier timeout");
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(super) async fn distinct_links(
    store: &DynamoDbAuthStore,
    lookup: &LookupHmacKey,
    barrier: &Path,
) {
    let mut command = plan(
        store,
        lookup,
        "07",
        "distinct@example.test",
        MagicLinkAuthenticationUser::Create {
            user_id: UserId::parse(&format!("usr-{}", "1".repeat(32))).expect("user"),
        },
        "2",
    )
    .await;
    signal(barrier, "distinct-ready");
    wait(barrier, "distinct-go");
    // A TransactionConflict (DependencyUnavailable) can cancel both creates,
    // or arrive while the winner is still committing. Replan under the winner
    // once it is visible; otherwise retry, until this link commits.
    let mut retries = 0;
    let created = loop {
        match store.commit_magic_link_authentication(&command).await {
            Ok(()) => {
                break usize::from(matches!(
                    command.user,
                    MagicLinkAuthenticationUser::Create { .. }
                ));
            }
            Err(
                CommitMagicLinkAuthenticationError::UserConflict
                | CommitMagicLinkAuthenticationError::DependencyUnavailable,
            ) if retries < 50 => {
                let record = store
                    .find_magic_link_for_authentication(&command.magic_link.selector_lookup_hmac)
                    .await
                    .expect("read challenge")
                    .expect("challenge exists");
                assert_eq!(record.consumed_at_unix, None);
                if let Some(winner) = store
                    .find_user_for_authentication(&command.magic_link.email)
                    .await
                    .expect("read race winner")
                {
                    command.user = MagicLinkAuthenticationUser::Existing {
                        user_id: winner.user_id,
                    };
                }
                command.attempt_id = attempt();
                retries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("unexpected account race result: {error:?}"),
        }
    };
    println!("compatibility_rust_distinct_created={created}");
}

pub(super) async fn login_disable(
    store: &DynamoDbAuthStore,
    lookup: &LookupHmacKey,
    barrier: &Path,
    user_id: &UserId,
) {
    let command = plan(
        store,
        lookup,
        "05",
        "elixir@example.test",
        MagicLinkAuthenticationUser::Existing {
            user_id: user_id.clone(),
        },
        "5",
    )
    .await;
    signal(barrier, "disable-ready");
    wait(barrier, "disable-go");
    let expected_consumed = match store.commit_magic_link_authentication(&command).await {
        Ok(()) => Some(command.now_unix),
        Err(
            CommitMagicLinkAuthenticationError::UserConflict
            | CommitMagicLinkAuthenticationError::DependencyUnavailable,
        ) => None,
        Err(error) => panic!("unexpected login/disable race result: {error:?}"),
    };
    wait(barrier, "disable-done");

    let admin = AuthAdminService {
        admin: store,
        clock: &WallClock,
        rng: &mut OsRng,
    };
    let profile = admin.get_user(user_id).await.expect("read admin profile");
    assert!(profile.expect("profile exists").disabled);
    let audit = admin
        .list_admin_events(user_id, None, 100)
        .await
        .expect("read Elixir audit trail");
    assert!(audit.items.iter().any(|event| {
        event.action == AdminAction::DisableUser && event.actor.id() == "elixir-test-admin"
    }));
    assert_eq!(
        audit
            .items
            .iter()
            .any(|event| event.action == AdminAction::RevokeSession),
        expected_consumed.is_some(),
        "if login wins, disable also revokes and audits the racing session"
    );
    assert!(
        store
            .find_session(&command.session_id, 175)
            .await
            .expect("read racing session")
            .is_none(),
        "the disabled account has no live racing session"
    );
    assert_eq!(
        store
            .find_magic_link_for_authentication(&command.magic_link.selector_lookup_hmac)
            .await
            .expect("read racing challenge")
            .expect("challenge exists")
            .consumed_at_unix,
        expected_consumed
    );
}
