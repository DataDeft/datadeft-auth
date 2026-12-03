//! Service dependency traits.
//!
//! # Dispatch and `Send` policy
//!
//! These traits are consumed by static dispatch only. The service is generic
//! over the concrete adapter types. The library does not support `dyn` trait
//! objects. RPITIT async methods are not object-safe, and boxing the futures
//! would add a per-call allocation and a macro. A consumer that needs a trait
//! object wraps these traits in its own boxed adapter.
//!
//! Every async method returns a `Send` future. The service runs inside
//! multi-threaded executors such as the default Tokio runtime behind Axum,
//! which move a task across worker threads at each await point. An adapter that
//! returns a non-`Send` future fails to compile at its own `impl`, not deep
//! inside a consumer handler.

use core::future::Future;

use datadeft_magic_link_core::{LookupHmac, NormalizedEmail};

use crate::error::{CommitMagicLinkAuthenticationError, DependencyError};
use crate::types::{
    CommitMagicLinkAuthentication, MagicLinkAuthenticationCandidate, MagicLinkEmail,
    MagicLinkRecord, RateLimitKey, SessionId, SessionRecord, UserId, UserRecord,
};

/// Deterministic clock boundary.
pub trait Clock {
    fn now_unix(&self) -> Result<u64, DependencyError>;
}

/// Magic-link challenge persistence. Implementations must store keyed lookup
/// material, not raw selectors or verifiers.
pub trait MagicLinkRepository {
    fn put_magic_link_if_absent(
        &self,
        record: MagicLinkRecord,
    ) -> impl Future<Output = Result<(), DependencyError>> + Send;
}

/// Aggregate repository for all-or-nothing magic-link authentication.
///
/// Authentication planning uses strongly consistent reads where the backing
/// store supports them. The service derives and compares the presented verifier
/// hash locally in constant time. Adapters must never receive or compare the raw
/// token or verifier.
///
/// A successful [`commit_magic_link_authentication`](Self::commit_magic_link_authentication)
/// is one atomic transaction that:
///
/// - transitions exactly the expected, unconsumed and unexpired challenge with
///   nonzero consent to consumed
/// - for an existing user, conditions both immutable email linkage and profile
///   on the planned user id and expected email, requires `disabled == false`, and
///   preserves stored consent
/// - for a created user, derives an enabled profile and immutable email linkage
///   solely from the planned user id and expected email and consent fields
/// - derives an unrevoked session solely from the command's session id, planned
///   user id, expected email, and `now_unix`, then creates it and its user index.
///
/// The command's `session_expires_at_unix` is the authoritative validity expiry.
/// A storage cleanup TTL may retain records at or after that time, but retention
/// must never extend validity.
///
/// `Rejected`, `UserConflict`, and `SessionConflict` are confirmed transaction
/// cancellations and must leave every item unchanged. A confirmed conflict may
/// be replanned, but every changed transaction payload requires a new attempt id.
/// `DependencyUnavailable` may have an ambiguous outcome. Callers may retry only
/// the identical command with the same attempt id and must not read, generate
/// entropy, or replan while its result may be ambiguous. If the original attempt
/// committed, an immediate exact-command retry with that attempt id must return
/// success without applying a second mutation. Reusing an attempt id with any
/// changed command field must be rejected as `Internal` (or an equivalent invalid
/// command result) and must not mutate storage. An adapter-reported `Internal`
/// failure is not an ambiguous commit and must not be retried as one.
pub trait MagicLinkAuthenticationRepository {
    /// Return one side-effect-free, strongly consistent selector-keyed snapshot.
    ///
    /// The read must not consume, update, lock, create user/session state, or
    /// otherwise mutate the candidate. It is used both for scanner-safe landing
    /// validation and for confirmation immediately before the atomic commit.
    fn find_magic_link_for_authentication(
        &self,
        selector_lookup_hmac: &LookupHmac,
    ) -> impl Future<Output = Result<Option<MagicLinkAuthenticationCandidate>, DependencyError>> + Send;

    fn find_user_for_authentication(
        &self,
        email: &NormalizedEmail,
    ) -> impl Future<Output = Result<Option<UserRecord>, DependencyError>> + Send;

    fn commit_magic_link_authentication(
        &self,
        command: &CommitMagicLinkAuthentication,
    ) -> impl Future<Output = Result<(), CommitMagicLinkAuthenticationError>> + Send;
}

/// Server-side session repository. This supports lookup and revocation for
/// current-session, logout, and compromise-invalidation flows above HTTP.
pub trait SessionRepository {
    /// Find the requested live session at `now_unix`.
    ///
    /// Implementations must return `None` for missing, revoked, or server-expired
    /// records. Service validation also checks identity, revocation, and
    /// authenticated lifetime invariants as defense in depth.
    fn find_session(
        &self,
        session_id: &SessionId,
        now_unix: u64,
    ) -> impl Future<Output = Result<Option<SessionRecord>, DependencyError>> + Send;

    /// Mark a live session revoked at `revoked_at_unix`.
    ///
    /// Return [`DependencyError::ConditionalWriteFailed`] when the session is
    /// missing or already revoked; the service treats that as already ended.
    fn revoke_session(
        &self,
        session_id: &SessionId,
        revoked_at_unix: u64,
    ) -> impl Future<Output = Result<(), DependencyError>> + Send;

    /// Whether a session created at `session_created_at_unix` may still be
    /// used by its owner: the profile exists, is not disabled, and the session
    /// was created at or after the profile's `sessions_valid_after`
    /// watermark, in whole seconds (set when an admin re-enables the user;
    /// a login in the enable's own second is accepted). Enabling first
    /// revokes every live session, so the watermark is defence in depth
    /// against sessions from before the disable. The watermark comes from the admin host's clock, the session
    /// time from the auth host's: keep host clocks synchronized.
    ///
    /// Called on every session validation, so disabling a user ends all of
    /// their sessions immediately. Must fail closed: a missing profile is
    /// `false`, and storage errors are errors, never `true`.
    fn is_session_owner_active(
        &self,
        user_id: &UserId,
        session_created_at_unix: u64,
    ) -> impl Future<Output = Result<bool, DependencyError>> + Send;
}

/// Rate limiter result.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RateLimitDecision {
    Allowed,
    Denied,
}

/// Rate limiter dependency. Returning [`RateLimitDecision::Denied`] is a normal
/// policy outcome, and the service maps it to generic public behavior.
///
/// Implementations must be shared by every node (one counter per key across
/// the deployment) and must return an error, never `Allowed`, when the
/// counter store fails.
pub trait RateLimiter {
    /// Count one use of `key` in the fixed window of `window_secs` containing
    /// `now_unix`; deny once `limit` uses were counted in that window.
    fn check_rate_limit(
        &self,
        key: &RateLimitKey,
        limit: u32,
        window_secs: u64,
        now_unix: u64,
    ) -> impl Future<Output = Result<RateLimitDecision, DependencyError>> + Send;

    /// Count one use of `key` against a budget that never refills: the first
    /// use fixes the counter's expiry at `expires_at_unix`, and every later
    /// use counts against the same `limit`, whatever window the clock is in.
    /// Deny once `limit` uses were counted, or when `expires_at_unix` is not
    /// after `now_unix`. Set the expiry past the last moment the key can be
    /// used: an expired counter may keep counting until storage cleanup
    /// removes it. Used for per-solve proof-of-work budgets.
    ///
    /// The counter must stay one counter through storage-key rotations, so an
    /// implementation may store it under an unkeyed hash of `key`: lifetime
    /// keys must never carry personal data or secrets.
    fn check_lifetime_limit(
        &self,
        key: &RateLimitKey,
        limit: u32,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> impl Future<Output = Result<RateLimitDecision, DependencyError>> + Send;
}

/// Magic-link email outbox.
pub trait MagicLinkOutbox {
    fn enqueue_magic_link(
        &self,
        email: MagicLinkEmail,
    ) -> impl Future<Output = Result<(), DependencyError>> + Send;
}
