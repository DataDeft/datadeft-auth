//! Adapter-local error helpers.

use core::fmt;

#[cfg(feature = "aws")]
use datadeft_magic_link_service::CommitMagicLinkAuthenticationError;
use datadeft_magic_link_service::DependencyError;

/// Scrubbed adapter error for fake controls and AWS error classification.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum AwsAdapterError {
    /// Conditional write/check failed.
    ConditionalWriteFailed,
    /// Limiter policy denied the operation.
    RateLimited,
    /// AWS or another dependency was temporarily unavailable.
    DependencyUnavailable,
    /// Adapter configuration or stored item shape was invalid.
    Internal,
}

impl fmt::Display for AwsAdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AwsAdapterError::ConditionalWriteFailed => f.write_str("conditional write failed"),
            AwsAdapterError::RateLimited => f.write_str("rate limited"),
            AwsAdapterError::DependencyUnavailable => f.write_str("dependency unavailable"),
            AwsAdapterError::Internal => f.write_str("internal adapter error"),
        }
    }
}

impl std::error::Error for AwsAdapterError {}

impl From<AwsAdapterError> for DependencyError {
    fn from(value: AwsAdapterError) -> Self {
        match value {
            AwsAdapterError::ConditionalWriteFailed => DependencyError::ConditionalWriteFailed,
            AwsAdapterError::RateLimited => DependencyError::RateLimited,
            AwsAdapterError::DependencyUnavailable => DependencyError::Unavailable,
            AwsAdapterError::Internal => DependencyError::Internal,
        }
    }
}

#[cfg(feature = "aws")]
use aws_sdk_dynamodb::error::{ProvideErrorMetadata, SdkError};
#[cfg(feature = "aws")]
use aws_sdk_dynamodb::operation::{
    get_item::GetItemError, put_item::PutItemError, query::QueryError, scan::ScanError,
    transact_write_items::TransactWriteItemsError, update_item::UpdateItemError,
};
#[cfg(feature = "aws")]
use aws_sdk_secretsmanager::operation::get_secret_value::GetSecretValueError;
#[cfg(feature = "aws")]
use aws_sdk_sesv2::operation::send_email::SendEmailError;

#[cfg(feature = "aws")]
pub(crate) fn map_get_item_error(error: SdkError<GetItemError>) -> AwsAdapterError {
    classify_metadata(&error).unwrap_or(AwsAdapterError::DependencyUnavailable)
}

#[cfg(feature = "aws")]
pub(crate) fn map_scan_error(error: SdkError<ScanError>) -> AwsAdapterError {
    classify_metadata(&error).unwrap_or(AwsAdapterError::DependencyUnavailable)
}

#[cfg(feature = "aws")]
pub(crate) fn map_query_error(error: SdkError<QueryError>) -> AwsAdapterError {
    classify_metadata(&error).unwrap_or(AwsAdapterError::DependencyUnavailable)
}

/// Map an admin mutation transaction failure. The layout is `[update, audit
/// put]` (`revoke_session_transaction`, `set_user_disabled_transaction`).
/// Only a failed update condition, with the audit put not failing, means the
/// target is missing or already in the requested state; the service tells the
/// two apart. A failed audit insert or any other cancellation (conflicts,
/// throttling) is retryable: the update did not commit, so it must never read
/// as already done.
#[cfg(feature = "aws")]
pub(crate) fn map_admin_transact_write_items_error<R>(
    error: SdkError<TransactWriteItemsError, R>,
) -> AwsAdapterError
where
    SdkError<TransactWriteItemsError, R>: ProvideErrorMetadata,
{
    if let Some(TransactWriteItemsError::TransactionCanceledException(exception)) =
        error.as_service_error()
    {
        let codes = exception
            .cancellation_reasons()
            .iter()
            .map(|reason| reason.code())
            .collect::<Vec<_>>();
        return match codes.as_slice() {
            [Some("ConditionalCheckFailed"), Some("None") | None] => {
                AwsAdapterError::ConditionalWriteFailed
            }
            _ => AwsAdapterError::DependencyUnavailable,
        };
    }
    match error.code() {
        Some("ValidationException") => AwsAdapterError::Internal,
        Some(_) | None => AwsAdapterError::DependencyUnavailable,
    }
}

#[cfg(feature = "aws")]
pub(crate) fn map_put_item_error<R>(error: SdkError<PutItemError, R>) -> AwsAdapterError
where
    SdkError<PutItemError, R>: ProvideErrorMetadata,
{
    if error
        .as_service_error()
        .is_some_and(PutItemError::is_conditional_check_failed_exception)
    {
        return AwsAdapterError::ConditionalWriteFailed;
    }
    classify_metadata(&error).unwrap_or(AwsAdapterError::DependencyUnavailable)
}

#[cfg(feature = "aws")]
/// Only the typed exception or the exact error code is a failed condition.
/// Session revocation treats that as already revoked, so no other failure may
/// be read as one, whatever its diagnostic text says.
pub(crate) fn map_update_item_error<R>(error: SdkError<UpdateItemError, R>) -> AwsAdapterError
where
    SdkError<UpdateItemError, R>: ProvideErrorMetadata,
{
    if error
        .as_service_error()
        .is_some_and(UpdateItemError::is_conditional_check_failed_exception)
    {
        return AwsAdapterError::ConditionalWriteFailed;
    }
    classify_metadata(&error).unwrap_or(AwsAdapterError::DependencyUnavailable)
}

#[cfg(feature = "aws")]
pub(crate) fn map_authentication_transact_write_items_error<R>(
    error: SdkError<TransactWriteItemsError, R>,
) -> CommitMagicLinkAuthenticationError {
    if let Some(TransactWriteItemsError::TransactionCanceledException(exception)) =
        error.as_service_error()
    {
        let codes = exception
            .cancellation_reasons()
            .iter()
            .map(|reason| reason.code())
            .collect::<Vec<_>>();
        return classify_authentication_cancellation_codes(&codes);
    }
    match error.code() {
        Some("IdempotentParameterMismatchException") | Some("ValidationException") => {
            CommitMagicLinkAuthenticationError::Internal
        }
        Some(_) | None => CommitMagicLinkAuthenticationError::DependencyUnavailable,
    }
}

/// Classify cancellation reasons by position. The transaction layout is
/// `[challenge, session, session index, user actions..]`
/// (`build_authentication_transaction`): DynamoDB returns one reason per
/// action, in order. The user actions are two or three (existing user: email
/// and profile checks; new user: profile plus one email row per storage key),
/// so any count outside five to six cannot come from that layout.
#[cfg(feature = "aws")]
fn classify_authentication_cancellation_codes(
    codes: &[Option<&str>],
) -> CommitMagicLinkAuthenticationError {
    if !(5..=6).contains(&codes.len()) {
        return CommitMagicLinkAuthenticationError::Internal;
    }
    let mut challenge_conflict = false;
    let mut user_conflict = false;
    let mut session_conflict = false;
    for (index, code) in codes.iter().enumerate() {
        match code {
            Some("ConditionalCheckFailed") if index == 0 => challenge_conflict = true,
            Some("ConditionalCheckFailed") if index <= 2 => session_conflict = true,
            Some("ConditionalCheckFailed") => user_conflict = true,
            Some("None") | None => {}
            Some("TransactionConflict")
            | Some("ProvisionedThroughputExceeded")
            | Some("ThrottlingError") => {
                return CommitMagicLinkAuthenticationError::DependencyUnavailable;
            }
            Some(_) => return CommitMagicLinkAuthenticationError::DependencyUnavailable,
        }
    }
    if challenge_conflict {
        CommitMagicLinkAuthenticationError::Rejected
    } else if user_conflict {
        CommitMagicLinkAuthenticationError::UserConflict
    } else if session_conflict {
        CommitMagicLinkAuthenticationError::SessionConflict
    } else {
        CommitMagicLinkAuthenticationError::Internal
    }
}

/// Every SES failure is one retryable outbox outage; an email send has no
/// condition to fail.
#[cfg(feature = "aws")]
pub(crate) fn map_ses_send_email_error(
    _error: aws_sdk_sesv2::error::SdkError<SendEmailError>,
) -> AwsAdapterError {
    AwsAdapterError::DependencyUnavailable
}

/// Every Secrets Manager failure leaves the keys unloaded: retry later.
#[cfg(feature = "aws")]
pub(crate) fn map_secretsmanager_get_secret_value_error(
    _error: aws_sdk_secretsmanager::error::SdkError<GetSecretValueError>,
) -> AwsAdapterError {
    AwsAdapterError::DependencyUnavailable
}

#[cfg(feature = "aws")]
fn classify_metadata<E, R>(error: &SdkError<E, R>) -> Option<AwsAdapterError>
where
    SdkError<E, R>: ProvideErrorMetadata,
{
    match error.code() {
        Some("ConditionalCheckFailed") | Some("ConditionalCheckFailedException") => {
            Some(AwsAdapterError::ConditionalWriteFailed)
        }
        Some("TransactionCanceledException") => Some(AwsAdapterError::DependencyUnavailable),
        Some(_) | None => None,
    }
}

#[cfg(all(test, feature = "aws"))]
#[path = "error_tests.rs"]
mod tests;
