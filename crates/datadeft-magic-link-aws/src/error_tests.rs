//! Structured DynamoDB error classification tests.

use std::io;

use aws_sdk_dynamodb::error::{ErrorMetadata, SdkError};
use aws_sdk_dynamodb::operation::get_item::GetItemError;
use aws_sdk_dynamodb::operation::put_item::PutItemError;
use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
use aws_sdk_dynamodb::operation::update_item::UpdateItemError;
use aws_sdk_dynamodb::types::CancellationReason;
use aws_sdk_dynamodb::types::error::{
    ConditionalCheckFailedException, TransactionCanceledException,
};
use datadeft_magic_link_service::CommitMagicLinkAuthenticationError;

use super::{
    AwsAdapterError, classify_authentication_cancellation_codes,
    map_admin_transact_write_items_error, map_authentication_transact_write_items_error,
    map_dynamodb_metadata, map_put_item_error, map_update_item_error,
};

fn cancellation_reason(code: &str) -> CancellationReason {
    CancellationReason::builder().code(code).build()
}

fn transaction_canceled(codes: &[&str]) -> SdkError<TransactWriteItemsError, ()> {
    let reasons = codes.iter().map(|code| cancellation_reason(code)).collect();
    canceled_with(reasons)
}

fn canceled_with(reasons: Vec<CancellationReason>) -> SdkError<TransactWriteItemsError, ()> {
    let exception = TransactionCanceledException::builder()
        .set_cancellation_reasons(Some(reasons))
        .build();
    SdkError::service_error(
        TransactWriteItemsError::TransactionCanceledException(exception),
        (),
    )
}

fn metadata(code: &str, message: &str) -> ErrorMetadata {
    ErrorMetadata::builder().code(code).message(message).build()
}

fn service_error_with_code(code: &str) -> SdkError<TransactWriteItemsError, ()> {
    let metadata = ErrorMetadata::builder().code(code).build();
    SdkError::service_error(TransactWriteItemsError::generic(metadata), ())
}

#[test]
fn authentication_mapper_extracts_cancellation_reasons_and_maps_action_positions() {
    for (index, expected) in [
        (0, CommitMagicLinkAuthenticationError::Rejected),
        (1, CommitMagicLinkAuthenticationError::SessionConflict),
        (2, CommitMagicLinkAuthenticationError::SessionConflict),
        (3, CommitMagicLinkAuthenticationError::UserConflict),
        (4, CommitMagicLinkAuthenticationError::UserConflict),
    ] {
        let mut codes = ["None"; 5];
        codes[index] = "ConditionalCheckFailed";
        assert_eq!(
            map_authentication_transact_write_items_error(transaction_canceled(&codes)),
            expected
        );
    }

    assert_eq!(
        map_authentication_transact_write_items_error(transaction_canceled(&[
            "ConditionalCheckFailed",
            "ConditionalCheckFailed",
            "None",
            "None",
            "ConditionalCheckFailed",
        ]),),
        CommitMagicLinkAuthenticationError::Rejected
    );
}

#[test]
fn authentication_mapper_treats_malformed_service_requests_as_internal() {
    for code in [
        "IdempotentParameterMismatchException",
        "ValidationException",
    ] {
        assert_eq!(
            map_authentication_transact_write_items_error(service_error_with_code(code)),
            CommitMagicLinkAuthenticationError::Internal
        );
    }
}

#[test]
fn authentication_mapper_treats_unknown_and_transport_failures_as_dependency_unavailable() {
    assert_eq!(
        map_authentication_transact_write_items_error(service_error_with_code(
            "UnknownProviderFailure"
        ),),
        CommitMagicLinkAuthenticationError::DependencyUnavailable
    );
    assert_eq!(
        map_authentication_transact_write_items_error(
            SdkError::<TransactWriteItemsError, ()>::timeout_error(io::Error::new(
                io::ErrorKind::TimedOut,
                "synthetic transport timeout",
            )),
        ),
        CommitMagicLinkAuthenticationError::DependencyUnavailable
    );
}

#[test]
fn authentication_cancellation_mapping_uses_stable_action_positions_and_precedence() {
    let none = Some("None");
    for (index, expected) in [
        (0, CommitMagicLinkAuthenticationError::Rejected),
        (1, CommitMagicLinkAuthenticationError::SessionConflict),
        (2, CommitMagicLinkAuthenticationError::SessionConflict),
        (3, CommitMagicLinkAuthenticationError::UserConflict),
        (4, CommitMagicLinkAuthenticationError::UserConflict),
    ] {
        let mut codes = [none; 5];
        codes[index] = Some("ConditionalCheckFailed");
        assert_eq!(classify_authentication_cancellation_codes(&codes), expected);
    }

    assert_eq!(
        classify_authentication_cancellation_codes(&[
            Some("ConditionalCheckFailed"),
            Some("ConditionalCheckFailed"),
            none,
            none,
            Some("ConditionalCheckFailed"),
        ],),
        CommitMagicLinkAuthenticationError::Rejected
    );
}

#[test]
fn authentication_cancellation_mapping_rejects_impossible_and_ambiguous_layouts() {
    for count in [0, 3, 4, 7] {
        let mut codes = vec![Some("None"); count];
        if let Some(last) = codes.last_mut() {
            *last = Some("ConditionalCheckFailed");
        }
        assert_eq!(
            classify_authentication_cancellation_codes(&codes),
            CommitMagicLinkAuthenticationError::Internal,
            "{count} reasons cannot come from the authentication layout"
        );
    }
    assert_eq!(
        classify_authentication_cancellation_codes(&[Some("None"); 5]),
        CommitMagicLinkAuthenticationError::Internal
    );
    for code in [
        "TransactionConflict",
        "ProvisionedThroughputExceeded",
        "ThrottlingError",
        "UnknownProviderFailure",
    ] {
        // Retryable wherever it appears, even when every other condition failed.
        for position in 0..5 {
            let mut codes = [Some("ConditionalCheckFailed"); 5];
            codes[position] = Some(code);
            assert_eq!(
                classify_authentication_cancellation_codes(&codes),
                CommitMagicLinkAuthenticationError::DependencyUnavailable,
                "{code} at {position}"
            );
        }
    }
}

/// A create during a storage-key rotation has six actions: challenge,
/// session, session index, profile, email row (current key), email row
/// (previous key). Every user action maps to `UserConflict`.
#[test]
fn authentication_cancellation_mapping_follows_the_rotation_create_layout() {
    let none = Some("None");
    for (index, expected) in [
        (0, CommitMagicLinkAuthenticationError::Rejected),
        (1, CommitMagicLinkAuthenticationError::SessionConflict),
        (2, CommitMagicLinkAuthenticationError::SessionConflict),
        (3, CommitMagicLinkAuthenticationError::UserConflict),
        (4, CommitMagicLinkAuthenticationError::UserConflict),
        (5, CommitMagicLinkAuthenticationError::UserConflict),
    ] {
        let mut codes = [none; 6];
        codes[index] = Some("ConditionalCheckFailed");
        assert_eq!(classify_authentication_cancellation_codes(&codes), expected);
    }
    assert_eq!(
        classify_authentication_cancellation_codes(&[
            None,
            Some("ConditionalCheckFailed"),
            none,
            none,
            none,
            Some("ConditionalCheckFailed"),
        ]),
        CommitMagicLinkAuthenticationError::UserConflict
    );
    let mut throttled = [none; 6];
    throttled[3] = Some("TransactionConflict");
    assert_eq!(
        classify_authentication_cancellation_codes(&throttled),
        CommitMagicLinkAuthenticationError::DependencyUnavailable
    );
}

#[test]
fn read_mapper_uses_only_the_error_code() {
    for (code, expected) in [
        (
            "ConditionalCheckFailed",
            AwsAdapterError::ConditionalWriteFailed,
        ),
        (
            "ConditionalCheckFailedException",
            AwsAdapterError::ConditionalWriteFailed,
        ),
        (
            "ValidationException",
            AwsAdapterError::DependencyUnavailable,
        ),
        (
            "UnknownProviderFailure",
            AwsAdapterError::DependencyUnavailable,
        ),
    ] {
        let error = GetItemError::generic(metadata(code, "ConditionalCheckFailed"));
        assert_eq!(
            map_dynamodb_metadata(SdkError::service_error(error, ())),
            expected
        );
    }
}

#[test]
fn write_mappers_accept_only_a_typed_or_exact_code_failed_condition() {
    let typed = UpdateItemError::ConditionalCheckFailedException(
        ConditionalCheckFailedException::builder().build(),
    );
    assert_eq!(
        map_update_item_error(SdkError::service_error(typed, ())),
        AwsAdapterError::ConditionalWriteFailed
    );
    for code in ["ConditionalCheckFailed", "ConditionalCheckFailedException"] {
        let update = UpdateItemError::generic(metadata(code, ""));
        assert_eq!(
            map_update_item_error(SdkError::service_error(update, ())),
            AwsAdapterError::ConditionalWriteFailed
        );
        let put = PutItemError::generic(metadata(code, ""));
        assert_eq!(
            map_put_item_error(SdkError::service_error(put, ())),
            AwsAdapterError::ConditionalWriteFailed
        );
    }
}

/// Session revocation treats a failed condition as already revoked, so any
/// other write failure must stay a failure whatever its diagnostic text says.
#[test]
fn write_mappers_ignore_failed_condition_text_in_other_errors() {
    let text = "ConditionalCheckFailedException: The conditional request failed";
    let update = UpdateItemError::generic(metadata("InternalServerError", text));
    assert_eq!(
        map_update_item_error(SdkError::service_error(update, ())),
        AwsAdapterError::DependencyUnavailable
    );
    assert_eq!(
        map_update_item_error(SdkError::<UpdateItemError, ()>::timeout_error(
            io::Error::new(io::ErrorKind::TimedOut, text),
        )),
        AwsAdapterError::DependencyUnavailable
    );
    let put = PutItemError::generic(metadata("InternalServerError", text));
    assert_eq!(
        map_put_item_error(SdkError::service_error(put, ())),
        AwsAdapterError::DependencyUnavailable
    );
}

/// Admin transactions are `[update, audit put]`. Only a failed update with the
/// audit put intact is "missing or already in state"; a bulk revoke skips it.
#[test]
fn admin_mapper_reads_only_a_failed_update_as_already_done() {
    assert_eq!(
        map_admin_transact_write_items_error(transaction_canceled(&[
            "ConditionalCheckFailed",
            "None"
        ])),
        AwsAdapterError::ConditionalWriteFailed
    );
    assert_eq!(
        map_admin_transact_write_items_error(canceled_with(vec![
            cancellation_reason("ConditionalCheckFailed"),
            CancellationReason::builder().build(),
        ])),
        AwsAdapterError::ConditionalWriteFailed
    );
    for codes in [
        &["None", "ConditionalCheckFailed"][..],
        &["ConditionalCheckFailed", "ConditionalCheckFailed"],
        &["ConditionalCheckFailed", "TransactionConflict"],
        &["TransactionConflict", "None"],
        &["ConditionalCheckFailed"],
        &["ConditionalCheckFailed", "None", "None"],
        &[],
    ] {
        assert_eq!(
            map_admin_transact_write_items_error(transaction_canceled(codes)),
            AwsAdapterError::DependencyUnavailable,
            "{codes:?}"
        );
    }
}
