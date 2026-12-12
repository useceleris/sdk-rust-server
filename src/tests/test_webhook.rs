//! WHSIG-01: `verify_webhook`. `openssl dgst -sha256 -hmac` produced every
//! expected HMAC here. `testdata/webhook-signing-vectors.json` is the shared
//! vector file of the backend, copied unchanged.
//! `testdata/webhook-delivery-examples.json` is the shared file of example
//! deliveries from `celeris-sdk-specs`, copied unchanged.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use useceleris_client::CelerisError;

use crate::webhook::{WebhookVerification, WebhookVerificationError, verify_webhook};

const SECRET: &str = "whsec_0123456789abcdefghijklmnopqrstuv";
const SIGNED_SECONDS: u64 = 1_700_000_000;

/// HMAC-SHA256 of `1700000000.{}` with `SECRET`.
const EMPTY_OBJECT_SIGNATURE: &str =
    "dfc95539863079e4468243125221e2b4eb75504f7057e3e7326584a28b99e429";

const OTHER_SIGNATURE: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn verification<'a>(
    signature_header: &'a str,
    body: &'a [u8],
    now: Duration,
) -> WebhookVerification<'a> {
    WebhookVerification {
        signature_header,
        body,
        secret: SECRET,
        tolerance_seconds: None,
        clock: Some(Arc::new(move || UNIX_EPOCH + now)),
    }
} // end fn verification

fn at_signed_time(signature_header: &str) -> Result<(), WebhookVerificationError> {
    verify_webhook(verification(
        signature_header,
        b"{}",
        Duration::from_secs(SIGNED_SECONDS),
    ))
} // end fn at_signed_time

fn valid_header() -> String {
    format!("t={SIGNED_SECONDS},v1={EMPTY_OBJECT_SIGNATURE}")
} // end fn valid_header

#[test]
fn every_shared_vector_verifies() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/webhook-signing-vectors.json");
    let text = fs::read_to_string(path).expect("the vectors file is readable");
    let vectors: Value = serde_json::from_str(&text).expect("the vectors file is JSON");
    let vectors = vectors.as_array().expect("the vectors are a list");

    assert_eq!(vectors.len(), 4);

    for vector in vectors {
        let timestamp = vector["timestamp"].as_u64().expect("a timestamp");

        let result = verify_webhook(WebhookVerification {
            signature_header: vector["signature_header"].as_str().expect("a header"),
            body: vector["body"].as_str().expect("a body").as_bytes(),
            secret: vector["secret"].as_str().expect("a secret"),
            tolerance_seconds: None,
            clock: Some(Arc::new(move || {
                UNIX_EPOCH + Duration::from_secs(timestamp)
            })),
        });

        assert_eq!(result, Ok(()), "{}", vector["name"]);
    }
} // end fn every_shared_vector_verifies

#[test]
fn every_delivery_example_gives_its_expected_result() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/webhook-delivery-examples.json");
    let text = fs::read_to_string(path).expect("the examples file is readable");
    let examples: Value = serde_json::from_str(&text).expect("the examples file is JSON");
    let examples = examples.as_array().expect("the examples are a list");

    assert_eq!(examples.len(), 31);

    for expected in [
        "valid",
        "malformed_header",
        "signature_mismatch",
        "timestamp_outside_tolerance",
    ] {
        assert!(
            examples.iter().any(|example| example["expect"] == expected),
            "no example expects {expected}"
        );
    }

    for example in examples {
        let name = example["name"].as_str().expect("a name");
        let body = STANDARD
            .decode(example["body_base64"].as_str().expect("a body"))
            .expect("the body is Base64");
        let now = example["now"].as_u64().expect("a clock");

        let expected = match example["expect"].as_str() {
            Some("valid") => Ok(()),
            Some("malformed_header") => Err(WebhookVerificationError::MalformedHeader),
            Some("signature_mismatch") => Err(WebhookVerificationError::SignatureMismatch),
            Some("timestamp_outside_tolerance") => {
                Err(WebhookVerificationError::TimestampOutsideTolerance)
            }

            other => panic!("{name}: unknown expect {other:?}"),
        };

        let result = verify_webhook(WebhookVerification {
            signature_header: example["signature_header"].as_str().expect("a header"),
            body: &body,
            secret: example["secret"].as_str().expect("a secret"),
            tolerance_seconds: None,
            clock: Some(Arc::new(move || UNIX_EPOCH + Duration::from_secs(now))),
        });

        assert_eq!(result, expected, "{name}");
    }
} // end fn every_delivery_example_gives_its_expected_result

#[test]
fn a_changed_secret_body_or_time_is_a_signature_mismatch() {
    let header = valid_header();

    assert_eq!(at_signed_time(&header), Ok(()));

    let wrong_secret = WebhookVerification {
        secret: "whsec_0123456789abcdefghijklmnopqrstuw",
        ..verification(&header, b"{}", Duration::from_secs(SIGNED_SECONDS))
    };

    assert_eq!(
        verify_webhook(wrong_secret),
        Err(WebhookVerificationError::SignatureMismatch)
    );

    assert_eq!(
        verify_webhook(verification(
            &header,
            b"{]",
            Duration::from_secs(SIGNED_SECONDS)
        )),
        Err(WebhookVerificationError::SignatureMismatch)
    );

    assert_eq!(
        at_signed_time(&format!("t=1700000001,v1={EMPTY_OBJECT_SIGNATURE}")),
        Err(WebhookVerificationError::SignatureMismatch)
    );
} // end fn a_changed_secret_body_or_time_is_a_signature_mismatch

#[test]
fn the_default_tolerance_is_300_seconds_in_the_past_and_the_future() {
    let header = valid_header();

    let at = |now: Duration| verify_webhook(verification(&header, b"{}", now));

    let signed = Duration::from_secs(SIGNED_SECONDS);

    assert_eq!(at(signed + Duration::from_secs(300)), Ok(()));
    assert_eq!(at(signed + Duration::from_millis(300_999)), Ok(()));
    assert_eq!(
        at(signed + Duration::from_secs(301)),
        Err(WebhookVerificationError::TimestampOutsideTolerance)
    );

    assert_eq!(at(signed - Duration::from_secs(300)), Ok(()));
    assert_eq!(
        at(signed - Duration::from_secs(301)),
        Err(WebhookVerificationError::TimestampOutsideTolerance)
    );
} // end fn the_default_tolerance_is_300_seconds_in_the_past_and_the_future

#[test]
fn a_custom_tolerance_replaces_the_default() {
    let header = valid_header();

    let at = |tolerance_seconds: u64, now: Duration| {
        verify_webhook(WebhookVerification {
            tolerance_seconds: Some(tolerance_seconds),
            ..verification(&header, b"{}", now)
        })
    };

    let signed = Duration::from_secs(SIGNED_SECONDS);

    assert_eq!(at(10, signed + Duration::from_secs(10)), Ok(()));
    assert_eq!(
        at(10, signed + Duration::from_secs(11)),
        Err(WebhookVerificationError::TimestampOutsideTolerance)
    );

    assert_eq!(at(600, signed - Duration::from_secs(600)), Ok(()));

    assert_eq!(at(0, signed), Ok(()));
    assert_eq!(at(0, signed + Duration::from_millis(999)), Ok(()));
    assert_eq!(
        at(0, signed + Duration::from_secs(1)),
        Err(WebhookVerificationError::TimestampOutsideTolerance)
    );

    assert_eq!(
        at(0, signed - Duration::from_secs(1)),
        Err(WebhookVerificationError::TimestampOutsideTolerance)
    );
} // end fn a_custom_tolerance_replaces_the_default

#[test]
fn the_signature_is_checked_before_the_time() {
    let header = valid_header();
    let stale = Duration::from_secs(SIGNED_SECONDS + 10_000);

    assert_eq!(
        verify_webhook(verification(&header, b"{}", stale)),
        Err(WebhookVerificationError::TimestampOutsideTolerance)
    );

    assert_eq!(
        verify_webhook(verification(&header, b"{ }", stale)),
        Err(WebhookVerificationError::SignatureMismatch)
    );
} // end fn the_signature_is_checked_before_the_time

#[test]
fn a_malformed_header_is_refused() {
    let signature = EMPTY_OBJECT_SIGNATURE;

    let headers = [
        String::new(),
        format!("v1={signature}"),
        "t=1700000000".to_owned(),
        format!("t=17000a0000,v1={signature}"),
        format!("t=1234567890123456,v1={signature}"),
        format!("t=,v1={signature}"),
        format!("t=1700000000,t=1700000000,v1={signature}"),
        format!("t=1700000000,v1={}", &signature[..63]),
        format!("t=1700000000,v1={signature}0"),
        format!("t=1700000000,v1={}", signature.to_uppercase()),
        format!("t=1700000000,v1={}g", &signature[..63]),
        format!("t=1700000000,v1={signature},v0"),
        format!("t=1700000000, v1={signature}"),
        format!("t=+1700000000,v1={signature}"),
        format!("t=-1700000000,v1={signature}"),
        format!("t=1700000000.0,v1={signature}"),
    ];

    for header in headers {
        assert_eq!(
            at_signed_time(&header),
            Err(WebhookVerificationError::MalformedHeader),
            "{header}"
        );
    }
} // end fn a_malformed_header_is_refused

#[test]
fn items_with_other_keys_are_ignored() {
    let signature = EMPTY_OBJECT_SIGNATURE;

    let headers = [
        format!("v0=abc,t=1700000000,v1={signature}"),
        format!("t=1700000000,v2=XYZ,v1={signature}"),
        format!("t=1700000000,v1={signature},foo=bar"),
        format!("foo=,t=1700000000,v0==,v1={signature},v2=a=b"),
    ];

    for header in headers {
        assert_eq!(at_signed_time(&header), Ok(()), "{header}");
    }
} // end fn items_with_other_keys_are_ignored

#[test]
fn one_matching_v1_in_any_position_verifies() {
    let signature = EMPTY_OBJECT_SIGNATURE;
    let other = OTHER_SIGNATURE;

    let headers = [
        format!("t=1700000000,v1={signature},v1={other},v1={other}"),
        format!("t=1700000000,v1={other},v1={signature},v1={other}"),
        format!("t=1700000000,v1={other},v1={other},v1={signature}"),
    ];

    for header in headers {
        assert_eq!(at_signed_time(&header), Ok(()), "{header}");
    }

    assert_eq!(
        at_signed_time(&format!("t=1700000000,v1={other},v1={other}")),
        Err(WebhookVerificationError::SignatureMismatch)
    );
} // end fn one_matching_v1_in_any_position_verifies

#[test]
fn a_timestamp_with_leading_zeros_is_signed_as_sent() {
    // HMAC-SHA256 of `0001700000000.body` and of `1700000000.body`.
    let as_sent = "342d205a4cc3d61ba062df2de0a97e7700d6a6902ea550bdd55fc9e0fb19bb48";
    let without_zeros = "35229931bb1f1aaab258cbdb2b7e606f8e4bde69dc86b4054d199a9afd9533ac";
    let now = Duration::from_secs(SIGNED_SECONDS);

    assert_eq!(
        verify_webhook(verification(
            &format!("t=0001700000000,v1={as_sent}"),
            b"body",
            now
        )),
        Ok(())
    );

    assert_eq!(
        verify_webhook(verification(
            &format!("t=0001700000000,v1={without_zeros}"),
            b"body",
            now
        )),
        Err(WebhookVerificationError::SignatureMismatch)
    );
} // end fn a_timestamp_with_leading_zeros_is_signed_as_sent

#[test]
fn invalid_options_name_their_field() {
    let header = valid_header();

    let empty_secret = WebhookVerification {
        secret: "",
        ..verification(&header, b"{}", Duration::from_secs(SIGNED_SECONDS))
    };

    assert_eq!(
        verify_webhook(empty_secret),
        Err(WebhookVerificationError::Configuration(
            CelerisError::Configuration(
                "Invalid webhook verification. secret: Must not be empty.".to_owned()
            )
        ))
    );

    // The options are checked before the header.
    let empty_header = WebhookVerification {
        secret: "",
        ..verification("", b"{}", Duration::from_secs(SIGNED_SECONDS))
    };

    assert!(matches!(
        verify_webhook(empty_header),
        Err(WebhookVerificationError::Configuration(_))
    ));

    let before_epoch = WebhookVerification {
        clock: Some(Arc::new(|| UNIX_EPOCH - Duration::from_secs(1))),
        ..verification(&header, b"{}", Duration::ZERO)
    };

    assert!(matches!(
        verify_webhook(before_epoch),
        Err(WebhookVerificationError::Configuration(_))
    ));
} // end fn invalid_options_name_their_field

#[test]
fn no_error_or_debug_output_holds_a_value() {
    let header = valid_header();
    let body = b"{\"events\":[\"private-body\"]}";
    let now = Duration::from_secs(SIGNED_SECONDS);

    let errors = [
        verify_webhook(WebhookVerification {
            secret: "",
            ..verification(&header, body, now)
        }),
        verify_webhook(verification(
            &format!("t=1700000000,v1={EMPTY_OBJECT_SIGNATURE},x"),
            body,
            now,
        )),
        verify_webhook(verification(&header, body, now)),
        verify_webhook(verification(&header, b"{}", now + Duration::from_secs(301))),
    ];

    let mut printed = vec![
        format!("{:?}", verification(&header, body, now)),
        format!("{:#?}", verification(&header, body, now)),
    ];

    for error in errors {
        let error = error.expect_err("each case fails");

        printed.push(error.to_string());
        printed.push(format!("{error:?}"));
        printed.push(format!("{error:#?}"));
    }

    assert_eq!(printed.len(), 14);

    for text in printed {
        for value in [SECRET, EMPTY_OBJECT_SIGNATURE, "1700000000", "private-body"] {
            assert!(!text.contains(value), "{text} shows {value}");
        }
    }
} // end fn no_error_or_debug_output_holds_a_value

#[test]
fn an_empty_body_verifies() {
    // HMAC-SHA256 of `1700000000.`.
    let header = "t=1700000000,v1=9fd7f57c32dd5eacc1cfb7c78deaa4aaf12316485c09b9f32277ff895d5efc06";

    assert_eq!(
        verify_webhook(verification(
            header,
            b"",
            Duration::from_secs(SIGNED_SECONDS)
        )),
        Ok(())
    );
} // end fn an_empty_body_verifies
