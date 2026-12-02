//! The signed request that `http_publish` sends, built with no network work
//! (HTTP-01). Python's `hmac` and `hashlib` made the expected digests.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use reqwest::Request;

use crate::publisher::{HttpPublishRequest, Publisher, PublisherOptions};

const HELLO_SHA256: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

fn options() -> PublisherOptions {
    PublisherOptions {
        client_id: "synthetic-client".to_owned(),
        signing_secret: "synthetic-secret".to_owned(),
        clock: Some(Arc::new(|| {
            UNIX_EPOCH + Duration::from_millis(1_700_000_000_000)
        })),
        app_id: "app_0123456789abcdef0123456789abcdef".to_owned(),
        base_url: None,
    }
} // end fn options

fn message() -> HttpPublishRequest {
    HttpPublishRequest {
        channel: "room-42".to_owned(),
        segment: "chat".to_owned(),
        payload: "hello".into(),
        message_id: None,
        reference: None,
    }
} // end fn message

fn signed(options: PublisherOptions, request: HttpPublishRequest) -> Request {
    Publisher::new(options)
        .unwrap()
        .signed_request(request)
        .unwrap()
} // end fn signed

fn headers(request: &Request) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();

    headers.sort();

    headers
} // end fn headers

fn header<'request>(request: &'request Request, name: &str) -> &'request str {
    request.headers()[name].to_str().unwrap()
} // end fn header

fn body(request: &Request) -> &[u8] {
    request.body().unwrap().as_bytes().unwrap()
} // end fn body

fn expected_headers(entries: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = entries
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();

    headers.sort();

    headers
} // end fn expected_headers

#[test]
fn posts_to_the_server_messages_route_of_the_production_endpoint_by_default() {
    let request = signed(options(), message());

    assert_eq!(request.method(), "POST");
    assert_eq!(
        request.url().as_str(),
        "https://realtime.useceleris.com/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages"
    );
} // end fn posts_to_the_server_messages_route_of_the_production_endpoint_by_default

#[test]
fn posts_under_the_given_base_url() {
    let cases = [
        (
            "http://localhost:9001",
            "http://localhost:9001/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages",
        ),
        (
            "http://localhost:9001/",
            "http://localhost:9001/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages",
        ),
        (
            "https://realtime.example.com/celeris",
            "https://realtime.example.com/celeris/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/chat/server-messages",
        ),
    ];

    for (base_url, expected) in cases {
        let options = PublisherOptions {
            base_url: Some(base_url.to_owned()),
            ..options()
        };

        assert_eq!(signed(options, message()).url().as_str(), expected);
    }
} // end fn posts_under_the_given_base_url

#[test]
fn encodes_the_segment_as_one_path_segment_and_signs_the_plain_segment() {
    let request = signed(
        options(),
        HttpPublishRequest {
            segment: "team/a b?#%".to_owned(),
            ..message()
        },
    );

    assert_eq!(
        request.url().as_str(),
        "https://realtime.useceleris.com/channel/app_0123456789abcdef0123456789abcdef.room-42/segments/team%2Fa%20b%3F%23%25/server-messages"
    );

    // HMAC-SHA256 of "1700000000000\nroom-42\nteam/a b?#%\n\n\n{HELLO_SHA256}".
    assert_eq!(
        header(&request, "X-Celeris-Signature"),
        "f22b40040c1d5ab679d30e9cd6324cf45b1e5094dea2ffcb7c58464cb8c53f97"
    );
} // end fn encodes_the_segment_as_one_path_segment_and_signs_the_plain_segment

#[test]
fn sends_the_credential_headers_the_message_id_and_the_reference() {
    let request = signed(
        options(),
        HttpPublishRequest {
            message_id: Some("order-17".to_owned()),
            reference: Some("billing:service".to_owned()),
            ..message()
        },
    );

    // HMAC-SHA256 of
    // "1700000000000\nroom-42\nchat\norder-17\nbilling:service\n{HELLO_SHA256}".
    assert_eq!(
        headers(&request),
        expected_headers(&[
            ("x-celeris-client-id", "synthetic-client"),
            ("x-celeris-timestamp", "1700000000000"),
            ("x-celeris-body-sha256", HELLO_SHA256),
            (
                "x-celeris-signature",
                "c3f22b67000cfac1fb3b8274e659eab627fca75c903f29f30cfb97593fc25cce"
            ),
            ("x-celeris-message-id", "order-17"),
            ("x-celeris-reference", "billing:service"),
        ])
    );
} // end fn sends_the_credential_headers_the_message_id_and_the_reference

#[test]
fn signs_empty_lines_and_sends_no_header_for_an_absent_message_id_and_reference() {
    let request = signed(options(), message());

    // HMAC-SHA256 of "1700000000000\nroom-42\nchat\n\n\n{HELLO_SHA256}".
    assert_eq!(
        headers(&request),
        expected_headers(&[
            ("x-celeris-client-id", "synthetic-client"),
            ("x-celeris-timestamp", "1700000000000"),
            ("x-celeris-body-sha256", HELLO_SHA256),
            (
                "x-celeris-signature",
                "8254c2cca82289a985c921ca525140a8bfc1795b51ab61a6648b461239117479"
            ),
        ])
    );
} // end fn signs_empty_lines_and_sends_no_header_for_an_absent_message_id_and_reference

#[test]
fn a_different_message_id_or_reference_changes_the_signature() {
    let with_message_id = |value: &str| HttpPublishRequest {
        message_id: Some(value.to_owned()),
        ..message()
    };

    let with_reference = |value: &str| HttpPublishRequest {
        reference: Some(value.to_owned()),
        ..message()
    };

    for variant in [with_message_id, with_reference] {
        let mut signatures: Vec<String> = [message(), variant("value-a"), variant("value-b")]
            .into_iter()
            .map(|request| header(&signed(options(), request), "X-Celeris-Signature").to_owned())
            .collect();

        signatures.sort();
        signatures.dedup();

        assert_eq!(signatures.len(), 3);
    }
} // end fn a_different_message_id_or_reference_changes_the_signature

#[test]
fn sends_the_raw_body_that_the_body_hash_hashes() {
    let cases: [(Vec<u8>, &[u8], &str); 2] = [
        (
            "hello-서버".into(),
            "hello-서버".as_bytes(),
            "3444ce269020da1bc8cce2c6630e2342bc1727f5f6bb8ff5f54f9d34b34971ad",
        ),
        (
            vec![0, 255, 195, 40],
            &[0, 255, 195, 40],
            "964f2654baa736d82bff0a92bf9e0fb6aab491d2ffe26d33d162c1f975e07457",
        ),
    ];

    for (payload, expected_body, expected_sha256) in cases {
        let request = signed(
            options(),
            HttpPublishRequest {
                payload,
                ..message()
            },
        );

        assert_eq!(body(&request), expected_body);
        assert_eq!(header(&request, "X-Celeris-Body-Sha256"), expected_sha256);
    }
} // end fn sends_the_raw_body_that_the_body_hash_hashes

#[test]
fn signs_with_a_fresh_timestamp_from_the_clock_for_each_call() {
    let next = Arc::new(AtomicU64::new(1_700_000_000_000));
    let publisher = Publisher::new(PublisherOptions {
        clock: Some(Arc::new(move || {
            UNIX_EPOCH + Duration::from_millis(next.fetch_add(1, Ordering::SeqCst))
        })),
        ..options()
    })
    .unwrap();

    let first = publisher.signed_request(message()).unwrap();
    let second = publisher.signed_request(message()).unwrap();

    assert_eq!(header(&first, "X-Celeris-Timestamp"), "1700000000000");
    assert_eq!(header(&second, "X-Celeris-Timestamp"), "1700000000001");
    assert_ne!(
        header(&first, "X-Celeris-Signature"),
        header(&second, "X-Celeris-Signature")
    );
} // end fn signs_with_a_fresh_timestamp_from_the_clock_for_each_call
