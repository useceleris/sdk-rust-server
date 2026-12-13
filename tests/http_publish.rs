//! `http_publish` against a loopback HTTP server that records each request and
//! gives a set answer (HTTP-01, HTTP-02, HTTP-03, CFG-02).

use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use useceleris_client::CelerisError;
use useceleris_server::{
    HttpPublishError, HttpPublishRequest, HttpPublishResult, Publisher, PublisherOptions,
};

/// One request as the server received it.
#[derive(Debug)]
struct ReceivedRequest {
    request_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
} // end struct ReceivedRequest

type Received = Arc<Mutex<Vec<ReceivedRequest>>>;

/// Starts a server that gives `answer` to each request. It gives the base URL
/// and the requests that it received.
async fn answering_server(answer: String) -> (String, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let received: Received = Arc::default();
    let recorder = Arc::clone(&received);

    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            let mut buffer = [0; 4096];

            let header_end = loop {
                let count = stream.read(&mut buffer).await.unwrap();

                bytes.extend_from_slice(&buffer[..count]);

                if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                    break index;
                }
            };

            let head = String::from_utf8(bytes[..header_end].to_vec()).unwrap();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().unwrap().to_owned();
            let headers: Vec<(String, String)> = lines
                .map(|line| {
                    let (name, value) = line.split_once(':').unwrap();

                    (name.to_ascii_lowercase(), value.trim().to_owned())
                })
                .collect();

            let length: usize = headers
                .iter()
                .find(|(name, _)| name == "content-length")
                .map_or(0, |(_, value)| value.parse().unwrap());

            let mut body = bytes[header_end + 4..].to_vec();

            while body.len() < length {
                let count = stream.read(&mut buffer).await.unwrap();

                body.extend_from_slice(&buffer[..count]);
            }

            recorder.lock().unwrap().push(ReceivedRequest {
                request_line,
                headers,
                body,
            });

            stream.write_all(answer.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    });

    (base_url, received)
} // end fn answering_server

fn answer(status: &str, headers: &[&str], body: &str) -> String {
    let mut text = format!("HTTP/1.1 {status}\r\nconnection: close\r\n");

    for header in headers {
        text.push_str(header);
        text.push_str("\r\n");
    }

    text.push_str(&format!("content-length: {}\r\n\r\n{body}", body.len()));

    text
} // end fn answer

fn accepted() -> String {
    answer(
        "202 Accepted",
        &["content-type: application/json"],
        r#"{"message_id":"message-1","timestamp":"2026-11-14T12:00:00.123456789+00:00"}"#,
    )
} // end fn accepted

fn options(base_url: &str) -> PublisherOptions {
    PublisherOptions {
        client_id: "synthetic-client".to_owned(),
        signing_secret: "synthetic-secret".to_owned(),
        clock: Some(Arc::new(|| {
            UNIX_EPOCH + Duration::from_millis(1_700_000_000_000)
        })),
        app_id: "app_0123456789abcdef0123456789abcdef".to_owned(),
        base_url: Some(base_url.to_owned()),
    }
} // end fn options

fn message() -> HttpPublishRequest {
    HttpPublishRequest {
        channel: "room-42".to_owned(),
        segment: "chat".to_owned(),
        payload: "body-text".into(),
        message_id: None,
        reference: None,
    }
} // end fn message

async fn publish_to(
    answer: String,
    request: HttpPublishRequest,
) -> (Result<HttpPublishResult, HttpPublishError>, Received) {
    let (base_url, received) = answering_server(answer).await;
    let outcome = Publisher::new(options(&base_url))
        .unwrap()
        .http_publish(request)
        .await;

    (outcome, received)
} // end fn publish_to

/// Publishes once to a server that refuses, and checks that the publisher
/// sent one request and did not retry.
async fn refusal(answer: String) -> (u16, Option<String>, Option<u64>) {
    let (outcome, received) = publish_to(answer, message()).await;

    assert_eq!(received.lock().unwrap().len(), 1);

    match outcome {
        Err(HttpPublishError::Refused {
            status,
            server_message,
            retry_after_seconds,
        }) => (status, server_message, retry_after_seconds),
        other => panic!("got {other:?}"),
    }
} // end fn refusal

fn configuration_message(error: HttpPublishError) -> String {
    match error {
        HttpPublishError::Configuration(CelerisError::Configuration(message)) => message,
        other => panic!("got {other:?}"),
    }
} // end fn configuration_message

#[tokio::test]
async fn the_server_receives_exactly_the_signed_request() {
    let (outcome, received) = publish_to(
        accepted(),
        HttpPublishRequest {
            segment: "team/a b?#%".to_owned(),
            message_id: Some("order-17".to_owned()),
            reference: Some("billing:service".to_owned()),
            ..message()
        },
    )
    .await;

    outcome.unwrap();

    let received = received.lock().unwrap();
    let request = &received[0];

    assert_eq!(received.len(), 1);
    assert_eq!(
        request.request_line,
        "POST /channel/app_0123456789abcdef0123456789abcdef.room-42/segments/team%2Fa%20b%3F%23%25/server-messages HTTP/1.1"
    );

    assert_eq!(request.body, b"body-text");

    let mut names: Vec<&str> = request
        .headers
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();

    names.sort_unstable();

    // The HTTP client adds only accept, content-length and host.
    assert_eq!(
        names,
        [
            "accept",
            "content-length",
            "host",
            "x-celeris-body-sha256",
            "x-celeris-client-id",
            "x-celeris-message-id",
            "x-celeris-reference",
            "x-celeris-signature",
            "x-celeris-timestamp",
        ]
    );
} // end fn the_server_receives_exactly_the_signed_request

#[tokio::test]
async fn returns_the_message_id_and_the_timestamp_of_the_answer() {
    let (outcome, _) = publish_to(accepted(), message()).await;

    assert_eq!(
        outcome.unwrap(),
        HttpPublishResult {
            message_id: "message-1".to_owned(),
            timestamp: "2026-11-14T12:00:00.123456789+00:00".to_owned(),
        }
    );
} // end fn returns_the_message_id_and_the_timestamp_of_the_answer

#[tokio::test]
async fn an_accepted_answer_without_the_fields_is_an_invalid_answer() {
    for body in ["{}", "accepted", r#"{"message_id":1,"timestamp":"t"}"#] {
        let (outcome, _) = publish_to(answer("202 Accepted", &[], body), message()).await;

        assert!(
            matches!(outcome, Err(HttpPublishError::InvalidAnswer)),
            "{body}"
        );
    }
} // end fn an_accepted_answer_without_the_fields_is_an_invalid_answer

#[tokio::test]
async fn a_refusal_gives_the_status_and_the_server_message() {
    let cases = [
        ("400 Bad Request", "Body is required"),
        ("403 Forbidden", "Invalid signature"),
        ("413 Payload Too Large", "Message too large"),
        ("503 Service Unavailable", "Rate limiter unavailable"),
    ];

    for (status, message) in cases {
        let body = format!(r#"{{"message":"{message}"}}"#);
        let refused = refusal(answer(status, &["content-type: application/json"], &body)).await;
        let code: u16 = status[..3].parse().unwrap();

        assert_eq!(refused, (code, Some(message.to_owned()), None));
    }
} // end fn a_refusal_gives_the_status_and_the_server_message

#[tokio::test]
async fn reads_the_wait_time_from_the_json_of_a_429_answer() {
    let refused = refusal(answer(
        "429 Too Many Requests",
        &["content-type: application/json", "retry-after: 9"],
        r#"{"message":"Account message rate limit exceeded","retry_after_seconds":3}"#,
    ))
    .await;

    assert_eq!(
        refused,
        (
            429,
            Some("Account message rate limit exceeded".to_owned()),
            Some(3)
        )
    );
} // end fn reads_the_wait_time_from_the_json_of_a_429_answer

#[tokio::test]
async fn reads_the_wait_time_from_the_retry_after_header_when_the_json_has_none() {
    let refused = refusal(answer(
        "429 Too Many Requests",
        &["retry-after: 7"],
        "Too Many Requests",
    ))
    .await;

    assert_eq!(refused, (429, None, Some(7)));
} // end fn reads_the_wait_time_from_the_retry_after_header_when_the_json_has_none

#[tokio::test]
async fn ignores_a_retry_after_header_that_is_not_whole_seconds() {
    let refused = refusal(answer(
        "429 Too Many Requests",
        &["retry-after: Wed, 21 Oct 2026 07:28:00 GMT"],
        r#"{"message":"Rate limit exceeded"}"#,
    ))
    .await;

    assert_eq!(refused, (429, Some("Rate limit exceeded".to_owned()), None));
} // end fn ignores_a_retry_after_header_that_is_not_whole_seconds

#[tokio::test]
async fn a_redirect_is_a_refusal_and_the_location_gets_no_request() {
    let (location, location_received) = answering_server(accepted()).await;
    let redirect = answer(
        "307 Temporary Redirect",
        &[&format!("location: {location}/second")],
        "",
    );

    let refused = refusal(redirect).await;

    assert_eq!(refused, (307, None, None));
    assert!(location_received.lock().unwrap().is_empty());
} // end fn a_redirect_is_a_refusal_and_the_location_gets_no_request

#[tokio::test]
async fn an_answer_without_json_gives_no_server_message() {
    let refused = refusal(answer("502 Bad Gateway", &[], "<html>Bad Gateway</html>")).await;

    assert_eq!(refused, (502, None, None));
} // end fn an_answer_without_json_gives_no_server_message

#[tokio::test]
async fn the_error_holds_no_secret_signature_body_hash_or_body() {
    let (outcome, received) = publish_to(
        answer("403 Forbidden", &[], r#"{"message":"Invalid signature"}"#),
        message(),
    )
    .await;

    let error = outcome.unwrap_err();
    let received = received.lock().unwrap();
    let header = |wanted: &str| {
        received[0]
            .headers
            .iter()
            .find(|(name, _)| name == wanted)
            .map(|(_, value)| value.clone())
            .unwrap()
    };

    let printed = [
        format!("{error}"),
        format!("{error:?}"),
        format!("{error:#?}"),
    ];
    let forbidden = [
        "synthetic-secret".to_owned(),
        header("x-celeris-signature"),
        header("x-celeris-body-sha256"),
        "body-text".to_owned(),
    ];

    assert_eq!(printed[0], "The server refused the HTTP publish.");

    for text in &printed {
        for value in &forbidden {
            assert!(!text.contains(value.as_str()), "{text} shows a value");
        }
    }
} // end fn the_error_holds_no_secret_signature_body_hash_or_body

#[tokio::test]
async fn a_request_that_does_not_complete_gives_the_http_client_error() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    drop(listener);

    let outcome = Publisher::new(options(&base_url))
        .unwrap()
        .http_publish(message())
        .await;

    match outcome {
        Err(HttpPublishError::Transport(error)) => assert!(error.is_connect(), "{error:?}"),
        other => panic!("got {other:?}"),
    }
} // end fn a_request_that_does_not_complete_gives_the_http_client_error

#[test]
fn refuses_invalid_options_at_construction() {
    let cases = [
        (
            PublisherOptions {
                client_id: String::new(),
                ..options("http://127.0.0.1:9")
            },
            "Invalid publisher options. client_id: Must not be empty.",
        ),
        (
            PublisherOptions {
                client_id: "client:one".to_owned(),
                ..options("http://127.0.0.1:9")
            },
            "Invalid publisher options. client_id: Must not contain a colon, CR or LF.",
        ),
        (
            PublisherOptions {
                client_id: "c".repeat(129),
                ..options("http://127.0.0.1:9")
            },
            "Invalid publisher options. client_id: Must be at most 128 UTF-8 bytes.",
        ),
        (
            PublisherOptions {
                signing_secret: String::new(),
                ..options("http://127.0.0.1:9")
            },
            "Invalid publisher options. signing_secret: Must not be empty.",
        ),
        (
            options("wss://realtime.example.com"),
            "Invalid publisher options. base_url: Must be an absolute http or https URL.",
        ),
        (
            options("/celeris"),
            "Invalid publisher options. base_url: Must be an absolute http or https URL.",
        ),
        (
            options("https://user:password-value@realtime.example.com"),
            "Invalid publisher options. base_url: Must not contain a username, a password, a query string or a fragment.",
        ),
        (
            options("https://realtime.example.com/?region=eu"),
            "Invalid publisher options. base_url: Must not contain a username, a password, a query string or a fragment.",
        ),
        (
            options("https://realtime.example.com/#top"),
            "Invalid publisher options. base_url: Must not contain a username, a password, a query string or a fragment.",
        ),
        (
            PublisherOptions {
                client_id: String::new(),
                signing_secret: String::new(),
                app_id: String::new(),
                ..options("ftp://realtime.example.com")
            },
            "Invalid publisher options. client_id: Must not be empty. signing_secret: Must not be empty. \
             app_id: Must not be empty. base_url: Must be an absolute http or https URL.",
        ),
    ];

    for (options, expected) in cases {
        let message = configuration_message(Publisher::new(options).unwrap_err());

        assert_eq!(message, expected);
        assert!(!message.contains("password-value"), "{message}");
    }
} // end fn refuses_invalid_options_at_construction

#[test]
fn refuses_an_invalid_app_id_without_repeating_it() {
    let cases = [
        ("", "Must not be empty"),
        (
            "app.1",
            "Must contain only ASCII letters, digits or underscores (_)",
        ),
        (
            "app-1",
            "Must contain only ASCII letters, digits or underscores (_)",
        ),
        (
            "app/1",
            "Must contain only ASCII letters, digits or underscores (_)",
        ),
        (
            "app 1",
            "Must contain only ASCII letters, digits or underscores (_)",
        ),
        (
            "appé1",
            "Must contain only ASCII letters, digits or underscores (_)",
        ),
    ];

    for (app_id, rule) in cases {
        let error = Publisher::new(PublisherOptions {
            app_id: app_id.to_owned(),
            ..options("http://127.0.0.1:9")
        })
        .unwrap_err();

        assert_eq!(
            configuration_message(error),
            format!("Invalid publisher options. app_id: {rule}.")
        );
    }
} // end fn refuses_an_invalid_app_id_without_repeating_it

#[tokio::test]
async fn refuses_invalid_requests_before_any_request() {
    let cases = [
        (
            HttpPublishRequest {
                channel: "room 42".to_owned(),
                ..message()
            },
            "channel: Must contain only ASCII letters, digits, hyphens (-) or underscores (_).",
        ),
        (
            HttpPublishRequest {
                channel: "c".repeat(129),
                ..message()
            },
            "channel: Must be at most 128 characters.",
        ),
        (
            HttpPublishRequest {
                segment: String::new(),
                ..message()
            },
            "segment: Must not be empty.",
        ),
        (
            HttpPublishRequest {
                segment: "chat\nroom".to_owned(),
                ..message()
            },
            "segment: Must not contain CR or LF.",
        ),
        (
            HttpPublishRequest {
                segment: "chat\troom".to_owned(),
                ..message()
            },
            "segment: Must not contain control characters.",
        ),
        (
            HttpPublishRequest {
                payload: "".into(),
                ..message()
            },
            "payload: Must not be empty.",
        ),
        (
            HttpPublishRequest {
                payload: Vec::new(),
                ..message()
            },
            "payload: Must not be empty.",
        ),
        (
            HttpPublishRequest {
                message_id: Some(String::new()),
                ..message()
            },
            "message_id: Must not be empty.",
        ),
        (
            HttpPublishRequest {
                message_id: Some("order 17".to_owned()),
                ..message()
            },
            "message_id: Must contain only visible ASCII characters.",
        ),
        (
            HttpPublishRequest {
                message_id: Some("заказ".to_owned()),
                ..message()
            },
            "message_id: Must contain only visible ASCII characters.",
        ),
        (
            HttpPublishRequest {
                message_id: Some("m".repeat(129)),
                ..message()
            },
            "message_id: Must be at most 128 characters.",
        ),
        (
            HttpPublishRequest {
                reference: Some(String::new()),
                ..message()
            },
            "reference: Must not be empty.",
        ),
        (
            HttpPublishRequest {
                reference: Some("billing service".to_owned()),
                ..message()
            },
            "reference: Must contain only visible ASCII characters.",
        ),
        (
            HttpPublishRequest {
                reference: Some("сервис".to_owned()),
                ..message()
            },
            "reference: Must contain only visible ASCII characters.",
        ),
        (
            HttpPublishRequest {
                reference: Some("r".repeat(129)),
                ..message()
            },
            "reference: Must be at most 128 characters.",
        ),
    ];

    let (base_url, received) = answering_server(accepted()).await;
    let publisher = Publisher::new(options(&base_url)).unwrap();

    for (request, rule) in cases {
        let error = publisher.http_publish(request).await.unwrap_err();

        assert_eq!(
            configuration_message(error),
            format!("Invalid HTTP publish request. {rule}")
        );
    }

    assert!(received.lock().unwrap().is_empty());
} // end fn refuses_invalid_requests_before_any_request

#[tokio::test]
async fn accepts_a_channel_message_id_and_reference_of_128_characters() {
    let cases = [
        HttpPublishRequest {
            channel: "c".repeat(128),
            ..message()
        },
        HttpPublishRequest {
            message_id: Some(format!("!{}~", "m".repeat(126))),
            ..message()
        },
        HttpPublishRequest {
            reference: Some(format!("!{}~", "r".repeat(126))),
            ..message()
        },
    ];

    let (base_url, received) = answering_server(accepted()).await;
    let publisher = Publisher::new(options(&base_url)).unwrap();

    for request in cases {
        publisher.http_publish(request).await.unwrap();
    }

    assert_eq!(received.lock().unwrap().len(), 3);
} // end fn accepts_a_channel_message_id_and_reference_of_128_characters

#[test]
fn debug_never_shows_the_secret() {
    let options = options("http://127.0.0.1:9");
    let publisher = Publisher::new(options.clone()).unwrap();
    let printed = [
        format!("{options:?}"),
        format!("{options:#?}"),
        format!("{publisher:?}"),
        format!("{publisher:#?}"),
    ];

    for text in &printed {
        assert!(!text.contains("synthetic-secret"), "{text}");
        assert!(!text.contains("synthetic-client"), "{text}");
    }

    assert_eq!(printed[0], "PublisherOptions { redacted }");
    assert_eq!(printed[2], "Publisher { redacted }");
} // end fn debug_never_shows_the_secret
