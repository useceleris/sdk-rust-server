# Celeris Rust server

[![Documentation](https://docs.rs/useceleris-server/badge.svg)](https://docs.rs/useceleris-server)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/useceleris/sdk-rust-server/blob/main/LICENSE)

This crate signs Celeris credentials on a trusted server. Your server authenticates its user. It decides what the user can do, and it signs those claims. Clients connect with the result through [useceleris-client](https://crates.io/crates/useceleris-client) or a different Celeris SDK. With the `http-publish` feature, your server can also send messages over HTTP, without a WebSocket. The crate also verifies the webhook deliveries that Celeris sends to your server.

## How it fits

1. Your application asks your credential endpoint for credentials.
2. The endpoint authenticates the user, decides the claims, and signs them with this crate.
3. The application connects with the credentials. It never sees the signing secret.

A trusted backend that connects to realtime itself does not need the endpoint. It signs its own credentials. Refer to [A backend that connects to realtime](#a-backend-that-connects-to-realtime).

## Install

```toml
[dependencies]
useceleris-client = "0.1"
useceleris-server = "0.1"
```

The crate needs Rust 1.88 or newer. It uses the client crate for `Credentials`, `CredentialProvider` and `CelerisError`. The client crate never uses this crate. Signing uses the RustCrypto `hmac` and `sha2` crates and the `base64` crate.

To publish over HTTP, turn on the `http-publish` feature. It is off by default. It adds `reqwest`, with rustls, the `ring` provider and the system's root certificates, as the client crate uses. Thus your application has one TLS stack. It also adds `serde_json`, which reads the server's answer.

```toml
[dependencies]
useceleris-server = { version = "2", features = ["http-publish"] }
```

## Sign credentials

```rust,no_run
use std::time::Duration;

use useceleris_server::{
    ChannelScope, Claims, Replay, SegmentClaim, SegmentPermissions, Signer, SignerOptions,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Read the values from trusted configuration, never from code.
    let signer = Signer::new(SignerOptions {
        client_id: std::env::var("CELERIS_CLIENT_ID")?,
        signing_secret: std::env::var("CELERIS_SIGNING_SECRET")?,
        clock: None,
    })?;

    // The claims that your server decided for a user that it authenticated.
    let credentials = signer.sign(&Claims {
        reference: Some("user-8317".to_owned()),
        replay: Replay::Lookback(Duration::from_secs(30)),
        ..Claims::new(
            ChannelScope::Restricted(vec!["room-42".to_owned()]),
            SegmentPermissions::Restricted(vec![SegmentClaim {
                segment_id: "chat".to_owned(),
                read: true,
                write: true,
            }]),
        )
    })?;

    // Return credentials.payload and credentials.signature from your endpoint.
    let _ = credentials;

    Ok(())
}
```

`sign` is synchronous. It uses the current time as the timestamp. Sign again for each request. Do not cache, reuse or backdate credentials. A `Signer` is cheap to clone, and you can share it between threads.

## Claims

Authenticate and authorize the user before you choose their claims. Never sign permissions that a client asked for. `Claims` has no default, so you must choose the channels and the permissions. Unrestricted access is always an explicit choice.

| Field         | Values                                                                                                       | `Claims::new` gives |
| ------------- | ------------------------------------------------------------------------------------------------------------ | ------------------- |
| `channels`    | `ChannelScope::All`, or `ChannelScope::Restricted(references)`: 1 to 128 ASCII letters, digits, `-` or `_`   | (required)          |
| `permissions` | `SegmentPermissions::All { read, write }`, or `SegmentPermissions::Restricted(segments)`. No segments gives no access | (required) |
| `reference`   | The identity that peers see in deliveries and presence. It must not be empty and must not contain a colon, CR or LF | `None`        |
| `replay`      | `Replay::None`, `Replay::Backlog` for all the history that the server keeps, or `Replay::Lookback(duration)` in whole milliseconds, 0 to 4294967295 | `Replay::None` |
| `allow_echo`  | If `true`, a connection receives its own publishes                                                           | `false`             |

A subscription needs `read`, and a publish needs `write`. A token with `write` only can publish and cannot subscribe. A token with `read` only can subscribe and cannot publish. A publish does not join a segment.

The server replays history each time the connection joins a segment. `Replay::Lookback(Duration::ZERO)` is different from `Replay::None`: it replays nothing older than the join.

## A credential endpoint

Each browser or mobile application needs a credential endpoint. This function, from [examples/credential_endpoint.rs](https://github.com/useceleris/sdk-rust-server/blob/main/examples/credential_endpoint.rs), does not need a web framework. It authorizes the channel, decides the claims, and signs them:

```rust
use std::time::Duration;

use useceleris_server::{ChannelScope, Claims, Replay, SegmentClaim, SegmentPermissions, Signer};

/// The user that your authentication found.
pub struct User {
    pub id: String,
    pub rooms: Vec<String>,
    pub moderator: bool,
}

/// Gives the HTTP status and the JSON body for one credential request.
pub fn credential_response(
    signer: &Signer,
    user: Option<&User>,
    channel_reference: &str,
    replay_lookback_milliseconds: i64,
) -> (u16, String) {
    let Some(user) = user else {
        return (401, r#"{"error":"unauthenticated"}"#.to_owned());
    };

    // Authorize the requested channel against what the user can access.
    if !user.rooms.iter().any(|room| room == channel_reference) {
        return (403, r#"{"error":"forbidden"}"#.to_owned());
    }

    // An application policy: catch up on thirty seconds at most.
    let lookback = replay_lookback_milliseconds.clamp(0, 30_000).unsigned_abs();

    let claims = Claims {
        reference: Some(user.id.clone()),
        replay: Replay::Lookback(Duration::from_millis(lookback)),
        ..Claims::new(
            ChannelScope::Restricted(vec![channel_reference.to_owned()]),
            SegmentPermissions::Restricted(vec![
                SegmentClaim {
                    segment_id: "chat".to_owned(),
                    read: true,
                    write: user.moderator,
                },
                SegmentClaim {
                    segment_id: "presence".to_owned(),
                    read: true,
                    write: false,
                },
            ]),
        )
    };

    // Sign again for each request.
    match signer.sign(&claims) {
        // Base64 text needs no JSON escapes.
        Ok(credentials) => (
            200,
            format!(
                r#"{{"payload":"{}","signature":"{}"}}"#,
                credentials.payload, credentials.signature
            ),
        ),
        Err(_) => (500, r#"{"error":"signing failed"}"#.to_owned()),
    }
}
```

Your web framework finds the user from its session, reads a small request body, and calls the function. The user never comes from the request body. Limit the size of the request body, and set a deadline for the request headers.

## A backend that connects to realtime

`credential_provider` changes a signer into the client's `CredentialProvider`, for a trusted server that connects itself. For each connection attempt, it calls your claims function again and signs with a new timestamp. Nothing in the request makes the claims wider.

```rust,no_run
use useceleris_client::{Client, ClientOptions, CredentialReason};
use useceleris_server::{
    ChannelScope, Claims, Replay, SegmentPermissions, Signer, SignerOptions, credential_provider,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let signer = Signer::new(SignerOptions {
        client_id: std::env::var("CELERIS_CLIENT_ID")?,
        signing_secret: std::env::var("CELERIS_SIGNING_SECRET")?,
        clock: None,
    })?;

    let provider = credential_provider(signer, |request| async move {
        let mut claims = Claims::new(
            ChannelScope::Restricted(vec![request.channel_reference]),
            SegmentPermissions::All {
                read: true,
                write: true,
            },
        );

        // On a reconnect, catch up on what the outage missed.
        if let CredentialReason::Reconnect {
            replay_lookback, ..
        } = request.reason
        {
            claims.replay = Replay::Lookback(replay_lookback);
        }

        Ok(claims)
    });

    let client = Client::new(ClientOptions::new(
        std::env::var("CELERIS_APP_ID")?,
        provider,
    ))?;
    let _ = client;

    Ok(())
}
```

[examples/quickstart.rs](https://github.com/useceleris/sdk-rust-server/blob/main/examples/quickstart.rs) shows the full flow as a program. If the claims function fails or gives invalid claims, `Channel::connect` gives a general `CelerisError::Transport`. To see which rule failed, sign the claims directly with `Signer::sign`.

## Publish over HTTP

A backend that only sends messages does not need a WebSocket. `Publisher::http_publish` sends one message to one segment with one signed HTTP request. It needs the `http-publish` feature and a Tokio runtime.

```rust,no_run
# #[cfg(feature = "http-publish")]
use useceleris_server::{HttpPublishError, HttpPublishRequest, Publisher, PublisherOptions};

# #[cfg(feature = "http-publish")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let publisher = Publisher::new(PublisherOptions {
        client_id: std::env::var("CELERIS_CLIENT_ID")?,
        signing_secret: std::env::var("CELERIS_SIGNING_SECRET")?,
        clock: None,
        app_id: std::env::var("CELERIS_APP_ID")?,
        // None sends to https://realtime.useceleris.com.
        base_url: None,
    })?;

    let request = HttpPublishRequest {
        channel: "room-42".to_owned(),
        segment: "chat".to_owned(),
        payload: "Order 17 is ready".into(),
        // The server does not deliver the same id again for 120 seconds.
        message_id: Some("order-17-ready".to_owned()),
        // Subscribers see it as the token reference of the sender.
        reference: Some("billing-service".to_owned()),
    };

    match publisher.http_publish(request).await {
        Ok(result) => {
            let _ = (result.message_id, result.timestamp);
        }

        Err(HttpPublishError::Refused {
            status: 429,
            retry_after_seconds,
            ..
        }) => {
            // Wait retry_after_seconds, then send again with the same message id.
            let _ = retry_after_seconds;
        }

        Err(error) => return Err(error.into()),
    }

    Ok(())
}
# #[cfg(not(feature = "http-publish"))]
# fn main() {}
```

The request is `POST {base URL}/channel/{app id}.{channel}/segments/{segment}/server-messages`. The body is the payload bytes, with no change. Each call signs its own request with a new timestamp. The publisher does not retry. It does not follow a redirect, so a `3xx` answer is a refusal. A `Publisher` is cheap to clone, and you can share it between threads.

| Field        | Values                                                                                     |
| ------------ | ------------------------------------------------------------------------------------------ |
| `channel`    | 1 to 128 ASCII letters, digits, `-` or `_`                                                 |
| `segment`    | Any text that is not empty and has no CR or LF. The publisher encodes it for the URL       |
| `payload`    | 1 byte or more. Text goes as UTF-8                                                         |
| `message_id` | `None`, or 1 to 128 visible ASCII characters (`!` to `~`). `None` lets the server make one |
| `reference`  | `None`, or 1 to 128 visible ASCII characters. `None` lets the server make one              |

`http_publish` gives `HttpPublishError`:

- `Configuration`: invalid options or an invalid request. The publisher sent nothing.
- `Refused`: the server did not accept the message. It has the HTTP `status`, the server's `message` as `server_message`, and `retry_after_seconds` when the server sends a wait time. The error text is always "The server refused the HTTP publish.".
- `InvalidAnswer`: the server accepted the message, but its answer had no `message_id` or `timestamp`.
- `Transport`: the request did not complete. It holds the `reqwest::Error`, unchanged. The server can have the message. Send again with the same `message_id` to prevent a second delivery.

No error holds the secret, the signature, the body hash or the body.

## Verify a webhook

Celeris signs each webhook delivery with the `whsec_` secret of the endpoint. `verify_webhook` checks the `Celeris-Signature` header against the raw body. It needs no cargo feature and makes no network call. Verify the delivery before you parse the body.

```rust
use useceleris_server::{WebhookVerification, verify_webhook};

/// Gives the HTTP status for one webhook delivery.
pub fn webhook_response(signature_header: &str, body: &[u8], secret: &str) -> u16 {
    let verification = WebhookVerification {
        signature_header,
        body,
        secret,
        // None accepts a signed time up to 300 seconds from the clock.
        tolerance_seconds: None,
        clock: None,
    };

    if verify_webhook(verification).is_err() {
        return 400;
    }

    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(events) => {
            // Process events["events"].
            let _ = events;
            200
        }
        Err(_) => 400,
    }
}
```

`verify_webhook` gives `WebhookVerificationError`:

- `Configuration`: the secret is empty.
- `MalformedHeader`: the header does not have one `t` and one or more `v1`.
- `SignatureMismatch`: no `v1` is the signature of the body.
- `TimestampOutsideTolerance`: the signed time is too far from the clock.

No error holds the secret, the header value, a signature or the body.

## Errors

Invalid options or claims give `CelerisError::Configuration`. The message names each field and rule that failed, but never the value:

```rust
use useceleris_client::CelerisError;
use useceleris_server::{ChannelScope, Claims, SegmentPermissions, Signer, SignerOptions};

let signer = Signer::new(SignerOptions {
    client_id: "synthetic-client".to_owned(),
    signing_secret: "synthetic-secret".to_owned(),
    clock: None,
})
.unwrap();

let error = signer
    .sign(&Claims {
        reference: Some("user:8317".to_owned()),
        ..Claims::new(
            ChannelScope::Restricted(vec!["room-42".to_owned(), "room-42".to_owned()]),
            SegmentPermissions::All {
                read: true,
                write: false,
            },
        )
    })
    .unwrap_err();

assert_eq!(
    error,
    CelerisError::Configuration(
        "Invalid claims. channels: Must not repeat a channel reference. \
         reference: Must not contain a colon, CR or LF."
            .to_owned()
    )
);
```

Rust text is always valid UTF-8, so the signed bytes are always the text that you gave. For the same claims, the signed bytes are equal to the bytes of the JavaScript reference signer. Shared signing vectors prove this.

## Keeping the secret

The signing secret is the trust boundary. Keep it on trusted servers. Never ship the secret, or this crate, in an application. A `Signer` and a `Publisher` keep the secret only inside their HMAC state. `Debug` shows `SignerOptions`, `Signer`, `PublisherOptions`, `Publisher`, `WebhookVerification` and `Credentials` as redacted. The crate does not print or log.

## Versioning

Releases follow semantic versioning. Before version 1.0.0, a minor release can change the API.

## More documentation

- [Crate reference](https://docs.rs/useceleris-server)
- [Authentication](https://useceleris.com/docs/getting-started/authentication), for how credentials work in all SDKs

## Development

The crate builds against the client version on crates.io that `Cargo.lock` pins. To work against a client change that is not released, clone `sdk-rust-client` next to `sdk-rust-server`, and put this file in their common folder, as `.cargo/config.toml`:

```toml
[patch.crates-io]
useceleris-client = { path = "sdk-rust-client" }
```

Cargo then uses the local client for every build in that folder. The file is not part of the repository. With the file, `Cargo.lock` has no `source` and no `checksum` for `useceleris-client`. Do not commit that `Cargo.lock`.

`make check` runs rustfmt, clippy, the unit and integration tests, and the documentation build, without and with the `http-publish` feature. The tests include the signing vectors, the layout and surface checks, and every Rust snippet in this README. `make live` runs the acceptance suites against a real Celeris stack, with the `http-publish` feature. They read `CELERIS_WS_URL`, `CELERIS_APP_ID`, `CELERIS_CLIENT_ID` and `CELERIS_SIGNING_SECRET` from the environment or from a `.env` file that git ignores. The webhook suite also reads these two variables:

- `CELERIS_WEBHOOK_SECRET`: the `whsec_` secret of a webhook endpoint of the app.
- `CELERIS_WEBHOOK_PORT`: the local port that the suite listens on, on all addresses.

The app needs a webhook endpoint with the URL `http://host.docker.internal:{CELERIS_WEBHOOK_PORT}/celeris-webhooks` and the `message` event. `celeris-sdk-specs/docs/dev-stack.md` shows how to make one on the local dev stack.

Read [CONVENTIONS.md](https://github.com/useceleris/sdk-rust-server/blob/main/CONVENTIONS.md) before you contribute. Read [SECURITY.md](https://github.com/useceleris/sdk-rust-server/blob/main/SECURITY.md) before you report a vulnerability.

## License

[Apache 2.0](https://github.com/useceleris/sdk-rust-server/blob/main/LICENSE).
