use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::RETRY_AFTER;
use reqwest::{Client, Request, Url};
use serde_json::Value;
use sha2::{Digest, Sha256};
use useceleris_client::CelerisError;

use crate::constants::{DEFAULT_BASE_URL, MAXIMUM_PUBLISH_HEADER_LENGTH};
use crate::signer::{clock_timestamp, hexadecimal};
use crate::validation::{
    channel_reference_rule, colon_free_identifier_rule, configuration_result, failure,
    segment_id_rule,
};

/// Configures a [`Publisher`].
///
/// The options hold the signing secret, so `Debug` shows them as redacted.
#[derive(Clone)]
pub struct PublisherOptions {
    /// Your application's client id. It must not be empty and must not
    /// contain a colon, CR or LF.
    pub client_id: String,

    /// Your application's signing secret. It must not be empty. Keep it on
    /// trusted servers only.
    pub signing_secret: String,

    /// Gives the time at which requests are signed. `None` uses
    /// [`SystemTime::now`].
    pub clock: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>>,

    /// The public id of your app: ASCII letters, digits or underscores. It is
    /// the same for all the API keys of the app.
    pub app_id: String,

    /// An absolute `http` or `https` URL with no user name, password, query or
    /// fragment. A path prefix stays. `None` uses
    /// `https://realtime.useceleris.com`. Set it only for a local or
    /// self-hosted stack.
    pub base_url: Option<String>,
} // end struct PublisherOptions

impl fmt::Debug for PublisherOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PublisherOptions { redacted }")
    } // end method fmt
} // end impl Debug for PublisherOptions

/// One message for [`Publisher::http_publish`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpPublishRequest {
    /// The channel reference: 1 to 128 ASCII letters, digits, `-` or `_`.
    pub channel: String,

    /// The segment id. It must not be empty and must not contain CR or LF.
    pub segment: String,

    /// The exact bytes that subscribers receive. It must not be empty. Text
    /// goes as UTF-8, for example `"hello".into()`.
    pub payload: Vec<u8>,

    /// 1 to 128 visible ASCII characters (`!` to `~`). The server does not
    /// deliver a message again when it got the same id in the last 120
    /// seconds. `None` lets the server make an id.
    pub message_id: Option<String>,

    /// 1 to 128 visible ASCII characters (`!` to `~`). Subscribers receive it
    /// as the token reference of the sender. `None` lets the server make one.
    pub reference: Option<String>,
} // end struct HttpPublishRequest

/// The server's answer to an accepted HTTP publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpPublishResult {
    /// The id of the message: the given id, or the one that the server made.
    pub message_id: String,

    /// The time of the publish, in RFC 3339 format.
    pub timestamp: String,
} // end struct HttpPublishResult

/// A failed publisher or HTTP publish. No variant holds the secret, the
/// signature, the body hash or the body.
#[derive(Debug)]
#[non_exhaustive]
pub enum HttpPublishError {
    /// Invalid options or an invalid request. It always holds
    /// [`CelerisError::Configuration`], which names each field and rule that
    /// failed, but never a value. The SDK sent nothing.
    Configuration(CelerisError),

    /// The server answered with a status that is not a success. The message
    /// is always "The server refused the HTTP publish.".
    Refused {
        /// The HTTP status.
        status: u16,

        /// The `message` of the server's JSON answer, if it has one.
        server_message: Option<String>,

        /// The time to wait before you try again, from `retry_after_seconds`
        /// in the JSON answer, or else from a `Retry-After` header of whole
        /// seconds.
        retry_after_seconds: Option<u64>,
    },

    /// The server accepted the message, but its answer did not have a
    /// `message_id` and a `timestamp`.
    InvalidAnswer,

    /// The request did not complete. It holds the error of the HTTP client,
    /// unchanged.
    Transport(reqwest::Error),
} // end enum HttpPublishError

impl fmt::Display for HttpPublishError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpPublishError::Configuration(error) => error.fmt(formatter),
            HttpPublishError::Refused { .. } => {
                formatter.write_str("The server refused the HTTP publish.")
            }

            HttpPublishError::InvalidAnswer => {
                formatter.write_str("The server accepted the HTTP publish with an invalid answer.")
            }

            HttpPublishError::Transport(error) => error.fmt(formatter),
        }
    } // end method fmt
} // end impl Display for HttpPublishError

impl std::error::Error for HttpPublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            HttpPublishError::Configuration(error) => error.source(),
            HttpPublishError::Transport(error) => error.source(),
            HttpPublishError::Refused { .. } | HttpPublishError::InvalidAnswer => None,
        }
    } // end method source
} // end impl Error for HttpPublishError

/// Sends messages to segments over HTTP, without a WebSocket, from a trusted
/// server.
///
/// Each call signs its own request with a new timestamp. The publisher does
/// not retry. It keeps the signing secret only inside its HMAC state, and
/// `Debug` shows it as redacted. It is cheap to clone and safe to share
/// between threads. It needs a Tokio runtime.
///
/// ```no_run
/// use useceleris_server::{HttpPublishRequest, Publisher, PublisherOptions};
///
/// # async fn send() -> Result<(), Box<dyn std::error::Error>> {
/// let publisher = Publisher::new(PublisherOptions {
///     client_id: "synthetic-client".to_owned(),
///     signing_secret: "synthetic-secret".to_owned(),
///     clock: None,
///     app_id: "app_0123456789abcdef0123456789abcdef".to_owned(),
///     base_url: Some("http://127.0.0.1:9001".to_owned()),
/// })?;
///
/// let result = publisher
///     .http_publish(HttpPublishRequest {
///         channel: "room-42".to_owned(),
///         segment: "chat".to_owned(),
///         payload: vec![0, 255, 7],
///         message_id: None,
///         reference: None,
///     })
///     .await?;
///
/// assert!(!result.message_id.is_empty());
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Publisher {
    client_id: String,
    keyed_hash: Hmac<Sha256>,
    clock: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    app_id: String,
    base_url: String,
    http_client: Client,
} // end struct Publisher

impl Publisher {
    /// Validates the options and makes a publisher. It does no network work.
    ///
    /// Invalid options give [`HttpPublishError::Configuration`]. An HTTP
    /// client that cannot start gives [`HttpPublishError::Transport`].
    pub fn new(options: PublisherOptions) -> Result<Publisher, HttpPublishError> {
        let base_url = options.base_url.as_deref().unwrap_or(DEFAULT_BASE_URL);
        let mut failures = Vec::new();

        if let Some(rule) = colon_free_identifier_rule(&options.client_id) {
            failures.push(failure("client_id", rule));
        }

        if options.signing_secret.is_empty() {
            failures.push(failure("signing_secret", "Must not be empty"));
        }

        if let Some(rule) = app_id_rule(&options.app_id) {
            failures.push(failure("app_id", rule));
        }

        if let Some(rule) = base_url_rule(base_url) {
            failures.push(failure("base_url", rule));
        }

        configuration_result("publisher options", failures)
            .map_err(HttpPublishError::Configuration)?;

        let keyed_hash = Hmac::<Sha256>::new_from_slice(options.signing_secret.as_bytes())
            .map_err(|_| {
                HttpPublishError::Configuration(CelerisError::Configuration(
                    "Invalid publisher options. signing_secret: Must be a usable HMAC key."
                        .to_owned(),
                ))
            })?;

        // The signed headers go only to the host of the base URL.
        let http_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(HttpPublishError::Transport)?;

        Ok(Publisher {
            client_id: options.client_id,
            keyed_hash,
            clock: options.clock.unwrap_or_else(|| Arc::new(SystemTime::now)),
            app_id: options.app_id,
            base_url: base_url.trim_end_matches('/').to_owned(),
            http_client,
        })
    } // end fn new

    /// Sends one message to one segment with
    /// `POST {base URL}/channel/{app id}.{channel}/segments/{segment}/server-messages`.
    ///
    /// An invalid request gives [`HttpPublishError::Configuration`] before
    /// any network work. A status that is not a success gives
    /// [`HttpPublishError::Refused`]. The publisher does not follow a
    /// redirect, so a 3xx answer is a refusal. A request that does not complete gives
    /// [`HttpPublishError::Transport`]. Dropping the future cancels the
    /// request, but the server can still have the message.
    pub async fn http_publish(
        &self,
        request: HttpPublishRequest,
    ) -> Result<HttpPublishResult, HttpPublishError> {
        let signed_request = self.signed_request(request)?;
        let response = self
            .http_client
            .execute(signed_request)
            .await
            .map_err(HttpPublishError::Transport)?;

        let status = response.status();
        let retry_after_header = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);

        let answer = response.bytes().await;

        if !status.is_success() {
            // An answer that is not JSON is Null, which has no fields.
            let fields: Value = answer
                .ok()
                .and_then(|answer| serde_json::from_slice(&answer).ok())
                .unwrap_or_default();

            let server_message = fields["message"].as_str().map(str::to_owned);
            let retry_after_seconds = match fields["retry_after_seconds"].as_u64() {
                Some(seconds) => Some(seconds),
                None => retry_after_header
                    .filter(|value| {
                        !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
                    })
                    .and_then(|value| value.parse().ok()),
            };

            return Err(HttpPublishError::Refused {
                status: status.as_u16(),
                server_message,
                retry_after_seconds,
            });
        }

        let answer = answer.map_err(HttpPublishError::Transport)?;
        let fields: Value = serde_json::from_slice(&answer).unwrap_or_default();

        match (fields["message_id"].as_str(), fields["timestamp"].as_str()) {
            (Some(message_id), Some(timestamp)) => Ok(HttpPublishResult {
                message_id: message_id.to_owned(),
                timestamp: timestamp.to_owned(),
            }),

            _ => Err(HttpPublishError::InvalidAnswer),
        }
    } // end method http_publish

    /// Validates the request and builds the signed HTTP request, with no
    /// network work.
    pub(crate) fn signed_request(
        &self,
        request: HttpPublishRequest,
    ) -> Result<Request, HttpPublishError> {
        let mut failures = Vec::new();

        if let Some(rule) = channel_reference_rule(&request.channel) {
            failures.push(failure("channel", rule));
        }

        if let Some(rule) = segment_id_rule(&request.segment) {
            failures.push(failure("segment", rule));
        }

        if request.payload.is_empty() {
            failures.push(failure("payload", "Must not be empty"));
        }

        let header_values = [
            ("message_id", &request.message_id),
            ("reference", &request.reference),
        ];

        for (field, value) in header_values {
            if let Some(rule) = value.as_deref().and_then(publish_header_rule) {
                failures.push(failure(field, rule));
            }
        }

        configuration_result("HTTP publish request", failures)
            .map_err(HttpPublishError::Configuration)?;

        let timestamp = clock_timestamp(self.clock.as_ref())
            .map_err(HttpPublishError::Configuration)?
            .to_string();

        let body_sha256 = hexadecimal(&Sha256::digest(&request.payload));

        // No value can hold a line feed, so the signed text has one reading.
        let signed_text = [
            timestamp.as_str(),
            &request.channel,
            &request.segment,
            request.message_id.as_deref().unwrap_or(""),
            request.reference.as_deref().unwrap_or(""),
            &body_sha256,
        ]
        .join("\n");

        let mut keyed_hash = self.keyed_hash.clone();
        keyed_hash.update(signed_text.as_bytes());

        let signature = hexadecimal(&keyed_hash.finalize().into_bytes());
        let url = format!(
            "{}/channel/{}.{}/segments/{}/server-messages",
            self.base_url,
            self.app_id,
            request.channel,
            encoded_path_segment(&request.segment)
        );

        let mut builder = self
            .http_client
            .post(url)
            .header("X-Celeris-Client-Id", &self.client_id)
            .header("X-Celeris-Timestamp", timestamp)
            .header("X-Celeris-Body-Sha256", body_sha256)
            .header("X-Celeris-Signature", signature);

        if let Some(message_id) = &request.message_id {
            builder = builder.header("X-Celeris-Message-Id", message_id);
        }

        if let Some(reference) = &request.reference {
            builder = builder.header("X-Celeris-Reference", reference);
        }

        builder
            .body(request.payload)
            .build()
            .map_err(HttpPublishError::Transport)
    } // end method signed_request
} // end impl Publisher

impl fmt::Debug for Publisher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Publisher { redacted }")
    } // end method fmt
} // end impl Debug for Publisher

/// The rule of the client crate's `app_id` option (APPID-01).
fn app_id_rule(app_id: &str) -> Option<&'static str> {
    if app_id.is_empty() {
        return Some("Must not be empty");
    }

    if !app_id
        .bytes()
        .all(|character| character.is_ascii_alphanumeric() || character == b'_')
    {
        return Some("Must contain only ASCII letters, digits or underscores (_)");
    }

    None
} // end fn app_id_rule

/// The request path is added to the base URL, so a query or a fragment would
/// be in the middle of the request URL.
fn base_url_rule(base_url: &str) -> Option<&'static str> {
    let Ok(url) = Url::parse(base_url) else {
        return Some("Must be an absolute http or https URL");
    };

    if !matches!(url.scheme(), "http" | "https") {
        return Some("Must be an absolute http or https URL");
    }

    if !url.username().is_empty() || url.password().is_some() || base_url.contains(['?', '#']) {
        return Some("Must not contain a username, a password, a query string or a fragment");
    }

    None
} // end fn base_url_rule

fn publish_header_rule(value: &str) -> Option<&'static str> {
    if value.is_empty() {
        return Some("Must not be empty");
    }

    if value.len() > MAXIMUM_PUBLISH_HEADER_LENGTH {
        return Some("Must be at most 128 characters");
    }

    if !value.bytes().all(|byte| (b'!'..=b'~').contains(&byte)) {
        return Some("Must contain only visible ASCII characters");
    }

    None
} // end fn publish_header_rule

/// Encodes like JavaScript's `encodeURIComponent`, so the segment id is one
/// path segment.
fn encoded_path_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());

    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }

    encoded
} // end fn encoded_path_segment
