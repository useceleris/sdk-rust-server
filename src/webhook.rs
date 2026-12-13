use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use useceleris_client::CelerisError;

use crate::constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
use crate::signer::clock_timestamp;
use crate::validation::{configuration_result, failure};

/// One webhook delivery for [`verify_webhook`].
///
/// It holds the secret, so `Debug` shows it as redacted.
#[derive(Clone)]
pub struct WebhookVerification<'a> {
    /// The value of the `Celeris-Signature` header, unchanged.
    pub signature_header: &'a str,

    /// The request body exactly as you received it, before you parse it.
    pub body: &'a [u8],

    /// The `whsec_` secret of the webhook endpoint. It must not be empty.
    pub secret: &'a str,

    /// The largest difference between the clock and the signed time, in
    /// seconds. `None` uses 300.
    pub tolerance_seconds: Option<u64>,

    /// Gives the current time. `None` uses [`SystemTime::now`].
    pub clock: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>>,
} // end struct WebhookVerification

impl fmt::Debug for WebhookVerification<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WebhookVerification { redacted }")
    } // end method fmt
} // end impl Debug for WebhookVerification

/// A webhook delivery that did not pass [`verify_webhook`]. No variant holds
/// the secret, the header value, a signature or the body.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebhookVerificationError {
    /// Invalid options. It always holds [`CelerisError::Configuration`],
    /// which names each field and rule that failed, but never a value.
    Configuration(CelerisError),

    /// The `Celeris-Signature` header does not have exactly one `t` of 1 to
    /// 15 digits and one or more `v1` of 64 lowercase hexadecimal characters.
    MalformedHeader,

    /// No `v1` is the signature of the body with the secret.
    SignatureMismatch,

    /// The signed time is not in the tolerance around the clock.
    TimestampOutsideTolerance,
} // end enum WebhookVerificationError

impl fmt::Display for WebhookVerificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebhookVerificationError::Configuration(error) => error.fmt(formatter),
            WebhookVerificationError::MalformedHeader => {
                formatter.write_str("The webhook signature header is malformed.")
            }

            WebhookVerificationError::SignatureMismatch => {
                formatter.write_str("The webhook signature does not match.")
            }

            WebhookVerificationError::TimestampOutsideTolerance => {
                formatter.write_str("The webhook timestamp is outside the tolerance.")
            }
        }
    } // end method fmt
} // end impl Display for WebhookVerificationError

impl std::error::Error for WebhookVerificationError {}

/// Verifies one webhook delivery: the `Celeris-Signature` header, the body as
/// received and the secret of the endpoint. It makes no network call.
///
/// The checks occur in this order: the options, the header, the signature and
/// then the time. Thus an old delivery with a wrong signature gives
/// [`WebhookVerificationError::SignatureMismatch`]. A clock outside 1 to
/// 253402300799999 milliseconds after the Unix epoch gives
/// [`WebhookVerificationError::Configuration`].
///
/// ```
/// use std::sync::Arc;
/// use std::time::{Duration, UNIX_EPOCH};
///
/// use useceleris_server::{WebhookVerification, WebhookVerificationError, verify_webhook};
///
/// let verification = WebhookVerification {
///     signature_header: "t=1700000000,v1=dfc95539863079e4468243125221e2b4eb75504f7057e3e7326584a28b99e429",
///     body: b"{}",
///     secret: "whsec_0123456789abcdefghijklmnopqrstuv",
///     tolerance_seconds: None,
///     clock: Some(Arc::new(|| UNIX_EPOCH + Duration::from_secs(1_700_000_000))),
/// };
///
/// assert_eq!(verify_webhook(verification.clone()), Ok(()));
///
/// let tampered = WebhookVerification {
///     body: b"{ }",
///     ..verification
/// };
///
/// assert_eq!(
///     verify_webhook(tampered),
///     Err(WebhookVerificationError::SignatureMismatch)
/// );
/// ```
pub fn verify_webhook(
    verification: WebhookVerification<'_>,
) -> Result<(), WebhookVerificationError> {
    let mut failures = Vec::new();

    if verification.secret.is_empty() {
        failures.push(failure("secret", "Must not be empty"));
    }

    configuration_result("webhook verification", failures)
        .map_err(WebhookVerificationError::Configuration)?;

    let mut timestamp = None;
    let mut signatures = Vec::new();

    for item in verification.signature_header.split(',') {
        let Some((key, value)) = item.split_once('=') else {
            return Err(WebhookVerificationError::MalformedHeader);
        };

        match key {
            "t" => {
                let digits = (1..=15).contains(&value.len())
                    && value.bytes().all(|byte| byte.is_ascii_digit());

                if !digits || timestamp.is_some() {
                    return Err(WebhookVerificationError::MalformedHeader);
                }

                timestamp = Some(value);
            }

            "v1" => {
                let hexadecimal = value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));

                if !hexadecimal {
                    return Err(WebhookVerificationError::MalformedHeader);
                }

                signatures.push(value);
            }

            _ => {}
        }
    }

    let Some(timestamp) = timestamp else {
        return Err(WebhookVerificationError::MalformedHeader);
    };

    if signatures.is_empty() {
        return Err(WebhookVerificationError::MalformedHeader);
    }

    let mut keyed_hash =
        Hmac::<Sha256>::new_from_slice(verification.secret.as_bytes()).map_err(|_| {
            WebhookVerificationError::Configuration(CelerisError::Configuration(
                "Invalid webhook verification. secret: Must be a usable HMAC key.".to_owned(),
            ))
        })?;

    // The time is signed as sent, so leading zeros stay in the signed text.
    keyed_hash.update(timestamp.as_bytes());
    keyed_hash.update(b".");
    keyed_hash.update(verification.body);

    let mut matched = false;

    // Every v1 is compared, with no early exit, so the time does not show
    // which one matched.
    for signature in signatures {
        let mut digest = [0_u8; 32];

        for (index, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&signature[index * 2..index * 2 + 2], 16).unwrap_or(0);
        }

        matched |= keyed_hash.clone().verify_slice(&digest).is_ok();
    }

    if !matched {
        return Err(WebhookVerificationError::SignatureMismatch);
    }

    let clock = verification
        .clock
        .unwrap_or_else(|| Arc::new(SystemTime::now));

    let now_seconds =
        clock_timestamp(clock.as_ref()).map_err(WebhookVerificationError::Configuration)? / 1000;

    let signed_seconds = timestamp.parse::<u128>().unwrap_or(0);
    let tolerance_seconds = verification
        .tolerance_seconds
        .unwrap_or(DEFAULT_WEBHOOK_TOLERANCE_SECONDS);

    if now_seconds.abs_diff(signed_seconds) > u128::from(tolerance_seconds) {
        return Err(WebhookVerificationError::TimestampOutsideTolerance);
    }

    Ok(())
} // end fn verify_webhook
