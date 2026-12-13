//! Every fixed value that the crate uses. None of them is public.

use std::time::Duration;

/// The latest timestamp that the server accepts, in milliseconds since the
/// Unix epoch: the last millisecond of the year 9999.
pub(crate) const MAXIMUM_TIMESTAMP: u128 = 253_402_300_799_999;

/// The largest replay lookback that the server accepts: an unsigned 32-bit
/// count of milliseconds.
pub(crate) const MAXIMUM_REPLAY_LOOKBACK: Duration = Duration::from_millis(4_294_967_295);

/// The longest channel reference that the server accepts, in bytes.
pub(crate) const MAXIMUM_CHANNEL_REFERENCE_LENGTH: usize = 128;

/// Matches `MAX_CLIENT_ID_LENGTH` in `celeris-realtime`.
pub(crate) const MAXIMUM_CLIENT_ID_BYTES: usize = 128;

/// The endpoint of an HTTP publish when the publisher options give no base URL.
#[cfg(feature = "http-publish")]
pub(crate) const DEFAULT_BASE_URL: &str = "https://realtime.useceleris.com";

/// The longest `X-Celeris-Message-Id` and `X-Celeris-Reference` that the
/// server accepts.
#[cfg(feature = "http-publish")]
pub(crate) const MAXIMUM_PUBLISH_HEADER_LENGTH: usize = 128;

/// The largest difference between the clock and the signed time of a webhook
/// delivery, in seconds, when the verification gives no tolerance.
pub(crate) const DEFAULT_WEBHOOK_TOLERANCE_SECONDS: u64 = 300;
