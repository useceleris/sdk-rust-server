#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]

mod claims;
mod constants;
mod credential_provider;
#[cfg(feature = "http-publish")]
mod publisher;
mod signer;
mod token_payload;
mod validation;
mod webhook;

#[cfg(test)]
mod tests;

pub use claims::{ChannelScope, Claims, Replay, SegmentClaim, SegmentPermissions};
pub use credential_provider::credential_provider;
#[cfg(feature = "http-publish")]
pub use publisher::{
    HttpPublishError, HttpPublishRequest, HttpPublishResult, Publisher, PublisherOptions,
};
pub use signer::{Signer, SignerOptions};
pub use webhook::{WebhookVerification, WebhookVerificationError, verify_webhook};
