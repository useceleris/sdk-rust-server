//! The public surface, written down once. Each public item is used here, so a
//! change to the surface fails to compile or fails this test. Every item
//! traces to the server surface in the specifications repository (AUTH-01,
//! AUTH-02, D-001).

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use useceleris_client::{
    CelerisError, CredentialProvider, CredentialRequest, Credentials, ProviderError,
};
use useceleris_server::{
    ChannelScope, Claims, Replay, SegmentClaim, SegmentPermissions, Signer, SignerOptions,
    WebhookVerification, WebhookVerificationError, credential_provider, verify_webhook,
};

#[test]
fn the_public_surface_is_pinned() {
    let clock: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>> = Some(Arc::new(SystemTime::now));

    let options = SignerOptions {
        client_id: "synthetic-client".to_owned(),
        signing_secret: "synthetic-secret".to_owned(),
        clock,
    };

    let new: fn(SignerOptions) -> Result<Signer, CelerisError> = Signer::new;
    let signer = new(options).unwrap();
    let sign: fn(&Signer, &Claims) -> Result<Credentials, CelerisError> = Signer::sign;

    let channels = [
        ChannelScope::All,
        ChannelScope::Restricted(vec!["room-1".to_owned()]),
    ];

    let permissions = [
        SegmentPermissions::All {
            read: true,
            write: false,
        },
        SegmentPermissions::Restricted(vec![SegmentClaim {
            segment_id: "chat".to_owned(),
            read: true,
            write: true,
        }]),
    ];

    let replays = [
        Replay::None,
        Replay::Backlog,
        Replay::Lookback(Duration::from_millis(1)),
    ];

    for (channel_scope, segment_permissions) in channels.into_iter().zip(permissions) {
        for replay in replays {
            let claims = Claims {
                channels: channel_scope.clone(),
                permissions: segment_permissions.clone(),
                reference: Some("user-1".to_owned()),
                replay,
                allow_echo: true,
            };

            assert!(sign(&signer, &claims).is_ok());
        }
    }

    let new_claims: fn(ChannelScope, SegmentPermissions) -> Claims = Claims::new;
    let _ = new_claims;

    fn bridge<ClaimsFor, Decided>(signer: Signer, claims: ClaimsFor) -> CredentialProvider
    where
        ClaimsFor: Fn(CredentialRequest) -> Decided + Send + Sync + 'static,
        Decided: Future<Output = Result<Claims, ProviderError>> + Send + 'static,
    {
        credential_provider(signer, claims)
    } // end fn bridge

    let _provider = bridge(signer, |_request| async {
        Ok(Claims::new(
            ChannelScope::All,
            SegmentPermissions::Restricted(Vec::new()),
        ))
    });
} // end fn the_public_surface_is_pinned

#[test]
fn the_public_types_implement_their_traits() {
    fn assert_value<Value: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static>() {}

    fn assert_handle<Value: Clone + std::fmt::Debug + Send + Sync + 'static>() {}

    assert_value::<Claims>();
    assert_value::<ChannelScope>();
    assert_value::<SegmentPermissions>();
    assert_value::<SegmentClaim>();
    assert_value::<Replay>();
    assert_handle::<Signer>();
    assert_handle::<SignerOptions>();

    let replay: Replay = Replay::Backlog;
    let copied = replay;

    assert_eq!(replay, copied);
} // end fn the_public_types_implement_their_traits

// WHSIG-01: webhook verification, with no cargo feature.
#[test]
fn the_webhook_surface_is_pinned() {
    let clock: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>> = Some(Arc::new(SystemTime::now));

    let verification = WebhookVerification {
        signature_header: "",
        body: b"",
        secret: "whsec_synthetic",
        tolerance_seconds: Some(300),
        clock,
    };

    let verify: fn(WebhookVerification<'_>) -> Result<(), WebhookVerificationError> =
        verify_webhook;

    let reason = |error: WebhookVerificationError| match error {
        WebhookVerificationError::Configuration(error) => error.to_string(),
        WebhookVerificationError::MalformedHeader
        | WebhookVerificationError::SignatureMismatch
        | WebhookVerificationError::TimestampOutsideTolerance => error.to_string(),
        _ => String::new(),
    };

    assert_eq!(
        verify(verification).map_err(reason),
        Err("The webhook signature header is malformed.".to_owned())
    );
} // end fn the_webhook_surface_is_pinned

#[test]
fn the_webhook_types_implement_their_traits() {
    fn assert_handle<Value: Clone + std::fmt::Debug + Send + Sync>() {}

    fn assert_error<Value: std::error::Error + Clone + PartialEq + Eq + Send + Sync + 'static>() {}

    assert_handle::<WebhookVerification<'static>>();
    assert_error::<WebhookVerificationError>();
} // end fn the_webhook_types_implement_their_traits

// HTTPPUB-01: the publisher, only with the `http-publish` feature.
#[cfg(feature = "http-publish")]
#[test]
fn the_publisher_surface_is_pinned() {
    use useceleris_server::{
        HttpPublishError, HttpPublishRequest, HttpPublishResult, Publisher, PublisherOptions,
    };

    let clock: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>> = Some(Arc::new(SystemTime::now));

    let options = PublisherOptions {
        client_id: "synthetic-client".to_owned(),
        signing_secret: "synthetic-secret".to_owned(),
        clock,
        app_id: "app_0123456789abcdef0123456789abcdef".to_owned(),
        base_url: Some("http://127.0.0.1:9".to_owned()),
    };

    let new: fn(PublisherOptions) -> Result<Publisher, HttpPublishError> = Publisher::new;
    let publisher = new(options).unwrap();

    let request = HttpPublishRequest {
        channel: "room-1".to_owned(),
        segment: "chat".to_owned(),
        payload: b"hello".to_vec(),
        message_id: Some("message-1".to_owned()),
        reference: Some("billing".to_owned()),
    };

    let _publish = publisher.http_publish(request);

    let result = HttpPublishResult {
        message_id: "message-1".to_owned(),
        timestamp: "2026-11-14T12:00:00Z".to_owned(),
    };

    let errors = |error: HttpPublishError| match error {
        HttpPublishError::Configuration(error) => error.to_string(),
        HttpPublishError::Refused {
            status,
            server_message,
            retry_after_seconds,
        } => format!("{status} {server_message:?} {retry_after_seconds:?}"),
        HttpPublishError::InvalidAnswer => String::new(),
        HttpPublishError::Transport(error) => error.to_string(),
        _ => String::new(),
    };

    let _ = (result, errors);
} // end fn the_publisher_surface_is_pinned

#[cfg(feature = "http-publish")]
#[test]
fn the_publisher_types_implement_their_traits() {
    use useceleris_server::{
        HttpPublishError, HttpPublishRequest, HttpPublishResult, Publisher, PublisherOptions,
    };

    fn assert_value<Value: Clone + std::fmt::Debug + PartialEq + Eq + Send + Sync + 'static>() {}

    fn assert_handle<Value: Clone + std::fmt::Debug + Send + Sync + 'static>() {}

    fn assert_error<Value: std::error::Error + Send + Sync + 'static>() {}

    assert_value::<HttpPublishRequest>();
    assert_value::<HttpPublishResult>();
    assert_handle::<Publisher>();
    assert_handle::<PublisherOptions>();
    assert_error::<HttpPublishError>();
} // end fn the_publisher_types_implement_their_traits
