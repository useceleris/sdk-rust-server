//! A webhook delivery from the real stack verifies with `verify_webhook`
//! (WHSIG-01). The app needs a webhook endpoint at
//! `http://host.docker.internal:{CELERIS_WEBHOOK_PORT}/celeris-webhooks` with
//! the `message` event.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use useceleris_server::{
    HttpPublishRequest, WebhookVerification, WebhookVerificationError, verify_webhook,
};

use crate::http_publish::publisher;
use crate::support::{
    WebhookDelivery, receive_matching, setting, start_webhook_server, unique_channel_reference,
};

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(15);

const PAYLOAD: &str = "héllo wörld ✓";

/// The `message` event with this id in a delivery, if it has one.
fn message_event(delivery: &WebhookDelivery, message_id: &str) -> Option<Value> {
    let body: Value = serde_json::from_slice(&delivery.body).ok()?;

    body["events"]
        .as_array()?
        .iter()
        .find(|event| event["type"] == "message" && event["data"]["event_id"] == message_id)
        .cloned()
} // end fn message_event

#[tokio::test]
async fn a_message_delivery_verifies_with_the_webhook_secret() {
    let port: u16 = setting("CELERIS_WEBHOOK_PORT")
        .parse()
        .expect("CELERIS_WEBHOOK_PORT is a port number");
    let secret = setting("CELERIS_WEBHOOK_SECRET");
    let mut server = start_webhook_server(port).await;

    let reference = unique_channel_reference("webhook");
    let message_id = format!("{reference}_webhook");

    let result = publisher(setting("CELERIS_APP_ID"))
        .http_publish(HttpPublishRequest {
            channel: reference.clone(),
            segment: "chat".to_owned(),
            payload: PAYLOAD.into(),
            message_id: Some(message_id.clone()),
            reference: Some("sdk-live-webhook".to_owned()),
        })
        .await
        .unwrap();

    assert_eq!(result.message_id, message_id);

    let delivery = receive_matching(
        &mut server.deliveries,
        |delivery| message_event(delivery, &message_id).is_some(),
        "the message delivery",
        DELIVERY_TIMEOUT,
    )
    .await;

    let verification = WebhookVerification {
        signature_header: &delivery.signature_header,
        body: &delivery.body,
        secret: &secret,
        tolerance_seconds: None,
        clock: None,
    };

    assert_eq!(verify_webhook(verification.clone()), Ok(()));

    let mut changed_body = delivery.body.clone();

    changed_body[0] ^= 1;

    assert_eq!(
        verify_webhook(WebhookVerification {
            body: &changed_body,
            ..verification
        }),
        Err(WebhookVerificationError::SignatureMismatch)
    );

    let event = message_event(&delivery, &message_id).unwrap();
    let data = &event["data"];

    assert_eq!(data["channel"], reference.as_str());
    assert_eq!(data["segment"], "chat");
    assert_eq!(data["token_reference"], "sdk-live-webhook");

    let payload = STANDARD
        .decode(data["payload_base64"].as_str().expect("a payload"))
        .expect("the payload is Base64");

    assert_eq!(payload, PAYLOAD.as_bytes());
} // end fn a_message_delivery_verifies_with_the_webhook_secret
