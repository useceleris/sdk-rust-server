//! `http_publish` against the real stack: a subscribed client receives the
//! message (HTTP-03, APPID-01).

use std::time::Duration;

use tokio::sync::mpsc;
use useceleris_server::{HttpPublishError, HttpPublishRequest, Publisher, PublisherOptions};

use crate::support::{
    all_permission_claims, connected_channel, http_base_url, receive_matching, setting,
    signer_options, unique_channel_reference,
};

const SETTLE: Duration = Duration::from_millis(1_500);

const DELIVERY_TIMEOUT: Duration = Duration::from_secs(15);

pub fn publisher(app_id: String) -> Publisher {
    let signer_options = signer_options();

    Publisher::new(PublisherOptions {
        client_id: signer_options.client_id,
        signing_secret: signer_options.signing_secret,
        clock: None,
        app_id,
        base_url: Some(http_base_url()),
    })
    .unwrap()
} // end fn publisher

#[tokio::test]
async fn delivers_an_http_publish_message_to_a_subscribed_client() {
    let reference = unique_channel_reference("http");
    let receiver = connected_channel(&reference, all_permission_claims(&reference)).await;
    let chat = receiver.segment("chat").unwrap();
    let (sender, mut deliveries) = mpsc::unbounded_channel();

    chat.on_message(move |payload, metadata| {
        let _ = sender.send((
            payload.to_vec(),
            metadata.message_id.clone(),
            metadata.token_reference.clone(),
        ));
    });

    let _subscription = chat.subscribe().unwrap();

    // A subscription has no readiness signal, so give the join time.
    tokio::time::sleep(SETTLE).await;

    let message_id = format!("{reference}_http");
    let result = publisher(setting("CELERIS_APP_ID"))
        .http_publish(HttpPublishRequest {
            channel: reference.clone(),
            segment: "chat".to_owned(),
            payload: "hello over HTTP-서버".into(),
            message_id: Some(message_id.clone()),
            reference: Some("http-publisher".to_owned()),
        })
        .await
        .unwrap();

    let (payload, delivered_id, token_reference) = receive_matching(
        &mut deliveries,
        |_| true,
        "the HTTP publish",
        DELIVERY_TIMEOUT,
    )
    .await;

    assert_eq!(result.message_id, message_id);
    assert_eq!(delivered_id, message_id);
    assert_eq!(token_reference, "http-publisher");
    assert_eq!(payload, "hello over HTTP-서버".as_bytes());

    receiver.close().await;
} // end fn delivers_an_http_publish_message_to_a_subscribed_client

#[tokio::test]
async fn refuses_an_app_id_that_is_not_the_app_of_the_api_key() {
    let outcome = publisher("app_00000000000000000000000000000000".to_owned())
        .http_publish(HttpPublishRequest {
            channel: unique_channel_reference("http-app"),
            segment: "chat".to_owned(),
            payload: "refused".into(),
            message_id: None,
            reference: None,
        })
        .await;

    match outcome {
        Err(HttpPublishError::Refused {
            status,
            server_message,
            ..
        }) => {
            assert_eq!(status, 403);
            assert_eq!(
                server_message.as_deref(),
                Some("API key is not for this app id")
            );
        }

        other => panic!("got {other:?}"),
    }
} // end fn refuses_an_app_id_that_is_not_the_app_of_the_api_key
