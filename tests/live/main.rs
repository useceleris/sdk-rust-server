//! The acceptance suites, run against a real Celeris stack with `make live`.
//!
//! They read `CELERIS_WS_URL`, `CELERIS_CLIENT_ID` and
//! `CELERIS_SIGNING_SECRET` from the environment, or else from the crate's
//! `.env` file. The HTTP publish and webhook suites also read
//! `CELERIS_APP_ID`, and run only with the `http-publish` feature. The webhook
//! suite also reads `CELERIS_WEBHOOK_SECRET` and `CELERIS_WEBHOOK_PORT`. Real
//! environment variables take precedence. Missing
//! configuration or an unreachable stack fails the run. It never skips.

mod examples;
#[cfg(feature = "http-publish")]
mod http_publish;
mod qualification;
mod support;
#[cfg(feature = "http-publish")]
mod webhook;

#[path = "../../examples/credential_endpoint.rs"]
#[allow(dead_code)]
mod credential_endpoint;

#[path = "../../examples/quickstart.rs"]
#[allow(dead_code)]
mod quickstart;
