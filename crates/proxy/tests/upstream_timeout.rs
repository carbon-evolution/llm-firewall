// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Arthur Lin (carbon-evolution)

//! #64: the upstream client built from `upstream:` enforces its timeouts, so a
//! stalled upstream gets a 502 instead of holding the connection open forever.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{Request, StatusCode};
use llm_firewall::handlers::AppState;
use llm_firewall::{app, test_config};
use llm_firewall_core::{Firewall, PolicySet};
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn a_stalled_upstream_times_out_with_502() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(30))
                .set_body_json(serde_json::json!({"choices": []})),
        )
        .mount(&server)
        .await;

    let mut config = test_config(server.uri());
    config.upstream.read_timeout_secs = 1;
    config.upstream.request_timeout_secs = 2;
    let state = Arc::new(AppState {
        firewall: Firewall::new(vec![], PolicySet::from_yaml("default: allow").unwrap()),
        http: config.upstream.http_client().unwrap(),
        agent: std::sync::Mutex::new(llm_firewall_agent::AgentFirewall::with_default_policy()),
        moderation: llm_firewall::moderation::ModerationGate::new(Default::default()),
        config,
    });

    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "hello"}]
    });
    let started = Instant::now();
    let resp = app(state)
        .oneshot(
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "should time out after ~1 s, took {:?}",
        started.elapsed()
    );
}
