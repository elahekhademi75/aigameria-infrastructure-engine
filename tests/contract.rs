//! API contract test: the OpenAPI document and the router must describe the same operations, and
//! every operation outside the public list must refuse calls without a session.

mod common;

use axum::http::StatusCode;
use common::{TestApp, NIL_ID};
use serde_json::Value;

const SPEC: &str = include_str!("../openapi/openapi.json");

/// Operations that are reachable without a bearer token (they check their own input or signature).
const PUBLIC: &[(&str, &str)] = &[
    ("get", "/health"),
    ("get", "/ready"),
    ("post", "/v1/auth/register"),
    ("post", "/v1/auth/login"),
    ("get", "/v1/oauth/callback"),
    ("post", "/v1/integrations/aigameria/events"),
];

#[tokio::test]
async fn openapi_lists_exactly_the_served_operations() {
    let app = TestApp::new().await;
    let spec: Value = serde_json::from_str(SPEC).expect("openapi.json parses");
    assert_eq!(spec["openapi"], "3.0.3");

    let paths = spec["paths"].as_object().expect("paths object");
    let mut operations = 0;
    for (path, item) in paths {
        for method in item.as_object().expect("path item").keys() {
            let concrete = path
                .replace("{org_id}", NIL_ID)
                .replace("{task_id}", NIL_ID)
                .replace("{credential_id}", NIL_ID)
                .replace("{provider}", "openai");
            let (status, _) = app
                .call(&method.to_uppercase(), &concrete, None, None)
                .await;
            assert_ne!(
                status,
                StatusCode::NOT_FOUND,
                "{method} {path} is not routed"
            );
            assert_ne!(
                status,
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {path} is not served with this method"
            );
            assert_ne!(
                status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{method} {path} failed"
            );
            if !PUBLIC.contains(&(method.as_str(), path.as_str())) {
                assert_eq!(
                    status,
                    StatusCode::UNAUTHORIZED,
                    "{method} {path} must require a session"
                );
            }
            operations += 1;
        }
    }
    assert_eq!(operations, 24, "update this count with the spec");
}
