//! `deviceProof` over HTTP (`docs/crypto.md`, "Device proofs: DPoP and the second device key"):
//! which routes take one, what is refused, and that nothing that works once is used up by a
//! refusal.

mod common;

use axum::http::StatusCode;
use common::*;
use kemlock_api_kem::device_proof::TOKEN_ROUTES;
use kemlock_app::devices::pq_proof::Purpose;
use kemlock_crypto::device_proof as wire;
use kemlock_domain::DeviceId;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const EMAIL: &str = "sam@example.org";
const TOKEN: &str = "/kem/v1/auth/token";
const FINISH: &str = "/kem/v1/auth/opaque/finish";

/// The `deviceProof` member of the key made from `seed`.
fn proof_json(seed: u8, purpose: Purpose, dpop: &str, subject: &[u8]) -> Value {
    let seed = [seed; wire::SEED_LEN];
    json!({
        "publicKey": b64(&wire::public_key(&seed).expect("a public key")),
        "signature": b64(&wire::sign(&seed, purpose, dpop, subject).expect("a signature")),
    })
}

/// Posts `body` with the proof of the key of `seed` over `subject`, signed over the DPoP proof
/// the request carries.
async fn post_proving(
    client: &Client,
    path: &str,
    access_token: Option<&str>,
    body: &Value,
    seed: u8,
    purpose: Purpose,
    subject: &[u8],
) -> Reply {
    let mut attempt = 0;
    loop {
        let dpop = client.proof_for("POST", path, access_token);
        let mut body = body.clone();
        body["deviceProof"] = proof_json(seed, purpose, &dpop, subject);
        let reply = client
            .once(
                "POST",
                path,
                &Req {
                    access_token,
                    proof: Some(dpop),
                    body: Some(body),
                    ..Req::default()
                },
            )
            .await;
        attempt += 1;
        if attempt == 1
            && reply.status == StatusCode::UNAUTHORIZED
            && reply.problem() == "use-dpop-nonce"
        {
            continue;
        }
        return reply;
    }
}

fn refresh_body(session: &Session) -> Value {
    json!({"grantType": "refresh_token", "refreshToken": session.refresh_token})
}

async fn refresh(client: &Client, session: &Session) -> Reply {
    client.post(TOKEN, refresh_body(session)).await
}

async fn refresh_proving(client: &Client, session: &Session, seed: u8) -> Reply {
    post_proving(
        client,
        TOKEN,
        None,
        &refresh_body(session),
        seed,
        Purpose::Refresh,
        &unb64(&session.refresh_token),
    )
    .await
}

/// Registers and signs in with the second key of `seed`.
async fn signed_in_with_key(client: &Client, seed: u8) -> Session {
    let (reply, _user) = register(client, EMAIL, None).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
    let (body, login_state) = finish_body(client).await;
    let signed = post_proving(
        client,
        FINISH,
        None,
        &body,
        seed,
        Purpose::SignIn,
        &unb64(&login_state),
    )
    .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    Session::from_tokens(&signed.json()["tokens"])
}

/// The first OPAQUE login message, and the body of the second with the login state in it.
async fn finish_body(client: &Client) -> (Value, String) {
    let (state, request) =
        kemlock_crypto::opaque::client_login_start(&PASSWORD).expect("client login start");
    let started = client
        .post(
            "/kem/v1/auth/opaque/start",
            json!({"email": EMAIL, "request": b64(&request)}),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let response = unb64(started["response"].as_str().expect("response"));
    let (finalization, _session_key, _export_key) =
        kemlock_crypto::opaque::client_login_finish(state, &PASSWORD, &response)
            .expect("client login finish");
    let login_state = started["loginState"].as_str().expect("state").to_owned();
    let body = json!({
        "email": EMAIL,
        "loginState": login_state,
        "finalization": b64(&finalization),
        "device": test_device(),
    });
    (body, login_state)
}

fn held(app: &App, session: &Session) -> Option<[u8; 32]> {
    let id = DeviceId(uuid::Uuid::parse_str(&session.device_id).expect("a UUID"));
    app.store.second_key_of(id)
}

fn assert_refused(reply: &Reply, slug: &str) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{:?}", reply.json());
    assert_eq!(reply.problem(), slug);
    // The access token is not what was refused: renewing it would not help.
    assert_eq!(reply.header("www-authenticate"), None);
}

#[tokio::test]
async fn a_client_without_the_feature_keeps_working() {
    let app = App::new(true);
    let client = app.client();
    let config = client.get("/kem/v1/config").await.json();
    assert!(
        config["features"]
            .as_array()
            .expect("features")
            .iter()
            .any(|f| f == "device-proof-2")
    );
    let session = register_and_sign_in(&client, EMAIL).await;
    assert_eq!(held(&app, &session), None);
    let next = refresh(&client, &session).await;
    assert_eq!(next.status, StatusCode::OK, "{:?}", next.json());
}

#[tokio::test]
async fn a_sign_in_stores_the_key_and_every_refresh_then_takes_it() {
    let app = App::new(true);
    let client = app.client();
    let session = signed_in_with_key(&client, 1).await;
    let hash = wire::key_hash(&wire::public_key(&[1; wire::SEED_LEN]).expect("a public key"));
    assert_eq!(held(&app, &session), Some(hash));

    assert_refused(
        &refresh(&client, &session).await,
        "device-proof-required",
    );
    let wrong = post_proving(
        &client,
        TOKEN,
        None,
        &refresh_body(&session),
        1,
        Purpose::Refresh,
        b"other bytes",
    )
    .await;
    assert_refused(&wrong, "device-proof-invalid");
    // Neither used the token up.
    let next = refresh_proving(&client, &session, 1).await;
    assert_eq!(next.status, StatusCode::OK, "{:?}", next.json());
    let session = Session::from_tokens(&next.json());

    assert_refused(
        &refresh_proving(&client, &session, 2).await,
        "device-proof-mismatch",
    );
    assert_eq!(
        refresh_proving(&client, &session, 1).await.status,
        StatusCode::UNAUTHORIZED,
        "the session ended"
    );
}

#[tokio::test]
async fn a_sign_in_proof_is_checked_before_anything_is_used_up() {
    let app = App::new(true);
    let client = app.client();
    let (reply, _user) = register(&client, EMAIL, None).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
    let (body, login_state) = finish_body(&client).await;
    let subject = unb64(&login_state);

    let wrong = post_proving(
        &client,
        FINISH,
        None,
        &body,
        1,
        Purpose::Refresh,
        &subject,
    )
    .await;
    assert_refused(&wrong, "device-proof-invalid");
    // The same login state still finishes.
    let signed = post_proving(
        &client,
        FINISH,
        None,
        &body,
        1,
        Purpose::SignIn,
        &subject,
    )
    .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
}

#[tokio::test]
async fn a_misshapen_device_proof_is_refused_before_anything() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, EMAIL).await;
    let good = proof_json(1, Purpose::Refresh, "a header", b"a subject");
    let short_key = json!({"publicKey": b64(&[1; 10]), "signature": good["signature"]});
    let no_signature = json!({"publicKey": good["publicKey"]});
    let extra = json!({
        "publicKey": good["publicKey"],
        "signature": good["signature"],
        "more": 1,
    });
    let not_base64 = json!({"publicKey": "not base64!", "signature": good["signature"]});
    for bad in [short_key, no_signature, extra, not_base64] {
        let mut body = refresh_body(&session);
        body["deviceProof"] = bad;
        let reply = client.post(TOKEN, body).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.json());
    }
    let next = refresh(&client, &session).await;
    assert_eq!(next.status, StatusCode::OK, "{:?}", next.json());
}

#[tokio::test]
async fn a_replayed_proof_is_refused() {
    let app = App::new(true);
    let client = app.client();
    let session = signed_in_with_key(&client, 1).await;

    let dpop = client.proof_for("POST", TOKEN, None);
    let mut body = refresh_body(&session);
    body["deviceProof"] = proof_json(
        1,
        Purpose::Refresh,
        &dpop,
        &unb64(&session.refresh_token),
    );
    let request = Req {
        proof: Some(dpop),
        body: Some(body),
        ..Req::default()
    };
    let first = client.once("POST", TOKEN, &request).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
    let again = client.once("POST", TOKEN, &request).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED, "{:?}", again.json());
}

#[tokio::test]
async fn an_approval_takes_the_second_keys_proof() {
    let app = App::new(true);
    let open = app.client();
    let session = signed_in_with_key(&open, 1).await;
    let new_device = app.client();
    let asked = new_device
        .post(
            "/kem/v1/auth/device/request",
            json!({
                "email": EMAIL,
                "publicKey": b64(&[9u8; 1600]),
                "device": {"name": "Firefox on Linux", "kind": "kemlock-web"},
            }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CREATED, "{:?}", asked.json());
    let id = asked.json()["requestId"]
        .as_str()
        .expect("an id")
        .to_owned();
    let path = format!("/kem/v1/devices/approvals/{id}");
    let sealed = vec![0x5b_u8; 1 + 1600 + 12 + 64 + 16];
    let mut subject = uuid::Uuid::parse_str(&id)
        .expect("a UUID")
        .as_bytes()
        .to_vec();
    subject.extend_from_slice(&sealed);
    let token = Some(session.access_token.as_str());

    // Denying takes no proof, and refuses one.
    let denied = post_proving(
        &open,
        &path,
        token,
        &json!({"decision": "deny"}),
        1,
        Purpose::Approval,
        &subject,
    )
    .await;
    assert_eq!(denied.status, StatusCode::BAD_REQUEST, "{:?}", denied.json());

    let proof = password_proof(&open, EMAIL).await;
    let body = json!({"decision": "approve", "sealedKey": b64(&sealed), "proof": proof});
    let bare = open
        .post_authed(&path, &session.access_token, body.clone())
        .await;
    assert_refused(&bare, "device-proof-required");

    // The refusal did not use the password up.
    let approved = post_proving(
        &open,
        &path,
        token,
        &body,
        1,
        Purpose::Approval,
        &subject,
    )
    .await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT);
}

/// The schema `value` names, or `value` itself.
fn resolved<'a>(document: &'a Value, value: &'a Value) -> &'a Value {
    value["$ref"]
        .as_str()
        .and_then(|name| name.strip_prefix('#'))
        .and_then(|pointer| document.pointer(pointer))
        .unwrap_or(value)
}

/// Whether a value of `schema` can hold a member named `name`, at any depth.
fn has_member(document: &Value, schema: &Value, name: &str, depth: u8) -> bool {
    if depth > 6 {
        return false;
    }
    let schema = resolved(document, schema);
    let within = |inner: &Value| has_member(document, inner, name, depth + 1);
    if let Some(properties) = schema["properties"].as_object()
        && (properties.contains_key(name) || properties.values().any(within))
    {
        return true;
    }
    ["allOf", "oneOf", "anyOf"]
        .iter()
        .filter_map(|key| schema[*key].as_array())
        .flatten()
        .any(within)
        || (schema["items"].is_object() && within(&schema["items"]))
}

/// A route that gives out tokens says, in the one table, what its device proof signs.
#[tokio::test]
async fn every_token_route_has_a_subject() {
    let app = App::new(false);
    let document = app.client().get("/kem/v1/openapi.json").await.json();
    let mut giving = BTreeSet::new();
    for (path, operations) in document["paths"].as_object().expect("paths") {
        for (method, operation) in operations.as_object().expect("operations") {
            let gives = operation["responses"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(status, _)| status.starts_with('2'))
                .any(|(_, response)| {
                    let schema = &response["content"]["application/json"]["schema"];
                    has_member(&document, schema, "refreshToken", 0)
                });
            if gives {
                giving.insert((method.clone(), path.clone()));
            }
        }
    }
    let listed: BTreeSet<(String, String)> = TOKEN_ROUTES
        .iter()
        .map(|route| (route.method.to_owned(), route.path.to_owned()))
        .collect();
    assert_eq!(giving, listed);

    for route in TOKEN_ROUTES {
        assert_eq!(route.purpose.is_some(), route.subject.is_some());
        let Some(subject) = route.subject else {
            continue;
        };
        let request = resolved(
            &document,
            &document["paths"][route.path][route.method]["requestBody"]["content"]["application/json"]
                ["schema"],
        );
        for member in [subject, "deviceProof"] {
            assert!(
                request["properties"][member].is_object(),
                "{} takes {member}",
                route.path
            );
        }
    }
}
