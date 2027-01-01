//! The mail about a device that signs in to the Klavidor API for the first time.

mod common;

use axum::http::StatusCode;
use common::{App, b64, password_proof, register, register_and_sign_in, sign_in_reply};
use kemlock_app::notices::{BoxFuture, Notice, Outbox};
use kemlock_domain::DeviceKind;
use serde_json::json;
use std::sync::{Arc, Mutex};
use time::Duration;

const EMAIL: &str = "ada@example.org";

#[derive(Default)]
struct Mailbox(Mutex<Vec<Notice>>);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.0.lock().expect("the lock").push(notice);
        })
    }
}

impl Mailbox {
    fn notices(&self) -> Vec<Notice> {
        self.0.lock().expect("the lock").clone()
    }

    /// Waits until `count` notices have arrived (they are sent from a task of their own).
    async fn wait_for(&self, count: usize) {
        for _ in 0..200 {
            if self.notices().len() >= count {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("expected {count} notices, got {:?}", self.notices());
    }

    /// The names of the devices announced as new, once there are `count` of them.
    async fn new_devices(&self, count: usize) -> Vec<String> {
        for _ in 0..200 {
            let names: Vec<String> = (self.notices().iter())
                .filter_map(|notice| match notice {
                    Notice::NewDevice(n) => Some(n.device_name.clone()),
                    _ => None,
                })
                .collect();
            if names.len() >= count {
                return names;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        panic!("expected {count} new devices, got {:?}", self.notices());
    }

    /// Gives a notice that should not be sent the chance to be.
    async fn settle(&self) {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    }
}

#[tokio::test]
async fn a_first_sign_in_is_mailed_and_a_known_device_is_not() {
    let mailbox = Arc::new(Mailbox::default());
    let app = App::mailing(true, mailbox.clone());
    let client = app.client();
    let session = register_and_sign_in(&client, EMAIL).await;

    mailbox.wait_for(1).await;
    let sent = mailbox.notices();
    let Notice::NewDevice(notice) = &sent[0] else {
        panic!("not a new-device notice: {:?}", sent[0]);
    };
    assert_eq!(notice.to.as_str(), EMAIL);
    assert_eq!(notice.device_name, "Test device");
    assert_eq!(notice.device_kind, DeviceKind::KemlockCli);

    // The same device signing in again is not new.
    app.clock.advance(Duration::seconds(5));
    let again = sign_in_reply(
        &client,
        EMAIL,
        json!({"id": session.device_id, "name": "Test device", "kind": "kemlock-cli"}),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.json());
    mailbox.settle().await;
    assert_eq!(mailbox.notices().len(), 1);

    // Another device is.
    let other = app.client();
    let signed = sign_in_reply(
        &other,
        EMAIL,
        json!({"name": "Pixel", "kind": "kemlock-android"}),
    )
    .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    mailbox.wait_for(2).await;
    let Notice::NewDevice(second) = &mailbox.notices()[1] else {
        panic!("not a new-device notice");
    };
    assert_eq!(second.device_name, "Pixel");
    assert_eq!(second.device_kind, DeviceKind::KemlockAndroid);
}

#[tokio::test]
async fn a_refused_password_mails_nothing() {
    let mailbox = Arc::new(Mailbox::default());
    let app = App::mailing(true, mailbox.clone());
    let client = app.client();
    let (reply, _) = register(&client, EMAIL, None).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    // A sign-in that never finishes (no OPAQUE proof) leaves no device behind.
    let refused = client
        .post(
            "/kem/v1/auth/opaque/finish",
            json!({
                "email": EMAIL,
                "loginState": "AAAA",
                "finalization": "AAAA",
                "device": {"name": "Test device", "kind": "kemlock-cli"},
            }),
        )
        .await;
    assert_ne!(refused.status, StatusCode::OK);
    mailbox.settle().await;
    assert!(mailbox.notices().is_empty());
}

#[tokio::test]
async fn without_mail_a_first_sign_in_still_works() {
    let app = App::new(true);
    let client = app.client();
    register_and_sign_in(&client, EMAIL).await;
}

#[tokio::test]
async fn a_device_let_in_by_an_approval_is_mailed_as_new() {
    let mailbox = Arc::new(Mailbox::default());
    let app = App::mailing(true, mailbox.clone());
    let open = app.client();
    let session = register_and_sign_in(&open, EMAIL).await;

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
        .expect("requestId")
        .to_owned();
    let proof = password_proof(&open, EMAIL).await;
    let approved = open
        .post_authed(
            &format!("/kem/v1/devices/approvals/{id}"),
            &session.access_token,
            json!({"decision": "approve", "sealedKey": b64(&[0x5b_u8; 1693]), "proof": proof}),
        )
        .await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT);

    let challenge = new_device
        .post("/kem/v1/auth/device/challenge", json!({"requestId": id}))
        .await;
    assert_eq!(challenge.status, StatusCode::OK, "{:?}", challenge.json());
    let signed = new_device
        .post(
            "/kem/v1/auth/device/verify",
            json!({"challenge": challenge.json()["challenge"]}),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    assert_eq!(
        mailbox.new_devices(2).await,
        ["Test device", "Firefox on Linux"]
    );
}

#[tokio::test]
async fn a_known_device_id_with_another_key_is_mailed_as_new() {
    let mailbox = Arc::new(Mailbox::default());
    let app = App::mailing(true, mailbox.clone());
    let client = app.client();
    let session = register_and_sign_in(&client, EMAIL).await;
    let device = || json!({"id": session.device_id, "name": "Test device", "kind": "kemlock-cli"});
    mailbox.new_devices(1).await;

    // Signed out, the device holds no key, and the one it had is still known.
    app.clock.advance(Duration::seconds(5));
    let out = client
        .post_authed("/kem/v1/auth/sign-out", &session.access_token, json!({}))
        .await;
    assert!(out.status.is_success(), "{:?}", out.status);
    let back = sign_in_reply(&client, EMAIL, device()).await;
    assert_eq!(back.status, StatusCode::OK, "{:?}", back.json());
    mailbox.settle().await;
    assert_eq!(mailbox.new_devices(1).await.len(), 1);

    // Another key under the same id is another device.
    app.clock.advance(Duration::seconds(5));
    let other = app.client();
    let signed = sign_in_reply(&other, EMAIL, device()).await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    mailbox.new_devices(2).await;
}
