//! The root-key rotation routes through the router, in-process, with a real DPoP client and real
//! OPAQUE. The browser's key worker makes the new keys and every wrap; here the wraps are fillers of
//! the right length (the server never opens them) and the bundle is a real one, since the server
//! checks its signature. The store is a fake that runs the same checks `SqlStore` runs inside its
//! transaction.

mod common;
/// `space_fakes` names the fakes by their path at a test crate's root.
mod fakes {
    pub(crate) use super::common::fakes::*;
}
#[path = "../../kemlock-app/tests/chain_kit/mod.rs"]
mod chain_kit;
#[path = "../../kemlock-app/tests/space_fakes/mod.rs"]
mod space_fakes;

use axum::Router;
use axum::http::StatusCode;
use chain_kit::{Chain, Person as Keys, request as chain_request};
use common::fakes::profile::FakeProfile;
use common::{
    App, Client, PASSWORD, Req, Session, b64, item_json, new_item_id, on_opaque2, opaque2_public,
    opaque2_reauth, register_and_sign_in, register_and_sign_in_with, sign_in_reply, test_device,
    totp_now, unb64,
};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{
    RotationApiDoc, profile_router, rotation_router, space_chain_router, spaces_router,
};
use kemlock_app::notices::{BoxFuture, Notice, Outbox};
use kemlock_app::ports::{
    Clock, DeviceRepo, KeyWriteMarks, SecretSeal, StoreError, TwoFactor, TwoFactorMethod,
    TwoFactorRepo, UserRepo,
};
use kemlock_app::rotation::{
    Holdings, Install, Installed, PreviousKeys, ResetGrant, RotationError, RotationStore,
    StagedItem, check_install,
};
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::unlock::{EmergencyState, GrantId};
use kemlock_domain::{DeviceId, ItemId, KdfParams, Owner, PasskeyId, Revision, User, UserId};
use serde_json::{Value, json};
use space_fakes::FakeSpaces;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::sync::Notify;
use utoipa::OpenApi;
use uuid::Uuid;

use common::fakes::FakeStore;

const EMAIL: &str = "sam@example.org";

fn next_peer() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    SocketAddr::from(([10, 2, (n >> 8) as u8, (n & 0xff) as u8], 5000))
}

/// "Got there", then "go on".
type Pause = (Arc<Notify>, Arc<Notify>);

/// A rotation store over the fake account store: what the account holds is set by the test, the
/// install runs `check_install` and writes the account.
#[derive(Clone)]
struct FakeRotation {
    users: FakeStore,
    holdings: Arc<Mutex<Holdings>>,
    installs: Arc<Mutex<u32>>,
    /// The grantors the install says it reset the grants of.
    reset_grants: Arc<Mutex<Vec<ResetGrant>>>,
    snapshots: Arc<Mutex<u32>>,
    /// The previous private keys an install keeps for an account in a space, as the store does.
    kept: Arc<Mutex<Option<PreviousKeys>>>,
    /// The manifest the last install was asked to store.
    manifest: Arc<Mutex<Option<SignedManifest>>>,
    /// The lengths of the staged items, as a test sets them.
    staged: Arc<Mutex<Vec<(ItemId, u64)>>>,
    /// Stops an install once it is written: the first says it got there, the second lets it end.
    pause: Arc<Mutex<Option<Pause>>>,
}

impl FakeRotation {
    /// What the account holds, with whether the previous keys are kept filled in from the state.
    fn held(&self) -> Holdings {
        let mut held = self.holdings.lock().expect("lock").clone();
        held.previous_keys = self.kept.lock().expect("lock").is_some();
        held
    }
}

impl RotationStore for FakeRotation {
    async fn holdings(&self, _user: UserId) -> Result<Holdings, StoreError> {
        Ok(self.held())
    }

    async fn staged_lengths(
        &self,
        _user: UserId,
        _rotation: [u8; 16],
        _since: OffsetDateTime,
    ) -> Result<Vec<(ItemId, u64)>, StoreError> {
        Ok(self.staged.lock().expect("lock").clone())
    }

    async fn stage(
        &self,
        _user: UserId,
        _rotation: [u8; 16],
        items: Vec<StagedItem>,
        _now: OffsetDateTime,
        _since: OffsetDateTime,
    ) -> Result<u64, StoreError> {
        Ok(items.len() as u64)
    }

    async fn snapshot(
        &self,
        _user: UserId,
        _rotation: [u8; 16],
        _since: OffsetDateTime,
    ) -> Result<(Holdings, Vec<(ItemId, Revision)>), StoreError> {
        *self.snapshots.lock().expect("lock") += 1;
        Ok((self.held(), Vec::new()))
    }

    async fn discard(&self, _user: UserId) -> Result<(), StoreError> {
        Ok(())
    }

    async fn install(&self, install: Install) -> Result<Installed, RotationError> {
        let holdings = self.held();
        check_install(&install, &holdings, &[])?;
        // Conditional on the row as it was read, as the store's write is.
        let row = |user: &User| (user.updated_at, user.security_stamp, user.key_version);
        if self.users.user(install.before.id).as_ref().map(row) != Some(row(&install.before)) {
            return Err(RotationError::AccountChanged);
        }
        UserRepo::update(&self.users, &install.after).await?;
        // Kept only for an account in a space, whose rekey needs them.
        *self.kept.lock().expect("lock") = (holdings.spaces > 0).then(|| PreviousKeys {
            key_version: install.before.key_version,
            sealed: install.request.sealed_previous_private_keys.clone(),
        });
        *self.installs.lock().expect("lock") += 1;
        *self.manifest.lock().expect("lock") = install.manifest;
        let pause = self.pause.lock().expect("lock").clone();
        if let Some((written, go)) = pause {
            written.notify_one();
            go.notified().await;
        }
        Ok(Installed {
            change: None,
            reset_grants: self.reset_grants.lock().expect("lock").clone(),
        })
    }

    async fn previous_keys(&self, _user: UserId) -> Result<Option<PreviousKeys>, StoreError> {
        Ok(self.kept.lock().expect("lock").clone())
    }

    async fn clear_previous_keys(&self, _user: UserId) -> Result<bool, StoreError> {
        Ok(self.kept.lock().expect("lock").take().is_some())
    }
}

/// The mail the server sent.
#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<Notice>>>);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.0.lock().expect("the lock").push(notice);
        })
    }
}

struct Rig {
    app: App,
    router: Router,
    repo: FakeRotation,
    mailbox: Mailbox,
}

fn fake_rotation(app: &App) -> FakeRotation {
    FakeRotation {
        users: app.store.clone(),
        holdings: Arc::new(Mutex::new(Holdings::default())),
        installs: Arc::new(Mutex::new(0)),
        reset_grants: Arc::new(Mutex::new(Vec::new())),
        snapshots: Arc::new(Mutex::new(0)),
        kept: Arc::new(Mutex::new(None)),
        manifest: Arc::new(Mutex::new(None)),
        staged: Arc::new(Mutex::new(Vec::new())),
        pause: Arc::new(Mutex::new(None)),
    }
}

fn rig() -> Rig {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let repo = fake_rotation(&app);
    let router = app
        .router
        .clone()
        .merge(rotation_router(app.api.clone(), repo.clone()));
    Rig {
        app,
        router,
        repo,
        mailbox,
    }
}

/// A rig that has the space routes too, over the in-memory space fakes, so an account in a space
/// can rotate and then append its `rekey` to the space's chain.
fn space_rig() -> Rig {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let repo = fake_rotation(&app);
    let spaces = FakeSpaces::new(app.store.clone());
    let router = app
        .router_with(spaces.clone())
        .merge(spaces_router(app.api.clone(), spaces.clone()))
        .merge(space_chain_router(app.api.clone(), spaces))
        .merge(rotation_router(app.api.clone(), repo.clone()));
    Rig {
        app,
        router,
        repo,
        mailbox,
    }
}

struct Person {
    client: Client,
    session: Session,
    id: UserId,
}

impl Rig {
    async fn person(&self) -> Person {
        self.person_at(EMAIL).await
    }

    /// A person whose registered bundle is `seed`'s real keys, so the space chain accepts the
    /// records they sign. Returns the account and the keys it signs with.
    async fn space_person(&self, email: &str, seed: u8) -> (Person, Keys) {
        let mut client = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        client.peer = Some(next_peer());
        let session = register_and_sign_in_with(&client, email, |user| {
            let keys = Keys::new(*user.as_bytes(), seed);
            (keys.bytes(), keys.self_signature())
        })
        .await;
        let id = UserId(session.user_id.parse().expect("a user id"));
        let keys = Keys::new(*id.as_bytes(), seed);
        (
            Person {
                client,
                session,
                id,
            },
            keys,
        )
    }

    async fn person_at(&self, email: &str) -> Person {
        let mut client = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        client.peer = Some(next_peer());
        let session = register_and_sign_in(&client, email).await;
        let id = UserId(session.user_id.parse().expect("a user id"));
        Person {
            client,
            session,
            id,
        }
    }
}

impl Person {
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> common::Reply {
        self.call_with(self.session.access_token.as_str(), method, uri, body)
            .await
    }

    /// A request with `token`: the one an install answered with, after the old one ended.
    async fn call_with(
        &self,
        token: &str,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> common::Reply {
        self.client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(token),
                    body,
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await
    }

    /// The two OPAQUE messages of a fresh login with the account's password.
    async fn reauth_body(&self) -> Value {
        let (state, request) =
            kemlock_crypto::opaque::client_login_start(&PASSWORD).expect("client login start");
        let started = self
            .client
            .send(
                "POST",
                "/kem/v1/auth/opaque/start",
                Req {
                    body: Some(json!({"email": EMAIL, "request": b64(&request)})),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let started = started.json();
        let response = unb64(started["response"].as_str().expect("response"));
        let (finalization, _session_key, _export_key) =
            kemlock_crypto::opaque::client_login_finish(state, &PASSWORD, &response)
                .expect("client login finish");
        json!({"loginState": started["loginState"], "finalization": b64(&finalization)})
    }

    /// An install request for key version 2, with the password.
    async fn install_body(&self) -> Value {
        let (bundle, signature) = bundle_v2(self.id);
        self.install_body_for(1, &bundle, &signature).await
    }

    /// An install request from key version `from` to the next, with the password, that brings
    /// `bundle`.
    async fn install_body_for(&self, from: u32, bundle: &[u8], signature: &[u8]) -> Value {
        let mut body = self.reauth_body().await;
        body["rotationId"] = json!(b64(&[7u8; 16]));
        body["fromVersion"] = json!(from);
        body["toVersion"] = json!(from + 1);
        body["publicBundle"] = json!(b64(bundle));
        body["bundleSignature"] = json!(b64(signature));
        body["sealedPrivateKeys"] = json!(b64(&[0x22u8; 189]));
        body["sealedPreviousPrivateKeys"] = json!(b64(&[0x23u8; 189]));
        body["wrappedRootKey"] = json!(b64(&[0x44u8; 92]));
        body
    }
}

/// A bundle for `user` at key version 2 with a key pair other than the registered one's.
fn bundle_v2(user: UserId) -> (Vec<u8>, Vec<u8>) {
    let key = kemlock_crypto::sig1::SigningKey::from_bytes(&[0x5b; 64]);
    let bundle = kemlock_crypto::bundle::Bundle {
        account_id: *user.as_bytes(),
        key_version: 2,
        kx1_public: kemlock_crypto::kx1::PublicKey::from_bytes(&[0x43; 1600]).expect("a length"),
        sig_public: key.public_key().expect("a public key").into(),
    };
    let signature = bundle.sign(&key).expect("the bundle signs");
    (bundle.to_bytes(), signature)
}

#[tokio::test]
async fn every_route_needs_a_session() {
    let rig = rig();
    let client = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    for (method, uri) in [
        ("GET", "/kem/v1/account/rotation"),
        ("POST", "/kem/v1/account/rotation"),
        ("DELETE", "/kem/v1/account/rotation"),
        ("PUT", "/kem/v1/account/rotation/items"),
        ("DELETE", "/kem/v1/account/rotation/previous-keys"),
    ] {
        let reply = client
            .send(
                method,
                uri,
                Req {
                    body: (method == "POST" || method == "PUT").then(|| json!({})),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
}

#[tokio::test]
async fn the_plan_says_what_the_account_holds() {
    let rig = rig();
    let sam = rig.person().await;
    let passkey = PasskeyId::random();
    rig.repo.holdings.lock().expect("lock").passkeys = vec![(passkey, vec![1, 2, 3])];
    let plan = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert_eq!(plan.status, StatusCode::OK, "{:?}", plan.body);
    let plan = plan.json();
    assert_eq!(plan["keyVersion"], 1);
    assert_eq!(plan["hasPassword"], true);
    assert_eq!(plan["passkeys"][0]["id"], passkey.to_string());
    assert_eq!(plan["items"]["count"], 0);
    // A contact is shown with the address and the bundle the server holds for them now.
    rig.repo.holdings.lock().expect("lock").emergency =
        vec![(GrantId::random(), EmergencyState::Confirmed, Some(sam.id))];
    let plan = sam
        .call("GET", "/kem/v1/account/rotation", None)
        .await
        .json();
    assert_eq!(plan["emergency"][0]["granteeEmail"], EMAIL);
    assert!(plan["emergency"][0]["granteeBundle"].is_string(), "{plan}");
    assert!(
        plan["emergency"][0]["granteeBundleSignature"].is_string(),
        "{plan}"
    );
    // A grant that names the account as the contact is listed: it waits for a new confirmation.
    rig.repo.holdings.lock().expect("lock").as_contact =
        vec![(GrantId::random(), EmergencyState::Approved)];
    let plan = sam
        .call("GET", "/kem/v1/account/rotation", None)
        .await
        .json();
    assert_eq!(plan["asContact"][0]["state"], "approved");
    assert!(plan["previousKeys"].is_null());
}

#[tokio::test]
async fn an_install_drops_only_the_conflict_versions_the_plan_named() {
    let rig = rig();
    let sam = rig.person().await;
    let plan = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert!(plan.json().get("conflictsSeen").is_none());
    *rig.repo.holdings.lock().expect("lock") = Holdings {
        conflicts: 2,
        conflict_versions: vec![[7; 8], [9; 8]],
        ..Holdings::default()
    };
    let plan = sam.call("GET", "/kem/v1/account/rotation", None).await;
    let named = [[7u8; 8], [9; 8]].concat();
    assert_eq!(plan.json()["conflictsSeen"], b64(&named));

    for (dropping, seen, status) in [
        (false, b64(&named), StatusCode::BAD_REQUEST),
        (true, b64(&named[..15]), StatusCode::BAD_REQUEST),
        (true, b64(&[8; 8]), StatusCode::CONFLICT),
        // One held now was not shown.
        (true, b64(&[7; 8]), StatusCode::CONFLICT),
        // Both were shown, and a third that is gone meanwhile.
        (
            true,
            b64(&[[7u8; 8], [8; 8], [9; 8]].concat()),
            StatusCode::OK,
        ),
    ] {
        let mut body = sam.install_body().await;
        body["dropConflicts"] = json!(dropping);
        body["dropConflictsSeen"] = json!(seen);
        let reply = sam
            .call("POST", "/kem/v1/account/rotation", Some(body))
            .await;
        assert_eq!(reply.status, status, "{:?}", reply.body);
        if status == StatusCode::CONFLICT {
            assert_eq!(reply.problem(), "rotation-conflicts");
        }
    }
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 1);
}

#[tokio::test]
async fn an_install_needs_the_password_and_every_wrap_named() {
    let rig = rig();
    let sam = rig.person().await;

    // No password: nothing is installed.
    let mut body = sam.install_body().await;
    body.as_object_mut().expect("object").remove("loginState");
    body.as_object_mut().expect("object").remove("finalization");
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);

    // A passkey wrap the request names nowhere is refused, whole.
    rig.repo.holdings.lock().expect("lock").passkeys = vec![(PasskeyId::random(), vec![1])];
    let reply = sam
        .call(
            "POST",
            "/kem/v1/account/rotation",
            Some(sam.install_body().await),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.body);
    assert_eq!(reply.problem(), "rotation-incomplete");
    assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 1);
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 0);

    // An account in a space must say it moves the space's keys.
    *rig.repo.holdings.lock().expect("lock") = Holdings {
        spaces: 1,
        ..Holdings::default()
    };
    let reply = sam
        .call(
            "POST",
            "/kem/v1/account/rotation",
            Some(sam.install_body().await),
        )
        .await;
    assert_eq!(reply.problem(), "spaces-need-rekey");
    assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 1);
}

/// A manifest of `user`'s own vault at `counter`, signed by the key of `seed`, as the request
/// carries it.
fn signed_manifest(user: UserId, counter: u64, seed: u8) -> Value {
    let key = kemlock_crypto::sig1::SigningKey::from_bytes(&[seed; 64]);
    let manifest = kemlock_crypto::manifest::Manifest {
        owner: kemlock_crypto::owner::Owner::from_bytes(&Owner::User(user).to_bytes())
            .expect("an owner"),
        counter,
        entries: Vec::new(),
    };
    json!({
        "manifest": b64(&manifest.to_bytes().expect("encodes")),
        "signature": b64(&manifest.sign(&key).expect("signs")),
    })
}

#[tokio::test]
async fn an_install_takes_a_manifest_only_when_the_new_keys_signed_it() {
    let rig = rig();
    let sam = rig.person().await;

    // Signed by another key than the bundle the install brings.
    let mut body = sam.install_body().await;
    body["manifest"] = signed_manifest(sam.id, 4, 0x11);
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 0);

    let mut body = sam.install_body().await;
    body["manifest"] = signed_manifest(sam.id, 4, 0x5b);
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let stored = rig.repo.manifest.lock().expect("lock").clone();
    let stored = stored.expect("the install carries it");
    assert_eq!((stored.owner, stored.counter), (Owner::User(sam.id), 4));
    assert_eq!(stored.signer, sam.id);
}

#[tokio::test]
async fn a_stale_version_or_an_unchanged_key_pair_is_refused() {
    let rig = rig();
    let sam = rig.person().await;
    let mut body = sam.install_body().await;
    body["fromVersion"] = json!(2);
    body["toVersion"] = json!(3);
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.problem(), "rotation-stale-version");

    // The registered bundle again, at the next version, would keep the old pair.
    let mut body = sam.install_body().await;
    let (same_pair, signature) = {
        let key = common::fakes::bundle_key();
        let old = kemlock_crypto::bundle::Bundle {
            account_id: *sam.id.as_bytes(),
            key_version: 2,
            kx1_public: kemlock_crypto::kx1::PublicKey::from_bytes(&[0x42; 1600])
                .expect("a length"),
            sig_public: key.public_key().expect("a public key").into(),
        };
        (old.to_bytes(), old.sign(&key).expect("signs"))
    };
    body["publicBundle"] = json!(b64(&same_pair));
    body["bundleSignature"] = json!(b64(&signature));
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.body);
    assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 1);
}

#[tokio::test]
async fn a_moved_accounts_key_replacement_accepts_a_password_re_check() {
    let rig = rig();
    let sam = rig.person().await;
    // The body is made while the account can still answer `opaque1`; its proof is replaced below.
    let mut body = sam.install_body().await;
    on_opaque2(&rig.app, EMAIL, &PASSWORD, 1).await;
    let (login_state, finalization) =
        opaque2_reauth(&rig.app, &sam.client, EMAIL, &PASSWORD, 1).await;
    body["loginState"] = json!(login_state);
    body["finalization"] = json!(finalization);
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
}

#[tokio::test]
async fn a_new_secret_key_with_new_account_keys_works_after_the_move() {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let repo = fake_rotation(&app);
    let router = app
        .router
        .clone()
        .merge(profile_router(
            app.api.clone(),
            FakeProfile::over(&app.store),
        ))
        .merge(rotation_router(app.api.clone(), repo.clone()));
    let rig = Rig {
        app,
        router,
        repo,
        mailbox,
    };
    let sam = rig.person().await;
    // The body is made while the account can still answer `opaque1`; its proof is replaced below.
    let mut body = sam.install_body().await;
    on_opaque2(&rig.app, EMAIL, &PASSWORD, 1).await;

    // The new password input, under the new Secret Key, registered for the account's protocol.
    let secret = [0x55u8; 32];
    let public = opaque2_public(&rig.app, 1);
    let (state, request) =
        kemlock_crypto::opaque2::client_registration_start(&secret, EMAIL.as_bytes(), 1, &public)
            .expect("registration start");
    let started = sam
        .call(
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request), "authProtocolVersion": 2})),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let response = unb64(started["response"].as_str().expect("response"));
    let (record, _export_key) =
        kemlock_crypto::opaque2::client_registration_finish(state, &secret, &response)
            .expect("registration finish");
    let kdf = KdfParams::new_account([0x46; 16]);
    let (login_state, finalization) =
        opaque2_reauth(&rig.app, &sam.client, EMAIL, &PASSWORD, 1).await;
    body["loginState"] = json!(login_state);
    body["finalization"] = json!(finalization);
    body["upload"] = json!(b64(&record));
    body["kdf"] = json!({
        "memoryKib": kdf.memory_kib,
        "iterations": kdf.iterations,
        "parallelism": kdf.parallelism,
        "salt": b64(&kdf.salt),
    });
    body["secretKeyVersion"] = json!(2);
    body["ticket"] = started["ticket"].clone();
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);

    let account = rig.app.store.user(sam.id).expect("user");
    assert_eq!(account.key_version, 2);
    assert_eq!(account.opaque_record.as_deref(), Some(record.as_slice()));
    // A fresh sign-in with the new input works against the new record.
    opaque2_reauth(&rig.app, &sam.client, EMAIL, &secret, 1).await;
}

#[tokio::test]
async fn an_install_replaces_the_keys_and_ends_every_other_session() {
    let rig = rig();
    let sam = rig.person().await;
    let reply = sam
        .call(
            "POST",
            "/kem/v1/account/rotation",
            Some(sam.install_body().await),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let reply = reply.json();
    assert_eq!(reply["keyVersion"], 2);
    assert!(reply["tokens"]["accessToken"].is_string(), "{reply}");

    let account = rig.app.store.user(sam.id).expect("user");
    assert_eq!(account.key_version, 2);
    assert_eq!(account.wrapped_root_key, vec![0x44u8; 92]);
    assert_eq!(account.sealed_private_keys, vec![0x22u8; 189]);
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 1);

    // The account is told, by mail, with no key in it. The mail goes out behind the answer.
    rig.app.api.background.drain().await;
    {
        let mails = rig.mailbox.0.lock().expect("the lock");
        assert!(
            mails
                .iter()
                .any(|notice| matches!(notice, Notice::KeysRotated(n) if n.to.as_str() == EMAIL)),
            "{mails:?}"
        );
    }

    // The token the device held ended with the old security stamp.
    let old = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_install_whose_connection_drops_once_written_still_signs_devices_out_and_tells() {
    let rig = rig();
    let sam = rig.person().await;
    let mut client = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    client.peer = Some(next_peer());
    let signed = sign_in_reply(&client, EMAIL, test_device()).await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    let signed = signed.json();
    assert_eq!(signed["status"], "signed_in", "{signed}");
    let other = DeviceId(
        Session::from_tokens(&signed["tokens"])
            .device_id
            .parse()
            .expect("a device id"),
    );
    rig.mailbox.0.lock().expect("the lock").clear();

    let (written, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *rig.repo.pause.lock().expect("lock") = Some((written.clone(), go.clone()));
    let body = sam.install_body().await;
    // The page closes, or the time limit passes, once the new keys are written.
    tokio::select! {
        reply = sam.call("POST", "/kem/v1/account/rotation", Some(body)) => {
            panic!("the install isn't over yet: {}", reply.status)
        }
        () = written.notified() => {}
    }
    go.notify_one();
    rig.app.api.background.drain().await;

    let device = DeviceRepo::get(&rig.app.store, other)
        .await
        .expect("a read");
    assert!(device.is_none(), "the other device is signed out");
    let mails = rig.mailbox.0.lock().expect("the lock");
    assert!(
        mails
            .iter()
            .any(|notice| matches!(notice, Notice::KeysRotated(n) if n.to.as_str() == EMAIL)),
        "{mails:?}"
    );
    assert!(
        rig.app
            .store
            .events()
            .iter()
            .any(|event| event.action == "account.keys_rotated")
    );
}

#[tokio::test]
async fn the_grantor_of_a_grant_the_install_reset_is_mailed_to_confirm_the_contact_again() {
    let grantor_email = "grace@example.org";
    let rig = rig();
    let grantor = rig.person_at(grantor_email).await;
    let sam = rig.person().await;
    *rig.repo.holdings.lock().expect("lock") = Holdings {
        as_contact: vec![(GrantId::random(), EmergencyState::Confirmed)],
        ..Holdings::default()
    };
    // The store says, from inside its transaction, which grants it sent back to waiting, and the
    // contact's address as the grant has it (not the one the account has now).
    *rig.repo.reset_grants.lock().expect("lock") = vec![ResetGrant {
        grantor: grantor.id,
        contact: kemlock_domain::Email::parse("sam.old@example.org").expect("an address"),
    }];
    rig.mailbox.0.lock().expect("the lock").clear();

    let reply = sam
        .call(
            "POST",
            "/kem/v1/account/rotation",
            Some(sam.install_body().await),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);

    rig.app.api.background.drain().await;
    let mails = rig.mailbox.0.lock().expect("the lock");
    let told: Vec<_> = mails
        .iter()
        .filter_map(|notice| match notice {
            Notice::EmergencyContactRekeyed(n) => Some(n),
            _ => None,
        })
        .collect();
    assert_eq!(told.len(), 1, "{mails:?}");
    assert_eq!(told[0].to.as_str(), grantor_email);
    assert_eq!(told[0].contact.as_str(), "sam.old@example.org");
    // The contact is told of their own rotation, and not of the grantor's.
    assert!(
        mails
            .iter()
            .any(|notice| matches!(notice, Notice::KeysRotated(n) if n.to.as_str() == EMAIL)),
        "{mails:?}"
    );
}

#[tokio::test]
async fn a_sign_in_waits_for_an_install_that_is_still_running() {
    let rig = rig();
    let sam = rig.person().await;
    let running = async || {
        UserRepo::key_write_running(&rig.app.store, sam.id)
            .await
            .expect("a read")
    };
    let (written, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *rig.repo.pause.lock().expect("lock") = Some((written.clone(), go.clone()));
    let body = sam.install_body().await;
    // The answer is lost while the install still runs.
    tokio::select! {
        reply = sam.call("POST", "/kem/v1/account/rotation", Some(body)) => {
            panic!("the install isn't over yet: {}", reply.status)
        }
        () = written.notified() => {}
    }
    assert!(running().await);

    let mut client = Client::new(
        rig.router.clone(),
        rig.app.clock.clone(),
        DpopSigner::es256(),
    );
    client.peer = Some(next_peer());
    let mut sign_in = std::pin::pin!(sign_in_reply(&client, EMAIL, test_device()));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), &mut sign_in)
            .await
            .is_err(),
        "answered beside a running install"
    );
    go.notify_one();
    let signed = sign_in.await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    rig.app.api.background.drain().await;
    assert!(!running().await);
}

#[tokio::test]
async fn a_write_that_outlasts_the_wait_is_answered_account_busy() {
    let rig = rig();
    let sam = rig.person().await;
    let plan = async || sam.call("GET", "/kem/v1/account/rotation", None).await;
    // Only the account's own writes make it wait.
    rig.app
        .store
        .mark_key_write(UserId(Uuid::new_v4()), "another account's")
        .await
        .expect("marked");
    assert_eq!(plan().await.status, StatusCode::OK);

    rig.app
        .store
        .mark_key_write(sam.id, "elsewhere")
        .await
        .expect("marked");
    let busy = plan().await;
    assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.problem(), "account-busy");
    assert_eq!(busy.header("retry-after"), Some("60"));

    rig.app
        .store
        .unmark_key_write(sam.id, "elsewhere")
        .await
        .expect("unmarked");
    assert_eq!(plan().await.status, StatusCode::OK);
}

#[tokio::test]
async fn an_install_that_resets_no_grant_mails_no_grantor() {
    let rig = rig();
    let sam = rig.person().await;
    let reply = sam
        .call(
            "POST",
            "/kem/v1/account/rotation",
            Some(sam.install_body().await),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    rig.app.api.background.drain().await;
    let mails = rig.mailbox.0.lock().expect("the lock");
    assert!(
        !mails
            .iter()
            .any(|notice| matches!(notice, Notice::EmergencyContactRekeyed(_))),
        "{mails:?}"
    );
}

/// The whole space half of a rotation: an account in a space rotates, the previous keys are kept
/// until the space has moved, a second rotation is refused meanwhile, the member's `rekey` is
/// accepted by the chain, and then the keys can go and the account can rotate again.
#[tokio::test]
async fn an_account_in_a_space_rekeys_the_chain_before_it_may_rotate_again() {
    let rig = space_rig();
    let (sam, old) = rig.space_person(EMAIL, 1).await;

    // Sam owns a space with a chain, signed by the keys the account registered with.
    let space = Uuid::new_v4();
    let chain_uri = format!("/kem/v1/spaces/{space}/chain");
    let mut chain = Chain::new(
        *space.as_bytes(),
        u64::try_from(rig.app.now()).expect("a time"),
    );
    let create = chain.create(&old, *Uuid::new_v4().as_bytes());
    let reply = sam
        .call("POST", &chain_uri, Some(chain_request(&[&create])))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
    // What the rotation store holds for the account says it is in one space.
    rig.repo.holdings.lock().expect("lock").spaces = 1;

    // The first rotation moves the account to key version 2, and the client says it moves the
    // space's keys itself.
    let v2 = old.rotated(0x11, 2);
    let mut body = sam
        .install_body_for(1, &v2.bytes(), &v2.self_signature())
        .await;
    body["spacesHandled"] = json!(true);
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    let rotated = reply.json();
    assert_eq!(rotated["keyVersion"], 2);
    // The old session ended with the stamp: the device goes on with the tokens it was given.
    let token = rotated["tokens"]["accessToken"]
        .as_str()
        .expect("new tokens")
        .to_owned();
    assert_eq!(
        sam.call("GET", "/kem/v1/account/rotation", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rig.app.store.user(sam.id).expect("user").public_bundle,
        v2.bytes()
    );

    // The old private keys are kept for the space's rekey, and the plan shows them.
    let plan = sam
        .call_with(&token, "GET", "/kem/v1/account/rotation", None)
        .await;
    assert_eq!(plan.status, StatusCode::OK, "{:?}", plan.body);
    let plan = plan.json();
    assert_eq!(plan["spaces"], 1);
    assert_eq!(plan["previousKeys"]["keyVersion"], 1);
    assert_eq!(plan["previousKeys"]["sealed"], b64(&[0x23u8; 189]));

    // A second rotation would replace the only copy of the key the space has on record: refused,
    // and nothing is written.
    let v3 = old.rotated(0x12, 3);
    let mut body = sam
        .install_body_for(2, &v3.bytes(), &v3.self_signature())
        .await;
    body["spacesHandled"] = json!(true);
    let reply = sam
        .call_with(&token, "POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.body);
    assert_eq!(reply.problem(), "rotation-spaces-pending");
    assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 2);
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 1);

    // Sam's rekey: signed by the key the chain has on record, cosigned by the new one, bringing
    // the bundle the account registered by the rotation, byte for byte.
    let rekey = chain.rekey(&old, &v2);
    let reply = sam
        .call_with(&token, "POST", &chain_uri, Some(chain_request(&[&rekey])))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.body);
    let served = sam.call_with(&token, "GET", &chain_uri, None).await;
    assert_eq!(served.status, StatusCode::OK, "{:?}", served.body);
    let records = served.json();
    assert_eq!(records.as_array().map(Vec::len), Some(2), "{records}");
    assert_eq!(
        records[1]["entry"],
        kemlock_crypto::space_chain::b64::encode(&rekey.record.entry)
    );
    assert!(records[1]["cosignature"].is_string(), "{records}");

    // The space has moved: the previous keys go, with the password again.
    let done = sam
        .call_with(
            &token,
            "DELETE",
            "/kem/v1/account/rotation/previous-keys",
            Some(sam.reauth_body().await),
        )
        .await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{:?}", done.body);
    assert!(rig.repo.kept.lock().expect("lock").is_none());
    let plan = sam
        .call_with(&token, "GET", "/kem/v1/account/rotation", None)
        .await
        .json();
    assert!(plan["previousKeys"].is_null(), "{plan}");

    // Now the account can rotate again, and keeps its version 2 keys for the next rekey.
    let mut body = sam
        .install_body_for(2, &v3.bytes(), &v3.self_signature())
        .await;
    body["spacesHandled"] = json!(true);
    let reply = sam
        .call_with(&token, "POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(reply.json()["keyVersion"], 3);
    assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 3);
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 2);
    assert_eq!(
        rig.repo
            .kept
            .lock()
            .expect("lock")
            .as_ref()
            .map(|kept| kept.key_version),
        Some(2)
    );
}

#[tokio::test]
async fn staging_and_abandoning() {
    let rig = rig();
    let sam = rig.person().await;
    let reply = sam
        .call(
            "PUT",
            "/kem/v1/account/rotation/items",
            Some(json!({"rotationId": b64(&[7u8; 16]), "toVersion": 3, "items": []})),
        )
        .await;
    assert_eq!(reply.problem(), "rotation-stale-version");
    let reply = sam
        .call(
            "PUT",
            "/kem/v1/account/rotation/items",
            Some(json!({"rotationId": b64(&[7u8; 16]), "toVersion": 2, "items": []})),
        )
        .await;
    assert_eq!(
        reply.status,
        StatusCode::BAD_REQUEST,
        "an empty batch: {:?}",
        reply.body
    );
    let reply = sam.call("DELETE", "/kem/v1/account/rotation", None).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    // Deleting the previous keys takes the password again, as the rotation did.
    let bare = sam
        .call(
            "DELETE",
            "/kem/v1/account/rotation/previous-keys",
            Some(json!({})),
        )
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.body);
    let reply = sam
        .call(
            "DELETE",
            "/kem/v1/account/rotation/previous-keys",
            Some(sam.reauth_body().await),
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{:?}", reply.body);
}

#[test]
fn the_document_names_every_rotation_route() {
    let doc = serde_json::to_value(RotationApiDoc::openapi()).expect("serialises");
    let paths = doc["paths"].as_object().expect("paths");
    for path in [
        "/kem/v1/account/rotation",
        "/kem/v1/account/rotation/items",
        "/kem/v1/account/rotation/previous-keys",
    ] {
        assert!(paths.contains_key(path), "{path}");
    }
    assert!(paths["/kem/v1/account/rotation"].get("post").is_some());
    assert!(paths["/kem/v1/account/rotation"].get("get").is_some());
    assert!(paths["/kem/v1/account/rotation"].get("delete").is_some());
}

/// A federation view whose answers a test sets.
#[derive(Default)]
struct FakeFed {
    replica: std::sync::atomic::AtomicBool,
    /// The copy this server became the home of.
    adopted: std::sync::atomic::AtomicBool,
    shared: std::sync::atomic::AtomicBool,
    /// The vault's home is here and another server holds a copy.
    held_elsewhere: std::sync::atomic::AtomicBool,
    /// The account is in a space homed on another server.
    space_elsewhere: std::sync::atomic::AtomicBool,
}

impl kemlock_app::federation_view::FederationView for FakeFed {
    fn rotation_reach(
        &self,
        _user: UserId,
    ) -> kemlock_app::federation_view::BoxFut<
        '_,
        Result<kemlock_app::federation_view::RotationReach, StoreError>,
    > {
        use kemlock_app::federation_view::{CopyHolder, RotationReach};
        Box::pin(async move {
            if self.held_elsewhere.load(Ordering::Relaxed) {
                return Ok(RotationReach::Here(vec![CopyHolder {
                    server: kemlock_domain::ServerId::random(),
                    address: "https://replica.example.org".to_owned(),
                    keeps_old_copies: true,
                }]));
            }
            let copy =
                self.replica.load(Ordering::Relaxed) && !self.adopted.load(Ordering::Relaxed);
            Ok(if self.space_elsewhere.load(Ordering::Relaxed) {
                RotationReach::SpaceElsewhere
            } else if copy || self.shared.load(Ordering::Relaxed) {
                RotationReach::AccountElsewhere
            } else {
                RotationReach::Here(Vec::new())
            })
        })
    }

    fn vault_servers(
        &self,
        vault: kemlock_domain::Owner,
    ) -> kemlock_app::federation_view::BoxFut<
        '_,
        Result<Option<kemlock_app::federation_view::VaultServers>, StoreError>,
    > {
        Box::pin(async move {
            Ok(self.shared.load(Ordering::Relaxed).then(|| {
                kemlock_app::federation_view::VaultServers {
                    vault,
                    epoch: 1,
                    servers: Vec::new(),
                    promotion: None,
                }
            }))
        })
    }

    fn siblings(
        &self,
        _owner: kemlock_domain::Owner,
    ) -> kemlock_app::federation_view::BoxFut<
        '_,
        Result<Vec<kemlock_app::federation_view::SiblingSet>, StoreError>,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn resolve_siblings(
        &self,
        _owner: kemlock_domain::Owner,
        _item: kemlock_domain::ItemId,
        _resolution: kemlock_app::federation_view::Resolution,
    ) -> kemlock_app::federation_view::BoxFut<'_, Result<u64, StoreError>> {
        Box::pin(async { Ok(0) })
    }

    fn is_replica_account(
        &self,
        _user: UserId,
    ) -> kemlock_app::federation_view::BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.replica.load(Ordering::Relaxed)) })
    }

    fn became_home(
        &self,
        _user: UserId,
    ) -> kemlock_app::federation_view::BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.adopted.load(Ordering::Relaxed)) })
    }
}

#[tokio::test]
async fn a_home_with_replicas_rotates_and_names_the_servers_still_holding_old_copies() {
    let rig = rig();
    let fed = Arc::new(FakeFed::default());
    let view: kemlock_app::federation_view::SharedView = fed.clone();
    let router = rig.router.clone().layer(axum::Extension(view));
    let mut client = Client::new(router, rig.app.clock.clone(), DpopSigner::es256());
    client.peer = Some(next_peer());
    let session = register_and_sign_in(&client, EMAIL).await;
    let id = UserId(session.user_id.parse().expect("a user id"));
    let sam = Person {
        client,
        session,
        id,
    };

    // A space whose home is another server: its keys can't move from here.
    fed.space_elsewhere.store(true, Ordering::Relaxed);
    let refused = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert_eq!(refused.problem(), "rotation-federated");
    fed.space_elsewhere.store(false, Ordering::Relaxed);

    fed.held_elsewhere.store(true, Ordering::Relaxed);
    let plan = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert_eq!(plan.status, StatusCode::OK, "{:?}", plan.body);
    assert_eq!(plan.json()["replicas"][0]["keepsOldCopies"], true);

    let install = sam
        .call(
            "POST",
            "/kem/v1/account/rotation",
            Some(sam.install_body().await),
        )
        .await;
    assert_eq!(install.status, StatusCode::OK, "{:?}", install.body);
    assert_eq!(
        install.json()["pendingReplicas"][0]["address"],
        "https://replica.example.org"
    );
}

#[tokio::test]
async fn a_federated_account_is_refused_by_every_rotation_route() {
    let rig = rig();
    let fed = Arc::new(FakeFed::default());
    let view: kemlock_app::federation_view::SharedView = fed.clone();
    let router = rig.router.clone().layer(axum::Extension(view));
    let mut client = Client::new(router, rig.app.clock.clone(), DpopSigner::es256());
    client.peer = Some(next_peer());
    let session = register_and_sign_in(&client, EMAIL).await;
    let id = UserId(session.user_id.parse().expect("a user id"));
    let sam = Person {
        client,
        session,
        id,
    };

    // On its own server, with nothing federated, the plan is served.
    let plan = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert_eq!(plan.status, StatusCode::OK, "{:?}", plan.body);

    for (replica, shared) in [(true, false), (false, true)] {
        fed.replica.store(replica, Ordering::Relaxed);
        fed.shared.store(shared, Ordering::Relaxed);
        for (method, uri) in [
            ("GET", "/kem/v1/account/rotation"),
            ("PUT", "/kem/v1/account/rotation/items"),
        ] {
            let body = (method == "PUT")
                .then(|| json!({"rotationId": b64(&[7u8; 16]), "toVersion": 2, "items": []}));
            let reply = sam.call(method, uri, body).await;
            assert_eq!(
                reply.status,
                StatusCode::CONFLICT,
                "{method} {uri} {replica} {shared}"
            );
            assert_eq!(reply.problem(), "rotation-federated");
        }
        let install = sam
            .call(
                "POST",
                "/kem/v1/account/rotation",
                Some(sam.install_body().await),
            )
            .await;
        assert_eq!(install.problem(), "rotation-federated");
        assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 1);
    }

    // A copy this server became the home of is its own account: with no other server holding
    // the vault it rotates again.
    fed.replica.store(true, Ordering::Relaxed);
    fed.adopted.store(true, Ordering::Relaxed);
    fed.shared.store(false, Ordering::Relaxed);
    let plan = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert_eq!(plan.status, StatusCode::OK, "{:?}", plan.body);
    // While another server still holds it, it doesn't.
    fed.shared.store(true, Ordering::Relaxed);
    let plan = sam.call("GET", "/kem/v1/account/rotation", None).await;
    assert_eq!(plan.problem(), "rotation-federated");
}

#[tokio::test]
async fn a_refused_install_does_not_spend_the_password() {
    let rig = rig();
    let sam = rig.person().await;
    // A passkey wrap the request names nowhere: refused by the check that runs before the login
    // state is spent, so the same body works once the account is as the client read it.
    rig.repo.holdings.lock().expect("lock").passkeys = vec![(PasskeyId::random(), vec![1])];
    let body = sam.install_body().await;
    let refused = sam
        .call("POST", "/kem/v1/account/rotation", Some(body.clone()))
        .await;
    assert_eq!(refused.problem(), "rotation-incomplete");
    assert!(*rig.repo.snapshots.lock().expect("lock") >= 1);

    *rig.repo.holdings.lock().expect("lock") = Holdings::default();
    let again = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.body);
}

#[tokio::test]
async fn an_account_with_no_password_needs_a_passkey_answer_not_a_session() {
    let rig = rig();
    let sam = rig.person().await;
    let mut account = rig.app.store.user(sam.id).expect("user");
    account.wrapped_root_key = Vec::new();
    UserRepo::update(&rig.app.store, &account)
        .await
        .expect("the account has no password wrap now");

    let mut body = sam.install_body().await;
    for field in ["loginState", "finalization", "wrappedRootKey"] {
        body.as_object_mut().expect("object").remove(field);
    }
    // A session alone, a mailed code, and a recovery code are not enough.
    for (proof, status) in [
        (None, StatusCode::BAD_REQUEST),
        (Some(json!("123456")), StatusCode::FORBIDDEN),
    ] {
        let mut attempt = body.clone();
        if let Some(proof) = proof {
            attempt["proof"] = proof;
        }
        let reply = sam
            .call("POST", "/kem/v1/account/rotation", Some(attempt))
            .await;
        assert_eq!(reply.status, status, "{:?}", reply.body);
        if status == StatusCode::FORBIDDEN {
            assert_eq!(reply.problem(), "proof-refused");
        }
    }
    // An answer that is no assertion of this account's passkey is refused too, and nothing is written.
    body["proof"] = json!({"webauthn": {"id": "AAAA"}});
    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_ne!(reply.status, StatusCode::OK, "{:?}", reply.body);
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 0);
    assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 1);
}

#[tokio::test]
async fn the_sealed_private_keys_are_exactly_the_size_the_format_makes() {
    let rig = rig();
    let sam = rig.person().await;
    for (field, len) in [
        ("sealedPrivateKeys", 188),
        ("sealedPrivateKeys", 190),
        ("sealedPreviousPrivateKeys", 100),
        ("sealedPreviousPrivateKeys", 4096),
    ] {
        let mut body = sam.install_body().await;
        body[field] = json!(b64(&vec![0x22u8; len]));
        let reply = sam
            .call("POST", "/kem/v1/account/rotation", Some(body))
            .await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{field} {len}: {:?}",
            reply.body
        );
    }
    assert_eq!(rig.app.store.user(sam.id).expect("user").key_version, 1);
}

#[tokio::test]
async fn a_staged_item_cannot_grow_past_what_an_edit_could() {
    let rig = rig();
    let sam = rig.person().await;
    let id = new_item_id();
    let item = item_json(&sam.id.0.to_string(), &id, 1);
    let stored = sam
        .client
        .send(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            Req {
                access_token: Some(&sam.session.access_token),
                headers: vec![("if-none-match", "*".to_owned())],
                body: Some(item),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(stored.status, StatusCode::CREATED, "{:?}", stored.json());
    rig.app
        .api
        .live
        .set_storage_limits(kemlock_app::quota::StorageLimits {
            total: None,
            vault: Some(124),
        });
    let staged = |ciphertext: usize| {
        json!({"rotationId": b64(&[7u8; 16]), "toVersion": 2, "items": [{
            "id": id,
            "baseRevision": 1,
            "ciphertext": b64(&vec![1; ciphertext]),
            "itemKey": b64(&[2; 60]),
        }]})
    };

    let refused = sam
        .call("PUT", "/kem/v1/account/rotation/items", Some(staged(1000)))
        .await;
    assert_eq!(refused.problem(), "storage-limit-exceeded");
    let taken = sam
        .call("PUT", "/kem/v1/account/rotation/items", Some(staged(64)))
        .await;
    assert_eq!(taken.status, StatusCode::OK, "{:?}", taken.json());

    // What many requests staged is added up when it is installed.
    let item = kemlock_domain::ItemId(id.parse().expect("an id"));
    *rig.repo.staged.lock().expect("lock") = vec![(item, 100_000)];
    let body = sam.install_body().await;
    let refused = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(refused.problem(), "storage-limit-exceeded");
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 0);
}

#[tokio::test]
async fn a_reseal_of_the_same_length_passes_and_one_past_the_outer_bound_does_not() {
    let rig = rig();
    let sam = rig.person().await;
    let id = new_item_id();
    let item = item_json(&sam.id.0.to_string(), &id, 1);
    let stored = sam
        .client
        .send(
            "PUT",
            &format!("/kem/v1/items/{id}"),
            Req {
                access_token: Some(&sam.session.access_token),
                headers: vec![("if-none-match", "*".to_owned())],
                body: Some(item),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(stored.status, StatusCode::CREATED, "{:?}", stored.json());
    // The item is 124 bytes; twice a vault of 50 is already behind, three times is 150.
    rig.app
        .api
        .live
        .set_storage_limits(kemlock_app::quota::StorageLimits {
            total: None,
            vault: Some(50),
        });
    let staged = |ciphertext: usize| {
        json!({"rotationId": b64(&[7u8; 16]), "toVersion": 2, "items": [{
            "id": id,
            "baseRevision": 1,
            "ciphertext": b64(&vec![1; ciphertext]),
            "itemKey": b64(&[2; 60]),
        }]})
    };
    let same = sam
        .call("PUT", "/kem/v1/account/rotation/items", Some(staged(64)))
        .await;
    assert_eq!(same.status, StatusCode::OK, "{:?}", same.json());
    let past = sam
        .call("PUT", "/kem/v1/account/rotation/items", Some(staged(94)))
        .await;
    assert_eq!(past.problem(), "storage-limit-exceeded");
}

#[tokio::test]
async fn what_earlier_requests_staged_counts_against_the_next() {
    let rig = rig();
    let sam = rig.person().await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let id = new_item_id();
        let item = item_json(&sam.id.0.to_string(), &id, 1);
        let stored = sam
            .client
            .send(
                "PUT",
                &format!("/kem/v1/items/{id}"),
                Req {
                    access_token: Some(&sam.session.access_token),
                    headers: vec![("if-none-match", "*".to_owned())],
                    body: Some(item),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(stored.status, StatusCode::CREATED, "{:?}", stored.json());
        ids.push(id);
    }
    let staged = json!({"rotationId": b64(&[7u8; 16]), "toVersion": 2, "items": [{
        "id": ids[0],
        "baseRevision": 1,
        "ciphertext": b64(&[1; 64]),
        "itemKey": b64(&[2; 60]),
    }]});
    // The other item is staged already, far longer than it is stored.
    let other = kemlock_domain::ItemId(ids[1].parse().expect("an id"));
    *rig.repo.staged.lock().expect("lock") = vec![(other, 100_000)];
    rig.app
        .api
        .live
        .set_storage_limits(kemlock_app::quota::StorageLimits {
            total: None,
            vault: Some(1_000),
        });
    let refused = sam
        .call(
            "PUT",
            "/kem/v1/account/rotation/items",
            Some(staged.clone()),
        )
        .await;
    assert_eq!(refused.problem(), "storage-limit-exceeded");

    // Staged rows are rows: a full disk takes none.
    rig.repo.staged.lock().expect("lock").clear();
    rig.app.api.live.set_storage_low(true);
    let refused = sam
        .call("PUT", "/kem/v1/account/rotation/items", Some(staged))
        .await;
    assert_eq!(refused.problem(), "server-storage-low");
}

/// Installs new keys for an account with an authenticator app while `change` is written right
/// after the password and the code are spent. The install must be refused and write nothing.
async fn an_install_around(change: impl FnOnce(&mut User) + Send + 'static) {
    const TOTP_SECRET: &[u8] = b"12345678901234567890";
    let rig = rig();
    let sam = rig.person().await;
    let mut body = sam.install_body().await;
    rig.app
        .store
        .put(&TwoFactor {
            user: sam.id,
            method: TwoFactorMethod::Totp,
            sealed_secret: rig
                .app
                .crypto
                .seal(kemlock_app::sealed::PURPOSE_TOTP, TOTP_SECRET),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the second step is stored");
    body["proof"] = json!(totp_now(&rig.app, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
    let written = Arc::new(Mutex::new(None));
    let (store, id, seen) = (rig.app.store.clone(), sam.id, written.clone());
    rig.app.store.after_totp_step(move || {
        let mut user = store.user(id).expect("user");
        change(&mut user);
        user.updated_at += time::Duration::seconds(1);
        *seen.lock().expect("lock") = Some(user.clone());
        store.put_user(user);
    });

    let reply = sam
        .call("POST", "/kem/v1/account/rotation", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.body);
    assert_eq!(reply.problem(), "account-changed");
    let written = written
        .lock()
        .expect("lock")
        .take()
        .expect("the change ran");
    assert_eq!(rig.app.store.user(sam.id), Some(written));
    assert_eq!(*rig.repo.installs.lock().expect("lock"), 0);
}

#[tokio::test]
async fn an_install_is_refused_when_a_move_of_the_sign_in_lands_inside_it() {
    an_install_around(|user| {
        user.opaque_record = Some(vec![0x61; 1854]);
        user.wrapped_root_key = vec![0x62; 92];
    })
    .await;
}

#[tokio::test]
async fn an_install_is_refused_when_a_password_change_lands_inside_it() {
    an_install_around(|user| {
        user.opaque_record = Some(vec![0x63; 192]);
        user.wrapped_root_key = vec![0x64; 92];
        user.security_stamp = Uuid::new_v4();
    })
    .await;
}
