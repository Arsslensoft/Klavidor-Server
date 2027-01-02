//! End-to-end HTTP router tests for the 5-pillar Post-Breach Cryptographic Resilience suite
//! (`docs/resilience-spec.md`):
//!
//! 1. **2SKD (`sk1` + `v2` wrap/OPAQUE)**: anti-enumeration `prelogin`, `require_2skd` signup
//!    policy, `v2` registration/login/unwrap, `v1 -> v2` password upgrade, and `1 -> 0` downgrade
//!    refusal.
//! 2. **OPRF epoch rotation**: multi-epoch login continuity, `rekeyOpaqueEpoch` signal, and online
//!    `/kem/v1/account/opaque-epoch/{start,finish}` migration.
//! 3. **Web Vault policy**: global and per-account `allow_web_vault = false` blocking
//!    `DeviceKind::KemlockWeb` while desktop/mobile/CLI devices stay open.
//! 4. **Passwordless / Passkey PRF**: `DELETE /kem/v1/account/password` gated on 2+ PRF passkeys
//!    and a current Recovery Kit.

#![allow(clippy::unwrap_used)]

mod common;
#[path = "../../kemlock-app/tests/passkey_fakes/mod.rs"]
mod passkey_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::fakes::profile::FakeProfile;
use common::{
    App, Client, PASSWORD, Reply, Req, Session, b64, on_opaque2, opaque2_public, opaque2_reauth,
    password_proof, register_and_sign_in, test_device, totp_now, unb64,
};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{profile_router, resilience_router};
use kemlock_app::admin::StrongSignIn;
use kemlock_app::devices::pq_proof::Purpose;
use kemlock_app::notices::{BoxFuture, Notice, Outbox};
use kemlock_app::passkeys::PasskeyRepo;
use kemlock_app::ports::{
    Clock, DeviceRepo, PasswordAuth, SecretSeal, StoreError, TwoFactor, TwoFactorMethod,
    TwoFactorRepo, UserRepo,
};
use kemlock_app::profile::ProfileRepo;
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_app::register::WRAPPED_ROOT_KEY_LEN;
use kemlock_crypto::keys::RootKey;
use kemlock_crypto::password_wrap::{auth_secret_v2, open_v2, seal_v2};
use kemlock_crypto::sign_in::{device_mac, identity_mac, move_key, record_mac};
use kemlock_crypto::sk1::ClientSecretKey;
use kemlock_crypto::{kx1, opaque2};
use kemlock_domain::{
    Email, EmailChange, KdfParams, Passkey, PasskeyId, PrfWrap, RecoveryKit, User, UserId,
    UserResilience,
};
use passkey_fakes::FakePasskeys;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use uuid::Uuid;

fn next_peer() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    SocketAddr::from(([10, 9, (n >> 8) as u8, (n & 0xff) as u8], 6000))
}

#[derive(Clone)]
struct ResilienceRepos {
    passkeys: FakePasskeys,
    kits: Arc<Mutex<HashMap<UserId, RecoveryKit>>>,
    profile: FakeProfile,
}

impl ResilienceRepos {
    fn over(store: &common::fakes::FakeStore) -> Self {
        ResilienceRepos {
            passkeys: FakePasskeys::default(),
            kits: Arc::default(),
            profile: FakeProfile::over(store),
        }
    }
}

impl ProfileRepo for ResilienceRepos {
    async fn has_sso_identity(&self, user: UserId) -> Result<bool, StoreError> {
        self.profile.has_sso_identity(user).await
    }
    async fn put_email_change(&self, change: &EmailChange) -> Result<(), StoreError> {
        self.profile.put_email_change(change).await
    }
    async fn put_email_change_for(
        &self,
        before: &User,
        change: &EmailChange,
    ) -> Result<bool, StoreError> {
        self.profile.put_email_change_for(before, change).await
    }
    async fn email_change_of(&self, user: UserId) -> Result<Option<EmailChange>, StoreError> {
        self.profile.email_change_of(user).await
    }
    async fn email_change_by_token(
        &self,
        token_hash: [u8; 32],
    ) -> Result<Option<EmailChange>, StoreError> {
        self.profile.email_change_by_token(token_hash).await
    }
    async fn set_name(&self, user: UserId, name: Option<&str>) -> Result<bool, StoreError> {
        self.profile.set_name(user, name).await
    }
    async fn remove_email_change(&self, user: UserId) -> Result<(), StoreError> {
        self.profile.remove_email_change(user).await
    }
    async fn replace_credentials(&self, before: &User, after: &User) -> Result<bool, StoreError> {
        self.profile.replace_credentials(before, after).await
    }
    async fn replace_credentials_and_resilience(
        &self,
        before: &User,
        after: &User,
        resilience: UserResilience,
        copy: &kemlock_domain::CopyChange,
    ) -> Result<bool, StoreError> {
        self.profile
            .replace_credentials_and_resilience(before, after, resilience, copy)
            .await
    }
    async fn rekey_credentials(
        &self,
        before: &User,
        after: &User,
        resilience: UserResilience,
    ) -> Result<bool, StoreError> {
        self.profile
            .rekey_credentials(before, after, resilience)
            .await
    }
    async fn apply_email_change(
        &self,
        change: &EmailChange,
        before: &User,
        after: &User,
    ) -> Result<bool, StoreError> {
        self.profile.apply_email_change(change, before, after).await
    }
}

impl PasskeyRepo for ResilienceRepos {
    async fn passkeys_of(&self, user: UserId) -> Result<Vec<Passkey>, StoreError> {
        self.passkeys.passkeys_of(user).await
    }
    async fn passkey_by_credential(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<Passkey>, StoreError> {
        self.passkeys.passkey_by_credential(credential_id).await
    }
    async fn insert_passkey(&self, passkey: &Passkey) -> Result<(), StoreError> {
        self.passkeys.insert_passkey(passkey).await
    }
    async fn rename_passkey(
        &self,
        user: UserId,
        id: PasskeyId,
        name: &str,
    ) -> Result<(), StoreError> {
        self.passkeys.rename_passkey(user, id, name).await
    }
    async fn delete_passkey(&self, user: UserId, id: PasskeyId) -> Result<(), StoreError> {
        self.passkeys.delete_passkey(user, id).await
    }
    async fn record_passkey_use(
        &self,
        id: PasskeyId,
        credential: &[u8],
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.passkeys.record_passkey_use(id, credential, at).await
    }
    async fn set_passkey_wrap(
        &self,
        user: UserId,
        id: PasskeyId,
        wrap: Option<&PrfWrap>,
    ) -> Result<(), StoreError> {
        self.passkeys.set_passkey_wrap(user, id, wrap).await
    }
    async fn set_passkey_wrap_if_unset(
        &self,
        user: UserId,
        id: PasskeyId,
        wrap: &PrfWrap,
    ) -> Result<bool, StoreError> {
        self.passkeys
            .set_passkey_wrap_if_unset(user, id, wrap)
            .await
    }
}

impl RecoveryKitRepo for ResilienceRepos {
    async fn recovery_kit(&self, user: UserId) -> Result<Option<RecoveryKit>, StoreError> {
        Ok(self.kits.lock().expect("kits lock").get(&user).cloned())
    }
    async fn insert_recovery_kit(
        &self,
        user: UserId,
        kit: &RecoveryKit,
    ) -> Result<bool, StoreError> {
        let mut g = self.kits.lock().expect("kits lock");
        if g.contains_key(&user) {
            return Ok(false);
        }
        g.insert(user, kit.clone());
        Ok(true)
    }
    async fn replace_recovery_kit(
        &self,
        user: UserId,
        kit: &RecoveryKit,
    ) -> Result<bool, StoreError> {
        Ok(self
            .kits
            .lock()
            .expect("kits lock")
            .insert(user, kit.clone())
            .is_some())
    }
    async fn remove_recovery_kit(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self.kits.lock().expect("kits lock").remove(&user).is_some())
    }
}

struct Rig {
    app: App,
    router: Router,
    repos: ResilienceRepos,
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

impl Mailbox {
    /// Whether `to` was told that the sign-in record of the account changed, with the other
    /// devices signed out.
    fn told_password_changed(&self, to: &str) -> bool {
        self.0.lock().expect("the lock").iter().any(|notice| {
            matches!(notice, Notice::PasswordChanged(n)
                if n.to.as_str() == to && n.others_signed_out)
        })
    }
}

fn rig() -> Rig {
    rig_over(App::new(true))
}

fn rig_over(app: App) -> Rig {
    let repos = ResilienceRepos::over(&app.store);
    let router = app
        .router
        .clone()
        .merge(profile_router(app.api.clone(), repos.profile.clone()))
        .merge(resilience_router(app.api.clone(), repos.clone()));
    Rig { app, router, repos }
}

impl Rig {
    fn client(&self) -> Client {
        let mut c = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        c.peer = Some(next_peer());
        c
    }

    async fn authed(
        &self,
        client: &Client,
        session: &Session,
        method: &str,
        uri: &str,
        body: Option<Value>,
    ) -> Reply {
        client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(session.access_token.as_str()),
                    body,
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await
    }

    async fn reauth(&self, client: &Client, email: &str, secret: &[u8]) -> (String, String) {
        let (state, request) =
            kemlock_crypto::opaque::client_login_start(secret).expect("login start");
        let started = client
            .send(
                "POST",
                "/kem/v1/auth/opaque/start",
                Req {
                    body: Some(json!({"email": email, "request": b64(&request)})),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let j = started.json();
        let response = unb64(j["response"].as_str().expect("response"));
        let (finalization, _sk, _ek) =
            kemlock_crypto::opaque::client_login_finish(state, secret, &response)
                .expect("login finish");
        (
            j["loginState"].as_str().expect("loginState").to_owned(),
            b64(&finalization),
        )
    }

    async fn sign_in_with_secret(
        &self,
        client: &Client,
        email: &str,
        secret: &[u8],
        device: Value,
    ) -> Option<(Reply, [u8; 64])> {
        let (state, request) =
            kemlock_crypto::opaque::client_login_start(secret).expect("login start");
        let started = client
            .send(
                "POST",
                "/kem/v1/auth/opaque/start",
                Req {
                    body: Some(json!({"email": email, "request": b64(&request)})),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK);
        let j = started.json();
        let response = unb64(j["response"].as_str().expect("response"));
        let (finalization, _sk, export_key) =
            kemlock_crypto::opaque::client_login_finish(state, secret, &response).ok()?;
        let reply = client
            .send(
                "POST",
                "/kem/v1/auth/opaque/finish",
                Req {
                    body: Some(json!({
                        "email": email,
                        "loginState": j["loginState"],
                        "finalization": b64(&finalization),
                        "device": device,
                    })),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        let mut ek = [0u8; 64];
        ek.copy_from_slice(export_key.as_slice());
        Some((reply, ek))
    }
}

fn default_kdf_json(salt: &[u8; 16]) -> Value {
    let d = KdfParams::new_account(*salt);
    json!({
        "memoryKib": d.memory_kib,
        "iterations": d.iterations,
        "parallelism": d.parallelism,
        "salt": b64(salt),
    })
}

#[tokio::test]
async fn v2_signup_prelogin_anti_enumeration_and_require_2skd() {
    let rig = rig();
    let client = rig.client();

    // 1. Prelogin answers every address alike, whatever the account or the server's policy.
    let pre_unknown = client
        .post(
            "/kem/v1/auth/prelogin",
            json!({"email": "ghost@example.org"}),
        )
        .await;
    assert_eq!(pre_unknown.status, StatusCode::OK);
    let pj = pre_unknown.json();
    assert_eq!(pj["secretKeyVersion"], 0);
    assert_eq!(pj["opaqueEpoch"], 1);

    // 2. Existing v1 account returns secretKeyVersion = 0.
    let _v1_session = register_and_sign_in(&client, "v1@example.org").await;
    let pre_v1 = client
        .post("/kem/v1/auth/prelogin", json!({"email": "v1@example.org"}))
        .await;
    assert_eq!(pre_v1.json()["secretKeyVersion"], 0);

    // 3. Enforce require_2skd: prelogin answers as before, and v1 registration
    //    (secretKeyVersion = 0) is rejected.
    rig.app.api.live.set_require_2skd(true);
    let pre_unknown_strict = client
        .post(
            "/kem/v1/auth/prelogin",
            json!({"email": "ghost@example.org"}),
        )
        .await;
    assert_eq!(pre_unknown_strict.json()["secretKeyVersion"], 0);
    let (reg_state_v1, reg_req_v1) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("reg start");
    let start_v1 = client
        .post(
            "/kem/v1/accounts/register/start",
            json!({"email": "refused@example.org", "request": b64(&reg_req_v1)}),
        )
        .await
        .json();
    let uid_refused = UserId::random();
    let (upload_v1, _) = kemlock_crypto::opaque::client_registration_finish(
        reg_state_v1,
        &PASSWORD,
        &unb64(start_v1["response"].as_str().unwrap()),
    )
    .unwrap();
    let (bundle_ref, sig_ref) = common::fakes::bundle_and_signature(uid_refused);
    let refused = client
        .post(
            "/kem/v1/accounts/register/finish",
            json!({
                "userId": uid_refused.to_string(),
                "email": "refused@example.org",
                "name": "Refused",
                "upload": b64(&upload_v1),
                "kdf": default_kdf_json(&[3u8; 16]),
                "wrappedRootKey": b64(&[0xaa; WRAPPED_ROOT_KEY_LEN]),
                "publicBundle": b64(&bundle_ref),
                "bundleSignature": b64(&sig_ref),
                "sealedPrivateKeys": b64(&[0xbb; 64]),
                "secretKeyVersion": 0,
            }),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.json()["type"],
        "urn:kemlock:problem:secret-key-required"
    );

    // 4. Register a real v2 (2SKD) account with sk1 + auth_secret_v2 + seal_v2.
    let sk = ClientSecretKey::generate();
    let salt = [4u8; 16];
    let auth_sec: [u8; 32] = *auth_secret_v2(&PASSWORD, sk.as_bytes(), &salt).expect("auth v2");
    let (reg_state, reg_req) =
        kemlock_crypto::opaque::client_registration_start(&auth_sec).expect("reg start");
    let started = client
        .post(
            "/kem/v1/accounts/register/start",
            json!({"email": "ada@example.org", "request": b64(&reg_req)}),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK);
    let sj = started.json();
    let user = UserId::random();
    let (upload, export_key) = kemlock_crypto::opaque::client_registration_finish(
        reg_state,
        &auth_sec,
        &unb64(sj["response"].as_str().unwrap()),
    )
    .expect("reg finish");
    let root = RootKey::generate();
    let wrapped = seal_v2(
        &PASSWORD,
        sk.as_bytes(),
        &export_key,
        &root,
        user.0.as_bytes(),
        1,
    )
    .expect("seal v2");
    let (bundle, sig) = common::fakes::bundle_and_signature(user);
    let finished = client
        .post(
            "/kem/v1/accounts/register/finish",
            json!({
                "userId": user.to_string(),
                "email": "ada@example.org",
                "name": "Ada",
                "upload": b64(&upload),
                "kdf": default_kdf_json(&salt),
                "wrappedRootKey": b64(&wrapped),
                "publicBundle": b64(&bundle),
                "bundleSignature": b64(&sig),
                "sealedPrivateKeys": b64(&[0xcc; 64]),
                "secretKeyVersion": 2,
            }),
        )
        .await;
    assert_eq!(
        finished.status,
        StatusCode::CREATED,
        "{:?}",
        finished.json()
    );

    // Prelogin does not say that the account has a Secret Key: it answers like any other.
    let pre_ada = client
        .post("/kem/v1/auth/prelogin", json!({"email": "ada@example.org"}))
        .await
        .json();
    assert_eq!(pre_ada["secretKeyVersion"], 0);
    assert_eq!(pre_ada["authProtocolVersion"], 1);

    // Bare master key without Secret Key cannot complete OPAQUE login!
    let wrong = rig
        .sign_in_with_secret(&client, "ada@example.org", &PASSWORD, test_device())
        .await;
    assert!(
        wrong.is_none() || wrong.unwrap().0.status == StatusCode::UNAUTHORIZED,
        "password without sk1 must fail OPAQUE"
    );

    // Master key + sk1 signs in and unwraps the exact RootKey!
    let (login_reply, login_ek) = rig
        .sign_in_with_secret(&client, "ada@example.org", &auth_sec, test_device())
        .await
        .expect("v2 OPAQUE completes");
    assert_eq!(login_reply.status, StatusCode::OK);
    let session = Session::from_tokens(&login_reply.json()["tokens"]);

    let keys_reply = rig
        .authed(&client, &session, "GET", "/kem/v1/account/keys", None)
        .await;
    assert_eq!(keys_reply.status, StatusCode::OK);
    let fetched_wrap = unb64(keys_reply.json()["wrappedRootKey"].as_str().unwrap());
    let opened = open_v2(
        &PASSWORD,
        sk.as_bytes(),
        &login_ek,
        &fetched_wrap,
        user.0.as_bytes(),
        1,
    )
    .expect("open v2");
    assert_eq!(opened.as_bytes(), root.as_bytes());
}

#[tokio::test]
async fn password_change_upgrades_v1_to_v2_and_refuses_downgrade() {
    let rig = rig();
    let client = rig.client();
    let session = register_and_sign_in(&client, "up@example.org").await;

    // Profile starts at secretKeyVersion = 0.
    let prof0 = rig
        .authed(&client, &session, "GET", "/kem/v1/account/profile", None)
        .await
        .json();
    assert_eq!(prof0["secretKeyVersion"], 0);

    // Upgrade v1 -> v2 via PUT /kem/v1/account/password with secretKeyVersion = 1.
    let sk = ClientSecretKey::generate();
    let new_salt = [5u8; 16];
    let new_auth: [u8; 32] =
        *auth_secret_v2(&[7u8; 32], sk.as_bytes(), &new_salt).expect("auth v2");
    let (reg_state, reg_req) =
        kemlock_crypto::opaque::client_registration_start(&new_auth).unwrap();
    let cred_start = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&reg_req)})),
        )
        .await
        .json();
    let (upload, _) = kemlock_crypto::opaque::client_registration_finish(
        reg_state,
        &new_auth,
        &unb64(cred_start["response"].as_str().unwrap()),
    )
    .unwrap();
    let (login_state, finalization) = rig.reauth(&client, "up@example.org", &PASSWORD).await;
    let upgraded = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "kdf": default_kdf_json(&new_salt),
                "wrappedRootKey": b64(&[0xdd; WRAPPED_ROOT_KEY_LEN]),
                "ticket": cred_start["ticket"],
                "signOutOthers": false,
                "secretKeyVersion": 1,
            })),
        )
        .await;
    assert_eq!(upgraded.status, StatusCode::OK, "{:?}", upgraded.json());

    let prof1 = rig
        .authed(&client, &session, "GET", "/kem/v1/account/profile", None)
        .await
        .json();
    assert_eq!(prof1["secretKeyVersion"], 1);

    // Attempt 1 -> 0 downgrade is refused with 400!
    let (reg_state2, reg_req2) =
        kemlock_crypto::opaque::client_registration_start(&[8u8; 32]).unwrap();
    let cred_start2 = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&reg_req2)})),
        )
        .await
        .json();
    let (upload2, _) = kemlock_crypto::opaque::client_registration_finish(
        reg_state2,
        &[8u8; 32],
        &unb64(cred_start2["response"].as_str().unwrap()),
    )
    .unwrap();
    let (ls2, fin2) = rig.reauth(&client, "up@example.org", &new_auth).await;
    let downgrade = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": ls2,
                "finalization": fin2,
                "upload": b64(&upload2),
                "kdf": default_kdf_json(&[6u8; 16]),
                "wrappedRootKey": b64(&[0xee; WRAPPED_ROOT_KEY_LEN]),
                "ticket": cred_start2["ticket"],
                "signOutOthers": false,
                "secretKeyVersion": 0,
            })),
        )
        .await;
    assert_eq!(downgrade.status, StatusCode::BAD_REQUEST);
}

async fn account_keys(rig: &Rig, client: &Client, session: &Session) -> Value {
    rig.authed(client, session, "GET", "/kem/v1/account/keys", None)
        .await
        .json()
}

#[tokio::test]
async fn a_secret_key_copy_is_stored_with_the_password_and_replaced_only_with_it() {
    let rig = rig();
    let client = rig.client();
    let email = "copy@example.org";
    let session = register_and_sign_in(&client, email).await;
    let copy_of = |byte: u8| b64(&[byte; 60]);

    // An account with a password and no Secret Key takes none on its own.
    let refused = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/secret-key",
            Some(json!({"sealedSecretKey": copy_of(1), "keyVersion": 1})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(
        account_keys(&rig, &client, &session)
            .await
            .get("sealedSecretKey")
            .is_none()
    );

    // The password change that adds one brings the copy.
    let sk = ClientSecretKey::generate();
    let salt = [5u8; 16];
    let auth: [u8; 32] = *auth_secret_v2(&[7u8; 32], sk.as_bytes(), &salt).expect("auth v2");
    let (state, request) = kemlock_crypto::opaque::client_registration_start(&auth).unwrap();
    let started = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request)})),
        )
        .await
        .json();
    let (upload, _) = kemlock_crypto::opaque::client_registration_finish(
        state,
        &auth,
        &unb64(started["response"].as_str().unwrap()),
    )
    .unwrap();
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let changed = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "kdf": default_kdf_json(&salt),
                "wrappedRootKey": b64(&[0xdd; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
                "signOutOthers": false,
                "secretKeyVersion": 2,
                "sealedSecretKey": copy_of(2),
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.json());
    assert_eq!(
        account_keys(&rig, &client, &session).await["sealedSecretKey"],
        copy_of(2)
    );

    // A session alone doesn't replace it; the password does.
    let alone = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/secret-key",
            Some(json!({"sealedSecretKey": copy_of(3), "keyVersion": 1})),
        )
        .await;
    assert_eq!(alone.status, StatusCode::FORBIDDEN, "{:?}", alone.json());
    assert_eq!(alone.json()["type"], "urn:kemlock:problem:proof-required");
    assert_eq!(
        account_keys(&rig, &client, &session).await["sealedSecretKey"],
        copy_of(2)
    );

    let (login_state, finalization) = rig.reauth(&client, email, &auth).await;
    let replaced = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/secret-key",
            Some(json!({
                "sealedSecretKey": copy_of(3),
                "keyVersion": 1,
                "loginState": login_state,
                "finalization": finalization,
            })),
        )
        .await;
    assert_eq!(replaced.status, StatusCode::NO_CONTENT);
    assert_eq!(
        account_keys(&rig, &client, &session).await["sealedSecretKey"],
        copy_of(3)
    );
}

#[tokio::test]
async fn each_rekey_start_counts_as_a_password_guess() {
    let rig = rig();
    let client = rig.client();
    let _initial = register_and_sign_in(&client, "epoch@example.org").await;
    rig.app.crypto.password.rotate_epoch();
    let (login, _) = rig
        .sign_in_with_secret(&client, "epoch@example.org", &PASSWORD, test_device())
        .await
        .expect("epoch 1 login succeeds");
    let session = Session::from_tokens(&login.json()["tokens"]);

    rig.app.api.limits.guesses.set_limit(2);
    let (_, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("rekey start");
    // Guesses are counted per account and address, so every start comes from the same one.
    let peer = next_peer();
    let start = || {
        client.send(
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Req {
                access_token: Some(session.access_token.as_str()),
                body: Some(json!({"request": b64(&request)})),
                peer: Some(peer),
                ..Req::default()
            },
        )
    };
    for n in 1..=2 {
        assert_eq!(start().await.status, StatusCode::OK, "start {n}");
    }
    let limited = start().await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.problem(), "rate-limited");
}

#[tokio::test]
async fn oprf_epoch_rotation_signals_rekey_and_migrates_account_online() {
    let rig = rig();
    let client = rig.client();
    let _initial = register_and_sign_in(&client, "epoch@example.org").await;

    // Rotate server OPRF seed to epoch 2 while epoch 1 stays active-for-verify (retiring).
    let new_epoch = rig.app.crypto.password.rotate_epoch();
    assert_eq!(new_epoch, 2);

    // The account has not re-keyed, and prelogin says of it what it says of an email with none:
    // everything but the salt, which differs from account to account anyway.
    let mut answers = Vec::new();
    for email in ["epoch@example.org", "nobody@example.org"] {
        let mut answer = client
            .post("/kem/v1/auth/prelogin", json!({"email": email}))
            .await
            .json();
        answer.as_object_mut().expect("an object").remove("kdf");
        answers.push(answer);
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0]["opaqueEpoch"], 2);

    // Account registered at epoch 1 still logs in seamlessly and receives rekeyOpaqueEpoch = 2!
    let (login1, _) = rig
        .sign_in_with_secret(&client, "epoch@example.org", &PASSWORD, test_device())
        .await
        .expect("epoch 1 login succeeds");
    assert_eq!(login1.status, StatusCode::OK);
    let lj1 = login1.json();
    assert_eq!(lj1["rekeyOpaqueEpoch"], 2);
    let session = Session::from_tokens(&lj1["tokens"]);

    // Client lazily re-keys OPAQUE record to epoch 2 online!
    let (rk_state, rk_req) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("rekey start");
    let rk_started = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&rk_req)})),
        )
        .await;
    assert_eq!(rk_started.status, StatusCode::OK);
    let rkj = rk_started.json();
    assert_eq!(rkj["epoch"], 2);
    let (rk_upload, _) = kemlock_crypto::opaque::client_registration_finish(
        rk_state,
        &PASSWORD,
        &unb64(rkj["response"].as_str().unwrap()),
    )
    .unwrap();
    let (rk_ls, rk_fin) = rig.reauth(&client, "epoch@example.org", &PASSWORD).await;
    let rk_finished = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": rk_ls,
                "finalization": rk_fin,
                "upload": b64(&rk_upload),
                "wrappedRootKey": b64(&[0x77; WRAPPED_ROOT_KEY_LEN]),
                "ticket": rkj["ticket"],
            })),
        )
        .await;
    assert_eq!(
        rk_finished.status,
        StatusCode::OK,
        "{:?}",
        rk_finished.json()
    );
    assert_eq!(rk_finished.json()["epoch"], 2);

    // Next login runs under epoch 2 with no rekeyOpaqueEpoch hint!
    let (login2, _) = rig
        .sign_in_with_secret(&client, "epoch@example.org", &PASSWORD, test_device())
        .await
        .expect("epoch 2 login succeeds");
    assert_eq!(login2.status, StatusCode::OK);
    assert!(login2.json().get("rekeyOpaqueEpoch").is_none());
}

/// Rotates the server to epoch 2, signs the account in under epoch 1 and asks for the first
/// message of the re-keying: the session, the answer (with the ticket) and the client's upload.
async fn start_rekey(rig: &Rig, client: &Client, email: &str) -> (Session, Value, Vec<u8>) {
    assert_eq!(rig.app.crypto.password.rotate_epoch(), 2);
    let (login, _) = rig
        .sign_in_with_secret(client, email, &PASSWORD, test_device())
        .await
        .expect("the login under epoch 1 succeeds");
    assert_eq!(login.status, StatusCode::OK);
    let session = Session::from_tokens(&login.json()["tokens"]);
    let (started, upload) = start_rekey_on(rig, client, &session).await;
    (session, started, upload)
}

/// The first message of the re-keying, for a session that exists already.
async fn start_rekey_on(rig: &Rig, client: &Client, session: &Session) -> (Value, Vec<u8>) {
    let (state, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("registration start");
    let started = rig
        .authed(
            client,
            session,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&request)})),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let (upload, _) = kemlock_crypto::opaque::client_registration_finish(
        state,
        &PASSWORD,
        &unb64(started["response"].as_str().expect("response")),
    )
    .expect("registration finish");
    (started, upload)
}

#[tokio::test]
async fn rekeying_the_opaque_record_needs_the_password_proved_again() {
    let mailbox = Mailbox::default();
    let rig = rig_over(App::mailing(true, Arc::new(mailbox.clone())));
    let client = rig.client();
    let email = "rekey-proof@example.org";
    let _first = register_and_sign_in(&client, email).await;
    let (session, started, upload) = start_rekey(&rig, &client, email).await;
    let before = rig.app.store.user_by_email(email).expect("the account");

    // A stolen session alone (no login state, no finalization) changes nothing.
    let stolen = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "upload": b64(&upload),
                "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
            })),
        )
        .await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST);
    let untouched = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(untouched.opaque_record, before.opaque_record);
    assert_eq!(untouched.wrapped_root_key, before.wrapped_root_key);
    assert_eq!(untouched.security_stamp, before.security_stamp);

    // A change of address asked for before is pending; re-keying drops it so an older-epoch record
    // cannot later overwrite the re-keyed one.
    let user = rig.app.store.user_by_email(email).expect("the account").id;
    let pending = EmailChange {
        user,
        email: Email::parse("new-rekey-proof@example.org").expect("an address"),
        token_hash: [7; 32],
        opaque_record: vec![1],
        kdf: before.kdf.clone(),
        wrapped_root_key: vec![2],
        key_version: 1,
        opaque_epoch: Some(1),
        auth_protocol_version: Some(1),
        secret_key_version: Some(0),
        sealed_secret_key: None,
        requested_at: OffsetDateTime::now_utc(),
        expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
    };
    rig.repos
        .profile
        .put_email_change(&pending)
        .await
        .expect("a pending change");

    // With the password proved again it goes through and ends the other sessions.
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let body = json!({
        "loginState": login_state,
        "finalization": finalization,
        "upload": b64(&upload),
        "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
        "ticket": started["ticket"],
    });
    let done = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body.clone()),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.json());
    assert_eq!(done.json()["epoch"], 2);
    let after = rig.app.store.user_by_email(email).expect("the account");
    assert_ne!(after.security_stamp, before.security_stamp);
    assert_eq!(after.wrapped_root_key, vec![0x66; WRAPPED_ROOT_KEY_LEN]);
    // Nothing says the password changed: it did not. The pending change of address is dropped.
    assert!(!mailbox.told_password_changed(email));
    assert!(rig.repos.profile.pending(user).is_none());
    assert!(
        rig.app
            .store
            .events()
            .iter()
            .any(|event| event.action == "account.opaque_epoch_rekeyed")
    );
    let old = rig
        .authed(&client, &session, "GET", "/kem/v1/account/profile", None)
        .await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let fresh = Session::from_tokens(&done.json()["tokens"]);
    let new = rig
        .authed(&client, &fresh, "GET", "/kem/v1/account/profile", None)
        .await;
    assert_eq!(new.status, StatusCode::OK);

    // The login state was spent: the same request again changes nothing more.
    let again = rig
        .authed(
            &client,
            &fresh,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body),
        )
        .await;
    assert_ne!(again.status, StatusCode::OK);
    assert_eq!(
        rig.app
            .store
            .user_by_email(email)
            .expect("the account")
            .security_stamp,
        after.security_stamp
    );
}

#[tokio::test]
async fn rekeying_the_opaque_record_with_a_second_step_on_asks_its_proof_too() {
    const TOTP_SECRET: &[u8] = b"12345678901234567890";
    const TOTP_SECRET_BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    let rig = rig();
    let client = rig.client();
    let email = "rekey-step@example.org";
    let session = register_and_sign_in(&client, email).await;
    assert_eq!(rig.app.crypto.password.rotate_epoch(), 2);
    let (started, upload) = start_rekey_on(&rig, &client, &session).await;
    let before = rig.app.store.user_by_email(email).expect("the account");
    rig.app
        .store
        .put(&TwoFactor {
            user: before.id,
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

    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let mut body = json!({
        "loginState": login_state,
        "finalization": finalization,
        "upload": b64(&upload),
        "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
        "ticket": started["ticket"],
    });
    // The password alone is not enough: refused before the password is spent, nothing written.
    let bare = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body.clone()),
        )
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    let untouched = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(untouched.opaque_record, before.opaque_record);
    assert_eq!(untouched.security_stamp, before.security_stamp);

    // With the code of the authenticator app beside the password it goes through.
    body["proof"] = json!(common::totp_now(&rig.app, TOTP_SECRET_BASE32));
    let done = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(body),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{:?}", done.json());
    assert_ne!(
        rig.app
            .store
            .user_by_email(email)
            .expect("the account")
            .security_stamp,
        before.security_stamp
    );
}

#[tokio::test]
async fn rekeying_a_record_that_is_under_the_active_epoch_is_refused() {
    let rig = rig();
    let client = rig.client();
    let email = "rekey-current@example.org";
    let session = register_and_sign_in(&client, email).await;
    let before = rig.app.store.user_by_email(email).expect("the account");

    let (_state, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("registration start");
    let started = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&request)})),
        )
        .await;
    assert_eq!(started.status, StatusCode::CONFLICT);
    assert_eq!(started.problem(), "opaque-epoch-current");

    let finished = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": b64(&[1u8; 8]),
                "finalization": b64(&[2u8; 8]),
                "upload": b64(&[3u8; 8]),
                "wrappedRootKey": b64(&[0x55; WRAPPED_ROOT_KEY_LEN]),
                "ticket": b64(&[4u8; 8]),
            })),
        )
        .await;
    assert_eq!(finished.status, StatusCode::CONFLICT);
    assert_eq!(finished.problem(), "opaque-epoch-current");
    let after = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(after.security_stamp, before.security_stamp);
    assert_eq!(after.wrapped_root_key, before.wrapped_root_key);
}

#[tokio::test]
async fn rekeying_the_opaque_record_loses_to_a_write_made_meanwhile() {
    let rig = rig();
    let client = rig.client();
    let email = "rekey-race@example.org";
    let _first = register_and_sign_in(&client, email).await;
    let (session, started, upload) = start_rekey(&rig, &client, email).await;
    let before = rig.app.store.user_by_email(email).expect("the account");

    // Another request writes the account between the read and the write.
    rig.repos.profile.interfere_once();
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let lost = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
            })),
        )
        .await;
    assert_eq!(lost.status, StatusCode::CONFLICT);
    assert_eq!(lost.problem(), "account-changed");
    let after = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(after.opaque_record, before.opaque_record);
    assert_eq!(after.wrapped_root_key, before.wrapped_root_key);
}

#[tokio::test]
async fn web_vault_policy_blocks_kemlock_web_globally_and_per_account() {
    let rig = rig();
    let client = rig.client();
    let session = register_and_sign_in(&client, "web@example.org").await;

    // 1. Global allow_web_vault = false blocks kemlock-web, leaves kemlock-cli open.
    rig.app.api.live.set_allow_web_vault(false);
    let (web_try, _) = rig
        .sign_in_with_secret(
            &client,
            "web@example.org",
            &PASSWORD,
            json!({"name": "Browser", "kind": "kemlock-web"}),
        )
        .await
        .unwrap();
    assert_eq!(web_try.status, StatusCode::FORBIDDEN);
    assert_eq!(
        web_try.json()["type"],
        "urn:kemlock:problem:web-vault-disabled"
    );

    let (cli_try, _) = rig
        .sign_in_with_secret(&client, "web@example.org", &PASSWORD, test_device())
        .await
        .unwrap();
    assert_eq!(cli_try.status, StatusCode::OK);

    // 2. Restore global allow_web_vault, then disable per-account via PATCH /kem/v1/account/profile.
    rig.app.api.live.set_allow_web_vault(true);
    let patched = rig
        .authed(
            &client,
            &session,
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"allowWebVault": false})),
        )
        .await;
    assert_eq!(patched.status, StatusCode::OK, "{:?}", patched.json());
    assert_eq!(patched.json()["allowWebVault"], false);

    let (web_try2, _) = rig
        .sign_in_with_secret(
            &client,
            "web@example.org",
            &PASSWORD,
            json!({"name": "Browser", "kind": "kemlock-web"}),
        )
        .await
        .unwrap();
    assert_eq!(web_try2.status, StatusCode::FORBIDDEN);

    // Turning it back on takes more than the session.
    let back = rig
        .authed(
            &client,
            &session,
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"allowWebVault": true})),
        )
        .await;
    assert_eq!(back.status, StatusCode::FORBIDDEN, "{:?}", back.json());
    assert_eq!(back.json()["type"], "urn:kemlock:problem:proof-required");

    // With the master password it goes on, and the web vault signs in again.
    let proof = common::password_proof(&client, "web@example.org").await;
    let on = rig
        .authed(
            &client,
            &session,
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"allowWebVault": true, "proof": proof})),
        )
        .await;
    assert_eq!(on.status, StatusCode::OK, "{:?}", on.json());
    assert_eq!(on.json()["allowWebVault"], true);
    let (web_again, _) = rig
        .sign_in_with_secret(
            &client,
            "web@example.org",
            &PASSWORD,
            json!({"name": "Browser", "kind": "kemlock-web"}),
        )
        .await
        .unwrap();
    assert_eq!(web_again.status, StatusCode::OK, "{:?}", web_again.json());
}

#[tokio::test]
async fn passwordless_account_requires_two_prf_passkeys_and_current_recovery_kit() {
    let rig = rig();
    let client = rig.client();
    let session = register_and_sign_in(&client, "prf@example.org").await;
    let user_id = UserId(session.user_id.parse().unwrap());

    // Without 2 PRF passkeys + Recovery Kit, DELETE /kem/v1/account/password returns 409!
    let (ls0, fin0) = rig.reauth(&client, "prf@example.org", &PASSWORD).await;
    let blocked = rig
        .authed(
            &client,
            &session,
            "DELETE",
            "/kem/v1/account/password",
            Some(json!({"loginState": ls0, "finalization": fin0})),
        )
        .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    assert_eq!(
        blocked.json()["type"],
        "urn:kemlock:problem:passwordless-not-ready"
    );

    // Enrol 2 PRF passkeys at key_version = 1 + a RecoveryKit at key_version = 1.
    for (name, cred) in [("YubiKey A", b"cred-a"), ("YubiKey B", b"cred-b")] {
        rig.repos.passkeys.insert_for_test(user_id, name, cred);
    }
    let pks = rig.repos.passkeys.of(user_id);
    for pk in &pks {
        rig.repos
            .passkeys
            .set_passkey_wrap(
                user_id,
                pk.id,
                Some(&PrfWrap {
                    wrapped_key: vec![0x55; WRAPPED_ROOT_KEY_LEN],
                    key_version: 1,
                    version: 2,
                }),
            )
            .await
            .unwrap();
    }
    rig.repos
        .insert_recovery_kit(
            user_id,
            &RecoveryKit {
                kit_id: "ABCD2345".to_owned(),
                wrapped_key: vec![0x66; 92],
                key_version: 1,
                created_at: rig.app.clock.now(),
            },
        )
        .await
        .unwrap();

    // Now DELETE /kem/v1/account/password succeeds!
    let (ls1, fin1) = rig.reauth(&client, "prf@example.org", &PASSWORD).await;
    let removed = rig
        .authed(
            &client,
            &session,
            "DELETE",
            "/kem/v1/account/password",
            Some(json!({"loginState": ls1, "finalization": fin1})),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{:?}", removed.json());
    let new_session = Session::from_tokens(&removed.json()["tokens"]);

    // Profile now reports hasPassword = false.
    let prof = rig
        .authed(
            &client,
            &new_session,
            "GET",
            "/kem/v1/account/profile",
            None,
        )
        .await
        .json();
    assert_eq!(prof["hasPassword"], false);
}

#[tokio::test]
async fn no_account_is_made_with_opaque2_or_moved_to_it() {
    let rig = rig();
    let client = rig.client();
    for path in [
        "/kem/v2/auth/register/start",
        "/kem/v2/auth/register/finish",
    ] {
        let refused = client.post(path, json!({"email": "pq@example.org"})).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(
            refused.json()["type"],
            "urn:kemlock:problem:opaque2-not-offered",
            "{path}"
        );
    }
    let session = register_and_sign_in(&client, "v1@example.org").await;
    let refused = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&[0u8; 32]), "authProtocolVersion": 2})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.json()["type"],
        "urn:kemlock:problem:opaque2-not-offered"
    );
}

#[tokio::test]
async fn opaque2_sk2_sig2_registration_login_upgrade_downgrade_and_epoch_rotation() {
    use kemlock_crypto::{
        bundle::Bundle,
        opaque2::{LoginStartMsg, RegistrationStartMsg, verify_server_kx1_public},
        password_wrap::{auth_secret_v3, open_v3, seal_v3},
        sig2,
        sk2::ClientSecretKeyV2,
    };

    let rig = rig();
    let client = rig.client();
    rig.app
        .api
        .live
        .set_strong_sign_in(StrongSignIn::NewAccounts);

    // 1. Fetch server sig2 identity key from /kem/v1/config and prelogin for a new account.
    let cfg = client.get("/kem/v1/config").await.json();
    let srv_id_pk = sig2::PublicKey::from_bytes(&unb64(
        cfg["opaque2IdentityKey"]
            .as_str()
            .expect("opaque2IdentityKey"),
    ))
    .expect("valid sig2 pk");

    let email = "pq@example.org";
    let pre = client
        .post("/kem/v1/auth/prelogin", json!({"email": email}))
        .await
        .json();
    // What a real account registered by any client says, so it doesn't tell them apart.
    assert_eq!(pre["authProtocolVersion"], 1);
    assert_eq!(pre["oprfSuite"], 1);
    let epoch = pre["opaqueEpoch"].as_u64().unwrap() as u32;
    let srv_kx1_pk = kx1::PublicKey::from_bytes(&unb64(
        pre["serverKx1Public"].as_str().expect("serverKx1Public"),
    ))
    .unwrap();
    let srv_kx1_sig = unb64(pre["serverKx1Sig"].as_str().expect("serverKx1Sig"));
    verify_server_kx1_public(epoch, &srv_kx1_pk, &srv_kx1_sig, &srv_id_pk)
        .expect("serverKx1Sig verifies under server sig2 identity key");

    // 2. Register a full PQ Category 5 account (`opaque2` + `sk2` + `sig2` Bundle v2) using
    //    decomposed fields on `/kem/v2/auth/register/{start,finish}`.
    let sk2 = ClientSecretKeyV2::generate();
    let salt = [0x12u8; 16];
    let auth_sec: [u8; 32] =
        *auth_secret_v3(&PASSWORD, sk2.as_bytes(), &salt).expect("auth_secret_v3");
    let (reg_state, reg_req_bytes) =
        opaque2::client_registration_start(&auth_sec, email.as_bytes(), epoch, &srv_kx1_pk)
            .expect("opaque2 reg start");
    let reg_msg = RegistrationStartMsg::from_bytes(&reg_req_bytes).unwrap();
    let reg_start = client
        .post(
            "/kem/v2/auth/register/start",
            json!({
                "email": email,
                "epoch": reg_msg.epoch,
                "ctS": b64(&reg_msg.ct_s),
                "sealedOprfReq": b64(&reg_msg.sealed_oprf_req),
            }),
        )
        .await;
    assert_eq!(reg_start.status, StatusCode::OK, "{:?}", reg_start.json());
    let reg_start_json = reg_start.json();
    let (opaque2_record, export_key_reg) = opaque2::client_registration_finish(
        reg_state,
        &auth_sec,
        &unb64(reg_start_json["sealedOprfResp"].as_str().unwrap()),
    )
    .expect("opaque2 reg finish");

    let uid = UserId::random();
    let root_key = RootKey::from_bytes(&[0x7a; 64]);
    let wrapped_root = seal_v3(
        &PASSWORD,
        sk2.as_bytes(),
        &export_key_reg,
        &root_key,
        uid.as_bytes(),
        1,
    )
    .expect("seal_v3");

    let sig2_sk = sig2::SigningKey::from_bytes(&[0x33; 64]);
    let (_, user_kx1_pk) = kx1::generate().unwrap();
    let bundle_v2 = Bundle {
        account_id: *uid.as_bytes(),
        key_version: 1,
        kx1_public: user_kx1_pk,
        sig_public: sig2_sk.public_key().unwrap().into(),
    };
    let bundle_sig = bundle_v2.sign(&sig2_sk).unwrap();
    let bundle_bytes = bundle_v2.to_bytes();
    assert_eq!(bundle_bytes.len(), 4261);
    assert_eq!(bundle_sig.len(), 4691);

    let reg_fin = client
        .post(
            "/kem/v2/auth/register/finish",
            json!({
                "userId": uid.to_string(),
                "email": email,
                "name": "Ada PQ",
                "opaque2Record": b64(&opaque2_record),
                "kdf": default_kdf_json(&salt),
                "wrappedRootKey": b64(&wrapped_root),
                "publicBundle": b64(&bundle_bytes),
                "bundleSignature": b64(&bundle_sig),
                "sealedPrivateKeys": b64(&[0xcc; 189]),
                "secretKeyVersion": 2,
                "sealedSecretKey": b64(&[0x5e; 60]),
            }),
        )
        .await;
    assert_eq!(reg_fin.status, StatusCode::CREATED, "{:?}", reg_fin.json());

    // Prelogin for the registered account answers like any other.
    let pre_after = client
        .post("/kem/v1/auth/prelogin", json!({"email": email}))
        .await
        .json();
    assert_eq!(pre_after["authProtocolVersion"], 1);
    assert_eq!(pre_after["secretKeyVersion"], 0);

    // 3. Anti-downgrade: attempting to log into an `opaque2` account via `/kem/v1/auth/opaque/*`
    //    must fail with 401 Unauthorized (never succeeding or leaking protocol state on start).
    let v1_downgrade = rig
        .sign_in_with_secret(&client, email, &auth_sec, test_device())
        .await;
    assert!(
        v1_downgrade.is_none() || v1_downgrade.unwrap().0.status == StatusCode::UNAUTHORIZED,
        "opaque2 account must not log in via opaque1"
    );

    // 4. Sign in via `/kem/v2/auth/login/{start,finish}` and unwrap root_key with `open_v3`.
    let (login_state, login_req_bytes) =
        opaque2::client_login_start(&auth_sec, email.as_bytes(), epoch, &srv_kx1_pk).unwrap();
    let login_msg = LoginStartMsg::from_bytes(&login_req_bytes).unwrap();
    let l_start = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({
                    "email": email,
                    "epoch": login_msg.epoch,
                    "clientNonce": b64(&login_msg.client_nonce),
                    "ctS": b64(&login_msg.ct_s),
                    "ephCPk": b64(login_msg.eph_c_pk.as_bytes()),
                    "sealedOprfReq": b64(&login_msg.sealed_oprf_req),
                })),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(l_start.status, StatusCode::OK, "{:?}", l_start.json());
    let lsj = l_start.json();
    let (client_mac, session_key, export_key_login) = opaque2::client_login_finish(
        login_state,
        &auth_sec,
        &unb64(lsj["response"].as_str().unwrap()),
    )
    .expect("opaque2 client_login_finish");
    let l_fin = client
        .send(
            "POST",
            "/kem/v2/auth/login/finish",
            Req {
                body: Some(json!({
                    "email": email,
                    "loginStateToken": lsj["loginStateToken"],
                    "clientMac": b64(&client_mac),
                    "deviceMac": b64(&device_mac(&session_key, &client.key.thumbprint())),
                    "device": test_device(),
                })),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(l_fin.status, StatusCode::OK, "{:?}", l_fin.json());
    assert_identity(&l_fin.json()["identity"], 2, &session_key);
    let pq_session = Session::from_tokens(&l_fin.json()["tokens"]);
    let recovered = open_v3(
        &PASSWORD,
        sk2.as_bytes(),
        &export_key_login,
        &wrapped_root,
        uid.as_bytes(),
        1,
    )
    .expect("open_v3");
    assert_eq!(recovered.as_bytes(), root_key.as_bytes());
    // The copy of the Secret Key sent at registration is stored.
    let keys = account_keys(&rig, &client, &pq_session).await;
    assert_eq!(keys["sealedSecretKey"], b64(&[0x5e; 60]));

    // 5. Anti-enumeration on `/kem/v2/auth/login/start` for unknown email: returns identical 3608 B response.
    let (_ghost_state, ghost_req) =
        opaque2::client_login_start(&auth_sec, b"unknown-pq@example.org", epoch, &srv_kx1_pk)
            .unwrap();
    let ghost_start = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({"email": "unknown-pq@example.org", "request": b64(&ghost_req)})),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(ghost_start.status, StatusCode::OK);
    assert_eq!(
        unb64(ghost_start.json()["response"].as_str().unwrap()).len(),
        opaque2::LOGIN_RESPONSE_LEN
    );

    // 6. Server rejects `authProtocolVersion: 2 -> 1` downgrade on `credentials/start` and `PUT /account/password`.
    let (_v1_s, v1_req) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("v1 reg");
    let downgrade_start = rig
        .authed(
            &client,
            &pq_session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({
                "request": b64(&v1_req),
                "authProtocolVersion": 1,
            })),
        )
        .await;
    assert_eq!(downgrade_start.status, StatusCode::BAD_REQUEST);

    // 7. Writing a password never moves an `opaque1` account to `opaque2`, whatever the setting:
    //    only a move right after a sign-in does.
    let legacy = register_and_sign_in(&client, "legacy@example.org").await;
    let (_, up_reg_req) =
        opaque2::client_registration_start(&auth_sec, b"legacy@example.org", epoch, &srv_kx1_pk)
            .unwrap();
    let refused = rig
        .authed(
            &client,
            &legacy,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&up_reg_req), "authProtocolVersion": 2})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused.json()["type"],
        "urn:kemlock:problem:opaque2-not-offered"
    );

    // 8. Rotate epoch (1 -> 2): existing `opaque2` user logs in on epoch 1, is not told to re-key,
    //    and migrates online via `/kem/v1/account/opaque-epoch/{start,finish}`!
    let epoch2 = rig.app.crypto.password.rotate_epoch();
    assert_eq!(epoch2, 2);
    let (ls_old, req_old) =
        opaque2::client_login_start(&auth_sec, email.as_bytes(), 1, &srv_kx1_pk).unwrap();
    let s_old = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({"email": email, "request": b64(&req_old)})),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await
        .json();
    let (mac_old, key_old, _) = opaque2::client_login_finish(
        ls_old,
        &auth_sec,
        &unb64(s_old["response"].as_str().unwrap()),
    )
    .unwrap();
    let f_old = client
        .send(
            "POST",
            "/kem/v2/auth/login/finish",
            Req {
                body: Some(json!({
                    "email": email,
                    "loginStateToken": s_old["loginStateToken"],
                    "clientMac": b64(&mac_old),
                    "deviceMac": b64(&device_mac(&key_old, &client.key.thumbprint())),
                    "device": test_device(),
                })),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await
        .json();
    assert!(
        f_old.get("rekeyOpaqueEpoch").is_none(),
        "only an opaque1 account is re-keyed this way"
    );
    let sess_ep1 = Session::from_tokens(&f_old["tokens"]);

    let (pk2_bytes, sig2_bytes, _) = rig.app.crypto.opaque2_server_key(2).unwrap();
    let srv_kx1_pk2 = kx1::PublicKey::from_bytes(&pk2_bytes).unwrap();
    verify_server_kx1_public(2, &srv_kx1_pk2, &sig2_bytes, &srv_id_pk).unwrap();
    let (rekey_st, rekey_req) =
        opaque2::client_registration_start(&auth_sec, email.as_bytes(), 2, &srv_kx1_pk2).unwrap();
    let rk_start = rig
        .authed(
            &client,
            &sess_ep1,
            "POST",
            "/kem/v1/account/opaque-epoch/start",
            Some(json!({"request": b64(&rekey_req)})),
        )
        .await
        .json();
    assert_eq!(rk_start["epoch"], 2);
    let (rk_rec, rk_exp) = opaque2::client_registration_finish(
        rekey_st,
        &auth_sec,
        &unb64(rk_start["response"].as_str().unwrap()),
    )
    .unwrap();
    let rk_wrapped = seal_v3(
        &PASSWORD,
        sk2.as_bytes(),
        &rk_exp,
        &root_key,
        uid.as_bytes(),
        1,
    )
    .unwrap();
    // The proof of the password is a second login under the epoch the record still has.
    let (re_state, re_req) =
        opaque2::client_login_start(&auth_sec, email.as_bytes(), 1, &srv_kx1_pk).unwrap();
    let re_started = client
        .send(
            "POST",
            "/kem/v2/auth/login/start",
            Req {
                body: Some(json!({"email": email, "request": b64(&re_req)})),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await
        .json();
    let (re_mac, _, _) = opaque2::client_login_finish(
        re_state,
        &auth_sec,
        &unb64(re_started["response"].as_str().unwrap()),
    )
    .unwrap();
    let rk_fin = rig
        .authed(
            &client,
            &sess_ep1,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": re_started["loginStateToken"],
                "finalization": b64(&re_mac),
                "upload": b64(&rk_rec),
                "wrappedRootKey": b64(&rk_wrapped),
                "ticket": rk_start["ticket"],
            })),
        )
        .await;
    assert_eq!(rk_fin.status, StatusCode::OK);
    assert_eq!(rk_fin.json()["epoch"], 2);
}

/// The `identity` of a sign-in's answer proves the server to a client holding `session_key`.
fn assert_identity(identity: &Value, protocol: u8, session_key: &[u8; 64]) {
    let public = unb64(identity["publicKey"].as_str().expect("publicKey"));
    assert_eq!(public.len(), 2624);
    let expected = identity_mac(protocol, session_key, &public).expect("identity mac");
    assert_eq!(unb64(identity["mac"].as_str().expect("mac")), expected);
}

/// A request with no session, from an address of its own.
async fn anonymous(client: &Client, path: &str, body: Value) -> Reply {
    client
        .send(
            "POST",
            path,
            Req {
                body: Some(body),
                peer: Some(next_peer()),
                ..Req::default()
            },
        )
        .await
}

/// Both of these used to answer an error where an unknown address got a normal answer.
#[tokio::test]
async fn the_older_start_endpoint_answers_another_epoch_with_the_stand_in() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v1@example.org").await;
    register_and_sign_in(&client, "v2@example.org").await;
    on_opaque2(&rig.app, "v2@example.org", &PASSWORD, 1).await;
    let active = rig.app.crypto.password.rotate_epoch();

    // `opaque2`, asked under the active epoch for an account that is on the older one.
    let (public, _, _) = rig
        .app
        .crypto
        .opaque2_server_key(active)
        .expect("the active key");
    let public = kx1::PublicKey::from_bytes(&public).expect("a kx1 key");
    for email in ["v2@example.org", "nobody@example.org"] {
        let (_state, request) =
            opaque2::client_login_start(&PASSWORD, email.as_bytes(), active, &public)
                .expect("login start");
        let started = anonymous(
            &client,
            "/kem/v2/auth/login/start",
            json!({"email": email, "request": b64(&request)}),
        )
        .await;
        assert_eq!(started.status, StatusCode::OK, "{email}");
        assert_eq!(
            unb64(started.json()["response"].as_str().expect("response")).len(),
            opaque2::LOGIN_RESPONSE_LEN,
            "{email}"
        );
    }

    // `opaque1`, for an account whose epoch is no longer loaded.
    rig.app.crypto.password.evict_epoch(1);
    let (_state, request) =
        kemlock_crypto::opaque::client_login_start(&PASSWORD).expect("login start");
    for email in ["v1@example.org", "nobody@example.org"] {
        let started = anonymous(
            &client,
            "/kem/v1/auth/opaque/start",
            json!({"email": email, "request": b64(&request)}),
        )
        .await;
        assert_eq!(started.status, StatusCode::OK, "{email}");
        assert_eq!(
            unb64(started.json()["response"].as_str().expect("response")).len(),
            320,
            "{email}"
        );
    }
}

// ---- one sign-in request for both protocols ----

/// One exchange of a combined sign-in that the client could finish.
struct Opened {
    protocol: u8,
    epoch: Option<u32>,
    finalization: Vec<u8>,
    session_key: [u8; 64],
    export_key: [u8; 64],
}

/// The answer of `sign-in/start` and what the client could make of it.
struct Combined {
    body: Value,
    opened: Vec<Opened>,
}

/// One attempt of `sign-in/start`, as the parts of a 3,296-byte login request.
fn attempt_json(request: &[u8]) -> Value {
    let message = opaque2::LoginStartMsg::from_bytes(request).expect("a login request");
    json!({
        "epoch": message.epoch,
        "clientNonce": b64(&message.client_nonce),
        "ctS": b64(&message.ct_s),
        "ephCPk": b64(message.eph_c_pk.as_bytes()),
        "sealedOprfReq": b64(&message.sealed_oprf_req),
    })
}

/// The body of a combined sign-in's first message, as an app sends it: an exchange for each of
/// prelogin's keys and `opaque1` beside them.
async fn combined_request(
    client: &Client,
    email: &str,
    secret: &[u8],
) -> (
    Value,
    kemlock_crypto::opaque::ClientLogin,
    Vec<(u32, opaque2::ClientLogin2)>,
) {
    let pre = anonymous(client, "/kem/v1/auth/prelogin", json!({"email": email}))
        .await
        .json();
    assert_eq!(pre["signIn"], 2);
    let (state1, request1) =
        kemlock_crypto::opaque::client_login_start(secret).expect("login start");
    let mut states = Vec::new();
    let mut attempts = Vec::new();
    for key in pre["serverKeys"].as_array().expect("serverKeys") {
        let epoch = u32::try_from(key["epoch"].as_u64().expect("epoch")).expect("a u32");
        let public =
            kx1::PublicKey::from_bytes(&unb64(key["kx1Public"].as_str().expect("kx1Public")))
                .expect("a kx1 key");
        let (state, request) =
            opaque2::client_login_start(secret, email.as_bytes(), epoch, &public)
                .expect("login start");
        attempts.push(attempt_json(&request));
        states.push((epoch, state));
    }
    let body = json!({"email": email, "opaque1Request": b64(&request1), "attempts": attempts});
    (body, state1, states)
}

async fn combined_start(client: &Client, email: &str, secret: &[u8]) -> Combined {
    let (request, state1, states) = combined_request(client, email, secret).await;
    let started = anonymous(client, "/kem/v2/auth/sign-in/start", request).await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let body = started.json();
    let mut opened = Vec::new();
    let response = unb64(body["opaque1Response"].as_str().expect("opaque1Response"));
    if let Ok((finalization, session_key, export_key)) =
        kemlock_crypto::opaque::client_login_finish(state1, secret, &response)
    {
        opened.push(Opened {
            protocol: 1,
            epoch: None,
            finalization,
            session_key: session_key.as_slice().try_into().expect("64 bytes"),
            export_key: export_key.as_slice().try_into().expect("64 bytes"),
        });
    }
    let answers = body["answers"].as_array().expect("answers");
    assert_eq!(answers.len(), states.len());
    for ((epoch, state), answer) in states.into_iter().zip(answers) {
        assert_eq!(answer["epoch"], epoch, "answers keep the attempts' order");
        let mut response = Vec::new();
        for part in [
            "serverNonce",
            "ctE",
            "ctC",
            "sealedOprfAndEnvelope",
            "serverMac",
        ] {
            response.extend(unb64(answer[part].as_str().expect(part)));
        }
        if let Ok((mac, session_key, export_key)) =
            opaque2::client_login_finish(state, secret, &response)
        {
            opened.push(Opened {
                protocol: 2,
                epoch: Some(epoch),
                finalization: mac.to_vec(),
                session_key: *session_key,
                export_key: *export_key,
            });
        }
    }
    Combined { body, opened }
}

/// The body of `sign-in/finish` for the exchange `opened`, sent with `client`'s key.
fn finish_body(client: &Client, email: &str, login_state: &Value, opened: &Opened) -> Value {
    json!({
        "email": email,
        "loginState": login_state,
        "protocol": opened.protocol,
        "epoch": opened.epoch,
        "finalization": b64(&opened.finalization),
        "deviceMac": b64(&device_mac(&opened.session_key, &client.key.thumbprint())),
        "device": test_device(),
    })
}

async fn combined_finish(client: &Client, body: Value) -> Reply {
    anonymous(client, "/kem/v2/auth/sign-in/finish", body).await
}

/// Signs in through the combined request and checks the server's proof; the one exchange that
/// opened is `(protocol, epoch)`.
async fn signs_in_combined(client: &Client, email: &str, expected: (u8, Option<u32>)) -> Value {
    let started = combined_start(client, email, &PASSWORD).await;
    assert_eq!(started.opened.len(), 1, "{email}");
    let opened = &started.opened[0];
    assert_eq!((opened.protocol, opened.epoch), expected, "{email}");
    let body = finish_body(client, email, &started.body["loginState"], opened);
    let reply = combined_finish(client, body).await;
    assert_eq!(reply.status, StatusCode::OK, "{email}: {:?}", reply.json());
    let body = reply.json();
    assert_eq!(body["status"], "signed_in");
    assert!(body["tokens"]["accessToken"].is_string());
    assert_identity(&body["identity"], opened.protocol, &opened.session_key);
    body
}

#[tokio::test]
async fn an_opaque1_account_signs_in_through_the_combined_request() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v1@example.org").await;
    let signed = signs_in_combined(&client, "v1@example.org", (1, None)).await;
    assert!(signed.get("rekeyOpaqueEpoch").is_none());
    assert!(signed.get("moveGrant").is_none(), "the setting is off");
}

#[tokio::test]
async fn an_opaque2_account_does() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v2@example.org").await;
    on_opaque2(&rig.app, "v2@example.org", &PASSWORD, 1).await;
    signs_in_combined(&client, "v2@example.org", (2, Some(1))).await;
}

#[tokio::test]
async fn after_a_key_renewal_an_account_on_the_old_epoch_still_signs_in() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v1@example.org").await;
    register_and_sign_in(&client, "v2@example.org").await;
    on_opaque2(&rig.app, "v2@example.org", &PASSWORD, 1).await;
    let active = rig.app.crypto.password.rotate_epoch();

    let pre = anonymous(
        &client,
        "/kem/v1/auth/prelogin",
        json!({"email": "v1@example.org"}),
    )
    .await
    .json();
    assert_eq!(pre["opaqueEpoch"], active);
    assert_eq!(pre["serverKeys"][0]["epoch"], active);
    assert_eq!(pre["serverKeys"][1]["epoch"], 1);

    let old = signs_in_combined(&client, "v1@example.org", (1, None)).await;
    assert_eq!(old["rekeyOpaqueEpoch"], active);
    let moved = signs_in_combined(&client, "v2@example.org", (2, Some(1))).await;
    assert!(
        moved.get("rekeyOpaqueEpoch").is_none(),
        "an opaque2 account moves epochs another way"
    );
}

/// What an answer looks like with its values taken away: members, lengths and numbers.
fn shape(value: &Value) -> Value {
    match value {
        Value::String(text) => json!(text.len()),
        Value::Array(items) => items.iter().map(shape).collect(),
        Value::Object(members) => members
            .iter()
            .map(|(name, member)| (name.clone(), shape(member)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
        other => other.clone(),
    }
}

/// An `opaque1` account, an `opaque2` one and an address with no account, of one length.
const THREE_KINDS: [&str; 3] = ["v1@example.org", "v2@example.org", "no@example.org"];

async fn with_the_three_kinds(rig: &Rig, client: &Client) {
    register_and_sign_in(client, THREE_KINDS[0]).await;
    register_and_sign_in(client, THREE_KINDS[1]).await;
    on_opaque2(&rig.app, THREE_KINDS[1], &PASSWORD, 1).await;
}

#[tokio::test]
async fn an_unknown_email_a_v1_and_a_v2_account_get_answers_of_the_same_shape_and_size() {
    let rig = rig();
    let client = rig.client();
    with_the_three_kinds(&rig, &client).await;
    rig.app.crypto.password.rotate_epoch();
    let mut shapes = Vec::new();
    for email in THREE_KINDS {
        let pre = anonymous(&client, "/kem/v1/auth/prelogin", json!({"email": email}))
            .await
            .json();
        let started = combined_start(&client, email, &PASSWORD).await;
        shapes.push((shape(&pre), shape(&started.body)));
    }
    assert_eq!(shapes[0], shapes[1]);
    assert_eq!(shapes[0], shapes[2]);
}

#[tokio::test]
async fn the_same_work_runs_for_every_kind_of_email() {
    let rig = rig();
    let client = rig.client();
    with_the_three_kinds(&rig, &client).await;
    rig.app.crypto.password.rotate_epoch();
    let mut work = Vec::new();
    for email in THREE_KINDS {
        let (request, _, _) = combined_request(&client, email, &PASSWORD).await;
        rig.app.store.take_reads();
        rig.app.crypto.password.take_logins();
        let started = anonymous(&client, "/kem/v2/auth/sign-in/start", request).await;
        assert_eq!(started.status, StatusCode::OK, "{email}");
        // The protocols, without the epochs: an account's own `opaque1` exchange is under its
        // epoch, a stand-in's under the active one.
        let logins: Vec<u8> = rig
            .app
            .crypto
            .password
            .take_logins()
            .into_iter()
            .map(|(protocol, _)| protocol)
            .collect();
        work.push((rig.app.store.take_reads(), logins));
    }
    assert_eq!(work[0].1.len(), 3, "opaque1 and one for each epoch");
    assert_eq!(work[0], work[1]);
    assert_eq!(work[0], work[2]);
}

#[tokio::test]
async fn a_ninth_or_repeated_epoch_is_refused_before_any_work() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v1@example.org").await;
    let (good, _, _) = combined_request(&client, "v1@example.org", &PASSWORD).await;
    let attempt = good["attempts"][0].clone();
    let with = |attempts: Vec<Value>| {
        let mut body = good.clone();
        body["attempts"] = Value::Array(attempts);
        body
    };
    let numbered = |epoch: u32| {
        let mut attempt = attempt.clone();
        attempt["epoch"] = json!(epoch);
        attempt
    };
    let mut short = attempt.clone();
    short["ctS"] = json!(b64(&[0; 1599]));
    let refused = [
        ("none", with(Vec::new())),
        ("repeated", with(vec![attempt.clone(), attempt.clone()])),
        ("zero", with(vec![numbered(0)])),
        ("nine", with((1..=9).map(&numbered).collect())),
        ("short", with(vec![short])),
    ];
    let changed = [
        ("an epoch not offered", with(vec![numbered(2)])),
        ("one too many", with(vec![numbered(1), numbered(2)])),
    ];
    rig.app.store.take_reads();
    rig.app.crypto.password.take_logins();
    for (name, body) in refused {
        let reply = anonymous(&client, "/kem/v2/auth/sign-in/start", body).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(
            reply.json()["type"],
            "urn:kemlock:problem:invalid-request",
            "{name}"
        );
    }
    for (name, body) in changed {
        let reply = anonymous(&client, "/kem/v2/auth/sign-in/start", body).await;
        assert_eq!(reply.status, StatusCode::CONFLICT, "{name}");
        assert_eq!(
            reply.json()["type"],
            "urn:kemlock:problem:sign-in-keys-changed",
            "{name}"
        );
    }
    assert!(rig.app.store.take_reads().is_empty());
    assert!(rig.app.crypto.password.take_logins().is_empty());

    // An offered epoch left out is the same answer.
    rig.app.crypto.password.rotate_epoch();
    let reply = anonymous(&client, "/kem/v2/auth/sign-in/start", good.clone()).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_wrong_password_counts_once() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v1@example.org").await;
    let (request, _, _) = combined_request(&client, "v1@example.org", &[1; 32]).await;
    let peer = next_peer();
    // Ten unfinished starts are let through from one address. A request that counted once for
    // each protocol would be stopped at the sixth.
    for n in 1..=10 {
        let started = client
            .send(
                "POST",
                "/kem/v2/auth/sign-in/start",
                Req {
                    body: Some(request.clone()),
                    peer: Some(peer),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "start {n}");
    }
    // A minute on both waits are over. The address starts counting anew, but the account's window is
    // longer: one more start is let through, and the next is stopped by the account's count alone.
    rig.app.clock.advance(time::Duration::seconds(61));
    for expected in [StatusCode::OK, StatusCode::TOO_MANY_REQUESTS] {
        let started = client
            .send(
                "POST",
                "/kem/v2/auth/sign-in/start",
                Req {
                    body: Some(request.clone()),
                    peer: Some(peer),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, expected);
    }
}

/// What a wrong finish changes in the body of a right one.
type Change = Box<dyn Fn(&mut Value, &Opened)>;

#[tokio::test]
async fn each_check_of_a_combined_finish_fails_alone() {
    let rig = rig();
    let client = rig.client();
    let other = rig.client();
    register_and_sign_in(&client, "v1@example.org").await;
    register_and_sign_in(&client, "v1b@example.org").await;
    let devices = rig
        .app
        .store
        .devices_of(
            rig.app
                .store
                .user_by_email("v1@example.org")
                .expect("it")
                .id,
        )
        .len();

    let refused = |name: &'static str, status: StatusCode, change: Change| {
        let client = &client;
        async move {
            let started = combined_start(client, "v1@example.org", &PASSWORD).await;
            let opened = &started.opened[0];
            let mut body = finish_body(
                client,
                "v1@example.org",
                &started.body["loginState"],
                opened,
            );
            change(&mut body, opened);
            let reply = combined_finish(client, body).await;
            assert_eq!(reply.status, status, "{name}: {:?}", reply.json());
            assert!(reply.json().get("tokens").is_none(), "{name}");
            assert!(reply.json().get("challenge").is_none(), "{name}");
        }
    };
    let other_jkt = other.key.thumbprint();
    let other_jkt_again = other_jkt.clone();
    refused(
        "the device MAC",
        StatusCode::UNAUTHORIZED,
        Box::new(move |body: &mut Value, opened: &Opened| {
            body["deviceMac"] = json!(b64(&device_mac(&opened.session_key, &other_jkt)));
        }),
    )
    .await;
    refused(
        "the finalization",
        StatusCode::UNAUTHORIZED,
        Box::new(|body: &mut Value, _: &Opened| body["finalization"] = json!(b64(&[9; 64]))),
    )
    .await;
    refused(
        "another address",
        StatusCode::BAD_REQUEST,
        Box::new(|body: &mut Value, _: &Opened| body["email"] = json!("v1b@example.org")),
    )
    .await;
    refused(
        "an exchange not asked for",
        StatusCode::BAD_REQUEST,
        Box::new(|body: &mut Value, _: &Opened| {
            body["protocol"] = json!(2);
            body["epoch"] = json!(7);
        }),
    )
    .await;
    refused(
        "opaque1 with an epoch",
        StatusCode::BAD_REQUEST,
        Box::new(|body: &mut Value, _: &Opened| body["epoch"] = json!(1)),
    )
    .await;

    // Another device can't finish, even with a MAC of its own.
    let started = combined_start(&client, "v1@example.org", &PASSWORD).await;
    let body = finish_body(
        &other,
        "v1@example.org",
        &started.body["loginState"],
        &started.opened[0],
    );
    let reply = combined_finish(&other, body).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    // A login state finishes once.
    let started = combined_start(&client, "v1@example.org", &PASSWORD).await;
    let body = finish_body(
        &client,
        "v1@example.org",
        &started.body["loginState"],
        &started.opened[0],
    );
    assert_eq!(
        combined_finish(&client, body.clone()).await.status,
        StatusCode::OK
    );
    assert_eq!(
        combined_finish(&client, body).await.status,
        StatusCode::BAD_REQUEST
    );
    let id = rig
        .app
        .store
        .user_by_email("v1@example.org")
        .expect("it")
        .id;
    assert_eq!(rig.app.store.devices_of(id).len(), devices + 1);

    // With a second step on, a wrong device MAC brings no challenge either.
    rig.app.clock.advance(time::Duration::seconds(61));
    set_totp(&rig, "v1@example.org", true).await;
    refused(
        "the device MAC, with a second step on",
        StatusCode::UNAUTHORIZED,
        Box::new(move |body: &mut Value, opened: &Opened| {
            body["deviceMac"] = json!(b64(&device_mac(&opened.session_key, &other_jkt_again)));
        }),
    )
    .await;
}

#[tokio::test]
async fn a_v2_account_never_finishes_with_protocol_1() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v2@example.org").await;
    let started = combined_start(&client, "v2@example.org", &PASSWORD).await;
    let opened = &started.opened[0];
    assert_eq!(opened.protocol, 1);
    // The account is on `opaque2` by the time the finish arrives, its record untouched, so only
    // the protocol check stands in the way.
    let id = rig
        .app
        .store
        .user_by_email("v2@example.org")
        .expect("it")
        .id;
    let mut resilience = UserRepo::resilience(&rig.app.store, id)
        .await
        .expect("resilience");
    resilience.auth_protocol_version = 2;
    rig.app
        .store
        .set_resilience(id, resilience)
        .await
        .expect("stored");
    let body = finish_body(
        &client,
        "v2@example.org",
        &started.body["loginState"],
        opened,
    );
    let reply = combined_finish(&client, body).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    // And on a real `opaque2` record `opaque1` opens nothing at all.
    on_opaque2(&rig.app, "v2@example.org", &PASSWORD, 1).await;
    let started = combined_start(&client, "v2@example.org", &PASSWORD).await;
    assert!(started.opened.iter().all(|opened| opened.protocol == 2));
}

#[tokio::test]
async fn the_identity_mac_verifies_under_the_clients_session_key() {
    let rig = rig();
    let client = rig.client();
    let session = register_and_sign_in(&client, "v1@example.org").await;
    let enrol = client
        .send(
            "POST",
            "/kem/v1/account/two-factor/totp",
            Req {
                access_token: Some(&session.access_token),
                ..Req::default()
            },
        )
        .await
        .json();
    let secret = enrol["secret"].as_str().expect("secret").to_owned();
    let proof = password_proof(&client, "v1@example.org").await;
    let confirmed = client
        .post_authed(
            "/kem/v1/account/two-factor/totp/confirm",
            &session.access_token,
            json!({"code": totp_now(&rig.app, &secret), "proof": proof}),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::NO_CONTENT);

    // A sign-in that owes a second step proves the server too.
    let started = combined_start(&client, "v1@example.org", &PASSWORD).await;
    let opened = &started.opened[0];
    let body = finish_body(
        &client,
        "v1@example.org",
        &started.body["loginState"],
        opened,
    );
    let reply = combined_finish(&client, body).await.json();
    assert_eq!(reply["status"], "two_factor_required");
    assert_identity(&reply["identity"], 1, &opened.session_key);
}

/// An account that signs in with `opaque2`, and a session of it.
async fn moved_account(rig: &Rig, client: &Client, email: &str) -> Session {
    let session = register_and_sign_in(client, email).await;
    on_opaque2(&rig.app, email, &PASSWORD, 1).await;
    session
}

#[tokio::test]
async fn a_moved_accounts_password_change_accepts_a_password_re_check() {
    let rig = rig();
    let client = rig.client();
    let email = "v2@example.org";
    let session = moved_account(&rig, &client, email).await;
    let public = opaque2_public(&rig.app, 1);
    let next = [0x99u8; 32];
    let (state, request) = opaque2::client_registration_start(&next, email.as_bytes(), 1, &public)
        .expect("registration start");
    let started = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request)})),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let (record, _) = opaque2::client_registration_finish(
        state,
        &next,
        &unb64(started["response"].as_str().expect("response")),
    )
    .expect("registration finish");
    let (login_state, finalization) = opaque2_reauth(&rig.app, &client, email, &PASSWORD, 1).await;
    let changed = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&record),
                "kdf": default_kdf_json(&[5; 16]),
                "wrappedRootKey": b64(&[0xdd; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
                "signOutOthers": false,
            })),
        )
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.json());
    let signed = combined_start(&client, email, &next).await;
    assert_eq!(signed.opened.len(), 1);
    assert_eq!(signed.opened[0].protocol, 2);
}

/// Whether `/kem/v1/config` lists `opaque2`.
async fn lists_opaque2(client: &Client) -> bool {
    client.get("/kem/v1/config").await.json()["features"]
        .as_array()
        .expect("features")
        .iter()
        .any(|feature| feature == "opaque2")
}

#[tokio::test]
async fn the_setting_says_who_gets_the_stronger_sign_in() {
    let rig = rig();
    let client = rig.client();
    register_and_sign_in(&client, "v1@example.org").await;
    register_and_sign_in(&client, "v2@example.org").await;
    // An account that has it already keeps signing in under every value.
    on_opaque2(&rig.app, "v2@example.org", &PASSWORD, 1).await;
    for (value, offered) in [
        (StrongSignIn::Off, false),
        (StrongSignIn::NewAccounts, true),
        (StrongSignIn::Everyone, true),
    ] {
        rig.app.api.live.set_strong_sign_in(value);
        assert_eq!(lists_opaque2(&client).await, offered, "{value:?}");
        let started = anonymous(
            &client,
            "/kem/v2/auth/register/start",
            json!({"email": "new@example.org"}),
        )
        .await;
        assert_eq!(
            started.json()["type"] == "urn:kemlock:problem:opaque2-not-offered",
            !offered,
            "sign-up, {value:?}: {:?}",
            started.json()
        );
        signs_in_combined(&client, "v2@example.org", (2, Some(1))).await;
        signs_in_combined(&client, "v1@example.org", (1, None)).await;
    }
}

// Moving an account (docs/opaque2-pq-spec.md 4.10).

/// A device that signed in with either protocol and got tokens.
struct Fresh {
    client: Client,
    session: Session,
    body: Value,
    opened: Opened,
}

fn device_that_can() -> Value {
    json!({"name": "New phone", "kind": "kemlock-cli", "clientFeatures": ["opaque2"]})
}

/// A new device that can follow a move signs in; the account has no second step.
async fn sign_in_fresh(rig: &Rig, email: &str) -> Fresh {
    let client = rig.client();
    let mut started = combined_start(&client, email, &PASSWORD).await;
    assert_eq!(started.opened.len(), 1, "{email}");
    let opened = started.opened.remove(0);
    let mut body = finish_body(&client, email, &started.body["loginState"], &opened);
    body["device"] = device_that_can();
    let reply = combined_finish(&client, body).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let body = reply.json();
    assert_eq!(body["status"], "signed_in");
    let session = Session::from_tokens(&body["tokens"]);
    Fresh {
        client,
        session,
        body,
        opened,
    }
}

/// Makes every device the account has report `opaque2`, as updated apps do.
async fn all_devices_can(rig: &Rig, email: &str) {
    let user = rig.app.store.user_by_email(email).expect("the account").id;
    for mut device in rig.app.store.devices_of(user) {
        device.client_features = Some(vec!["opaque2".to_owned()]);
        DeviceRepo::upsert(&rig.app.store, &device)
            .await
            .expect("stored");
    }
}

/// An `opaque1` account whose devices can all follow, with the setting `everyone`, and a fresh
/// sign-in of it that got a grant.
async fn ready_to_move(rig: &Rig, email: &str) -> Fresh {
    register_and_sign_in(&rig.client(), email).await;
    all_devices_can(rig, email).await;
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Everyone);
    let device = sign_in_fresh(rig, email).await;
    assert!(device.body["moveGrant"].is_string(), "{}", device.body);
    device
}

async fn move_step(rig: &Rig, device: &Fresh, step: &str, body: Value) -> Reply {
    rig.authed(
        &device.client,
        &device.session,
        "POST",
        &format!("/kem/v2/account/sign-in/{step}"),
        Some(body),
    )
    .await
}

fn user_id_of(device: &Fresh) -> UserId {
    UserId(device.session.user_id.parse().expect("a user id"))
}

/// What a device holds through a move: the root key and the Secret Key it wraps it with.
struct Vault {
    root: RootKey,
    secret_key: ClientSecretKey,
}

impl Vault {
    fn new() -> Self {
        Vault {
            root: RootKey::generate(),
            secret_key: ClientSecretKey::generate(),
        }
    }

    fn wrap(&self, export_key: &[u8; 64], user: UserId) -> Vec<u8> {
        seal_v2(
            &PASSWORD,
            self.secret_key.as_bytes(),
            export_key,
            &self.root,
            user.0.as_bytes(),
            1,
        )
        .expect("wraps")
    }

    fn opens(&self, export_key: &[u8; 64], wrapped: &[u8], user: UserId) -> bool {
        open_v2(
            &PASSWORD,
            self.secret_key.as_bytes(),
            export_key,
            wrapped,
            user.0.as_bytes(),
            1,
        )
        .is_ok_and(|opened| opened.as_bytes() == self.root.as_bytes())
    }
}

/// A move as far as the commit.
struct Prepared {
    /// What `prove` was sent.
    proof: Value,
    pending: String,
    finalization: Vec<u8>,
}

/// Start and prove, as the device takes them: it registers a new record, wraps the root key it
/// holds with the new export key, and signs in against the record before anything is stored.
async fn prepare_move(rig: &Rig, device: &Fresh, email: &str, vault: &Vault) -> Prepared {
    let epoch = rig.app.crypto.password.active_epoch();
    let public = opaque2_public(&rig.app, epoch);
    let (state, request) =
        opaque2::client_registration_start(&PASSWORD, email.as_bytes(), epoch, &public)
            .expect("registration start");
    let started = move_step(
        rig,
        device,
        "start",
        json!({"grant": device.body["moveGrant"], "request": b64(&request)}),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    assert_eq!(started["epoch"], epoch);
    let response = unb64(started["response"].as_str().expect("response"));
    let (record, export_key) = opaque2::client_registration_finish(state, &PASSWORD, &response)
        .expect("registration finish");
    let user = user_id_of(device);
    let wrapped = vault.wrap(&export_key, user);
    let (login, login_request) =
        opaque2::client_login_start(&PASSWORD, email.as_bytes(), epoch, &public)
            .expect("login start");
    let mac = record_mac(
        &move_key(&device.opened.session_key),
        epoch,
        1,
        &record,
        &wrapped,
    )
    .expect("a record MAC");
    let proof = json!({
        "ticket": started["ticket"],
        "upload": b64(&record),
        "wrappedRootKey": b64(&wrapped),
        "keyVersion": 1,
        "loginRequest": b64(&login_request),
        "recordMac": b64(&mac),
    });
    let proved = move_step(rig, device, "prove", proof.clone()).await;
    assert_eq!(proved.status, StatusCode::OK, "{:?}", proved.json());
    let proved = proved.json();
    let response = unb64(proved["loginResponse"].as_str().expect("loginResponse"));
    let (finalization, _session_key, trial_export_key) =
        opaque2::client_login_finish(login, &PASSWORD, &response).expect("the trial sign-in");
    assert!(vault.opens(&trial_export_key, &wrapped, user));
    Prepared {
        proof,
        pending: proved["pending"].as_str().expect("pending").to_owned(),
        finalization: finalization.to_vec(),
    }
}

async fn commit_move(rig: &Rig, device: &Fresh, prepared: &Prepared) -> Reply {
    move_step(
        rig,
        device,
        "commit",
        json!({"pending": prepared.pending, "finalization": b64(&prepared.finalization)}),
    )
    .await
}

/// A fresh device signs in with `opaque2` under `epoch` and opens the vault.
async fn opens_the_vault(rig: &Rig, email: &str, epoch: u32, vault: &Vault) -> Fresh {
    let device = sign_in_fresh(rig, email).await;
    assert_eq!(
        (device.opened.protocol, device.opened.epoch),
        (2, Some(epoch))
    );
    let keys = account_keys(rig, &device.client, &device.session).await;
    assert_eq!(keys["authProtocolVersion"], 2);
    assert_eq!(keys["opaqueEpoch"], epoch);
    let wrapped = unb64(keys["wrappedRootKey"].as_str().expect("wrappedRootKey"));
    assert!(vault.opens(&device.opened.export_key, &wrapped, user_id_of(&device)));
    device
}

/// Refuses `reply` as a move that the account changed under.
fn assert_account_changed(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.json());
    assert_eq!(reply.problem(), "account-changed");
}

#[tokio::test]
async fn it_moves_right_after_a_sign_in() {
    let rig = rig();
    let email = "move@example.org";
    let device = ready_to_move(&rig, email).await;
    assert!(device.body.get("rekeyOpaqueEpoch").is_none());
    assert_eq!((device.opened.protocol, device.opened.epoch), (1, None));
    let vault = Vault::new();
    let prepared = prepare_move(&rig, &device, email, &vault).await;
    let committed = commit_move(&rig, &device, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
    // The same commit again, as after an answer that was lost.
    let repeated = commit_move(&rig, &device, &prepared).await;
    assert_eq!(repeated.status, StatusCode::NO_CONTENT);
    let fresh = opens_the_vault(&rig, email, 1, &vault).await;
    assert!(
        fresh.body.get("moveGrant").is_none(),
        "nothing left to move"
    );
}

#[tokio::test]
async fn only_everyone_moves_an_opaque1_account() {
    let rig = rig();
    let email = "setting@example.org";
    register_and_sign_in(&rig.client(), email).await;
    all_devices_can(&rig, email).await;
    for value in [StrongSignIn::Off, StrongSignIn::NewAccounts] {
        rig.app.api.live.set_strong_sign_in(value);
        let device = sign_in_fresh(&rig, email).await;
        assert!(device.body.get("moveGrant").is_none(), "{value:?}");
    }
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Everyone);
    assert!(sign_in_fresh(&rig, email).await.body["moveGrant"].is_string());
}

#[tokio::test]
async fn one_old_device_stops_it() {
    let rig = rig();
    let email = "old-device@example.org";
    // It reports no features.
    register_and_sign_in(&rig.client(), email).await;
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Everyone);
    let device = sign_in_fresh(&rig, email).await;
    assert!(device.body.get("moveGrant").is_none(), "{}", device.body);
    all_devices_can(&rig, email).await;
    assert!(sign_in_fresh(&rig, email).await.body["moveGrant"].is_string());
}

/// Turns the authenticator app on or off for the account of `email`.
async fn set_totp(rig: &Rig, email: &str, enabled: bool) {
    const TOTP_SECRET: &[u8] = b"12345678901234567890";
    let user = rig.app.store.user_by_email(email).expect("the account").id;
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::Totp,
            sealed_secret: rig
                .app
                .crypto
                .seal(kemlock_app::sealed::PURPOSE_TOTP, TOTP_SECRET),
            enabled,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the second step is stored");
}

/// The password step of a sign-in of an account with a second step: the client, the answer and
/// the exchange that finished.
async fn password_step(rig: &Rig, email: &str) -> (Client, Value, Opened) {
    let client = rig.client();
    let mut started = combined_start(&client, email, &PASSWORD).await;
    let opened = started.opened.remove(0);
    let mut body = finish_body(&client, email, &started.body["loginState"], &opened);
    body["device"] = device_that_can();
    let reply = combined_finish(&client, body).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let body = reply.json();
    assert_eq!(body["status"], "two_factor_required");
    assert!(
        body.get("moveGrant").is_none(),
        "a grant comes with tokens only"
    );
    (client, body, opened)
}

async fn totp_step(rig: &Rig, client: &Client, challenge: &Value) -> Value {
    let code = totp_now(&rig.app, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    let reply = anonymous(
        client,
        "/kem/v1/auth/two-factor",
        json!({"challenge": challenge, "method": "totp", "code": code}),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    reply.json()
}

/// An account with the authenticator app on that is otherwise ready to move.
async fn ready_with_a_second_step(rig: &Rig, email: &str) {
    register_and_sign_in(&rig.client(), email).await;
    all_devices_can(rig, email).await;
    set_totp(rig, email, true).await;
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Everyone);
}

#[tokio::test]
async fn it_moves_with_a_second_step() {
    let rig = rig();
    let email = "move-totp@example.org";
    ready_with_a_second_step(&rig, email).await;
    let (client, first, opened) = password_step(&rig, email).await;
    let tokens = totp_step(&rig, &client, &first["challenge"]).await;
    assert!(tokens["moveGrant"].is_string(), "{tokens}");
    let device = Fresh {
        session: Session::from_tokens(&tokens),
        body: tokens,
        client,
        opened,
    };
    let vault = Vault::new();
    let prepared = prepare_move(&rig, &device, email, &vault).await;
    let committed = commit_move(&rig, &device, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
    set_totp(&rig, email, false).await;
    opens_the_vault(&rig, email, 1, &vault).await;
}

#[tokio::test]
async fn a_password_changed_during_the_second_step_brings_no_grant() {
    let rig = rig();
    let email = "changed-meanwhile@example.org";
    ready_with_a_second_step(&rig, email).await;
    let (client, first, _) = password_step(&rig, email).await;
    let mut user = rig.app.store.user_by_email(email).expect("the account");
    user.opaque_record = Some(vec![1, 2, 3]);
    rig.app.store.put_user(user);
    let tokens = totp_step(&rig, &client, &first["challenge"]).await;
    assert!(tokens.get("moveGrant").is_none(), "{tokens}");
}

#[tokio::test]
async fn a_key_renewal_moves_an_account_to_the_new_epoch() {
    let rig = rig();
    let email = "renewal@example.org";
    moved_account(&rig, &rig.client(), email).await;
    let active = rig.app.crypto.password.rotate_epoch();
    // Under any setting.
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Off);
    let device = sign_in_fresh(&rig, email).await;
    assert_eq!((device.opened.protocol, device.opened.epoch), (2, Some(1)));
    assert!(device.body["moveGrant"].is_string(), "{}", device.body);
    let vault = Vault::new();
    let prepared = prepare_move(&rig, &device, email, &vault).await;
    let committed = commit_move(&rig, &device, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
    opens_the_vault(&rig, email, active, &vault).await;
}

#[tokio::test]
async fn a_session_without_a_grant_cannot_move_it() {
    let rig = rig();
    let email = "no-grant@example.org";
    let client = rig.client();
    register_and_sign_in(&client, email).await;
    all_devices_can(&rig, email).await;
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Everyone);
    // The older sign-in gives none.
    let (reply, _export_key) = rig
        .sign_in_with_secret(&client, email, &PASSWORD, device_that_can())
        .await
        .expect("signs in");
    assert!(reply.json().get("moveGrant").is_none());
    let session = Session::from_tokens(&reply.json()["tokens"]);
    let refused = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v2/account/sign-in/start",
            Some(json!({"grant": b64(&[7u8; 120]), "request": b64(&[0u8; 1664])})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.problem(), "invalid-request");
}

#[tokio::test]
async fn a_grant_works_once_and_only_for_its_device() {
    let rig = rig();
    let email = "once@example.org";
    let device = ready_to_move(&rig, email).await;
    let other = sign_in_fresh(&rig, email).await;
    let epoch = rig.app.crypto.password.active_epoch();
    let public = opaque2_public(&rig.app, epoch);
    let (_, request) =
        opaque2::client_registration_start(&PASSWORD, email.as_bytes(), epoch, &public)
            .expect("registration start");
    let body = json!({"grant": device.body["moveGrant"], "request": b64(&request)});
    // Another device of the same account can't use it, and doesn't use it up.
    let stolen = move_step(&rig, &other, "start", body.clone()).await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST);
    let started = move_step(&rig, &device, "start", body.clone()).await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let again = move_step(&rig, &device, "start", body).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    // And the move ends five minutes after the grant.
    rig.app.clock.advance(time::Duration::minutes(5));
    let late = move_step(
        &rig,
        &other,
        "start",
        json!({"grant": other.body["moveGrant"], "request": b64(&request)}),
    )
    .await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_wrong_trial_sign_in_writes_nothing() {
    let rig = rig();
    let email = "wrong-trial@example.org";
    let device = ready_to_move(&rig, email).await;
    let vault = Vault::new();
    let mut prepared = prepare_move(&rig, &device, email, &vault).await;
    let before = rig.app.store.user_by_email(email).expect("the account");
    let right = prepared.finalization.clone();
    prepared.finalization[0] ^= 1;
    let refused = commit_move(&rig, &device, &prepared).await;
    // Not a 401, which would start a renewal of the tokens.
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.problem(), "invalid-request");
    assert_eq!(rig.app.store.user_by_email(email), Some(before));
    prepared.finalization = right;
    let committed = commit_move(&rig, &device, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_record_put_in_between_is_refused() {
    let rig = rig();
    let email = "between@example.org";
    let device = ready_to_move(&rig, email).await;
    let epoch = rig.app.crypto.password.active_epoch();
    let public = opaque2_public(&rig.app, epoch);
    let (state, request) =
        opaque2::client_registration_start(&PASSWORD, email.as_bytes(), epoch, &public)
            .expect("registration start");
    let started = move_step(
        &rig,
        &device,
        "start",
        json!({"grant": device.body["moveGrant"], "request": b64(&request)}),
    )
    .await
    .json();
    let response = unb64(started["response"].as_str().expect("response"));
    let (record, export_key) = opaque2::client_registration_finish(state, &PASSWORD, &response)
        .expect("registration finish");
    let (_, login_request) =
        opaque2::client_login_start(&PASSWORD, email.as_bytes(), epoch, &public)
            .expect("login start");
    let wrapped = Vault::new().wrap(&export_key, user_id_of(&device));
    // Someone without the session key can't make the MAC of another record or wrap.
    let mac = record_mac(&[9; 64], epoch, 1, &record, &wrapped).expect("a MAC");
    let refused = move_step(
        &rig,
        &device,
        "prove",
        json!({
            "ticket": started["ticket"],
            "upload": b64(&record),
            "wrappedRootKey": b64(&wrapped),
            "keyVersion": 1,
            "loginRequest": b64(&login_request),
            "recordMac": b64(&mac),
        }),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.problem(), "invalid-request");
}

#[tokio::test]
async fn keys_replaced_during_the_move_make_commit_fail() {
    let rig = rig();
    let email = "replaced@example.org";
    let device = ready_to_move(&rig, email).await;
    let prepared = prepare_move(&rig, &device, email, &Vault::new()).await;
    let mut user = rig.app.store.user_by_email(email).expect("the account");
    user.key_version = 2;
    user.wrapped_root_key = vec![0x44; WRAPPED_ROOT_KEY_LEN];
    rig.app.store.put_user(user.clone());
    let refused = commit_move(&rig, &device, &prepared).await;
    assert_account_changed(&refused);
    assert_eq!(rig.app.store.user_by_email(email), Some(user));
}

#[tokio::test]
async fn after_a_refused_or_lost_commit_the_same_device_signs_in_and_opens_the_vault() {
    let rig = rig();
    let email = "refused@example.org";
    let device = ready_to_move(&rig, email).await;
    let vault = Vault::new();
    let prepared = prepare_move(&rig, &device, email, &vault).await;
    // The server's keys are renewed before the commit arrives: it is refused.
    let before = rig.app.store.user_by_email(email).expect("the account");
    let active = rig.app.crypto.password.rotate_epoch();
    assert_account_changed(&commit_move(&rig, &device, &prepared).await);
    assert_eq!(rig.app.store.user_by_email(email), Some(before));
    // The account works as before, and the next sign-in brings a new grant.
    let again = sign_in_fresh(&rig, email).await;
    assert_eq!((again.opened.protocol, again.opened.epoch), (1, None));
    assert!(again.body.get("rekeyOpaqueEpoch").is_none());
    let prepared = prepare_move(&rig, &again, email, &vault).await;
    // The answer to this commit is taken as lost: the next sign-in finds the account moved.
    let committed = commit_move(&rig, &again, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
    opens_the_vault(&rig, email, active, &vault).await;
}

#[tokio::test]
async fn a_waiting_email_change_survives() {
    let rig = rig();
    let email = "waiting@example.org";
    let device = ready_to_move(&rig, email).await;
    let prepared = prepare_move(&rig, &device, email, &Vault::new()).await;
    let before = rig.app.store.user_by_email(email).expect("the account");
    let pending = EmailChange {
        user: before.id,
        email: Email::parse("waiting-new@example.org").expect("an address"),
        token_hash: [7; 32],
        opaque_record: vec![1],
        kdf: before.kdf.clone(),
        wrapped_root_key: vec![2],
        key_version: 1,
        opaque_epoch: Some(1),
        auth_protocol_version: Some(1),
        secret_key_version: Some(0),
        sealed_secret_key: None,
        requested_at: rig.app.clock.now(),
        expires_at: rig.app.clock.now() + time::Duration::hours(1),
    };
    rig.repos
        .profile
        .put_email_change(&pending)
        .await
        .expect("the change waits");
    assert_account_changed(&commit_move(&rig, &device, &prepared).await);
    assert_eq!(rig.app.store.user_by_email(email), Some(before.clone()));
    assert_eq!(
        rig.repos.profile.email_change_of(before.id).await,
        Ok(Some(pending))
    );
    // Nor is a grant given while it waits.
    let again = sign_in_fresh(&rig, email).await;
    assert!(again.body.get("moveGrant").is_none(), "{}", again.body);
}

#[tokio::test]
async fn other_sessions_stay_signed_in() {
    let rig = rig();
    let email = "sessions@example.org";
    let other_client = rig.client();
    let other = register_and_sign_in(&other_client, email).await;
    all_devices_can(&rig, email).await;
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Everyone);
    let device = sign_in_fresh(&rig, email).await;
    let stamp = rig
        .app
        .store
        .user_by_email(email)
        .expect("the account")
        .security_stamp;
    let prepared = prepare_move(&rig, &device, email, &Vault::new()).await;
    let committed = commit_move(&rig, &device, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
    let after = rig.app.store.user_by_email(email).expect("the account");
    assert_eq!(after.security_stamp, stamp);
    let keys = account_keys(&rig, &other_client, &other).await;
    assert_eq!(keys["authProtocolVersion"], 2);
}

#[tokio::test]
async fn it_never_moves_back() {
    let rig = rig();
    let email = "forward@example.org";
    let device = ready_to_move(&rig, email).await;
    let vault = Vault::new();
    let prepared = prepare_move(&rig, &device, email, &vault).await;
    let committed = commit_move(&rig, &device, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Off);
    let (_, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("reg start");
    let refused = rig
        .authed(
            &device.client,
            &device.session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request), "authProtocolVersion": 1})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.problem(), "invalid-request");
    opens_the_vault(&rig, email, 1, &vault).await;
}

#[tokio::test]
async fn an_account_with_no_password_is_left_alone() {
    let rig = rig();
    let email = "password-removed@example.org";
    let device = ready_to_move(&rig, email).await;
    let mut user = rig.app.store.user_by_email(email).expect("the account");
    user.opaque_record = None;
    rig.app.store.put_user(user.clone());
    let epoch = rig.app.crypto.password.active_epoch();
    let public = opaque2_public(&rig.app, epoch);
    let (_, request) =
        opaque2::client_registration_start(&PASSWORD, email.as_bytes(), epoch, &public)
            .expect("registration start");
    let refused = move_step(
        &rig,
        &device,
        "start",
        json!({"grant": device.body["moveGrant"], "request": b64(&request)}),
    )
    .await;
    assert_account_changed(&refused);
    assert_eq!(rig.app.store.user_by_email(email), Some(user));
}

/// The older `opaque2` route takes the device proof too, over the same login state.
#[tokio::test]
async fn an_opaque2_login_takes_a_device_proof_over_the_login_state() {
    let rig = rig();
    let client = rig.client();
    let email = "v2@example.org";
    register_and_sign_in(&client, email).await;
    on_opaque2(&rig.app, email, &PASSWORD, 1).await;
    let public = opaque2_public(&rig.app, 1);
    let (state, request) =
        opaque2::client_login_start(&PASSWORD, email.as_bytes(), 1, &public).expect("login start");
    let started = anonymous(
        &client,
        "/kem/v2/auth/login/start",
        json!({"email": email, "request": b64(&request)}),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let (mac, session_key, _export_key) = opaque2::client_login_finish(
        state,
        &PASSWORD,
        &unb64(started["response"].as_str().expect("response")),
    )
    .expect("login finish");
    let login_state = started["loginState"].as_str().expect("loginState");
    let body = json!({
        "email": email,
        "loginState": login_state,
        "finalization": b64(&mac),
        "deviceMac": b64(&device_mac(&session_key, &client.key.thumbprint())),
        "device": test_device(),
    });

    common::signs_in_proving(
        &rig.app,
        &client,
        "/kem/v2/auth/login/finish",
        &body,
        &unb64(login_state),
        Purpose::Refresh,
        Purpose::SignIn,
    )
    .await;
}

// ---- the second device key through the combined request (docs/crypto.md, "Device proofs") ----

const COMBINED_FINISH: &str = "/kem/v2/auth/sign-in/finish";

/// An address for an account on each protocol, with the pair its sign-in finishes with.
const BOTH_PROTOCOLS: [(&str, (u8, Option<u32>)); 2] = [
    ("v1@example.org", (1, None)),
    ("v2@example.org", (2, Some(1))),
];

/// An account of `email` on `protocol`, with a session of it.
async fn account_on(rig: &Rig, client: &Client, email: &str, protocol: u8) -> Session {
    let session = register_and_sign_in(client, email).await;
    if protocol == 2 {
        on_opaque2(&rig.app, email, &PASSWORD, 1).await;
    }
    session
}

/// A combined sign-in ready to finish: the exchange that opened, the finish's body and the
/// subject its device proof signs.
async fn ready_to_finish(
    client: &Client,
    email: &str,
    expected: (u8, Option<u32>),
) -> (Opened, Value, Vec<u8>) {
    let mut started = combined_start(client, email, &PASSWORD).await;
    assert_eq!(started.opened.len(), 1, "{email}");
    let opened = started.opened.remove(0);
    assert_eq!((opened.protocol, opened.epoch), expected, "{email}");
    let login_state = &started.body["loginState"];
    let body = finish_body(client, email, login_state, &opened);
    let subject = unb64(login_state.as_str().expect("loginState"));
    (opened, body, subject)
}

#[tokio::test]
async fn the_combined_request_takes_a_device_proof_with_either_protocol() {
    for (email, expected) in BOTH_PROTOCOLS {
        let rig = rig();
        let client = rig.client();
        account_on(&rig, &client, email, expected.0).await;
        let (_opened, body, subject) = ready_to_finish(&client, email, expected).await;
        common::signs_in_proving(
            &rig.app,
            &client,
            COMBINED_FINISH,
            &body,
            &subject,
            Purpose::Refresh,
            Purpose::SignIn,
        )
        .await;
    }
}

#[tokio::test]
async fn a_second_step_after_the_combined_request_keeps_the_key_of_its_own_proof() {
    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    for (email, expected) in BOTH_PROTOCOLS {
        let rig = rig();
        let client = rig.client();
        account_on(&rig, &client, email, expected.0).await;
        let user = rig.app.store.user_by_email(email).expect("the account").id;
        rig.app
            .store
            .put(&TwoFactor {
                user,
                method: TwoFactorMethod::Totp,
                sealed_secret: rig
                    .app
                    .crypto
                    .seal(kemlock_app::sealed::PURPOSE_TOTP, b"12345678901234567890"),
                enabled: true,
                created_at: rig.app.clock.now(),
            })
            .await
            .expect("the second step is stored");

        let (_opened, body, subject) = ready_to_finish(&client, email, expected).await;
        let owed = common::post_proving(
            &client,
            COMBINED_FINISH,
            None,
            &body,
            1,
            Purpose::SignIn,
            &subject,
        )
        .await;
        assert_eq!(owed.status, StatusCode::OK, "{:?}", owed.json());
        assert_eq!(owed.json()["status"], "two_factor_required");
        let devices = rig.app.store.devices_of(user);
        assert_eq!(devices.len(), 1, "the password step registers nothing");
        assert_eq!(rig.app.store.second_key_of(devices[0].id), None);

        let challenge = owed.json()["challenge"]
            .as_str()
            .expect("a challenge")
            .to_owned();
        let code = totp_now(&rig.app, SECRET);
        common::signs_in_proving(
            &rig.app,
            &client,
            "/kem/v1/auth/two-factor",
            &json!({"challenge": challenge, "method": "totp", "code": code}),
            &unb64(&challenge),
            Purpose::Refresh,
            Purpose::SignIn,
        )
        .await;
    }
}

/// A move is no way around a second key: a refused proof earns no grant, and the move leaves the
/// device's hash where it was.
#[tokio::test]
async fn a_move_goes_around_no_second_key() {
    let rig = rig();
    let email = "v1@example.org";
    register_and_sign_in(&rig.client(), email).await;
    all_devices_can(&rig, email).await;
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Everyone);

    let client = rig.client();
    let (opened, mut body, subject) = ready_to_finish(&client, email, (1, None)).await;
    body["device"] = device_that_can();
    let refused = common::post_proving(
        &client,
        COMBINED_FINISH,
        None,
        &body,
        1,
        Purpose::Refresh,
        &subject,
    )
    .await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        refused.json()
    );
    assert_eq!(refused.problem(), "device-proof-invalid");
    assert!(refused.json()["moveGrant"].is_null());

    let signed = common::post_proving(
        &client,
        COMBINED_FINISH,
        None,
        &body,
        1,
        Purpose::SignIn,
        &subject,
    )
    .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    let body = signed.json();
    assert!(body["moveGrant"].is_string(), "{body}");
    let device = Fresh {
        session: Session::from_tokens(&body["tokens"]),
        client,
        body,
        opened,
    };

    let prepared = prepare_move(&rig, &device, email, &Vault::new()).await;
    let committed = commit_move(&rig, &device, &prepared).await;
    assert_eq!(committed.status, StatusCode::NO_CONTENT);
    assert_eq!(
        common::held_second_key(&rig.app, &device.session),
        Some(common::second_key_hash(1))
    );
    let bare = device
        .client
        .post(
            "/kem/v1/auth/token",
            json!({"grantType": "refresh_token", "refreshToken": device.session.refresh_token}),
        )
        .await;
    assert_eq!(bare.status, StatusCode::UNAUTHORIZED, "{:?}", bare.json());
    assert_eq!(bare.problem(), "device-proof-required");
}

// Writes that bring a password record or a wrap, with the account replaced inside them.

/// Turns the authenticator app on for `email`, and writes what a key replacement writes right after
/// its next code is taken. Returns the code, and the row as that write left it once it ran.
async fn replace_keys_after_the_code(rig: &Rig, email: &str) -> (String, Arc<Mutex<Option<User>>>) {
    set_totp(rig, email, true).await;
    let written = Arc::new(Mutex::new(None));
    let (store, seen) = (rig.app.store.clone(), written.clone());
    let id = store.user_by_email(email).expect("the account").id;
    rig.app.store.after_totp_step(move || {
        let mut user = store.user(id).expect("the account");
        user.wrapped_root_key = vec![0x64; WRAPPED_ROOT_KEY_LEN];
        user.key_version += 1;
        user.security_stamp = Uuid::new_v4();
        user.updated_at += time::Duration::seconds(1);
        *seen.lock().expect("the lock") = Some(user.clone());
        store.put_user(user);
    });
    let code = totp_now(&rig.app, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    (code, written)
}

fn assert_refused_and_untouched(
    rig: &Rig,
    email: &str,
    reply: &Reply,
    written: &Mutex<Option<User>>,
) {
    assert_account_changed(reply);
    let written = written.lock().expect("the lock").clone();
    assert!(written.is_some(), "the write ran");
    assert_eq!(rig.app.store.user_by_email(email), written);
}

/// A registration of `PASSWORD` over `credentials/start`, for `address` when the address changes.
async fn new_record(
    rig: &Rig,
    client: &Client,
    session: &Session,
    address: Option<&str>,
) -> (Value, Vec<u8>) {
    let (state, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("registration start");
    let mut body = json!({"request": b64(&request)});
    if let Some(address) = address {
        body["email"] = json!(address);
    }
    let started = rig
        .authed(
            client,
            session,
            "POST",
            "/kem/v1/account/credentials/start",
            Some(body),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let (upload, _) = kemlock_crypto::opaque::client_registration_finish(
        state,
        &PASSWORD,
        &unb64(started["response"].as_str().expect("response")),
    )
    .expect("registration finish");
    (started, upload)
}

#[tokio::test]
async fn a_password_change_is_refused_when_the_keys_are_replaced_inside_it() {
    let rig = rig();
    let client = rig.client();
    let email = "change-inside@example.org";
    let session = register_and_sign_in(&client, email).await;
    let (started, upload) = new_record(&rig, &client, &session, None).await;
    let (code, written) = replace_keys_after_the_code(&rig, email).await;
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let reply = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/password",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "kdf": default_kdf_json(&[0x46; 16]),
                "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
                "proof": code,
            })),
        )
        .await;
    assert_refused_and_untouched(&rig, email, &reply, &written);
}

#[tokio::test]
async fn a_key_renewal_is_refused_when_the_keys_are_replaced_inside_it() {
    let rig = rig();
    let client = rig.client();
    let email = "renewal-inside@example.org";
    let session = register_and_sign_in(&client, email).await;
    assert_eq!(rig.app.crypto.password.rotate_epoch(), 2);
    let (started, upload) = start_rekey_on(&rig, &client, &session).await;
    let (code, written) = replace_keys_after_the_code(&rig, email).await;
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let reply = rig
        .authed(
            &client,
            &session,
            "PUT",
            "/kem/v1/account/opaque-epoch/finish",
            Some(json!({
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
                "proof": code,
            })),
        )
        .await;
    assert_refused_and_untouched(&rig, email, &reply, &written);
}

#[tokio::test]
async fn an_address_change_is_not_kept_when_the_keys_are_replaced_inside_it() {
    let rig = rig_over(App::mailing(true, Arc::new(Mailbox::default())));
    let client = rig.client();
    let email = "address-inside@example.org";
    let session = register_and_sign_in(&client, email).await;
    let address = "address-inside-new@example.org";
    let (started, upload) = new_record(&rig, &client, &session, Some(address)).await;
    let (code, written) = replace_keys_after_the_code(&rig, email).await;
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let reply = rig
        .authed(
            &client,
            &session,
            "POST",
            "/kem/v1/account/email",
            Some(json!({
                "email": address,
                "loginState": login_state,
                "finalization": finalization,
                "upload": b64(&upload),
                "kdf": default_kdf_json(&[0x46; 16]),
                "wrappedRootKey": b64(&[0x66; WRAPPED_ROOT_KEY_LEN]),
                "ticket": started["ticket"],
                "proof": code,
            })),
        )
        .await;
    assert_refused_and_untouched(&rig, email, &reply, &written);
    let user = rig.app.store.user_by_email(email).expect("the account").id;
    assert_eq!(rig.repos.profile.email_change_of(user).await, Ok(None));
}

#[tokio::test]
async fn the_renewal_hint_is_left_out_when_the_second_step_will_bring_a_move() {
    let rig = rig();
    let email = "hint@example.org";
    ready_with_a_second_step(&rig, email).await;
    assert_eq!(rig.app.crypto.password.rotate_epoch(), 2);
    let (_, first, _) = password_step(&rig, email).await;
    assert!(first.get("rekeyOpaqueEpoch").is_none(), "{first}");
    rig.app.api.live.set_strong_sign_in(StrongSignIn::Off);
    let (_, first, _) = password_step(&rig, email).await;
    assert_eq!(first["rekeyOpaqueEpoch"], 2, "{first}");
}

#[tokio::test]
async fn the_older_opaque2_finish_takes_only_the_right_device_mac() {
    let rig = rig();
    let client = rig.client();
    let email = "older-finish@example.org";
    moved_account(&rig, &client, email).await;
    let public = opaque2_public(&rig.app, 1);
    for (mac_of, status) in [
        (None, StatusCode::BAD_REQUEST),
        (
            Some(rig.client().key.thumbprint()),
            StatusCode::UNAUTHORIZED,
        ),
        (Some(client.key.thumbprint()), StatusCode::OK),
    ] {
        let (state, request) = opaque2::client_login_start(&PASSWORD, email.as_bytes(), 1, &public)
            .expect("login start");
        let started = anonymous(
            &client,
            "/kem/v2/auth/login/start",
            json!({"email": email, "request": b64(&request)}),
        )
        .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let started = started.json();
        let response = unb64(started["response"].as_str().expect("response"));
        let (finalization, session_key, _) =
            opaque2::client_login_finish(state, &PASSWORD, &response).expect("login finish");
        let mut body = json!({
            "email": email,
            "loginStateToken": started["loginStateToken"],
            "finalization": b64(&finalization),
            "device": test_device(),
        });
        if let Some(jkt) = &mac_of {
            body["deviceMac"] = json!(b64(&device_mac(&session_key, jkt)));
        }
        let reply = anonymous(&client, "/kem/v2/auth/login/finish", body).await;
        assert_eq!(reply.status, status, "{:?}", reply.json());
        assert_eq!(
            reply.json().get("tokens").is_some(),
            status == StatusCode::OK
        );
    }
}

#[tokio::test]
async fn an_opaque1_sign_in_started_before_a_move_does_not_finish() {
    let rig = rig();
    let client = rig.client();
    let email = "moved-meanwhile@example.org";
    register_and_sign_in(&client, email).await;
    let (state, request) =
        kemlock_crypto::opaque::client_login_start(&PASSWORD).expect("login start");
    let started = anonymous(
        &client,
        "/kem/v1/auth/opaque/start",
        json!({"email": email, "request": b64(&request)}),
    )
    .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let response = unb64(started["response"].as_str().expect("response"));
    let (finalization, _, _) =
        kemlock_crypto::opaque::client_login_finish(state, &PASSWORD, &response)
            .expect("login finish");
    on_opaque2(&rig.app, email, &PASSWORD, 1).await;
    let reply = anonymous(
        &client,
        "/kem/v1/auth/opaque/finish",
        json!({
            "email": email,
            "loginState": started["loginState"],
            "finalization": b64(&finalization),
            "device": test_device(),
        }),
    )
    .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{:?}", reply.json());
}

#[tokio::test]
async fn a_ticket_works_once() {
    let rig = rig();
    let email = "ticket-once@example.org";
    let device = ready_to_move(&rig, email).await;
    let prepared = prepare_move(&rig, &device, email, &Vault::new()).await;
    let again = move_step(&rig, &device, "prove", prepared.proof).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.problem(), "invalid-request");
}

#[tokio::test]
async fn a_pending_move_is_only_its_own_devices_and_runs_out() {
    let rig = rig();
    let email = "pending@example.org";
    let device = ready_to_move(&rig, email).await;
    let other = sign_in_fresh(&rig, email).await;
    let prepared = prepare_move(&rig, &device, email, &Vault::new()).await;
    let before = rig.app.store.user_by_email(email).expect("the account");
    let stolen = commit_move(&rig, &other, &prepared).await;
    assert_eq!(stolen.status, StatusCode::BAD_REQUEST);
    rig.app.clock.advance(time::Duration::minutes(5));
    let late = commit_move(&rig, &device, &prepared).await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST);
    assert_eq!(rig.app.store.user_by_email(email), Some(before));
}

#[tokio::test]
async fn a_password_removal_is_refused_when_the_password_is_changed_inside_it() {
    let rig = rig();
    let client = rig.client();
    let email = "removal-inside@example.org";
    let session = register_and_sign_in(&client, email).await;
    let user_id = UserId(session.user_id.parse().expect("a user id"));
    for (name, cred) in [("Key A", b"cred-a"), ("Key B", b"cred-b")] {
        rig.repos.passkeys.insert_for_test(user_id, name, cred);
    }
    for passkey in rig.repos.passkeys.of(user_id) {
        let wrap = PrfWrap {
            wrapped_key: vec![0x55; WRAPPED_ROOT_KEY_LEN],
            key_version: 1,
            version: 2,
        };
        rig.repos
            .passkeys
            .set_passkey_wrap(user_id, passkey.id, Some(&wrap))
            .await
            .expect("the wrap");
    }
    let kit = RecoveryKit {
        kit_id: "ABCD2345".to_owned(),
        wrapped_key: vec![0x66; 92],
        key_version: 1,
        created_at: rig.app.clock.now(),
    };
    rig.repos
        .insert_recovery_kit(user_id, &kit)
        .await
        .expect("the kit");

    set_totp(&rig, email, true).await;
    let written = Arc::new(Mutex::new(None));
    let (store, seen) = (rig.app.store.clone(), written.clone());
    rig.app.store.after_totp_step(move || {
        let mut user = store.user(user_id).expect("the account");
        user.opaque_record = Some(vec![0x63; 192]);
        user.security_stamp = Uuid::new_v4();
        user.updated_at += time::Duration::seconds(1);
        *seen.lock().expect("the lock") = Some(user.clone());
        store.put_user(user);
    });
    let code = totp_now(&rig.app, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    let (login_state, finalization) = rig.reauth(&client, email, &PASSWORD).await;
    let reply = rig
        .authed(
            &client,
            &session,
            "DELETE",
            "/kem/v1/account/password",
            Some(json!({"loginState": login_state, "finalization": finalization, "proof": code})),
        )
        .await;
    assert_refused_and_untouched(&rig, email, &reply, &written);
}
