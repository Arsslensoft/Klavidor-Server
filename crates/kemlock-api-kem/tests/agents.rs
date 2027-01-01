//! Integration tests for Klavidor Agent Access HTTP API (`/kem/v1/agents/*`),
//! `?excludeKinds=` on `/kem/v1/sync`, home-server isolation, strict namespace separation,
//! QR & Vaudenay 7-word SAS pairing, phone-to-phone enrollment + CAS `ApproverSet`,
//! spoofed `DeviceKind` rejection, and atomic first-writer-wins delete-on-read releases.

mod common;

use axum::http::StatusCode;
use common::{App, Client, PASSWORD, Req, b64, register_and_sign_in, sign_in_reply, unb64};
use kemlock_api_kem::agents_router;
use kemlock_api_kem::state::AgentPushHook;
use kemlock_api_kem::testing::DpopSigner;
use kemlock_app::agents::{MemoryAgentRepo, approver_device_pop_message};
use kemlock_app::devices::pq_proof::Purpose;
use kemlock_app::federation_view::{
    BoxFut, FederationView, Resolution, SharedView, SiblingSet, VaultServers,
};
use kemlock_app::ports::StoreError;
use kemlock_crypto::agent1::KxSuite;
use kemlock_crypto::agent1::approver::{
    ApproverEntry, ApproverSetBody, open_approver_set_box, seal_approver_set_box,
    verify_next_approver_set,
};
use kemlock_crypto::agent1::pairing::{
    EnrollPhoneKeys, PairingKeys, PhonePairInitBody, RunnerPairCommitBody, approver_pk_hash,
    pairing_check_code, runner_pk_hash, sas_phone_commit, sas_word_indexes, sign_enroll_candidate,
    verify_enroll_candidate,
};
use kemlock_crypto::device_proof as wire;
use kemlock_crypto::hash::sha256;
use kemlock_crypto::kx1;
use kemlock_crypto::sig::{SigSigningKey, SigSuite, context as sig_ctx};
use kemlock_crypto::sig2;
use kemlock_domain::agents::{
    AgentNoticeUploadFrame, AgentRequestUploadFrame, ApproverKeyBox, CONTROL_BOX_LEN, KEY_BOX_LEN,
    MAX_OPEN_REQUESTS_PER_RUNNER, NOTICE_BODY_CT_LEN, RELEASE_BOX_LEN, REQUEST_BODY_CT_LEN,
};
use kemlock_domain::{
    AgentRequestId, ApproverId, ControlId, DeviceId, ItemId, Owner, RunnerId, UserId,
};
use serde_json::json;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

// ---- Test helpers ----

type RecordedAlert = (UserId, Vec<DeviceId>, String, u32);

#[derive(Default, Debug)]
struct RecordedPush {
    alerts: Mutex<Vec<RecordedAlert>>,
    cancels: Mutex<Vec<(UserId, Vec<DeviceId>, String)>>,
    lease_wakes: Mutex<Vec<(UserId, Vec<DeviceId>)>>,
}

impl AgentPushHook for RecordedPush {
    fn notify_alert(
        &self,
        user: UserId,
        target_devices: Vec<DeviceId>,
        collapse_id: String,
        expiration_sec: u32,
    ) {
        self.alerts
            .lock()
            .expect("lock")
            .push((user, target_devices, collapse_id, expiration_sec));
    }

    fn notify_cancel(&self, user: UserId, target_devices: Vec<DeviceId>, collapse_id: String) {
        self.cancels
            .lock()
            .expect("lock")
            .push((user, target_devices, collapse_id));
    }

    fn notify_lease_wake(&self, user: UserId, target_devices: Vec<DeviceId>) {
        self.lease_wakes
            .lock()
            .expect("lock")
            .push((user, target_devices));
    }
}

/// Mock `FederationView` marking every account as a replica whose home is elsewhere.
struct ReplicaView;

impl FederationView for ReplicaView {
    fn vault_servers(&self, _vault: Owner) -> BoxFut<'_, Result<Option<VaultServers>, StoreError>> {
        Box::pin(async { Ok(None) })
    }
    fn siblings(&self, _owner: Owner) -> BoxFut<'_, Result<Vec<SiblingSet>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn resolve_siblings(
        &self,
        _owner: Owner,
        _item: ItemId,
        _resolution: Resolution,
    ) -> BoxFut<'_, Result<u64, StoreError>> {
        Box::pin(async { Ok(0) })
    }
    fn is_replica_account(&self, _user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async { Ok(true) })
    }
    fn send_home(&self, _owner: UserId) -> BoxFut<'_, Result<Option<String>, StoreError>> {
        Box::pin(async { Ok(Some("https://home.example.org".to_owned())) })
    }
}

struct AgentHarness {
    app: App,
    router: axum::Router,
    push: Arc<RecordedPush>,
}

impl AgentHarness {
    fn new(flag_enabled: bool) -> Self {
        let app = App::new(true);
        app.api.live.set_agent_access_1(flag_enabled);
        let push = Arc::new(RecordedPush::default());
        app.api.set_agent_push(push.clone());
        let repo = MemoryAgentRepo::new();
        let router = app
            .router
            .clone()
            .merge(agents_router(app.api.clone(), repo));
        AgentHarness { app, router, push }
    }

    fn with_replica_view(mut self) -> Self {
        let view: SharedView = Arc::new(ReplicaView);
        self.router = self.router.layer(axum::Extension(view));
        self
    }

    fn client(&self) -> Client {
        Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        )
    }

    fn eddsa_client(&self) -> Client {
        Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::eddsa(),
        )
    }
}

struct PhoneCrypto {
    approver_id: [u8; 16],
    device_id: [u8; 16],
    approver_sk: SigSigningKey,
    entry: ApproverEntry,
}

impl PhoneCrypto {
    fn generate(seed: u8, device_id: Uuid, label: &str, now: i64) -> Self {
        let approver_id = *Uuid::new_v4().as_bytes();
        let approver_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[seed; 64]));
        let lease_sk =
            SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[seed.wrapping_add(50); 64]));
        let kx_sk = kx1::PrivateKey::from_bytes(&[seed.wrapping_add(100); 96]);
        let entry = ApproverEntry {
            approver_id,
            device_id: *device_id.as_bytes(),
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: approver_sk.public_key().expect("pk"),
            lease_sig_pk: lease_sk.public_key().expect("lease pk"),
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: kx_sk.public_key().expect("kx pk"),
            device_label: label.to_owned(),
            enrolled_at: now,
        };
        PhoneCrypto {
            approver_id,
            device_id: *device_id.as_bytes(),
            approver_sk,
            entry,
        }
    }

    fn device_pop(&self, account_id: &[u8; 16], dpop_jkt: &str) -> Vec<u8> {
        let msg =
            approver_device_pop_message(account_id, &self.device_id, &self.approver_id, dpop_jkt);
        self.approver_sk
            .sign(sig_ctx::AGENT_ENROLL_PHONE, &msg)
            .expect("sign pop")
    }
}

struct RunnerCrypto {
    runner_id: [u8; 16],
    sig_sk: SigSigningKey,
    kx_sk: kx1::PrivateKey,
}

impl RunnerCrypto {
    fn generate(seed: u8) -> Self {
        let runner_id = *Uuid::new_v4().as_bytes();
        let sig_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[seed; 64]));
        let kx_sk = kx1::PrivateKey::from_bytes(&[seed.wrapping_add(77); 96]);
        RunnerCrypto {
            runner_id,
            sig_sk,
            kx_sk,
        }
    }
}

async fn opaque_reauth_pair(client: &Client, email: &str) -> (String, String) {
    let (state, request) =
        kemlock_crypto::opaque::client_login_start(&PASSWORD).expect("login start");
    let started = client
        .post(
            "/kem/v1/auth/opaque/start",
            json!({"email": email, "request": b64(&request)}),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let j = started.json();
    let response = unb64(j["response"].as_str().expect("response"));
    let (finalization, _, _) =
        kemlock_crypto::opaque::client_login_finish(state, &PASSWORD, &response)
            .expect("login finish");
    (
        j["loginState"].as_str().expect("loginState").to_owned(),
        b64(&finalization),
    )
}

async fn enable_phone1(
    h: &AgentHarness,
    phone1: &Client,
    email: &str,
) -> (
    common::Session,
    PhoneCrypto,
    ApproverSetBody,
    [u8; 32],
    Vec<u8>,
) {
    let session = register_and_sign_in(phone1, email).await;
    let user_uuid = Uuid::parse_str(&session.user_id).expect("user uuid");
    let dev_uuid = Uuid::parse_str(&session.device_id).expect("device uuid");
    let now = h.app.now();
    let pc = PhoneCrypto::generate(1, dev_uuid, "iPhone 17 Pro", now);

    let set1 = ApproverSetBody {
        sig_suite: SigSuite::Sig2,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        approver_epoch: 1,
        prev_approver_set_hash: [0u8; 32],
        signer_approver_id: pc.approver_id,
        active: vec![pc.entry.clone()],
        revoked: vec![],
        issued_at: now,
    };
    let set1_signed = set1.sign(&pc.approver_sk).expect("sign set1");
    let set1_hash = set1.body_hash().expect("hash");
    let pop = pc.device_pop(user_uuid.as_bytes(), &phone1.key.thumbprint());

    let (login_state, finalization) = opaque_reauth_pair(phone1, email).await;
    let reply = phone1
        .post_authed(
            "/kem/v1/agents/enable",
            &session.access_token,
            json!({
                "loginState": login_state,
                "finalization": finalization,
                "approverSetSigned": b64(&set1_signed),
                "approverDevicePop": b64(&pop),
            }),
        )
        .await;
    assert_eq!(
        reply.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(reply.header("x-klavidor-server-now").is_some());
    (session, pc, set1, set1_hash, set1_signed)
}

/// Runs a full QR pairing flow and returns `(runner_id, access_token, refresh_token)`.
#[allow(clippy::too_many_arguments)]
async fn pair_runner_qr(
    h: &AgentHarness,
    phone: &Client,
    session: &common::Session,
    pc: &PhoneCrypto,
    set_signed: &[u8],
    runner_client: &Client,
    rc: &RunnerCrypto,
    secret_byte: u8,
) -> (RunnerId, String, String) {
    let now = h.app.now();
    let user_uuid = Uuid::parse_str(&session.user_id).expect("user uuid");
    let pairing_secret = [secret_byte; 32];
    let keys = PairingKeys::derive(&pairing_secret).expect("derive");
    let r_sig_pk = rc.sig_sk.public_key().expect("sig pk");
    let r_kx_pk = rc.kx_sk.public_key().expect("kx pk");
    let r_hash = runner_pk_hash(
        &rc.runner_id,
        &r_sig_pk,
        &r_kx_pk,
        &runner_client.key.thumbprint(),
    )
    .expect("pk hash");

    let init = PhonePairInitBody {
        sig_suite: SigSuite::Sig2,
        server_origin: common::DOMAIN.to_owned(),
        pairing_id: keys.pairing_id,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        account_bundle_fingerprint: [0x55; 64],
        enrolling_approver_id: pc.approver_id,
        runner_pk_hash: r_hash,
        approver_set_signed: set_signed.to_vec(),
        account_display_name: "Alice".to_owned(),
        phone_display_name: "iPhone 17 Pro".to_owned(),
        issued_at: now,
        expires_at: now + 180,
    };
    let (init_b, init_sig, init_mac) = init
        .sign_and_mac(&pc.approver_sk, &keys.k_pair_phone)
        .expect("sign init");

    let opened = phone
        .post_authed(
            "/kem/v1/agents/pair",
            &session.access_token,
            json!({
                "pairingId": b64(&keys.pairing_id),
                "pollVerifier": b64(&keys.poll_verifier),
                "phoneInitBody": b64(&init_b),
                "phoneSig": b64(&init_sig),
                "phoneMac": b64(&init_mac),
                "qrCreatedAt": now - 10,
            }),
        )
        .await;
    assert_eq!(opened.status, StatusCode::CREATED, "{:?}", opened.json());

    let pid_b64 = b64(&keys.pairing_id);
    let poll_hdr = b64(&keys.k_pair_poll);

    // Runner fetches PhonePairInit with wrong poll secret -> 401.
    let bad_fetch = runner_client
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/fetch"),
            Req {
                no_proof: true,
                headers: vec![("x-klavidor-pair-poll", b64(&[0xFF; 32]))],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(bad_fetch.status, StatusCode::UNAUTHORIZED);

    // Runner fetches with valid X-Klavidor-Pair-Poll -> 200.
    let fetched = runner_client
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/fetch"),
            Req {
                no_proof: true,
                headers: vec![("x-klavidor-pair-poll", poll_hdr.clone())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(fetched.status, StatusCode::OK, "{:?}", fetched.json());
    let fetched_j = fetched.json();
    let (verified_init, _, _) = PhonePairInitBody::verify_with_mac(
        &unb64(fetched_j["phoneInitBody"].as_str().expect("body")),
        &unb64(fetched_j["phoneSig"].as_str().expect("sig")),
        &unb64(fetched_j["phoneMac"].as_str().expect("mac"))
            .try_into()
            .expect("32"),
        &keys.k_pair_phone,
    )
    .expect("runner verifies phone init");
    assert_eq!(verified_init, init);

    // Runner commits with X-Klavidor-Pair-Poll + DPoP proof.
    let commit = RunnerPairCommitBody {
        sig_suite: SigSuite::Sig2,
        server_origin: common::DOMAIN.to_owned(),
        pairing_id: keys.pairing_id,
        account_id: *user_uuid.as_bytes(),
        runner_id: rc.runner_id,
        runner_sig_pk: r_sig_pk,
        kx_suite: KxSuite::Kx1,
        runner_kx_pk: r_kx_pk,
        dpop_jwk_json: runner_client.key.jwk().to_string(),
        runner_hostname: "workstation".to_owned(),
        os_summary: "Amethystora Linux".to_owned(),
        phone_binding_hash: sha256(&init_b),
        issued_at: now,
    };
    let (com_b, com_sig, com_mac) = commit
        .sign_and_mac(&rc.sig_sk, &keys.k_pair_runner)
        .expect("sign commit");
    let committed = runner_client
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/commit"),
            Req {
                headers: vec![("x-klavidor-pair-poll", poll_hdr.clone())],
                body: Some(json!({
                    "runnerCommitBody": b64(&com_b),
                    "runnerSig": b64(&com_sig),
                    "runnerMac": b64(&com_mac),
                })),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(
        committed.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        String::from_utf8_lossy(&committed.body)
    );

    // Phone polls GET /pair/{id} and verifies 10-digit code.
    let polled = phone
        .get_authed(
            &format!("/kem/v1/agents/pair/{pid_b64}"),
            &session.access_token,
        )
        .await;
    assert_eq!(polled.status, StatusCode::OK);
    let pj = polled.json();
    assert_eq!(pj["status"], "committed");
    let code = pairing_check_code(
        &init_b,
        &unb64(pj["runnerCommitBody"].as_str().expect("body")),
    )
    .expect("code");
    assert_eq!(code.len(), 10);

    // Runner tries /claim before activation -> 202.
    let pre_claim = runner_client
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/claim"),
            Req {
                headers: vec![("x-klavidor-pair-poll", poll_hdr.clone())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(pre_claim.status, StatusCode::ACCEPTED);

    // Phone activates -> 204.
    let act = phone
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/activate"),
            Req {
                access_token: Some(&session.access_token),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(act.status, StatusCode::NO_CONTENT);

    // Runner claims once -> 200 tokens.
    let claimed = runner_client
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/claim"),
            Req {
                headers: vec![("x-klavidor-pair-poll", poll_hdr.clone())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(claimed.status, StatusCode::OK, "{:?}", claimed.json());
    let cj = claimed.json();
    let access_token = cj["accessToken"].as_str().expect("accessToken").to_owned();
    let refresh_token = cj["refreshToken"]
        .as_str()
        .expect("refreshToken")
        .to_owned();
    assert!(access_token.starts_with("klv_ra_"));
    assert!(refresh_token.starts_with("klv_rr_"));
    assert_eq!(cj["expiresIn"], 600);

    // Second /claim -> 404 (slot atomically deleted).
    let replay = runner_client
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/claim"),
            Req {
                headers: vec![("x-klavidor-pair-poll", poll_hdr)],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(replay.status, StatusCode::NOT_FOUND);

    (
        RunnerId(Uuid::from_bytes(rc.runner_id)),
        access_token,
        refresh_token,
    )
}

// ---- Tests ----

#[tokio::test]
async fn feature_flag_and_home_server_guard_and_server_now_header() {
    // 1. Default flag OFF -> 404 and omitted from /config.
    let h_off = AgentHarness::new(false);
    let c_off = h_off.client();
    let cfg = c_off.get("/kem/v1/config").await;
    assert_eq!(cfg.status, StatusCode::OK);
    let features = cfg.json()["features"].as_array().expect("features").clone();
    assert!(
        !features.iter().any(|f| f == "agent-access-1"),
        "feature must be off by default"
    );
    let blocked = c_off.get("/kem/v1/agents/requests").await;
    assert_eq!(blocked.status, StatusCode::NOT_FOUND);
    assert_eq!(
        blocked.header("x-klavidor-server-now"),
        Some(h_off.app.now().to_string().as_str())
    );

    // 2. Flag ON -> present in /config.
    let h_on = AgentHarness::new(true);
    let c_on = h_on.client();
    let cfg_on = c_on.get("/kem/v1/config").await;
    let features_on = cfg_on.json()["features"]
        .as_array()
        .expect("features")
        .clone();
    assert!(features_on.iter().any(|f| f == "agent-access-1"));

    // 3. Replica server returns 409 {"error":"home_server_required"} + X-Klavidor-Server-Now.
    let h_rep = AgentHarness::new(true).with_replica_view();
    let c_rep = h_rep.client();
    let sess = register_and_sign_in(&c_rep, "replica@example.org").await;
    let rep_ans = c_rep
        .get_authed("/kem/v1/agents/requests", &sess.access_token)
        .await;
    assert_eq!(rep_ans.status, StatusCode::CONFLICT);
    assert_eq!(rep_ans.json()["error"], "home_server_required");
    assert!(rep_ans.header("x-klavidor-server-now").is_some());
}

#[tokio::test]
async fn qr_pairing_dpop_refresh_isolation_spoofed_device_and_release_lifecycle() {
    let h = AgentHarness::new(true);
    let phone1 = h.client();
    let email = "alice@example.org";

    // Enable rejects missing OPAQUE proof and bad PoP before spending password.
    let sess1_temp = register_and_sign_in(&phone1, email).await;
    let user_uuid = Uuid::parse_str(&sess1_temp.user_id).expect("uuid");
    let dev_uuid = Uuid::parse_str(&sess1_temp.device_id).expect("uuid");
    let now = h.app.now();
    let pc1 = PhoneCrypto::generate(1, dev_uuid, "iPhone 17", now);
    let set1 = ApproverSetBody {
        sig_suite: SigSuite::Sig2,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        approver_epoch: 1,
        prev_approver_set_hash: [0u8; 32],
        signer_approver_id: pc1.approver_id,
        active: vec![pc1.entry.clone()],
        revoked: vec![],
        issued_at: now,
    };
    let set1_signed = set1.sign(&pc1.approver_sk).expect("sign");
    let pop1 = pc1.device_pop(user_uuid.as_bytes(), &phone1.key.thumbprint());

    // Missing OPAQUE proof -> 400.
    let no_reauth = phone1
        .post_authed(
            "/kem/v1/agents/enable",
            &sess1_temp.access_token,
            json!({
                "approverSetSigned": b64(&set1_signed),
                "approverDevicePop": b64(&pop1),
            }),
        )
        .await;
    assert_eq!(no_reauth.status, StatusCode::BAD_REQUEST);

    // Bad PoP signature -> 400.
    let mut bad_pop = pop1.clone();
    bad_pop[0] ^= 0xFF;
    let (ls_bad, fin_bad) = opaque_reauth_pair(&phone1, email).await;
    let bad_pop_res = phone1
        .post_authed(
            "/kem/v1/agents/enable",
            &sess1_temp.access_token,
            json!({
                "loginState": ls_bad,
                "finalization": fin_bad,
                "approverSetSigned": b64(&set1_signed),
                "approverDevicePop": b64(&bad_pop),
            }),
        )
        .await;
    assert_eq!(bad_pop_res.status, StatusCode::BAD_REQUEST);

    // Valid enable -> 204 (and second enable -> 409).
    let (ls_ok, fin_ok) = opaque_reauth_pair(&phone1, email).await;
    let enabled = phone1
        .post_authed(
            "/kem/v1/agents/enable",
            &sess1_temp.access_token,
            json!({
                "loginState": ls_ok,
                "finalization": fin_ok,
                "approverSetSigned": b64(&set1_signed),
                "approverDevicePop": b64(&pop1),
            }),
        )
        .await;
    assert_eq!(enabled.status, StatusCode::NO_CONTENT);
    let double = phone1
        .post_authed(
            "/kem/v1/agents/enable",
            &sess1_temp.access_token,
            json!({
                "approverSetSigned": b64(&set1_signed),
                "approverDevicePop": b64(&pop1),
            }),
        )
        .await;
    assert_eq!(double.status, StatusCode::CONFLICT);

    // Full QR pairing + EdDSA runner DPoP.
    let runner = h.eddsa_client();
    let rc = RunnerCrypto::generate(11);
    let (runner_id, access1, refresh1) = pair_runner_qr(
        &h,
        &phone1,
        &sess1_temp,
        &pc1,
        &set1_signed,
        &runner,
        &rc,
        0x42,
    )
    .await;

    // Runner token refresh rotates both tokens.
    let refreshed = runner
        .post(
            "/kem/v1/agents/runner/token/refresh",
            json!({"refreshToken": refresh1}),
        )
        .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.json());
    let rj = refreshed.json();
    let access2 = rj["accessToken"].as_str().expect("access").to_owned();
    let refresh2 = rj["refreshToken"].as_str().expect("refresh").to_owned();
    assert_ne!(access1, access2);
    assert_ne!(refresh1, refresh2);
    let replay_refresh = runner
        .post(
            "/kem/v1/agents/runner/token/refresh",
            json!({"refreshToken": refresh1}),
        )
        .await;
    // A lost reply: the old token is answered again with the same successor.
    assert_eq!(replay_refresh.status, StatusCode::OK);
    assert_eq!(replay_refresh.json()["accessToken"], access2.as_str());
    assert_eq!(replay_refresh.json()["refreshToken"], refresh2.as_str());
    // Different DPoP key cannot use runner's refresh token -> 401.
    let thief = h.client();
    let stolen_refresh = thief
        .post(
            "/kem/v1/agents/runner/token/refresh",
            json!({"refreshToken": refresh2}),
        )
        .await;
    assert_eq!(stolen_refresh.status, StatusCode::UNAUTHORIZED);

    // ---- Strict namespace isolation ----
    for (method, path) in [
        ("GET", "/kem/v1/agents/requests"),
        ("POST", "/kem/v1/agents/disable"),
        ("GET", "/kem/v1/agents/notices"),
        ("POST", "/kem/v1/agents/approvers"),
    ] {
        let res = runner
            .send(
                method,
                path,
                Req {
                    access_token: Some(&access2),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "runner token must be rejected with 403 on phone route {method} {path}"
        );
    }
    let runner_on_release = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/requests/{}/release", Uuid::new_v4()),
            Req {
                access_token: Some(&access2),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(vec![0xAA; RELEASE_BOX_LEN]),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(runner_on_release.status, StatusCode::FORBIDDEN);

    // Account JWT token must be rejected with 403 on /runner/*.
    for (method, path) in [
        ("GET", "/kem/v1/agents/runner/inbox"),
        ("GET", "/kem/v1/agents/runner/manifest"),
        ("POST", "/kem/v1/agents/runner/lease-wake"),
    ] {
        let res = phone1
            .send(
                method,
                path,
                Req {
                    access_token: Some(&sess1_temp.access_token),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "account token must be rejected with 403 on runner route {method} {path}"
        );
    }

    // ---- Spoofed DeviceKind attack rejected ----
    let spoof = h.client();
    let spoof_signin = sign_in_reply(
        &spoof,
        email,
        json!({"name": "Spoofed iPhone", "kind": "kemlock-ios"}),
    )
    .await;
    assert_eq!(spoof_signin.status, StatusCode::OK);
    let spoof_sess = common::Session::from_tokens(&spoof_signin.json()["tokens"]);

    // Runner creates a request (binary framing, exact 16,412 B + 1,661 B).
    let req_id = AgentRequestId::random();
    let frame = AgentRequestUploadFrame {
        request_id: req_id,
        expires_at: h.app.now() + 300,
        body_ct: vec![0x31; REQUEST_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
            key_box: vec![0x32; KEY_BOX_LEN],
        }],
    };
    let created = runner
        .send(
            "POST",
            "/kem/v1/agents/runner/requests",
            Req {
                access_token: Some(&access2),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(frame.encode().expect("encode")),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());
    // Fast-path AgentPushHook fired targeting ONLY enrolled approver device!
    {
        let alerts = h.push.alerts.lock().expect("lock");
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].1, vec![DeviceId(dev_uuid)]);
        assert!(!alerts[0].2.is_empty() && alerts[0].2.len() <= 64);
    }

    // Spoofed `kemlock-ios` device cannot list requests, release, or send controls -> 403!
    assert_eq!(
        spoof
            .get_authed("/kem/v1/agents/requests", &spoof_sess.access_token)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let spoof_release = spoof
        .send(
            "POST",
            &format!("/kem/v1/agents/requests/{}/release", req_id.0),
            Req {
                access_token: Some(&spoof_sess.access_token),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(vec![0xCC; RELEASE_BOX_LEN]),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(spoof_release.status, StatusCode::FORBIDDEN);
    assert_eq!(spoof_release.problem(), "not-enrolled-approver");

    // Runner polls pending request -> 202.
    let pending_poll = runner
        .get_authed(
            &format!("/kem/v1/agents/runner/requests/{}", req_id.0),
            &access2,
        )
        .await;
    assert_eq!(pending_poll.status, StatusCode::ACCEPTED);

    // Enrolled Phone 1 sees request.
    let list = phone1
        .get_authed("/kem/v1/agents/requests", &sess1_temp.access_token)
        .await;
    assert_eq!(list.status, StatusCode::OK);
    let reqs = list.json()["requests"]
        .as_array()
        .expect("requests")
        .clone();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0]["requestId"], req_id.0.to_string());

    // Wrong release length -> 400.
    let bad_len = phone1
        .send(
            "POST",
            &format!("/kem/v1/agents/requests/{}/release", req_id.0),
            Req {
                access_token: Some(&sess1_temp.access_token),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(vec![0xCC; RELEASE_BOX_LEN - 1]),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(bad_len.status, StatusCode::BAD_REQUEST);

    // Exact 34,397 B release -> 204; second release -> 409 (atomic first-writer-wins!).
    let release_bytes = vec![0xDE; RELEASE_BOX_LEN];
    let rel1 = phone1
        .send(
            "POST",
            &format!("/kem/v1/agents/requests/{}/release", req_id.0),
            Req {
                access_token: Some(&sess1_temp.access_token),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(release_bytes.clone()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(rel1.status, StatusCode::NO_CONTENT);
    let rel2 = phone1
        .send(
            "POST",
            &format!("/kem/v1/agents/requests/{}/release", req_id.0),
            Req {
                access_token: Some(&sess1_temp.access_token),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(release_bytes.clone()),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(rel2.status, StatusCode::CONFLICT);

    // Runner fetches release -> 200 application/octet-stream exact 34,397 B, atomically deleted!
    let got_rel = runner
        .get_authed(
            &format!("/kem/v1/agents/runner/requests/{}", req_id.0),
            &access2,
        )
        .await;
    assert_eq!(got_rel.status, StatusCode::OK);
    assert_eq!(got_rel.content_type(), "application/octet-stream");
    assert_eq!(got_rel.body, release_bytes);
    let got_again = runner
        .get_authed(
            &format!("/kem/v1/agents/runner/requests/{}", req_id.0),
            &access2,
        )
        .await;
    assert_eq!(got_again.status, StatusCode::NOT_FOUND);

    // Cancel flow + silent cancel push + notice fetch/ack.
    let cancel_id = AgentRequestId::random();
    let cancel_req = AgentRequestUploadFrame {
        request_id: cancel_id,
        expires_at: h.app.now() + 300,
        body_ct: vec![0x41; REQUEST_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
            key_box: vec![0x42; KEY_BOX_LEN],
        }],
    };
    assert_eq!(
        runner
            .send(
                "POST",
                "/kem/v1/agents/runner/requests",
                Req {
                    access_token: Some(&access2),
                    headers: vec![("content-type", "application/octet-stream".to_owned())],
                    raw_body: Some(cancel_req.encode().expect("encode")),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::CREATED
    );
    let notice_frame = AgentNoticeUploadFrame {
        body_ct: vec![0x51; NOTICE_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
            key_box: vec![0x52; KEY_BOX_LEN],
        }],
    };
    // Cancelling a non-existent requestId must return 404 and dispatch NO notice or push (KS-N02).
    let bogus_cancel = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/runner/requests/{}/cancel", Uuid::new_v4()),
            Req {
                access_token: Some(&access2),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(notice_frame.encode().expect("encode")),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(bogus_cancel.status, StatusCode::NOT_FOUND);
    assert!(h.push.cancels.lock().expect("lock").is_empty());

    let alert_cid = h
        .push
        .alerts
        .lock()
        .expect("lock")
        .last()
        .expect("alert recorded")
        .2
        .clone();
    let cancelled = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/runner/requests/{}/cancel", cancel_id.0),
            Req {
                access_token: Some(&access2),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(notice_frame.encode().expect("encode")),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    {
        let cancels = h.push.cancels.lock().expect("lock");
        assert_eq!(cancels.len(), 1);
        assert_eq!(
            cancels[0].2, alert_cid,
            "cancel push must carry the exact collapse_id of the cancelled request"
        );
    }
    let notices = phone1
        .get_authed("/kem/v1/agents/notices", &sess1_temp.access_token)
        .await;
    assert_eq!(notices.status, StatusCode::OK);
    let n_arr = notices.json()["notices"]
        .as_array()
        .expect("notices")
        .clone();
    assert_eq!(n_arr.len(), 1);
    assert_eq!(n_arr[0]["kind"], "cancel");
    let notice_id = n_arr[0]["noticeId"].as_str().expect("id").to_owned();
    assert_eq!(
        phone1
            .send(
                "DELETE",
                &format!("/kem/v1/agents/notices/{notice_id}"),
                Req {
                    access_token: Some(&sess1_temp.access_token),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Control (exact 9,821 B) + Manifest + Inbox + Acks + Lease-wake rate limit (1/hr).
    let ctrl_id = ControlId::random();
    assert_eq!(
        phone1
            .send(
                "POST",
                &format!("/kem/v1/agents/runners/{}/control", runner_id.0),
                Req {
                    access_token: Some(&sess1_temp.access_token),
                    headers: vec![
                        ("content-type", "application/octet-stream".to_owned()),
                        ("x-control-id", ctrl_id.0.to_string()),
                    ],
                    raw_body: Some(vec![0x77; CONTROL_BOX_LEN]),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let manifest_bytes = vec![0x88; 512];
    assert_eq!(
        phone1
            .send(
                "POST",
                &format!("/kem/v1/agents/runners/{}/manifest", runner_id.0),
                Req {
                    access_token: Some(&sess1_temp.access_token),
                    headers: vec![
                        ("content-type", "application/octet-stream".to_owned()),
                        ("x-manifest-seq", "1".to_owned()),
                    ],
                    raw_body: Some(manifest_bytes.clone()),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let inbox = runner
        .get_authed("/kem/v1/agents/runner/inbox", &access2)
        .await;
    assert_eq!(inbox.status, StatusCode::OK);
    let ij = inbox.json();
    assert_eq!(ij["controls"].as_array().expect("c").len(), 1);
    assert_eq!(ij["latestManifestSeq"], 1);
    let mf = runner
        .get_authed("/kem/v1/agents/runner/manifest", &access2)
        .await;
    assert_eq!(mf.status, StatusCode::OK);
    assert_eq!(mf.header("x-manifest-seq"), Some("1"));
    assert_eq!(mf.body, manifest_bytes);
    assert_eq!(
        runner
            .send(
                "DELETE",
                &format!("/kem/v1/agents/runner/inbox/controls/{}", ctrl_id.0),
                Req {
                    access_token: Some(&access2),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Lease-wake: first 202, second within 1 hr -> 429.
    assert_eq!(
        runner
            .send(
                "POST",
                "/kem/v1/agents/runner/lease-wake",
                Req {
                    access_token: Some(&access2),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        runner
            .send(
                "POST",
                "/kem/v1/agents/runner/lease-wake",
                Req {
                    access_token: Some(&access2),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Open request cap: 10 open allowed, 11th -> 429.
    let mut last_open = AgentRequestId::random();
    for _ in 0..MAX_OPEN_REQUESTS_PER_RUNNER {
        last_open = AgentRequestId::random();
        let f = AgentRequestUploadFrame {
            request_id: last_open,
            expires_at: h.app.now() + 300,
            body_ct: vec![0x61; REQUEST_BODY_CT_LEN],
            key_boxes: vec![ApproverKeyBox {
                approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
                key_box: vec![0x62; KEY_BOX_LEN],
            }],
        };
        assert_eq!(
            runner
                .send(
                    "POST",
                    "/kem/v1/agents/runner/requests",
                    Req {
                        access_token: Some(&access2),
                        headers: vec![("content-type", "application/octet-stream".to_owned())],
                        raw_body: Some(f.encode().expect("encode")),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::CREATED
        );
    }
    let overflow_frame = AgentRequestUploadFrame {
        request_id: AgentRequestId::random(),
        expires_at: h.app.now() + 300,
        body_ct: vec![0x63; REQUEST_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
            key_box: vec![0x64; KEY_BOX_LEN],
        }],
    };
    assert_eq!(
        runner
            .send(
                "POST",
                "/kem/v1/agents/runner/requests",
                Req {
                    access_token: Some(&access2),
                    headers: vec![("content-type", "application/octet-stream".to_owned())],
                    raw_body: Some(overflow_frame.encode().expect("encode")),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Advance clock past expires_at -> 410 Gone!
    h.app.clock.advance(time::Duration::seconds(320));
    let expired = runner
        .get_authed(
            &format!("/kem/v1/agents/runner/requests/{}", last_open.0),
            &access2,
        )
        .await;
    assert_eq!(expired.status, StatusCode::GONE);

    // Scheduled account erasure (grace period) must immediately block runner auth and refresh (KS-N01).
    let account_user_id = UserId(Uuid::parse_str(&sess1_temp.user_id).expect("uuid"));
    h.app.store.set_erasure_pending(account_user_id, true);
    assert_eq!(
        runner
            .get_authed("/kem/v1/agents/runner/inbox", &access2)
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "runner access token must be rejected while account erasure is pending"
    );
    assert_eq!(
        runner
            .post(
                "/kem/v1/agents/runner/token/refresh",
                json!({"refreshToken": refresh2}),
            )
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "runner token refresh must be rejected while account erasure is pending"
    );
    h.app.store.set_erasure_pending(account_user_id, false);
    assert_eq!(
        runner
            .get_authed("/kem/v1/agents/runner/inbox", &access2)
            .await
            .status,
        StatusCode::OK
    );

    // Revoke runner -> 204; both access and refresh tokens immediately invalid (401).
    assert_eq!(
        phone1
            .send(
                "DELETE",
                &format!("/kem/v1/agents/runners/{}", runner_id.0),
                Req {
                    access_token: Some(&sess1_temp.access_token),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        runner
            .get_authed("/kem/v1/agents/runner/inbox", &access2)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        runner
            .post(
                "/kem/v1/agents/runner/token/refresh",
                json!({"refreshToken": refresh2}),
            )
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_spent_runner_refresh_token_after_its_grace_or_with_another_key_revokes_the_runner() {
    let h = AgentHarness::new(true);
    let phone = h.client();
    let (sess, pc, _set1, _h1, set1_signed) =
        enable_phone1(&h, &phone, "runner-reuse@example.org").await;

    for (seed, late) in [(0x21, true), (0x22, false)] {
        let runner = h.eddsa_client();
        let rc = RunnerCrypto::generate(seed);
        let (_, _, first) =
            pair_runner_qr(&h, &phone, &sess, &pc, &set1_signed, &runner, &rc, seed).await;
        let refreshed = runner
            .post(
                "/kem/v1/agents/runner/token/refresh",
                json!({"refreshToken": first}),
            )
            .await;
        assert_eq!(refreshed.status, StatusCode::OK);
        let access = refreshed.json()["accessToken"]
            .as_str()
            .expect("access")
            .to_owned();

        // Late from the runner itself, or at once from another key.
        let thief = h.client();
        let presenter = if late {
            h.app.clock.advance(time::Duration::seconds(60));
            &runner
        } else {
            &thief
        };
        assert_eq!(
            presenter
                .post(
                    "/kem/v1/agents/runner/token/refresh",
                    json!({"refreshToken": first}),
                )
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            runner
                .get_authed("/kem/v1/agents/runner/inbox", &access)
                .await
                .status,
            StatusCode::UNAUTHORIZED,
            "the successor goes with the reused token"
        );
    }
}

#[tokio::test]
async fn one_runner_renews_only_so_often() {
    let h = AgentHarness::new(true);
    let phone = h.client();
    let (sess, pc, _set1, _h1, set1_signed) =
        enable_phone1(&h, &phone, "runner-often@example.org").await;
    let runner = h.eddsa_client();
    let rc = RunnerCrypto::generate(0x23);
    let (_, _, mut refresh) =
        pair_runner_qr(&h, &phone, &sess, &pc, &set1_signed, &runner, &rc, 0x23).await;
    for _ in 0..60 {
        let renewed = refresh_runner(&runner, &refresh, None).await;
        assert_eq!(renewed.status, StatusCode::OK, "{:?}", renewed.json());
        refresh = renewed.json()["refreshToken"]
            .as_str()
            .expect("refresh")
            .to_owned();
    }
    let over = refresh_runner(&runner, &refresh, None).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn runners_do_not_use_up_their_owners_request_budget() {
    let h = AgentHarness::new(true);
    let phone = h.client();
    let (sess, pc, _set1, _h1, set1_signed) =
        enable_phone1(&h, &phone, "runner-budget@example.org").await;
    let runner = h.eddsa_client();
    let rc = RunnerCrypto::generate(0x24);
    let (_, access, _) =
        pair_runner_qr(&h, &phone, &sess, &pc, &set1_signed, &runner, &rc, 0x24).await;
    h.app.api.limits.runner_account.set_limit(3);
    let mut answered = Vec::new();
    for _ in 0..4 {
        answered.push(
            runner
                .get_authed("/kem/v1/agents/runner/inbox", &access)
                .await
                .status,
        );
    }
    assert_eq!(answered[3], StatusCode::TOO_MANY_REQUESTS);
    // The phone still gets through, and can take the runners' access away.
    let owner = phone
        .get_authed("/kem/v1/agents/requests", &sess.access_token)
        .await;
    assert_eq!(owner.status, StatusCode::OK, "{:?}", owner.json());
}

#[tokio::test]
async fn pairing_and_enrolment_wait_while_the_disk_is_low() {
    let h = AgentHarness::new(true);
    let phone = h.client();
    let (sess, _pc, _set1, _h1, _set1_signed) =
        enable_phone1(&h, &phone, "slots-disk@example.org").await;
    let phone2 = h.client();
    let email = "slots-disk@example.org";
    let p2 = sign_in_reply(
        &phone2,
        email,
        json!({"name": "iPad", "kind": "kemlock-ios"}),
    )
    .await;
    assert_eq!(p2.status, StatusCode::OK);
    let sess2 = common::Session::from_tokens(&p2.json()["tokens"]);
    let dev2 = Uuid::parse_str(&sess2.device_id).expect("dev2");
    let pc2 = PhoneCrypto::generate(2, dev2, "iPad", h.app.now());
    let enroll_keys = EnrollPhoneKeys::derive(&[0x5B; 32]).expect("enroll keys");
    let (eb, esig, emac) =
        sign_enroll_candidate(&pc2.entry, &pc2.approver_sk, &enroll_keys.k_enroll).expect("sign");
    h.app.api.live.set_storage_low(true);
    let refused = phone2
        .post_authed(
            "/kem/v1/agents/approvers/enroll",
            &sess2.access_token,
            json!({
                "enrollId": b64(&enroll_keys.enroll_id),
                "entry": b64(&eb),
                "sig": b64(&esig),
                "mac": b64(&emac),
            }),
        )
        .await;
    assert_eq!(refused.status, StatusCode::INSUFFICIENT_STORAGE);
    let pair = phone
        .post_authed(
            "/kem/v1/agents/pair",
            &sess.access_token,
            json!({
                "pairingId": b64(&[0x11; 32]),
                "pollVerifier": b64(&[0x12; 32]),
                "phoneInitBody": b64(&[1, 2, 3]),
                "phoneSig": b64(&[4, 5, 6]),
                "phoneMac": b64(&[0x13; 32]),
            }),
        )
        .await;
    assert_eq!(pair.status, StatusCode::INSUFFICIENT_STORAGE);
}

/// A runner's refresh, with the proof of the key of `seed` over its refresh token, or with none.
async fn refresh_runner(runner: &Client, refresh_token: &str, seed: Option<u8>) -> common::Reply {
    const PATH: &str = "/kem/v1/agents/runner/token/refresh";
    let subject = unb64(
        refresh_token
            .strip_prefix("klv_rr_")
            .expect("a runner token"),
    );
    let mut attempt = 0;
    loop {
        let dpop = runner.proof_for("POST", PATH, None);
        let mut body = json!({"refreshToken": refresh_token});
        if let Some(seed) = seed {
            let seed = [seed; wire::SEED_LEN];
            body["deviceProof"] = json!({
                "publicKey": b64(&wire::public_key(&seed).expect("a public key")),
                "signature": b64(
                    &wire::sign(&seed, Purpose::Refresh, &dpop, &subject).expect("a signature")
                ),
            });
        }
        let reply = runner
            .once(
                "POST",
                PATH,
                &Req {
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

#[tokio::test]
async fn a_runner_with_a_second_key_must_prove_it() {
    let h = AgentHarness::new(true);
    let phone = h.client();
    let (sess, pc, _set1, _h1, set1_signed) =
        enable_phone1(&h, &phone, "runner-second-key@example.org").await;
    let runner = h.eddsa_client();
    let rc = RunnerCrypto::generate(0x31);
    let (_, _, first) =
        pair_runner_qr(&h, &phone, &sess, &pc, &set1_signed, &runner, &rc, 0x31).await;
    let tokens = |reply: &common::Reply| {
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        let json = reply.json();
        (
            json["accessToken"].as_str().expect("access").to_owned(),
            json["refreshToken"].as_str().expect("refresh").to_owned(),
        )
    };
    let refused = |reply: common::Reply, slug: &str| {
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{:?}", reply.json());
        assert_eq!(reply.problem(), slug);
        assert_eq!(reply.header("www-authenticate"), None);
    };

    // The first proof enrols.
    let (_, second) = tokens(&refresh_runner(&runner, &first, Some(1)).await);
    refused(
        refresh_runner(&runner, &second, None).await,
        "device-proof-required",
    );
    // Also for the replaced token, which is still within its grace.
    refused(
        refresh_runner(&runner, &first, None).await,
        "device-proof-required",
    );
    let (access, third) = tokens(&refresh_runner(&runner, &second, Some(1)).await);

    // Another key revokes the runner: it has to pair again.
    refused(
        refresh_runner(&runner, &third, Some(2)).await,
        "device-proof-mismatch",
    );
    assert_eq!(
        runner
            .get_authed("/kem/v1/agents/runner/inbox", &access)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh_runner(&runner, &third, Some(1)).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Each event names the runner.
    let runner_id = Uuid::from_bytes(rc.runner_id).to_string();
    let events = h.app.store.events();
    for action in [
        "auth.second_key_enrolled",
        "auth.second_key_missing",
        "auth.second_key_mismatch",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e.action == action && e.target.as_deref() == Some(runner_id.as_str())),
            "{action}"
        );
    }
}

#[tokio::test]
async fn one_source_starts_only_a_few_sas_slots_in_a_slots_lifetime() {
    let h = AgentHarness::new(true);
    let runner = h.eddsa_client();
    let mut answered = Vec::new();
    for n in 0..11 {
        // Past the minute's limit of starts, well inside the life of the first slot.
        if n == 10 {
            h.app.clock.advance(time::Duration::seconds(61));
        }
        let reply = runner
            .send(
                "POST",
                "/kem/v1/agents/pair/sas/start",
                Req {
                    no_proof: true,
                    body: Some(json!({})),
                    ..Req::default()
                },
            )
            .await;
        answered.push(reply.status);
    }
    assert!(answered[..10].iter().all(|s| *s == StatusCode::CREATED));
    assert_eq!(answered[10], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn vaudenay_seven_word_sas_pairing_enforces_sequential_commit_reveal() {
    let h = AgentHarness::new(true);
    let phone = h.client();
    let (sess, pc, _set1, _h1, set1_signed) = enable_phone1(&h, &phone, "sas@example.org").await;
    let user_uuid = Uuid::parse_str(&sess.user_id).expect("uuid");
    let runner = h.eddsa_client();
    let rc = RunnerCrypto::generate(22);

    // 1. Runner starts SAS session.
    let started = runner
        .send(
            "POST",
            "/kem/v1/agents/pair/sas/start",
            Req {
                no_proof: true,
                body: Some(json!({})),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(started.status, StatusCode::CREATED);
    let sj = started.json();
    let sas_id_b64 = sj["sasId"].as_str().expect("sasId").to_owned();
    let sas_id: [u8; 32] = unb64(&sas_id_b64).try_into().expect("32");
    let pair_poll = sj["pairPoll"].as_str().expect("pairPoll").to_owned();

    // Runner fetches before phone commits -> 202.
    let wait_fetch = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/fetch"),
            Req {
                no_proof: true,
                headers: vec![("x-klavidor-pair-poll", pair_poll.clone())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(wait_fetch.status, StatusCode::ACCEPTED);

    // Step A: Phone commits C_phone.
    let now = h.app.now();
    let r_phone = [0xAA; 32];
    let init = PhonePairInitBody {
        sig_suite: SigSuite::Sig2,
        server_origin: common::DOMAIN.to_owned(),
        pairing_id: sas_id,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        account_bundle_fingerprint: [0x11; 64],
        enrolling_approver_id: pc.approver_id,
        runner_pk_hash: [0u8; 32],
        approver_set_signed: set1_signed,
        account_display_name: "Bob".to_owned(),
        phone_display_name: "Pixel".to_owned(),
        issued_at: now,
        expires_at: now + 300,
    };
    let init_b = init.encode().expect("encode");
    let init_sig = pc
        .approver_sk
        .sign(sig_ctx::AGENT_PAIR_PHONE, &init_b)
        .expect("sign");
    let c_phone = sas_phone_commit(&init_b, &init_sig, &r_phone).expect("c_phone");

    assert_eq!(
        phone
            .post_authed(
                "/kem/v1/agents/pair/sas/commit",
                &sess.access_token,
                json!({
                    "sasId": sas_id_b64,
                    "cPhone": b64(&c_phone),
                }),
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Phone cannot reveal BEFORE runner commits -> 409!
    assert_eq!(
        phone
            .post_authed(
                &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/reveal"),
                &sess.access_token,
                json!({
                    "phoneInitBody": b64(&init_b),
                    "phoneSig": b64(&init_sig),
                    "rPhone": b64(&r_phone),
                }),
            )
            .await
            .status,
        StatusCode::CONFLICT
    );

    // Step B1: Runner fetches C_phone -> locks C_phone immutable!
    let locked_fetch = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/fetch"),
            Req {
                no_proof: true,
                headers: vec![("x-klavidor-pair-poll", pair_poll.clone())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(locked_fetch.status, StatusCode::OK);
    assert_eq!(locked_fetch.json()["status"], "phone_committed");
    assert_eq!(locked_fetch.json()["cPhone"], b64(&c_phone));

    // Phone attempting to mutate C_phone after lock -> 409!
    assert_eq!(
        phone
            .post_authed(
                "/kem/v1/agents/pair/sas/commit",
                &sess.access_token,
                json!({
                    "sasId": sas_id_b64,
                    "cPhone": b64(&[0x99; 32]),
                }),
            )
            .await
            .status,
        StatusCode::CONFLICT
    );

    // Step B2: Runner commits (RunnerPairCommitBody binding C_phone + r_runner + DPoP).
    let r_runner = [0xBB; 32];
    let r_commit = RunnerPairCommitBody {
        sig_suite: SigSuite::Sig2,
        server_origin: common::DOMAIN.to_owned(),
        pairing_id: sas_id,
        account_id: *user_uuid.as_bytes(),
        runner_id: rc.runner_id,
        runner_sig_pk: rc.sig_sk.public_key().expect("sig pk"),
        kx_suite: KxSuite::Kx1,
        runner_kx_pk: rc.kx_sk.public_key().expect("kx pk"),
        dpop_jwk_json: runner.key.jwk().to_string(),
        runner_hostname: "headless-box".to_owned(),
        os_summary: "Fedora Server".to_owned(),
        phone_binding_hash: c_phone,
        issued_at: now,
    };
    let r_com_b = r_commit.encode().expect("encode");
    let r_com_sig = rc
        .sig_sk
        .sign(sig_ctx::AGENT_PAIR_RUNNER, &r_com_b)
        .expect("sign");
    let r_com_res = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/commit"),
            Req {
                headers: vec![("x-klavidor-pair-poll", pair_poll.clone())],
                body: Some(json!({
                    "runnerCommitBody": b64(&r_com_b),
                    "runnerSig": b64(&r_com_sig),
                    "rRunner": b64(&r_runner),
                })),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(r_com_res.status, StatusCode::NO_CONTENT);

    // Phone polls GET /pair/sas/{sasId} -> sees runner commit.
    let status = phone
        .get_authed(
            &format!("/kem/v1/agents/pair/sas/{sas_id_b64}"),
            &sess.access_token,
        )
        .await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["status"], "runner_committed");

    // Step C: Tampered opening rejected with 400; valid opening accepted with 204!
    let mut bad_r = r_phone;
    bad_r[0] ^= 1;
    assert_eq!(
        phone
            .post_authed(
                &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/reveal"),
                &sess.access_token,
                json!({
                    "phoneInitBody": b64(&init_b),
                    "phoneSig": b64(&init_sig),
                    "rPhone": b64(&bad_r),
                }),
            )
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        phone
            .post_authed(
                &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/reveal"),
                &sess.access_token,
                json!({
                    "phoneInitBody": b64(&init_b),
                    "phoneSig": b64(&init_sig),
                    "rPhone": b64(&r_phone),
                }),
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Step D: Runner fetches reveal & both derive identical 7 EFF wordlist indexes.
    let rev_fetch = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/fetch"),
            Req {
                no_proof: true,
                headers: vec![("x-klavidor-pair-poll", pair_poll.clone())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(rev_fetch.status, StatusCode::OK);
    let rj = rev_fetch.json();
    assert_eq!(rj["status"], "phone_revealed");
    let words_phone =
        sas_word_indexes(&c_phone, &r_phone, &r_runner, &init_b, &r_com_b).expect("words");
    let words_runner = sas_word_indexes(
        &c_phone,
        &unb64(rj["rPhone"].as_str().expect("rPhone"))
            .try_into()
            .expect("32"),
        &r_runner,
        &unb64(rj["phoneInitBody"].as_str().expect("body")),
        &r_com_b,
    )
    .expect("words");
    assert_eq!(words_phone, words_runner);

    // Step E: Activate & one-time claim.
    assert_eq!(
        phone
            .send(
                "POST",
                &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/activate"),
                Req {
                    access_token: Some(&sess.access_token),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let claim = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/claim"),
            Req {
                headers: vec![("x-klavidor-pair-poll", pair_poll.clone())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(claim.status, StatusCode::OK);
    assert!(
        claim.json()["accessToken"]
            .as_str()
            .expect("tok")
            .starts_with("klv_ra_")
    );
    // Second claim -> 404.
    assert_eq!(
        runner
            .send(
                "POST",
                &format!("/kem/v1/agents/pair/sas/{sas_id_b64}/claim"),
                Req {
                    headers: vec![("x-klavidor-pair-poll", pair_poll)],
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn phone_to_phone_enrollment_cas_approver_set_and_split_brain_rejection() {
    let h = AgentHarness::new(true);
    let phone1 = h.client();
    let email = "multi@example.org";
    let (sess1, pc1, set1, h1, set1_signed) = enable_phone1(&h, &phone1, email).await;
    let user_uuid = Uuid::parse_str(&sess1.user_id).expect("uuid");

    // Pair a runner so we can verify ApproverSetBox delivery via /runner/inbox.
    let runner = h.eddsa_client();
    let rc = RunnerCrypto::generate(33);
    let (runner_id, r_access, _) =
        pair_runner_qr(&h, &phone1, &sess1, &pc1, &set1_signed, &runner, &rc, 0x77).await;

    // Phone 2 signs in to the same account and uploads its candidate ApproverEntry.
    let phone2 = h.client();
    let p2_signin = sign_in_reply(
        &phone2,
        email,
        json!({"name": "iPad Pro", "kind": "kemlock-ios"}),
    )
    .await;
    assert_eq!(p2_signin.status, StatusCode::OK);
    let sess2 = common::Session::from_tokens(&p2_signin.json()["tokens"]);
    let dev2_uuid = Uuid::parse_str(&sess2.device_id).expect("dev2");
    let pc2 = PhoneCrypto::generate(2, dev2_uuid, "iPad Pro", h.app.now());

    let enroll_keys = EnrollPhoneKeys::derive(&[0x5A; 32]).expect("enroll keys");
    let expected_pk_hash = approver_pk_hash(&pc2.entry).expect("pk hash");
    let (eb, esig, emac) =
        sign_enroll_candidate(&pc2.entry, &pc2.approver_sk, &enroll_keys.k_enroll).expect("sign");

    let enrolled = phone2
        .post_authed(
            "/kem/v1/agents/approvers/enroll",
            &sess2.access_token,
            json!({
                "enrollId": b64(&enroll_keys.enroll_id),
                "entry": b64(&eb),
                "sig": b64(&esig),
                "mac": b64(&emac),
            }),
        )
        .await;
    assert_eq!(enrolled.status, StatusCode::CREATED);

    // Phone 1 fetches candidate and cryptographically verifies it against QR hash & k_enroll.
    let enroll_id_b64 = b64(&enroll_keys.enroll_id);
    let fetched = phone1
        .get_authed(
            &format!("/kem/v1/agents/approvers/enroll/{enroll_id_b64}"),
            &sess1.access_token,
        )
        .await;
    assert_eq!(fetched.status, StatusCode::OK);
    let fj = fetched.json();
    let verified_p2 = verify_enroll_candidate(
        &unb64(fj["entry"].as_str().expect("entry")),
        &unb64(fj["sig"].as_str().expect("sig")),
        &unb64(fj["mac"].as_str().expect("mac"))
            .try_into()
            .expect("32"),
        &enroll_keys.k_enroll,
        &expected_pk_hash,
    )
    .expect("phone1 verifies phone2 candidate");
    assert_eq!(verified_p2, pc2.entry);

    // Phone 1 builds epoch 2 (sorted ascending by approver_id) + ApproverSetBox for runner.
    let mut active2 = vec![pc1.entry.clone(), pc2.entry.clone()];
    active2.sort_by_key(|e| e.approver_id);
    let set2 = ApproverSetBody {
        sig_suite: SigSuite::Sig2,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        approver_epoch: 2,
        prev_approver_set_hash: h1,
        signer_approver_id: pc1.approver_id,
        active: active2,
        revoked: vec![],
        issued_at: h.app.now(),
    };
    let set2_signed = set2.sign(&pc1.approver_sk).expect("sign set2");
    let runner_box = seal_approver_set_box(
        &rc.kx_sk.public_key().expect("kx pk"),
        user_uuid.as_bytes(),
        &rc.runner_id,
        2,
        &set2_signed,
    )
    .expect("seal box");

    // Leaving out an active runner -> 409 naming it.
    let unboxed = phone1
        .post_authed(
            "/kem/v1/agents/approvers",
            &sess1.access_token,
            json!({
                "approverSetSigned": b64(&set2_signed),
                "enrollId": enroll_id_b64,
                "runnerBoxes": [],
            }),
        )
        .await;
    assert_eq!(unboxed.status, StatusCode::CONFLICT);
    assert_eq!(unboxed.json()["missingRunnerIds"], json!([runner_id.0]));

    // Atomic CAS epoch 1 -> 2 succeeds!
    let updated = phone1
        .post_authed(
            "/kem/v1/agents/approvers",
            &sess1.access_token,
            json!({
                "approverSetSigned": b64(&set2_signed),
                "enrollId": enroll_id_b64,
                "runnerBoxes": [{
                    "runnerId": runner_id.0.to_string(),
                    "box": b64(&runner_box),
                }],
            }),
        )
        .await;
    assert_eq!(
        updated.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        String::from_utf8_lossy(&updated.body)
    );

    // Split-brain / stale-epoch CAS attempt (Phone 1 re-submitting epoch 2 against current=2) -> 409!
    let split = phone1
        .post_authed(
            "/kem/v1/agents/approvers",
            &sess1.access_token,
            json!({
                "approverSetSigned": b64(&set2_signed),
                "runnerBoxes": [],
            }),
        )
        .await;
    assert_eq!(split.status, StatusCode::CONFLICT);

    // Runner receives epoch 2 ApproverSetBox in /runner/inbox, opens & verifies chain, and acks.
    let inbox = runner
        .get_authed("/kem/v1/agents/runner/inbox", &r_access)
        .await;
    assert_eq!(inbox.status, StatusCode::OK);
    let updates = inbox.json()["approverUpdates"]
        .as_array()
        .expect("updates")
        .clone();
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0]["approverEpoch"], 2);
    let opened = open_approver_set_box(
        &rc.kx_sk,
        user_uuid.as_bytes(),
        &rc.runner_id,
        2,
        &unb64(updates[0]["box"].as_str().expect("box")),
    )
    .expect("runner opens box");
    let (v2, _) = verify_next_approver_set(&set1, &h1, &opened).expect("runner verifies epoch 2");
    assert_eq!(v2.active.len(), 2);
    assert_eq!(
        runner
            .send(
                "DELETE",
                "/kem/v1/agents/runner/inbox/approvers/2",
                Req {
                    access_token: Some(&r_access),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Phone 2 is now an active enrolled approver and wins first-writer-wins race over Phone 1!
    let req_id = AgentRequestId::random();
    let frame = AgentRequestUploadFrame {
        request_id: req_id,
        expires_at: h.app.now() + 300,
        body_ct: vec![0x91; REQUEST_BODY_CT_LEN],
        key_boxes: vec![
            ApproverKeyBox {
                approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
                key_box: vec![0x92; KEY_BOX_LEN],
            },
            ApproverKeyBox {
                approver_id: ApproverId(Uuid::from_bytes(pc2.approver_id)),
                key_box: vec![0x93; KEY_BOX_LEN],
            },
        ],
    };
    assert_eq!(
        runner
            .send(
                "POST",
                "/kem/v1/agents/runner/requests",
                Req {
                    access_token: Some(&r_access),
                    headers: vec![("content-type", "application/octet-stream".to_owned())],
                    raw_body: Some(frame.encode().expect("encode")),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::CREATED
    );
    let p2_win = phone2
        .send(
            "POST",
            &format!("/kem/v1/agents/requests/{}/release", req_id.0),
            Req {
                access_token: Some(&sess2.access_token),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(vec![0xAB; RELEASE_BOX_LEN]),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(p2_win.status, StatusCode::NO_CONTENT);
    let p1_lose = phone1
        .send(
            "POST",
            &format!("/kem/v1/agents/requests/{}/release", req_id.0),
            Req {
                access_token: Some(&sess1.access_token),
                headers: vec![("content-type", "application/octet-stream".to_owned())],
                raw_body: Some(vec![0xCD; RELEASE_BOX_LEN]),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(p1_lose.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn sync_exclude_kinds_omits_agent_receipt_batch_while_advancing_cursor() {
    let app = App::new(true);
    let client = app.client();
    let sess = register_and_sign_in(&client, "sync-filter@example.org").await;
    let keys = common::ItemKeys::new(&sess.user_id);

    let login_id = common::new_item_id();
    let receipt_id = common::new_item_id();
    for (id, kind) in [(&login_id, "login"), (&receipt_id, "agent-receipt-batch")] {
        let put = client
            .send(
                "PUT",
                &format!("/kem/v1/items/{id}"),
                Req {
                    access_token: Some(&sess.access_token),
                    headers: vec![("if-none-match", "*".to_owned())],
                    body: Some(keys.seal(id, 1, kind, "{}")),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(put.status, StatusCode::CREATED);
    }

    // GET /sync?excludeKinds=agent-receipt-batch omits receipt batch and advances cursor!
    let filtered = client
        .get_authed(
            "/kem/v1/sync?excludeKinds=agent-receipt-batch",
            &sess.access_token,
        )
        .await;
    assert_eq!(filtered.status, StatusCode::OK);
    let fj = filtered.json();
    let items = fj["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["kind"], "login");
    let cursor = fj["cursor"].as_str().expect("cursor");

    // Next sync with cursor returns 304 (cursor advanced past excluded item).
    let next = client
        .get_authed(
            &format!("/kem/v1/sync?since={cursor}&excludeKinds=agent-receipt-batch"),
            &sess.access_token,
        )
        .await;
    assert_eq!(next.status, StatusCode::NOT_MODIFIED);

    // POST /sync with excludeKinds also filters cleanly.
    let post_filtered = client
        .post_authed(
            "/kem/v1/sync",
            &sess.access_token,
            json!({"excludeKinds": ["agent-receipt-batch"]}),
        )
        .await;
    assert_eq!(post_filtered.status, StatusCode::OK);
    let p_items = post_filtered.json()["items"]
        .as_array()
        .expect("items")
        .clone();
    assert_eq!(p_items.len(), 1);
    assert_eq!(p_items[0]["kind"], "login");

    // Full GET /sync without excludeKinds still sees both items.
    let full = client.get_authed("/kem/v1/sync", &sess.access_token).await;
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(full.json()["items"].as_array().expect("items").len(), 2);
}

#[tokio::test]
async fn live_runner_auth_wakes_on_release_and_revokes_immediately_on_delete_and_hourly_limit() {
    use kemlock_api_kem::live::RunnerWake;

    let h = AgentHarness::new(true);
    let phone = h.client();
    let (sess, pc, _set1, _h1, set1_signed) =
        enable_phone1(&h, &phone, "live-runner@example.org").await;
    let user_id = UserId(Uuid::parse_str(&sess.user_id).expect("uuid"));
    let runner = h.eddsa_client();
    let rc = RunnerCrypto::generate(44);
    let (runner_id, r_access, _) =
        pair_runner_qr(&h, &phone, &sess, &pc, &set1_signed, &runner, &rc, 0x99).await;

    // 1. `/kem/v1/live` authenticates the runner token + DPoP (fails only on missing WS Upgrade
    //    header -> 400, NOT 401/403).
    let live_res = runner.get_authed("/kem/v1/live", &r_access).await;
    assert_ne!(live_res.status, StatusCode::UNAUTHORIZED);
    assert_ne!(live_res.status, StatusCode::FORBIDDEN);
    assert_ne!(live_res.status, StatusCode::NOT_FOUND);

    // 2. Runner sharded LiveHub subscription receives Wake on control & Revoked on DELETE.
    let mut sub = h.app.hub.subscribe_runner(runner_id, user_id);
    assert_eq!(
        phone
            .send(
                "POST",
                &format!("/kem/v1/agents/runners/{}/control", runner_id.0),
                Req {
                    access_token: Some(&sess.access_token),
                    headers: vec![
                        ("content-type", "application/octet-stream".to_owned()),
                        ("x-control-id", ControlId::random().0.to_string()),
                    ],
                    raw_body: Some(vec![0x11; CONTROL_BOX_LEN]),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(sub.recv().await, Some(RunnerWake::Wake));

    // 3. Hourly 60/hr/runner limit enforced even when requests are immediately released (not open).
    for _ in 0..kemlock_domain::agents::MAX_REQUESTS_PER_HOUR_PER_RUNNER {
        let req_id = AgentRequestId::random();
        let f = AgentRequestUploadFrame {
            request_id: req_id,
            expires_at: h.app.now() + 300,
            body_ct: vec![0x71; REQUEST_BODY_CT_LEN],
            key_boxes: vec![ApproverKeyBox {
                approver_id: ApproverId(Uuid::from_bytes(pc.approver_id)),
                key_box: vec![0x72; KEY_BOX_LEN],
            }],
        };
        assert_eq!(
            runner
                .send(
                    "POST",
                    "/kem/v1/agents/runner/requests",
                    Req {
                        access_token: Some(&r_access),
                        headers: vec![("content-type", "application/octet-stream".to_owned())],
                        raw_body: Some(f.encode().expect("encode")),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::CREATED
        );
        // Release immediately so open count stays at 0 and we specifically hit the 60/hr cap!
        assert_eq!(
            phone
                .send(
                    "POST",
                    &format!("/kem/v1/agents/requests/{}/release", req_id.0),
                    Req {
                        access_token: Some(&sess.access_token),
                        headers: vec![("content-type", "application/octet-stream".to_owned())],
                        raw_body: Some(vec![0x73; RELEASE_BOX_LEN]),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::NO_CONTENT
        );
        let _ = sub.recv().await;
    }
    let over_hourly = AgentRequestUploadFrame {
        request_id: AgentRequestId::random(),
        expires_at: h.app.now() + 300,
        body_ct: vec![0x74; REQUEST_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: ApproverId(Uuid::from_bytes(pc.approver_id)),
            key_box: vec![0x75; KEY_BOX_LEN],
        }],
    };
    assert_eq!(
        runner
            .send(
                "POST",
                "/kem/v1/agents/runner/requests",
                Req {
                    access_token: Some(&r_access),
                    headers: vec![("content-type", "application/octet-stream".to_owned())],
                    raw_body: Some(over_hourly.encode().expect("encode")),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // 4. DELETE /runners/{id} immediately pushes RunnerWake::Revoked and makes `/live` return 401.
    assert_eq!(
        phone
            .send(
                "DELETE",
                &format!("/kem/v1/agents/runners/{}", runner_id.0),
                Req {
                    access_token: Some(&sess.access_token),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(sub.recv().await, Some(RunnerWake::Revoked));
    assert_eq!(
        runner.get_authed("/kem/v1/live", &r_access).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn cross_tenant_idor_control_cap_dpop_nonce_and_admin_disabled_rejections() {
    use kemlock_domain::agents::MAX_CONTROLS_PER_RUNNER;

    let h = AgentHarness::new(true);
    let alice_phone = h.client();
    let (alice_sess, alice_pc, _a_set, _a_h, alice_set_signed) =
        enable_phone1(&h, &alice_phone, "idor-alice@example.org").await;
    let bob_phone = h.client();
    let (bob_sess, bob_pc, _b_set, _b_h, bob_set_signed) =
        enable_phone1(&h, &bob_phone, "idor-bob@example.org").await;

    let bob_runner = h.eddsa_client();
    let bob_rc = RunnerCrypto::generate(55);
    let (bob_rid, bob_access, bob_refresh) = pair_runner_qr(
        &h,
        &bob_phone,
        &bob_sess,
        &bob_pc,
        &bob_set_signed,
        &bob_runner,
        &bob_rc,
        0x55,
    )
    .await;

    let alice_runner = h.eddsa_client();
    let alice_rc = RunnerCrypto::generate(56);
    let (alice_rid, alice_access, _alice_refresh) = pair_runner_qr(
        &h,
        &alice_phone,
        &alice_sess,
        &alice_pc,
        &alice_set_signed,
        &alice_runner,
        &alice_rc,
        0x56,
    )
    .await;

    // 1. Cross-tenant IDOR & nonexistent runner on push_control / put_manifest -> 404.
    for target in [bob_rid.0, Uuid::new_v4()] {
        assert_eq!(
            alice_phone
                .send(
                    "POST",
                    &format!("/kem/v1/agents/runners/{target}/control"),
                    Req {
                        access_token: Some(&alice_sess.access_token),
                        headers: vec![
                            ("content-type", "application/octet-stream".to_owned()),
                            ("x-control-id", ControlId::random().0.to_string()),
                        ],
                        raw_body: Some(vec![0x11; CONTROL_BOX_LEN]),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            alice_phone
                .send(
                    "POST",
                    &format!("/kem/v1/agents/runners/{target}/manifest"),
                    Req {
                        access_token: Some(&alice_sess.access_token),
                        headers: vec![
                            ("content-type", "application/octet-stream".to_owned()),
                            ("x-manifest-seq", "1".to_owned()),
                        ],
                        raw_body: Some(vec![0x22; 64]),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::NOT_FOUND
        );
    }

    // 2. Uniform 409 on submit_release for BOTH nonexistent request AND Bob's request (no oracle).
    let bob_req_id = AgentRequestId::random();
    let bob_frame = AgentRequestUploadFrame {
        request_id: bob_req_id,
        expires_at: h.app.now() + 300,
        body_ct: vec![0x31; REQUEST_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: ApproverId(Uuid::from_bytes(bob_pc.approver_id)),
            key_box: vec![0x32; KEY_BOX_LEN],
        }],
    };
    assert_eq!(
        bob_runner
            .send(
                "POST",
                "/kem/v1/agents/runner/requests",
                Req {
                    access_token: Some(&bob_access),
                    headers: vec![("content-type", "application/octet-stream".to_owned())],
                    raw_body: Some(bob_frame.encode().expect("encode")),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::CREATED
    );
    for req_target in [bob_req_id.0, Uuid::new_v4()] {
        assert_eq!(
            alice_phone
                .send(
                    "POST",
                    &format!("/kem/v1/agents/requests/{req_target}/release"),
                    Req {
                        access_token: Some(&alice_sess.access_token),
                        headers: vec![("content-type", "application/octet-stream".to_owned())],
                        raw_body: Some(vec![0xAA; RELEASE_BOX_LEN]),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::CONFLICT
        );
    }

    // 3. Per-runner control cap (64 allowed, 65th -> 429).
    for _ in 0..MAX_CONTROLS_PER_RUNNER {
        assert_eq!(
            alice_phone
                .send(
                    "POST",
                    &format!("/kem/v1/agents/runners/{}/control", alice_rid.0),
                    Req {
                        access_token: Some(&alice_sess.access_token),
                        headers: vec![
                            ("content-type", "application/octet-stream".to_owned()),
                            ("x-control-id", ControlId::random().0.to_string()),
                        ],
                        raw_body: Some(vec![0x44; CONTROL_BOX_LEN]),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        alice_phone
            .send(
                "POST",
                &format!("/kem/v1/agents/runners/{}/control", alice_rid.0),
                Req {
                    access_token: Some(&alice_sess.access_token),
                    headers: vec![
                        ("content-type", "application/octet-stream".to_owned()),
                        ("x-control-id", ControlId::random().0.to_string()),
                    ],
                    raw_body: Some(vec![0x44; CONTROL_BOX_LEN]),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::TOO_MANY_REQUESTS
    );

    // 4. Revoked runner -> 404 on push_control / put_manifest; AND `401 invalid_token` MUST NOT
    //    carry `DPoP-Nonce` header (while `401 use_dpop_nonce` DOES!).
    assert_eq!(
        alice_phone
            .send(
                "DELETE",
                &format!("/kem/v1/agents/runners/{}", alice_rid.0),
                Req {
                    access_token: Some(&alice_sess.access_token),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        alice_phone
            .send(
                "POST",
                &format!("/kem/v1/agents/runners/{}/control", alice_rid.0),
                Req {
                    access_token: Some(&alice_sess.access_token),
                    headers: vec![
                        ("content-type", "application/octet-stream".to_owned()),
                        ("x-control-id", ControlId::random().0.to_string()),
                    ],
                    raw_body: Some(vec![0x55; CONTROL_BOX_LEN]),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let invalid_tok_reply = alice_runner
        .get_authed("/kem/v1/agents/runner/inbox", &alice_access)
        .await;
    assert_eq!(invalid_tok_reply.status, StatusCode::UNAUTHORIZED);
    assert!(
        invalid_tok_reply.header("dpop-nonce").is_none(),
        "401 invalid_token MUST NOT carry proactive DPoP-Nonce"
    );
    assert!(invalid_tok_reply.header("x-klavidor-server-now").is_some());
    // Meanwhile missing/stale DPoP nonce returns 401 use_dpop_nonce WITH DPoP-Nonce!
    let fresh_runner = h.eddsa_client();
    let nonce_challenge = fresh_runner
        .once(
            "GET",
            "/kem/v1/agents/runner/inbox",
            &Req {
                access_token: Some(&bob_access),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(nonce_challenge.status, StatusCode::UNAUTHORIZED);
    assert!(
        nonce_challenge.header("dpop-nonce").is_some(),
        "401 use_dpop_nonce MUST carry DPoP-Nonce"
    );

    // 5. Admin-disabled account rejected on runner endpoints, refresh, and /kem/v1/live!
    let bob_uid = UserId(Uuid::parse_str(&bob_sess.user_id).expect("uid"));
    h.app.store.set_account_disabled(bob_uid, true);
    assert_eq!(
        bob_runner
            .get_authed("/kem/v1/agents/runner/inbox", &bob_access)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        bob_runner
            .post(
                "/kem/v1/agents/runner/token/refresh",
                json!({"refreshToken": bob_refresh}),
            )
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        bob_runner
            .get_authed("/kem/v1/live", &bob_access)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn disable_reenable_result_transit_grace_notice_pagination_and_approver_invariants() {
    let h = AgentHarness::new(true);
    let phone1 = h.client();
    let email = "invariants@example.org";
    let (sess1, pc1, set1, h1, set1_signed) = enable_phone1(&h, &phone1, email).await;
    let user_uuid = Uuid::parse_str(&sess1.user_id).expect("uuid");

    // 1. Disable and re-enable cleanly.
    assert_eq!(
        phone1
            .post_authed("/kem/v1/agents/disable", &sess1.access_token, json!({}))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        phone1
            .get_authed("/kem/v1/agents/requests", &sess1.access_token)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let (ls, fin) = opaque_reauth_pair(&phone1, email).await;
    let pop1 = pc1.device_pop(user_uuid.as_bytes(), &phone1.key.thumbprint());
    assert_eq!(
        phone1
            .post_authed(
                "/kem/v1/agents/enable",
                &sess1.access_token,
                json!({
                    "loginState": ls,
                    "finalization": fin,
                    "approverSetSigned": b64(&set1_signed),
                    "approverDevicePop": b64(&pop1),
                }),
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // 2. Duplicate device_id rejected on /approvers/enroll (409) and /approvers (400),
    //    AND in-place lease_sig_pk/approver_kx_pk mutation rejected (400).
    let dup_keys = EnrollPhoneKeys::derive(&[0x6B; 32]).expect("keys");
    let (eb, esig, emac) =
        sign_enroll_candidate(&pc1.entry, &pc1.approver_sk, &dup_keys.k_enroll).expect("sign");
    assert_eq!(
        phone1
            .post_authed(
                "/kem/v1/agents/approvers/enroll",
                &sess1.access_token,
                json!({
                    "enrollId": b64(&dup_keys.enroll_id),
                    "entry": b64(&eb),
                    "sig": b64(&esig),
                    "mac": b64(&emac),
                }),
            )
            .await
            .status,
        StatusCode::CONFLICT,
        "already-enrolled device must be rejected with 409 on /approvers/enroll"
    );

    // Attempt in-place mutation of `lease_sig_pk` on existing approver_id -> 400.
    let mut mutated_entry = pc1.entry.clone();
    let alt_lease_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[0x99; 64]));
    mutated_entry.lease_sig_pk = alt_lease_sk.public_key().expect("pk");
    let set_mut = ApproverSetBody {
        sig_suite: SigSuite::Sig2,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        approver_epoch: 2,
        prev_approver_set_hash: h1,
        signer_approver_id: pc1.approver_id,
        active: vec![mutated_entry],
        revoked: vec![],
        issued_at: h.app.now(),
    };
    let set_mut_signed = set_mut.sign(&pc1.approver_sk).expect("sign");
    assert_eq!(
        phone1
            .post_authed(
                "/kem/v1/agents/approvers",
                &sess1.access_token,
                json!({
                    "approverSetSigned": b64(&set_mut_signed),
                    "runnerBoxes": [],
                }),
            )
            .await
            .status,
        StatusCode::BAD_REQUEST,
        "in-place lease_sig_pk mutation must be rejected"
    );

    // Attempt duplicate `device_id` across two distinct `approver_id`s in `update_approvers` -> 400.
    let dup_dev_pc = PhoneCrypto::generate(
        98,
        Uuid::from_bytes(pc1.device_id),
        "Dup Device",
        h.app.now(),
    );
    let mut dup_active = vec![pc1.entry.clone(), dup_dev_pc.entry.clone()];
    dup_active.sort_by_key(|e| e.approver_id);
    let set_dup_dev = ApproverSetBody {
        sig_suite: SigSuite::Sig2,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        approver_epoch: 2,
        prev_approver_set_hash: h1,
        signer_approver_id: pc1.approver_id,
        active: dup_active,
        revoked: vec![],
        issued_at: h.app.now(),
    };
    let set_dup_dev_signed = set_dup_dev.sign(&pc1.approver_sk).expect("sign");
    assert_eq!(
        phone1
            .post_authed(
                "/kem/v1/agents/approvers",
                &sess1.access_token,
                json!({
                    "approverSetSigned": b64(&set_dup_dev_signed),
                    "runnerBoxes": [],
                }),
            )
            .await
            .status,
        StatusCode::BAD_REQUEST,
        "duplicate device_id across active approvers must be rejected"
    );

    // Enroll a second phone (Phone 2) cleanly, then verify:
    //  (a) stale ApproverSetSigned on POST /pair -> 409
    //  (b) Phone 2 cannot activate Phone 1's pairing slot -> 403
    let phone2 = h.client();
    let p2_signin = sign_in_reply(
        &phone2,
        email,
        json!({"name": "Phone 2", "kind": "kemlock-ios"}),
    )
    .await;
    let sess2 = common::Session::from_tokens(&p2_signin.json()["tokens"]);
    let dev2_uuid = Uuid::parse_str(&sess2.device_id).expect("dev2");
    let pc2 = PhoneCrypto::generate(2, dev2_uuid, "Phone 2", h.app.now());
    let enroll_keys = EnrollPhoneKeys::derive(&[0x7C; 32]).expect("keys");
    let (eb2, esig2, emac2) =
        sign_enroll_candidate(&pc2.entry, &pc2.approver_sk, &enroll_keys.k_enroll).expect("sign");
    assert_eq!(
        phone2
            .post_authed(
                "/kem/v1/agents/approvers/enroll",
                &sess2.access_token,
                json!({
                    "enrollId": b64(&enroll_keys.enroll_id),
                    "entry": b64(&eb2),
                    "sig": b64(&esig2),
                    "mac": b64(&emac2),
                }),
            )
            .await
            .status,
        StatusCode::CREATED
    );
    let mut active2 = vec![pc1.entry.clone(), pc2.entry.clone()];
    active2.sort_by_key(|e| e.approver_id);
    let set2 = ApproverSetBody {
        sig_suite: SigSuite::Sig2,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        approver_epoch: 2,
        prev_approver_set_hash: h1,
        signer_approver_id: pc1.approver_id,
        active: active2,
        revoked: vec![],
        issued_at: h.app.now(),
    };
    let set2_signed = set2.sign(&pc1.approver_sk).expect("sign set2");
    assert_eq!(
        phone1
            .post_authed(
                "/kem/v1/agents/approvers",
                &sess1.access_token,
                json!({
                    "approverSetSigned": b64(&set2_signed),
                    "enrollId": b64(&enroll_keys.enroll_id),
                    "runnerBoxes": [],
                }),
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // (a) Stale epoch-1 `set1_signed` inside POST /pair rejected with 409 Conflict!
    let stale_keys = PairingKeys::derive(&[0x8D; 32]).expect("keys");
    let stale_init = PhonePairInitBody {
        sig_suite: SigSuite::Sig2,
        server_origin: common::DOMAIN.to_owned(),
        pairing_id: stale_keys.pairing_id,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        account_bundle_fingerprint: [0x55; 64],
        enrolling_approver_id: pc1.approver_id,
        runner_pk_hash: [0x11; 32],
        approver_set_signed: set1_signed.clone(),
        account_display_name: "Invariants".to_owned(),
        phone_display_name: "Phone 1".to_owned(),
        issued_at: h.app.now(),
        expires_at: h.app.now() + 180,
    };
    let (sib, sisig, simac) = stale_init
        .sign_and_mac(&pc1.approver_sk, &stale_keys.k_pair_phone)
        .expect("sign");
    assert_eq!(
        phone1
            .post_authed(
                "/kem/v1/agents/pair",
                &sess1.access_token,
                json!({
                    "pairingId": b64(&stale_keys.pairing_id),
                    "pollVerifier": b64(&stale_keys.poll_verifier),
                    "phoneInitBody": b64(&sib),
                    "phoneSig": b64(&sisig),
                    "phoneMac": b64(&simac),
                }),
            )
            .await
            .status,
        StatusCode::CONFLICT,
        "stale ApproverSetSigned in PhonePairInit must be rejected with 409"
    );

    // (b) Phone 1 opens slot with current set2_signed, runner commits, Phone 2 tries /activate -> 403!
    let rc = RunnerCrypto::generate(66);
    let runner = h.eddsa_client();
    let pin_keys = PairingKeys::derive(&[0x8E; 32]).expect("keys");
    let r_sig_pk = rc.sig_sk.public_key().expect("sig");
    let r_kx_pk = rc.kx_sk.public_key().expect("kx");
    let pin_init = PhonePairInitBody {
        sig_suite: SigSuite::Sig2,
        server_origin: common::DOMAIN.to_owned(),
        pairing_id: pin_keys.pairing_id,
        account_id: *user_uuid.as_bytes(),
        account_key_version: 1,
        account_bundle_fingerprint: [0x55; 64],
        enrolling_approver_id: pc1.approver_id,
        runner_pk_hash: runner_pk_hash(
            &rc.runner_id,
            &r_sig_pk,
            &r_kx_pk,
            &runner.key.thumbprint(),
        )
        .expect("hash"),
        approver_set_signed: set2_signed.clone(),
        account_display_name: "Invariants".to_owned(),
        phone_display_name: "Phone 1".to_owned(),
        issued_at: h.app.now(),
        expires_at: h.app.now() + 180,
    };
    let (pib, pisig, pimac) = pin_init
        .sign_and_mac(&pc1.approver_sk, &pin_keys.k_pair_phone)
        .expect("sign");
    let pid_b64 = b64(&pin_keys.pairing_id);
    assert_eq!(
        phone1
            .post_authed(
                "/kem/v1/agents/pair",
                &sess1.access_token,
                json!({
                    "pairingId": pid_b64,
                    "pollVerifier": b64(&pin_keys.poll_verifier),
                    "phoneInitBody": b64(&pib),
                    "phoneSig": b64(&pisig),
                    "phoneMac": b64(&pimac),
                }),
            )
            .await
            .status,
        StatusCode::CREATED
    );
    let commit = RunnerPairCommitBody {
        sig_suite: SigSuite::Sig2,
        server_origin: common::DOMAIN.to_owned(),
        pairing_id: pin_keys.pairing_id,
        account_id: *user_uuid.as_bytes(),
        runner_id: rc.runner_id,
        runner_sig_pk: r_sig_pk,
        kx_suite: KxSuite::Kx1,
        runner_kx_pk: r_kx_pk,
        dpop_jwk_json: runner.key.jwk().to_string(),
        runner_hostname: "box".to_owned(),
        os_summary: "Linux".to_owned(),
        phone_binding_hash: sha256(&pib),
        issued_at: h.app.now(),
    };
    let (cb, csig, cmac) = commit
        .sign_and_mac(&rc.sig_sk, &pin_keys.k_pair_runner)
        .expect("commit");
    assert_eq!(
        runner
            .send(
                "POST",
                &format!("/kem/v1/agents/pair/{pid_b64}/commit"),
                Req {
                    headers: vec![("x-klavidor-pair-poll", b64(&pin_keys.k_pair_poll))],
                    body: Some(json!({
                        "runnerCommitBody": b64(&cb),
                        "runnerSig": b64(&csig),
                        "runnerMac": b64(&cmac),
                    })),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    // Phone 2 tries to activate Phone 1's slot -> 403!
    assert_eq!(
        phone2
            .send(
                "POST",
                &format!("/kem/v1/agents/pair/{pid_b64}/activate"),
                Req {
                    access_token: Some(&sess2.access_token),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    // Phone 1 activates and runner claims tokens.
    assert_eq!(
        phone1
            .send(
                "POST",
                &format!("/kem/v1/agents/pair/{pid_b64}/activate"),
                Req {
                    access_token: Some(&sess1.access_token),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    let claimed = runner
        .send(
            "POST",
            &format!("/kem/v1/agents/pair/{pid_b64}/claim"),
            Req {
                headers: vec![("x-klavidor-pair-poll", b64(&pin_keys.k_pair_poll))],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(claimed.status, StatusCode::OK);
    let r_access = claimed.json()["accessToken"]
        .as_str()
        .expect("tok")
        .to_owned();

    // 3. 15-second release transit grace:
    //    - req_in_grace released before expiry, fetched at expires_at + 10s -> 200 OK
    //    - req_past_grace released before expiry, fetched at expires_at + 20s -> 410 Gone
    let req_in_grace = AgentRequestId::random();
    let req_past_grace = AgentRequestId::random();
    let base_exp = h.app.now() + 60;
    for rid in [req_in_grace, req_past_grace] {
        let f = AgentRequestUploadFrame {
            request_id: rid,
            expires_at: base_exp,
            body_ct: vec![0xA1; REQUEST_BODY_CT_LEN],
            key_boxes: vec![ApproverKeyBox {
                approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
                key_box: vec![0xA2; KEY_BOX_LEN],
            }],
        };
        assert_eq!(
            runner
                .send(
                    "POST",
                    "/kem/v1/agents/runner/requests",
                    Req {
                        access_token: Some(&r_access),
                        headers: vec![("content-type", "application/octet-stream".to_owned())],
                        raw_body: Some(f.encode().expect("encode")),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::CREATED
        );
        assert_eq!(
            phone1
                .send(
                    "POST",
                    &format!("/kem/v1/agents/requests/{}/release", rid.0),
                    Req {
                        access_token: Some(&sess1.access_token),
                        headers: vec![("content-type", "application/octet-stream".to_owned())],
                        raw_body: Some(vec![0xEF; RELEASE_BOX_LEN]),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::NO_CONTENT
        );
    }
    // Advance clock to expires_at + 10s (within 15s grace) -> 200 OK!
    h.app.clock.advance(time::Duration::seconds(70));
    let fetched_grace = runner
        .get_authed(
            &format!("/kem/v1/agents/runner/requests/{}", req_in_grace.0),
            &r_access,
        )
        .await;
    assert_eq!(fetched_grace.status, StatusCode::OK);
    assert_eq!(fetched_grace.body.len(), RELEASE_BOX_LEN);
    // Advance clock another 10s to expires_at + 20s (past 15s grace) -> 410 Gone!
    h.app.clock.advance(time::Duration::seconds(10));
    assert_eq!(
        runner
            .get_authed(
                &format!("/kem/v1/agents/runner/requests/{}", req_past_grace.0),
                &r_access,
            )
            .await
            .status,
        StatusCode::GONE
    );

    // 4. POST /runner/requests/{id}/result + bounded notice pagination (?limit=2&after=...).
    // A request the runner never made -> 404.
    let unknown = AgentNoticeUploadFrame {
        body_ct: vec![0xBF; NOTICE_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
            key_box: vec![0xCF; KEY_BOX_LEN],
        }],
    };
    assert_eq!(
        runner
            .send(
                "POST",
                &format!("/kem/v1/agents/runner/requests/{}/result", Uuid::new_v4()),
                Req {
                    access_token: Some(&r_access),
                    headers: vec![("content-type", "application/octet-stream".to_owned())],
                    raw_body: Some(unknown.encode().expect("encode")),
                    ..Req::default()
                },
            )
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    for i in 0..3 {
        let nf = AgentNoticeUploadFrame {
            body_ct: vec![0xB0 + i; NOTICE_BODY_CT_LEN],
            key_boxes: vec![ApproverKeyBox {
                approver_id: ApproverId(Uuid::from_bytes(pc1.approver_id)),
                key_box: vec![0xC0 + i; KEY_BOX_LEN],
            }],
        };
        assert_eq!(
            runner
                .send(
                    "POST",
                    &format!("/kem/v1/agents/runner/requests/{}/result", req_in_grace.0),
                    Req {
                        access_token: Some(&r_access),
                        headers: vec![("content-type", "application/octet-stream".to_owned())],
                        raw_body: Some(nf.encode().expect("encode")),
                        ..Req::default()
                    },
                )
                .await
                .status,
            StatusCode::NO_CONTENT
        );
        h.app.clock.advance(time::Duration::seconds(1));
    }
    let page1 = phone1
        .get_authed("/kem/v1/agents/notices?limit=2", &sess1.access_token)
        .await;
    assert_eq!(page1.status, StatusCode::OK);
    let p1j = page1.json();
    let p1_items = p1j["notices"].as_array().expect("notices");
    assert_eq!(p1_items.len(), 2);
    assert_eq!(p1j["hasMore"], true);
    assert_eq!(p1_items[0]["kind"], "result");
    let after_id = p1_items[1]["noticeId"].as_str().expect("id");

    let page2 = phone1
        .get_authed(
            &format!("/kem/v1/agents/notices?limit=2&after={after_id}"),
            &sess1.access_token,
        )
        .await;
    assert_eq!(page2.status, StatusCode::OK);
    let p2j = page2.json();
    assert_eq!(p2j["notices"].as_array().expect("notices").len(), 1);
    assert_eq!(p2j["hasMore"], false);
    let _ = set1;
}

#[tokio::test]
async fn sync_multi_kind_exclude_kinds_with_pagination() {
    let app = App::new(true);
    let client = app.client();
    let sess = register_and_sign_in(&client, "sync-multi@example.org").await;
    let keys = common::ItemKeys::new(&sess.user_id);

    let id_login1 = common::new_item_id();
    let id_receipt = common::new_item_id();
    let id_other = common::new_item_id();
    let id_login2 = common::new_item_id();
    for (id, kind) in [
        (&id_login1, "login"),
        (&id_receipt, "agent-receipt-batch"),
        (&id_other, "note"),
        (&id_login2, "login"),
    ] {
        let put = client
            .send(
                "PUT",
                &format!("/kem/v1/items/{id}"),
                Req {
                    access_token: Some(&sess.access_token),
                    headers: vec![("if-none-match", "*".to_owned())],
                    body: Some(keys.seal(id, 1, kind, "{}")),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(put.status, StatusCode::CREATED);
    }

    // Paginate with limit=1 excluding BOTH `agent-receipt-batch` and `note`.
    let mut collected = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let url = match &cursor {
            None => "/kem/v1/sync?limit=1&excludeKinds=agent-receipt-batch,note".to_owned(),
            Some(c) => {
                format!("/kem/v1/sync?limit=1&since={c}&excludeKinds=agent-receipt-batch,note")
            }
        };
        let reply = client.get_authed(&url, &sess.access_token).await;
        if reply.status == StatusCode::NOT_MODIFIED {
            break;
        }
        assert_eq!(reply.status, StatusCode::OK);
        let j = reply.json();
        for item in j["items"].as_array().expect("items") {
            collected.push(item["id"].as_str().expect("id").to_owned());
            assert_eq!(item["kind"], "login");
        }
        cursor = j["cursor"].as_str().map(str::to_owned);
        if j["more"] != true {
            break;
        }
    }
    assert_eq!(collected, vec![id_login1, id_login2]);
}

#[tokio::test]
async fn naming_the_phones_device_id_does_not_give_its_approver_role() {
    let h = AgentHarness::new(true);
    let phone = h.client();
    let email = "rebind@example.org";
    let (session, pc, _, _, _) = enable_phone1(&h, &phone, email).await;
    let account = Uuid::parse_str(&session.user_id).expect("uuid");

    // Another sign-in to the account names the phone's device id, with its own key.
    let other = h.client();
    let reply = sign_in_reply(
        &other,
        email,
        json!({"id": session.device_id, "name": "Test device", "kind": "kemlock-cli"}),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let taken = common::Session::from_tokens(&reply.json()["tokens"]);
    assert_eq!(taken.device_id, session.device_id);
    let refused = other
        .get_authed("/kem/v1/agents/requests", &taken.access_token)
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.problem(), "not-enrolled-approver");
    let disable = other
        .post_authed("/kem/v1/agents/disable", &taken.access_token, json!({}))
        .await;
    assert_eq!(disable.status, StatusCode::FORBIDDEN);

    // Only the approver key gives the role to the new session.
    let stale = pc.device_pop(account.as_bytes(), &phone.key.thumbprint());
    let bad = other
        .post_authed(
            "/kem/v1/agents/approvers/rebind",
            &taken.access_token,
            json!({"approverDevicePop": b64(&stale)}),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let pop = pc.device_pop(account.as_bytes(), &other.key.thumbprint());
    let bound = other
        .post_authed(
            "/kem/v1/agents/approvers/rebind",
            &taken.access_token,
            json!({"approverDevicePop": b64(&pop)}),
        )
        .await;
    assert_eq!(bound.status, StatusCode::NO_CONTENT);
    let listed = other
        .get_authed("/kem/v1/agents/requests", &taken.access_token)
        .await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.json());
}
