//! Integration tests for Agent Access SQL repository (`SqlStore` implementing `AgentRepo`)
//! and atomic `/kem/v1/account/rotation` runner revocation & purge. They run on SQLite, and on
//! PostgreSQL and MySQL when `KEMLOCK_TEST_POSTGRES_URL` / `KEMLOCK_TEST_MYSQL_URL` are set.

mod common;

use common::{external, memory, unique_email, user};
use kemlock_app::agents::{AgentError, AgentRepo, ReleaseFetchOutcome};
use kemlock_app::ports::{ItemStore, UserRepo};
use kemlock_app::rotation::{Install, InstallRequest, RotationStore};
use kemlock_domain::agents::{
    AgentAccountState, AgentNoticeItem, AgentNoticeKind, ApproverBinding, ApproverKeyBox,
    CONTROL_BOX_LEN, KEY_BOX_LEN, MAX_APPROVER_UPDATES_PER_RUNNER, MAX_NOTICES_PER_RUNNER,
    MAX_OPEN_AGENT_SLOTS_PER_USER, MAX_OPEN_REQUESTS_PER_RUNNER, MAX_RUNNERS_PER_USER,
    NOTICE_BODY_CT_LEN, PairedRunner, PairingSlot, PendingAgentRequest, RELEASE_BOX_LEN,
    REQUEST_BODY_CT_LEN, RunnerApproverUpdate, RunnerControlItem, RunnerManifest, SasPairingSlot,
    StagedRunnerTokens,
};
use kemlock_domain::{
    AgentRequestId, ApproverId, ControlId, DeviceId, NoticeId, Owner, RunnerId, User, UserId,
};
use kemlock_store_sql::SqlStore;
use time::{Duration, OffsetDateTime, macros::datetime};
use uuid::Uuid;

const T0: OffsetDateTime = datetime!(2026-12-27 12:00:00 UTC);

async fn setup_account(store: &SqlStore) -> User {
    let u = user(&unique_email("agent-sql"));
    UserRepo::insert(store, &u).await.expect("insert user");
    u
}

fn make_account_state(user: UserId, epoch: u64, hash_byte: u8) -> AgentAccountState {
    AgentAccountState {
        user,
        enabled: true,
        current_approver_epoch: epoch,
        approver_set_hash: [hash_byte; 32],
        approver_set_signed: vec![hash_byte; 64],
        updated_at: T0,
    }
}

fn make_approver(user: UserId, approver_id: ApproverId, device_id: DeviceId) -> ApproverBinding {
    ApproverBinding {
        user,
        approver_id,
        device_id,
        sig_suite: 2,
        approver_sig_pk: vec![0xAB; 64],
        active: true,
        enrolled_at: T0,
        dpop_jkt: Some("jkt-phone".to_owned()),
    }
}

fn make_runner(user: UserId, runner_id: RunnerId, seed: u8) -> PairedRunner {
    PairedRunner {
        runner_id,
        user,
        dpop_jkt: format!("jkt-runner-{seed}"),
        access_token_hash: [seed; 32],
        refresh_token_hash: [seed.wrapping_add(1); 32],
        access_expires_at: T0 + Duration::seconds(600),
        revoked: false,
        created_at: T0,
        revoked_at: None,
    }
}

fn make_request(
    user: UserId,
    runner_id: RunnerId,
    approver_id: ApproverId,
    expires_at: OffsetDateTime,
) -> PendingAgentRequest {
    PendingAgentRequest {
        request_id: AgentRequestId::random(),
        user,
        runner_id,
        body_ct: vec![0x11; REQUEST_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id,
            key_box: vec![0x22; KEY_BOX_LEN],
        }],
        release_box: None,
        released_by: None,
        released_at: None,
        created_at: T0,
        expires_at,
    }
}

async fn sql_agent_repo_atomic_cas_first_writer_wins_and_fifo_notices(store: &SqlStore) {
    let u = setup_account(store).await;
    let approver1 = ApproverId::random();
    let approver2 = ApproverId::random();
    let dev1 = DeviceId::random();
    let dev2 = DeviceId::random();

    // 1. Enable account + verify double enable rejected.
    let state1 = make_account_state(u.id, 1, 1);
    let bind1 = make_approver(u.id, approver1, dev1);
    store
        .enable_account(&state1, std::slice::from_ref(&bind1))
        .await
        .expect("enable");
    assert_eq!(
        store
            .enable_account(&state1, std::slice::from_ref(&bind1))
            .await,
        Err(AgentError::AlreadyEnabled)
    );
    assert_eq!(
        store
            .active_approver_for_device(u.id, dev1)
            .await
            .expect("lookup")
            .map(|b| b.approver_id),
        Some(approver1)
    );

    // 2. Pair a runner via QR pairing slot and claim once.
    let pairing_id = [0x44; 32];
    let runner_id = RunnerId::random();
    let slot = PairingSlot {
        pairing_id,
        user: u.id,
        enrolling_approver_id: approver1,
        poll_verifier: [0x55; 32],
        phone_init_body: vec![1, 2, 3],
        phone_sig: vec![4, 5, 6],
        phone_mac: [0x66; 32],
        runner_commit_body: None,
        runner_sig: None,
        runner_mac: None,
        runner_id: None,
        runner_dpop_jkt: None,
        activated: false,
        staged_tokens: None,
        created_at: T0,
        expires_at: T0 + Duration::seconds(180),
    };
    store
        .create_pairing_slot(&slot, T0)
        .await
        .expect("create slot");
    store
        .commit_pairing_slot(
            pairing_id,
            runner_id,
            "jkt-runner-1",
            vec![7, 8],
            vec![9, 10],
            [0x77; 32],
            T0,
        )
        .await
        .expect("commit");
    let runner = make_runner(u.id, runner_id, 1);
    let staged = StagedRunnerTokens {
        runner_id,
        access_token: "klv_ra_test".to_owned(),
        refresh_token: "klv_rr_test".to_owned(),
        expires_in: 600,
    };
    store
        .activate_pairing_slot(
            u.id,
            pairing_id,
            &state1.approver_set_signed,
            &runner,
            &staged,
            T0,
        )
        .await
        .expect("activate");
    let claimed = store
        .claim_pairing_slot(pairing_id, "jkt-runner-1", T0)
        .await
        .expect("claim once");
    assert_eq!(claimed.access_token, "klv_ra_test");
    assert_eq!(
        store
            .claim_pairing_slot(pairing_id, "jkt-runner-1", T0)
            .await,
        Err(AgentError::NotFound),
        "second claim must fail after slot deletion"
    );

    // 3. Atomic CAS approver update: stale epoch rejected, epoch 2 queues ApproverSetBox.
    let state2 = make_account_state(u.id, 2, 2);
    let bind2 = make_approver(u.id, approver2, dev2);
    let box_update = RunnerApproverUpdate {
        user: u.id,
        runner_id,
        approver_epoch: 2,
        box_bytes: vec![0x99; 128],
        created_at: T0,
    };
    assert!(matches!(
        store
            .update_approver_set(u.id, 99, &state2, &[bind1.clone(), bind2.clone()], &[])
            .await,
        Err(AgentError::Conflict(_))
    ));
    store
        .update_approver_set(
            u.id,
            1,
            &state2,
            &[bind1.clone(), bind2.clone()],
            &[box_update],
        )
        .await
        .expect("cas epoch 1 -> 2");
    assert_eq!(
        store
            .active_approver_devices(u.id)
            .await
            .expect("devices")
            .len(),
        2
    );

    // 4. Max 10 open requests per runner, atomic first-writer-wins release & delete-on-read.
    let mut created_ids = Vec::new();
    for _ in 0..MAX_OPEN_REQUESTS_PER_RUNNER {
        let req = make_request(u.id, runner_id, approver1, T0 + Duration::seconds(300));
        created_ids.push(req.request_id);
        store.create_request(req, T0).await.expect("create request");
    }
    let overflow = make_request(u.id, runner_id, approver1, T0 + Duration::seconds(300));
    assert_eq!(
        store.create_request(overflow, T0).await,
        Err(AgentError::TooManyOpenRequests)
    );

    let target = created_ids[0];
    assert_eq!(
        store
            .take_release(runner_id, target, T0)
            .await
            .expect("pending"),
        ReleaseFetchOutcome::Pending
    );
    let release = vec![0xCC; RELEASE_BOX_LEN];
    let woken = store
        .submit_release(u.id, approver1, target, release.clone(), T0)
        .await
        .expect("first writer wins");
    assert_eq!(woken, runner_id);
    assert!(matches!(
        store
            .submit_release(u.id, approver2, target, release.clone(), T0)
            .await,
        Err(AgentError::Conflict(_))
    ));
    // Delete-on-read: first read returns 34,397 B, second read returns NotFound.
    assert_eq!(
        store
            .take_release(runner_id, target, T0)
            .await
            .expect("read release"),
        ReleaseFetchOutcome::Released(release)
    );
    assert_eq!(
        store
            .take_release(runner_id, target, T0)
            .await
            .expect("already deleted"),
        ReleaseFetchOutcome::NotFound
    );

    // 5. Bounded FIFO notice eviction (200 items max) + cursor pagination.
    let mut first_notice_id = None;
    let mut last_notice_id = None;
    for i in 0..(MAX_NOTICES_PER_RUNNER + 5) {
        let nid = NoticeId::random();
        if i == 0 {
            first_notice_id = Some(nid);
        }
        last_notice_id = Some(nid);
        let notice = AgentNoticeItem {
            notice_id: nid,
            user: u.id,
            runner_id,
            request_id: target,
            kind: AgentNoticeKind::Result,
            body_ct: vec![0x33; NOTICE_BODY_CT_LEN],
            key_boxes: vec![ApproverKeyBox {
                approver_id: approver1,
                key_box: vec![0x44; KEY_BOX_LEN],
            }],
            created_at: T0 + Duration::seconds(i as i64),
        };
        store.append_notice(notice).await.expect("append notice");
    }
    let (page1, has_more1) = store
        .list_notices_for_approver(u.id, approver1, 100, None)
        .await
        .expect("list notices page 1");
    assert_eq!(page1.len(), 100);
    assert!(has_more1);
    let (page2, has_more2) = store
        .list_notices_for_approver(
            u.id,
            approver1,
            100,
            Some(page1.last().expect("last").notice_id),
        )
        .await
        .expect("list notices page 2");
    assert_eq!(page2.len(), 100);
    assert!(!has_more2);
    let mut all_listed = page1;
    all_listed.extend(page2);
    assert_eq!(all_listed.len(), MAX_NOTICES_PER_RUNNER);
    assert!(
        !all_listed
            .iter()
            .any(|n| Some(n.notice_id) == first_notice_id),
        "oldest notice must be FIFO-evicted"
    );
    assert!(
        all_listed
            .iter()
            .any(|n| Some(n.notice_id) == last_notice_id),
        "newest notice must remain"
    );

    // 6. Controls, manifests, and explicit acks.
    let ctrl_id = ControlId::random();
    store
        .push_control(RunnerControlItem {
            control_id: ctrl_id,
            user: u.id,
            runner_id,
            control_box: vec![0xEE; CONTROL_BOX_LEN],
            created_at: T0,
        })
        .await
        .expect("push control");
    store
        .put_manifest(RunnerManifest {
            user: u.id,
            runner_id,
            manifest_seq: 1,
            box_bytes: vec![0x55; 256],
            updated_at: T0,
        })
        .await
        .expect("put manifest");
    assert!(matches!(
        store
            .put_manifest(RunnerManifest {
                user: u.id,
                runner_id,
                manifest_seq: 1,
                box_bytes: vec![0x56; 256],
                updated_at: T0,
            })
            .await,
        Err(AgentError::Conflict(_))
    ));
    let inbox = store.runner_inbox(runner_id).await.expect("inbox");
    assert_eq!(inbox.controls.len(), 1);
    assert_eq!(inbox.approver_updates.len(), 1);
    assert_eq!(inbox.approver_updates[0].approver_epoch, 2);
    assert_eq!(inbox.latest_manifest_seq, Some(1));
    assert!(
        store
            .ack_control(runner_id, ctrl_id)
            .await
            .expect("ack ctrl")
    );
    assert!(
        store
            .ack_approver_update(runner_id, 2)
            .await
            .expect("ack approver")
    );
    let empty_inbox = store.runner_inbox(runner_id).await.expect("inbox");
    assert!(empty_inbox.controls.is_empty());
    assert!(empty_inbox.approver_updates.is_empty());
}

async fn account_rotation_atomically_revokes_runners_and_purges_agent_state(store: &SqlStore) {
    let sam = setup_account(store).await;
    let approver_id = ApproverId::random();
    let device_id = DeviceId::random();
    let runner_id = RunnerId::random();

    // Seed full Agent Access state: account, approver, paired runner, pending request, notice,
    // control, manifest, SAS slot.
    store
        .enable_account(
            &make_account_state(sam.id, 1, 7),
            &[make_approver(sam.id, approver_id, device_id)],
        )
        .await
        .expect("enable");
    let pairing_id = [0x91; 32];
    let slot = PairingSlot {
        pairing_id,
        user: sam.id,
        enrolling_approver_id: approver_id,
        poll_verifier: [0x92; 32],
        phone_init_body: vec![1],
        phone_sig: vec![2],
        phone_mac: [3; 32],
        runner_commit_body: None,
        runner_sig: None,
        runner_mac: None,
        runner_id: None,
        runner_dpop_jkt: None,
        activated: false,
        staged_tokens: None,
        created_at: T0,
        expires_at: T0 + Duration::seconds(180),
    };
    store.create_pairing_slot(&slot, T0).await.expect("slot");
    store
        .commit_pairing_slot(
            pairing_id,
            runner_id,
            "jkt-rot",
            vec![1],
            vec![2],
            [4; 32],
            T0,
        )
        .await
        .expect("commit");
    let runner = make_runner(sam.id, runner_id, 9);
    store
        .activate_pairing_slot(
            sam.id,
            pairing_id,
            &[7; 64],
            &runner,
            &StagedRunnerTokens {
                runner_id,
                access_token: "klv_ra_rot".to_owned(),
                refresh_token: "klv_rr_rot".to_owned(),
                expires_in: 600,
            },
            T0,
        )
        .await
        .expect("activate");
    let req = make_request(sam.id, runner_id, approver_id, T0 + Duration::seconds(300));
    let req_id = req.request_id;
    store.create_request(req, T0).await.expect("request");
    store
        .push_control(RunnerControlItem {
            control_id: ControlId::random(),
            user: sam.id,
            runner_id,
            control_box: vec![0xAA; CONTROL_BOX_LEN],
            created_at: T0,
        })
        .await
        .expect("control");
    store
        .put_manifest(RunnerManifest {
            user: sam.id,
            runner_id,
            manifest_seq: 1,
            box_bytes: vec![0xBB; 64],
            updated_at: T0,
        })
        .await
        .expect("manifest");
    store
        .create_sas_slot(
            &SasPairingSlot {
                sas_id: [0x88; 32],
                poll_verifier: [0x89; 32],
                user: Some(sam.id),
                enrolling_approver_id: Some(approver_id),
                c_phone: Some([0x8A; 32]),
                c_phone_locked: false,
                runner_commit_body: None,
                runner_sig: None,
                r_runner: None,
                runner_id: None,
                runner_dpop_jkt: None,
                phone_init_body: None,
                phone_sig: None,
                r_phone: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(300),
            },
            T0,
        )
        .await
        .expect("sas slot");

    // A failing rotation (stale security_stamp) MUST roll back and leave runner & state untouched!
    let bad_req = InstallRequest {
        sealed_secret_key: None,
        new_records: None,
        rotation: [1; 16],
        from_version: 1,
        to_version: 2,
        public_bundle: vec![8; 3621],
        bundle_signature: vec![9; 3373],
        sealed_private_keys: vec![10; 189],
        sealed_previous_private_keys: vec![11; 189],
        wrapped_root_key: Some(vec![12; 92]),
        kit: None,
        drop_kit: true,
        device_copy: None,
        passkeys: Vec::new(),
        drop_passkeys: Vec::new(),
        emergency: Vec::new(),
        drop_emergency: Vec::new(),
        recovery: Vec::new(),
        drop_recovery: Vec::new(),
        sends: Vec::new(),
        spaces_handled: false,
        drop_conflicts: false,
        drop_conflicts_seen: None,
        manifest: None,
    };
    let stale_before = User {
        security_stamp: Uuid::new_v4(),
        ..sam.clone()
    };
    let bad_after = User {
        key_version: 2,
        security_stamp: Uuid::new_v4(),
        updated_at: T0,
        ..sam.clone()
    };
    let failed = RotationStore::install(
        store,
        Install {
            request: bad_req,
            before: stale_before,
            after: bad_after,
            device: device_id,
            now: T0,
            staged_since: T0 - Duration::hours(1),
            manifest: None,
        },
    )
    .await;
    assert!(failed.is_err());
    assert!(
        !store
            .runner_by_id(runner_id)
            .await
            .expect("lookup")
            .expect("present")
            .revoked,
        "failed rotation must not revoke runners"
    );

    // Valid rotation atomically installs new keys AND revokes runners + purges all agent state.
    let good_req = InstallRequest {
        sealed_secret_key: None,
        new_records: None,
        rotation: [2; 16],
        from_version: 1,
        to_version: 2,
        public_bundle: vec![8; 3621],
        bundle_signature: vec![9; 3373],
        sealed_private_keys: vec![10; 189],
        sealed_previous_private_keys: vec![11; 189],
        wrapped_root_key: Some(vec![12; 92]),
        kit: None,
        drop_kit: true,
        device_copy: None,
        passkeys: Vec::new(),
        drop_passkeys: Vec::new(),
        emergency: Vec::new(),
        drop_emergency: Vec::new(),
        recovery: Vec::new(),
        drop_recovery: Vec::new(),
        sends: Vec::new(),
        spaces_handled: false,
        drop_conflicts: false,
        drop_conflicts_seen: None,
        manifest: None,
    };
    let good_after = User {
        public_bundle: good_req.public_bundle.clone(),
        bundle_signature: good_req.bundle_signature.clone(),
        sealed_private_keys: good_req.sealed_private_keys.clone(),
        wrapped_root_key: vec![12; 92],
        key_version: 2,
        security_stamp: Uuid::new_v4(),
        updated_at: T0,
        ..sam.clone()
    };
    let _installed = RotationStore::install(
        store,
        Install {
            request: good_req,
            before: sam.clone(),
            after: good_after,
            device: device_id,
            now: T0,
            staged_since: T0 - Duration::hours(1),
            manifest: None,
        },
    )
    .await
    .expect("valid rotation succeeds");

    let post_runner = store
        .runner_by_id(runner_id)
        .await
        .expect("lookup")
        .expect("permanent tombstone preserved");
    assert!(post_runner.revoked);
    assert!(post_runner.revoked_at.is_some());
    assert!(
        !store
            .account_state(sam.id)
            .await
            .expect("state")
            .expect("row")
            .enabled
    );
    assert_eq!(
        store
            .take_release(runner_id, req_id, T0)
            .await
            .expect("purged"),
        ReleaseFetchOutcome::NotFound
    );
    assert!(
        store
            .runner_inbox(runner_id)
            .await
            .expect("inbox")
            .controls
            .is_empty()
    );
    assert!(
        store
            .get_manifest(runner_id)
            .await
            .expect("manifest")
            .is_none()
    );
    assert!(
        store
            .get_sas_slot([0x88; 32], T0)
            .await
            .expect("sas")
            .is_none()
    );
}

async fn cross_tenant_controls_manifests_composite_pk_cap_and_revoked_at_preservation(
    store: &SqlStore,
) {
    use kemlock_domain::agents::MAX_CONTROLS_PER_RUNNER;

    let alice = setup_account(store).await;
    let bob = setup_account(store).await;
    let alice_app = ApproverId::random();
    let bob_app = ApproverId::random();
    let alice_dev = DeviceId::random();
    let bob_dev = DeviceId::random();

    store
        .enable_account(
            &make_account_state(alice.id, 1, 1),
            &[make_approver(alice.id, alice_app, alice_dev)],
        )
        .await
        .expect("alice enable");
    store
        .enable_account(
            &make_account_state(bob.id, 1, 2),
            &[make_approver(bob.id, bob_app, bob_dev)],
        )
        .await
        .expect("bob enable");

    // Helper to pair a runner into an account.
    async fn pair_sql(store: &SqlStore, user: UserId, approver: ApproverId, seed: u8) -> RunnerId {
        let runner_id = RunnerId::random();
        let pid = [seed; 32];
        store
            .create_pairing_slot(
                &PairingSlot {
                    pairing_id: pid,
                    user,
                    enrolling_approver_id: approver,
                    poll_verifier: [seed.wrapping_add(1); 32],
                    phone_init_body: vec![1],
                    phone_sig: vec![2],
                    phone_mac: [3; 32],
                    runner_commit_body: None,
                    runner_sig: None,
                    runner_mac: None,
                    runner_id: None,
                    runner_dpop_jkt: None,
                    activated: false,
                    staged_tokens: None,
                    created_at: T0,
                    expires_at: T0 + Duration::seconds(180),
                },
                T0,
            )
            .await
            .expect("slot");
        store
            .commit_pairing_slot(
                pid,
                runner_id,
                &format!("jkt-{seed}"),
                vec![1],
                vec![2],
                [4; 32],
                T0,
            )
            .await
            .expect("commit");
        store
            .activate_pairing_slot(
                user,
                pid,
                &current_approver_set(store, user).await,
                &make_runner(user, runner_id, seed),
                &StagedRunnerTokens {
                    runner_id,
                    access_token: format!("klv_ra_{seed}"),
                    refresh_token: format!("klv_rr_{seed}"),
                    expires_in: 600,
                },
                T0,
            )
            .await
            .expect("activate");
        runner_id
    }

    let alice_r = pair_sql(store, alice.id, alice_app, 10).await;
    let bob_r = pair_sql(store, bob.id, bob_app, 20).await;
    let unknown_r = RunnerId::random();

    // 1. Cross-tenant & nonexistent runner rejected with NotFound on push_control & put_manifest.
    for target in [bob_r, unknown_r] {
        assert_eq!(
            store
                .push_control(RunnerControlItem {
                    control_id: ControlId::random(),
                    user: alice.id,
                    runner_id: target,
                    control_box: vec![0xAA; CONTROL_BOX_LEN],
                    created_at: T0,
                })
                .await,
            Err(AgentError::NotFound)
        );
        assert_eq!(
            store
                .put_manifest(RunnerManifest {
                    user: alice.id,
                    runner_id: target,
                    manifest_seq: 1,
                    box_bytes: vec![0xBB; 32],
                    updated_at: T0,
                })
                .await,
            Err(AgentError::NotFound)
        );
    }

    // 2. Composite PK `(runner_id, control_id)` lets Alice and Bob use the SAME control_id.
    let shared_ctrl = ControlId::random();
    store
        .push_control(RunnerControlItem {
            control_id: shared_ctrl,
            user: alice.id,
            runner_id: alice_r,
            control_box: vec![0x01; CONTROL_BOX_LEN],
            created_at: T0,
        })
        .await
        .expect("alice push shared control_id");
    store
        .push_control(RunnerControlItem {
            control_id: shared_ctrl,
            user: bob.id,
            runner_id: bob_r,
            control_box: vec![0x02; CONTROL_BOX_LEN],
            created_at: T0,
        })
        .await
        .expect("bob push same control_id");

    // 3. Per-runner control cap (64 allowed; 65th rejected with TooManyControls).
    for i in 1..MAX_CONTROLS_PER_RUNNER {
        store
            .push_control(RunnerControlItem {
                control_id: ControlId::random(),
                user: alice.id,
                runner_id: alice_r,
                control_box: vec![0x03; CONTROL_BOX_LEN],
                created_at: T0 + Duration::seconds(i as i64),
            })
            .await
            .expect("within cap");
    }
    assert_eq!(
        store
            .push_control(RunnerControlItem {
                control_id: ControlId::random(),
                user: alice.id,
                runner_id: alice_r,
                control_box: vec![0x04; CONTROL_BOX_LEN],
                created_at: T0 + Duration::seconds(100),
            })
            .await,
        Err(AgentError::TooManyControls)
    );

    // 4. Atomic put_manifest CAS (insert -> reject <= seq -> update > seq).
    store
        .put_manifest(RunnerManifest {
            user: alice.id,
            runner_id: alice_r,
            manifest_seq: 5,
            box_bytes: vec![0x10; 48],
            updated_at: T0,
        })
        .await
        .expect("insert seq 5");
    assert!(matches!(
        store
            .put_manifest(RunnerManifest {
                user: alice.id,
                runner_id: alice_r,
                manifest_seq: 5,
                box_bytes: vec![0x11; 48],
                updated_at: T0,
            })
            .await,
        Err(AgentError::Conflict(_))
    ));
    store
        .put_manifest(RunnerManifest {
            user: alice.id,
            runner_id: alice_r,
            manifest_seq: 6,
            box_bytes: vec![0x12; 48],
            updated_at: T0 + Duration::seconds(1),
        })
        .await
        .expect("update seq 6");
    assert_eq!(
        store
            .get_manifest(alice_r)
            .await
            .expect("get")
            .expect("mf")
            .manifest_seq,
        6
    );

    // 5. Uniform Conflict on cross-tenant & nonexistent submit_release (no request_id oracle).
    let bob_req = make_request(bob.id, bob_r, bob_app, T0 + Duration::seconds(300));
    let bob_req_id = bob_req.request_id;
    store.create_request(bob_req, T0).await.expect("bob req");
    assert!(matches!(
        store
            .submit_release(
                alice.id,
                alice_app,
                bob_req_id,
                vec![0xCC; RELEASE_BOX_LEN],
                T0
            )
            .await,
        Err(AgentError::Conflict(_))
    ));
    assert!(matches!(
        store
            .submit_release(
                alice.id,
                alice_app,
                AgentRequestId::random(),
                vec![0xCC; RELEASE_BOX_LEN],
                T0
            )
            .await,
        Err(AgentError::Conflict(_))
    ));

    // 6. Idempotent revoke_runner preserves original revoked_at and blocks future push_control/put_manifest.
    let t_rev1 = T0 + Duration::seconds(10);
    let t_rev2 = T0 + Duration::seconds(999);
    assert!(
        store
            .revoke_runner(alice.id, alice_r, t_rev1)
            .await
            .expect("revoke 1")
    );
    assert!(
        store
            .revoke_runner(alice.id, alice_r, t_rev2)
            .await
            .expect("revoke 2")
    );
    let tomb = store
        .runner_by_id(alice_r)
        .await
        .expect("by id")
        .expect("row");
    assert!(tomb.revoked);
    assert_eq!(
        tomb.revoked_at.expect("revoked_at").unix_timestamp(),
        t_rev1.unix_timestamp(),
        "idempotent revoke must preserve original revoked_at"
    );
    assert_eq!(
        store
            .push_control(RunnerControlItem {
                control_id: ControlId::random(),
                user: alice.id,
                runner_id: alice_r,
                control_box: vec![0xAA; CONTROL_BOX_LEN],
                created_at: t_rev2,
            })
            .await,
        Err(AgentError::NotFound)
    );
    assert_eq!(
        store
            .put_manifest(RunnerManifest {
                user: alice.id,
                runner_id: alice_r,
                manifest_seq: 99,
                box_bytes: vec![0xBB; 32],
                updated_at: t_rev2,
            })
            .await,
        Err(AgentError::NotFound)
    );
}

async fn purge_expired_reaps_ephemeral_tables_and_respects_15s_release_transit_grace(
    store: &SqlStore,
) {
    use kemlock_domain::agents::EnrollPhoneSlot;

    let u = setup_account(store).await;
    let approver = ApproverId::random();
    let dev = DeviceId::random();
    let runner_id = RunnerId::random();
    store
        .enable_account(
            &make_account_state(u.id, 1, 3),
            &[make_approver(u.id, approver, dev)],
        )
        .await
        .expect("enable");

    // Activate runner.
    let pid_setup = [0x01; 32];
    store
        .create_pairing_slot(
            &PairingSlot {
                pairing_id: pid_setup,
                user: u.id,
                enrolling_approver_id: approver,
                poll_verifier: [0x02; 32],
                phone_init_body: vec![1],
                phone_sig: vec![2],
                phone_mac: [3; 32],
                runner_commit_body: None,
                runner_sig: None,
                runner_mac: None,
                runner_id: None,
                runner_dpop_jkt: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(180),
            },
            T0,
        )
        .await
        .expect("slot");
    store
        .commit_pairing_slot(
            pid_setup,
            runner_id,
            "jkt-gc",
            vec![1],
            vec![2],
            [4; 32],
            T0,
        )
        .await
        .expect("commit");
    store
        .activate_pairing_slot(
            u.id,
            pid_setup,
            &[3; 64],
            &make_runner(u.id, runner_id, 5),
            &StagedRunnerTokens {
                runner_id,
                access_token: "klv_ra_gc".to_owned(),
                refresh_token: "klv_rr_gc".to_owned(),
                expires_in: 600,
            },
            T0,
        )
        .await
        .expect("activate");
    let _ = store
        .claim_pairing_slot(pid_setup, "jkt-gc", T0)
        .await
        .expect("claim");

    // Seed expired enroll, pairing, SAS slots + live slots.
    let exp_enroll = [0x11; 32];
    let live_enroll = [0x12; 32];
    for (id, exp) in [
        (exp_enroll, T0 + Duration::seconds(5)),
        (live_enroll, T0 + Duration::seconds(300)),
    ] {
        store
            .create_enroll_slot(
                &EnrollPhoneSlot {
                    enroll_id: id,
                    user: u.id,
                    candidate_device_id: DeviceId::random(),
                    candidate_approver_id: ApproverId::random(),
                    entry_bytes: vec![1; 16],
                    sig: vec![2; 16],
                    mac: [3; 32],
                    created_at: T0,
                    expires_at: exp,
                    dpop_jkt: None,
                },
                T0,
            )
            .await
            .expect("enroll slot");
    }
    let exp_pair = [0x21; 32];
    store
        .create_pairing_slot(
            &PairingSlot {
                pairing_id: exp_pair,
                user: u.id,
                enrolling_approver_id: approver,
                poll_verifier: [0x22; 32],
                phone_init_body: vec![1],
                phone_sig: vec![2],
                phone_mac: [3; 32],
                runner_commit_body: None,
                runner_sig: None,
                runner_mac: None,
                runner_id: None,
                runner_dpop_jkt: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(5),
            },
            T0,
        )
        .await
        .expect("exp pair");
    let exp_sas = [0x31; 32];
    store
        .create_sas_slot(
            &SasPairingSlot {
                sas_id: exp_sas,
                poll_verifier: [0x32; 32],
                user: None,
                enrolling_approver_id: None,
                c_phone: None,
                c_phone_locked: false,
                runner_commit_body: None,
                runner_sig: None,
                r_runner: None,
                runner_id: None,
                runner_dpop_jkt: None,
                phone_init_body: None,
                phone_sig: None,
                r_phone: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(5),
            },
            T0,
        )
        .await
        .expect("exp sas");

    // Seed 3 requests:
    // (a) unanswered expired at T0+10
    // (b) released, expires_at = T0+10 (still inside 15s grace at T0+20, expired past grace at T0+30)
    // (c) unanswered live at T0+300
    let req_unanswered_exp = make_request(u.id, runner_id, approver, T0 + Duration::seconds(10));
    let id_unanswered_exp = req_unanswered_exp.request_id;
    store
        .create_request(req_unanswered_exp, T0)
        .await
        .expect("a");

    let req_released_grace = make_request(u.id, runner_id, approver, T0 + Duration::seconds(10));
    let id_released_grace = req_released_grace.request_id;
    store
        .create_request(req_released_grace, T0)
        .await
        .expect("b");
    store
        .submit_release(
            u.id,
            approver,
            id_released_grace,
            vec![0xDD; RELEASE_BOX_LEN],
            T0 + Duration::seconds(5),
        )
        .await
        .expect("release b");

    let req_live = make_request(u.id, runner_id, approver, T0 + Duration::seconds(300));
    let id_live = req_live.request_id;
    store.create_request(req_live, T0).await.expect("c");

    // At T0+20: expired slots + unanswered expired request reaped (4 rows); released-in-grace & live kept!
    let t_grace = T0 + Duration::seconds(20);
    let purged_1 = store.purge_expired(t_grace, 500).await.expect("purge 1");
    assert_eq!(purged_1, 4);
    assert!(
        store
            .get_enroll_slot(u.id, live_enroll, t_grace)
            .await
            .expect("live enroll")
            .is_some()
    );
    assert_eq!(
        store
            .take_release(runner_id, id_unanswered_exp, t_grace)
            .await
            .expect("a gone"),
        ReleaseFetchOutcome::NotFound
    );
    assert_eq!(
        store
            .take_release(runner_id, id_live, t_grace)
            .await
            .expect("c pending"),
        ReleaseFetchOutcome::Pending
    );

    // At T0+30 (> expires_at + 15s grace): released request past grace is reaped!
    let t_after_grace = T0 + Duration::seconds(30);
    let purged_2 = store
        .purge_expired(t_after_grace, 500)
        .await
        .expect("purge 2");
    assert_eq!(purged_2, 1);
    assert_eq!(
        store
            .take_release(runner_id, id_released_grace, t_after_grace)
            .await
            .expect("b gone"),
        ReleaseFetchOutcome::NotFound
    );
}

#[tokio::test]
async fn staged_tokens_are_sealed_at_rest_and_backup_restore_clears_ephemeral_agent_tables() {
    use kemlock_crypto::seal::ServerSeal;
    use kemlock_domain::agents::EnrollPhoneSlot;

    // 1. Verify staged pairing/SAS tokens are sealed under `server.key` on disk (no plaintext).
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sealed-agent.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let store = SqlStore::connect(&url).await.expect("connect");
    store.set_column_seal(ServerSeal::new(&[0x7A; 32]));
    let u = setup_account(&store).await;
    let approver = ApproverId::random();
    let dev = DeviceId::random();
    store
        .enable_account(
            &make_account_state(u.id, 1, 9),
            &[make_approver(u.id, approver, dev)],
        )
        .await
        .expect("enable");

    let pid = [0xAA; 32];
    let r1 = RunnerId::random();
    store
        .create_pairing_slot(
            &PairingSlot {
                pairing_id: pid,
                user: u.id,
                enrolling_approver_id: approver,
                poll_verifier: [0xAB; 32],
                phone_init_body: vec![1],
                phone_sig: vec![2],
                phone_mac: [3; 32],
                runner_commit_body: None,
                runner_sig: None,
                runner_mac: None,
                runner_id: None,
                runner_dpop_jkt: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(180),
            },
            T0,
        )
        .await
        .expect("pair slot");
    store
        .commit_pairing_slot(pid, r1, "jkt-seal-1", vec![1], vec![2], [4; 32], T0)
        .await
        .expect("commit");
    let secret_access = "klv_ra_SEALED_SECRET_ACCESS_TOKEN_12345";
    let secret_refresh = "klv_rr_SEALED_SECRET_REFRESH_TOKEN_67890";
    store
        .activate_pairing_slot(
            u.id,
            pid,
            &[9; 64],
            &make_runner(u.id, r1, 1),
            &StagedRunnerTokens {
                runner_id: r1,
                access_token: secret_access.to_owned(),
                refresh_token: secret_refresh.to_owned(),
                expires_in: 600,
            },
            T0,
        )
        .await
        .expect("activate");

    // Inspect raw database + WAL bytes on disk: plaintext secrets must NOT appear anywhere.
    let mut disk_bytes = std::fs::read(&db_path).expect("read db");
    let wal_path = dir.path().join("sealed-agent.db-wal");
    if wal_path.exists() {
        disk_bytes.extend(std::fs::read(&wal_path).expect("read wal"));
    }
    assert!(
        !disk_bytes
            .windows(secret_access.len())
            .any(|w| w == secret_access.as_bytes()),
        "staged_access_token must be sealed at rest"
    );
    assert!(
        !disk_bytes
            .windows(secret_refresh.len())
            .any(|w| w == secret_refresh.as_bytes()),
        "staged_refresh_token must be sealed at rest"
    );

    // Wrong server key fails to open staged tokens; matching server key claims exact plaintext.
    let wrong_key_store = SqlStore::connect(&url).await.expect("connect 2");
    wrong_key_store.set_column_seal(ServerSeal::new(&[0xFF; 32]));
    assert!(wrong_key_store.get_pairing_slot(pid, T0).await.is_err());

    let claimed = store
        .claim_pairing_slot(pid, "jkt-seal-1", T0)
        .await
        .expect("claim with right key");
    assert_eq!(claimed.access_token, secret_access);
    assert_eq!(claimed.refresh_token, secret_refresh);

    // 2. Backup restore clears ephemeral agent tables (`agent_enroll_slots`,
    //    `agent_pairing_slots`, `agent_sas_slots`, `agent_requests`).
    let snap_dir = tempfile::tempdir().expect("snap dir");
    let snapshot = store.snapshot_to(snap_dir.path()).await.expect("snapshot");

    // Seed stale ephemeral rows into `target` before restoring `snapshot`.
    let target = memory().await;
    let stale_enroll = [0xE1; 32];
    let stale_pair = [0xE2; 32];
    let stale_sas = [0xE3; 32];
    let stale_req = make_request(u.id, r1, approver, T0 + Duration::seconds(300));
    let stale_req_id = stale_req.request_id;
    let stale_u = setup_account(&target).await;
    target
        .enable_account(
            &make_account_state(stale_u.id, 1, 5),
            &[make_approver(stale_u.id, approver, dev)],
        )
        .await
        .expect("enable target");
    target
        .create_enroll_slot(
            &EnrollPhoneSlot {
                enroll_id: stale_enroll,
                user: stale_u.id,
                candidate_device_id: dev,
                candidate_approver_id: approver,
                entry_bytes: vec![1; 16],
                sig: vec![2; 16],
                mac: [3; 32],
                created_at: T0,
                expires_at: T0 + Duration::seconds(180),
                dpop_jkt: None,
            },
            T0,
        )
        .await
        .expect("stale enroll");
    target
        .create_pairing_slot(
            &PairingSlot {
                pairing_id: stale_pair,
                user: stale_u.id,
                enrolling_approver_id: approver,
                poll_verifier: [0xE4; 32],
                phone_init_body: vec![1],
                phone_sig: vec![2],
                phone_mac: [3; 32],
                runner_commit_body: None,
                runner_sig: None,
                runner_mac: None,
                runner_id: None,
                runner_dpop_jkt: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(180),
            },
            T0,
        )
        .await
        .expect("stale pair");
    target
        .create_sas_slot(
            &SasPairingSlot {
                sas_id: stale_sas,
                poll_verifier: [0xE5; 32],
                user: Some(stale_u.id),
                enrolling_approver_id: Some(approver),
                c_phone: None,
                c_phone_locked: false,
                runner_commit_body: None,
                runner_sig: None,
                r_runner: None,
                runner_id: None,
                runner_dpop_jkt: None,
                phone_init_body: None,
                phone_sig: None,
                r_phone: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(300),
            },
            T0,
        )
        .await
        .expect("stale sas");
    // Activate a runner on target so create_request succeeds.
    target
        .commit_pairing_slot(stale_pair, r1, "jkt-stale", vec![1], vec![2], [4; 32], T0)
        .await
        .expect("commit stale");
    target
        .activate_pairing_slot(
            stale_u.id,
            stale_pair,
            &[5; 64],
            &make_runner(stale_u.id, r1, 8),
            &StagedRunnerTokens {
                runner_id: r1,
                access_token: "klv_ra_stale".to_owned(),
                refresh_token: "klv_rr_stale".to_owned(),
                expires_in: 600,
            },
            T0,
        )
        .await
        .expect("activate stale");
    let mut stale_req_owned = stale_req;
    stale_req_owned.user = stale_u.id;
    target
        .create_request(stale_req_owned, T0)
        .await
        .expect("stale req");

    // Restore snapshot -> all 4 ephemeral agent tables MUST be cleared!
    target
        .restore_from(snap_dir.path(), &snapshot.tables)
        .await
        .expect("restore");
    assert!(
        target
            .get_enroll_slot(stale_u.id, stale_enroll, T0)
            .await
            .expect("check")
            .is_none()
    );
    assert!(
        target
            .get_pairing_slot(stale_pair, T0)
            .await
            .expect("check")
            .is_none()
    );
    assert!(
        target
            .get_sas_slot(stale_sas, T0)
            .await
            .expect("check")
            .is_none()
    );
    assert_eq!(
        target
            .take_release(r1, stale_req_id, T0)
            .await
            .expect("check"),
        ReleaseFetchOutcome::NotFound
    );
}

async fn current_approver_set(store: &SqlStore, user: UserId) -> Vec<u8> {
    store
        .account_state(user)
        .await
        .expect("state")
        .expect("enabled")
        .approver_set_signed
}

/// A QR slot a runner has committed to, not yet activated.
async fn committed_slot(
    store: &SqlStore,
    user: UserId,
    approver: ApproverId,
    seed: u8,
) -> ([u8; 32], RunnerId) {
    let pairing_id = [seed; 32];
    let runner_id = RunnerId::random();
    store
        .create_pairing_slot(
            &PairingSlot {
                pairing_id,
                user,
                enrolling_approver_id: approver,
                poll_verifier: [seed.wrapping_add(1); 32],
                phone_init_body: vec![1],
                phone_sig: vec![2],
                phone_mac: [3; 32],
                runner_commit_body: None,
                runner_sig: None,
                runner_mac: None,
                runner_id: None,
                runner_dpop_jkt: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: T0 + Duration::seconds(180),
            },
            T0,
        )
        .await
        .expect("slot");
    store
        .commit_pairing_slot(pairing_id, runner_id, "jkt", vec![1], vec![2], [4; 32], T0)
        .await
        .expect("commit");
    (pairing_id, runner_id)
}

async fn activate(
    store: &SqlStore,
    user: UserId,
    slot: ([u8; 32], RunnerId),
    approver_set_signed: &[u8],
    seed: u8,
) -> Result<(), AgentError> {
    let (pairing_id, runner_id) = slot;
    store
        .activate_pairing_slot(
            user,
            pairing_id,
            approver_set_signed,
            &make_runner(user, runner_id, seed),
            &StagedRunnerTokens {
                runner_id,
                access_token: format!("klv_ra_{seed}"),
                refresh_token: format!("klv_rr_{seed}"),
                expires_in: 600,
            },
            T0,
        )
        .await
}

async fn activation_needs_the_opening_approver_set_and_every_runner_its_box(store: &SqlStore) {
    let u = setup_account(store).await;
    let approver = ApproverId::random();
    let bindings = [make_approver(u.id, approver, DeviceId::random())];
    let state1 = make_account_state(u.id, 1, 1);
    let state2 = make_account_state(u.id, 2, 2);
    store
        .enable_account(&state1, &bindings)
        .await
        .expect("enable");

    let first = committed_slot(store, u.id, approver, 0x10).await;
    activate(store, u.id, first, &state1.approver_set_signed, 0x10)
        .await
        .expect("activate");

    // An update that leaves the active runner out is refused and changes nothing.
    assert_eq!(
        store
            .update_approver_set(u.id, 1, &state2, &bindings, &[])
            .await,
        Err(AgentError::MissingRunnerBoxes(vec![first.1]))
    );
    assert_eq!(
        current_approver_set(store, u.id).await,
        state1.approver_set_signed
    );

    // A slot opened before the update is deleted with it, and one opened with the old set
    // afterwards can't be activated.
    let open = committed_slot(store, u.id, approver, 0x20).await;
    let runner_box = RunnerApproverUpdate {
        user: u.id,
        runner_id: first.1,
        approver_epoch: 2,
        box_bytes: vec![0x99; 128],
        created_at: T0,
    };
    store
        .update_approver_set(u.id, 1, &state2, &bindings, &[runner_box])
        .await
        .expect("update");
    assert!(
        store
            .get_pairing_slot(open.0, T0)
            .await
            .expect("slot")
            .is_none()
    );
    let stale = committed_slot(store, u.id, approver, 0x30).await;
    assert!(matches!(
        activate(store, u.id, stale, &state1.approver_set_signed, 0x30).await,
        Err(AgentError::Conflict(_))
    ));

    store.disable_account(u.id, T0).await.expect("disable");
    let late = committed_slot(store, u.id, approver, 0x40).await;
    assert!(matches!(
        activate(store, u.id, late, &state2.approver_set_signed, 0x40).await,
        Err(AgentError::Conflict(_))
    ));
    assert_eq!(store.runner_by_id(late.1).await, Ok(None));
}

async fn old_controls_spent_tokens_and_delivered_requests(store: &SqlStore) {
    use kemlock_domain::agents::{CONTROL_TTL_SECS, MAX_CONTROLS_PER_RUNNER};

    let u = setup_account(store).await;
    let approver = ApproverId::random();
    store
        .enable_account(
            &make_account_state(u.id, 1, 1),
            &[make_approver(u.id, approver, DeviceId::random())],
        )
        .await
        .expect("enable");
    let slot = committed_slot(store, u.id, approver, 0x50).await;
    activate(store, u.id, slot, &[1; 64], 0x50)
        .await
        .expect("activate");
    let runner_id = slot.1;
    let control = |at: OffsetDateTime| RunnerControlItem {
        control_id: ControlId::random(),
        user: u.id,
        runner_id,
        control_box: vec![0xAA; CONTROL_BOX_LEN],
        created_at: at,
    };

    // A full queue of controls the runner would refuse doesn't keep a new one out.
    for _ in 0..MAX_CONTROLS_PER_RUNNER {
        store.push_control(control(T0)).await.expect("within cap");
    }
    let later = T0 + Duration::seconds(CONTROL_TTL_SECS + 1);
    store
        .push_control(control(later))
        .await
        .expect("room again");
    assert_eq!(
        store
            .runner_inbox(runner_id)
            .await
            .expect("inbox")
            .controls
            .len(),
        1
    );
    let much_later = later + Duration::seconds(CONTROL_TTL_SECS + 1);
    store.purge_expired(much_later, 500).await.expect("purge");
    assert!(
        store
            .runner_inbox(runner_id)
            .await
            .expect("inbox")
            .controls
            .is_empty()
    );

    // The replaced refresh token still names its runner, with the salt of its successor.
    let old = [0x51; 32];
    store
        .rotate_runner_tokens(
            runner_id, old, [0x61; 32], [0x62; 32], later, [0x63; 32], T0, None,
        )
        .await
        .expect("rotate")
        .expect("current");
    assert_eq!(store.runner_by_refresh_hash(old).await, Ok(None));
    let spent = store
        .runner_by_spent_refresh_hash(old)
        .await
        .expect("lookup")
        .expect("spent");
    assert_eq!(spent.runner.runner_id, runner_id);
    assert_eq!(spent.salt, [0x63; 32]);
    assert_eq!(spent.rotated_at.unix_timestamp(), T0.unix_timestamp());

    // A fetched release leaves the request known to its runner, and closed to everyone else.
    let request = make_request(u.id, runner_id, approver, T0 + Duration::seconds(300));
    let request_id = request.request_id;
    store.create_request(request, T0).await.expect("request");
    let release = vec![0xCC; RELEASE_BOX_LEN];
    store
        .submit_release(u.id, approver, request_id, release.clone(), T0)
        .await
        .expect("release");
    assert_eq!(
        store.take_release(runner_id, request_id, T0).await,
        Ok(ReleaseFetchOutcome::Released(release.clone()))
    );
    assert_eq!(
        store.runner_owns_request(runner_id, request_id).await,
        Ok(true)
    );
    assert_eq!(
        store
            .runner_owns_request(RunnerId::random(), request_id)
            .await,
        Ok(false)
    );
    assert!(matches!(
        store
            .submit_release(u.id, approver, request_id, release, T0)
            .await,
        Err(AgentError::Conflict(_))
    ));
    let notice = AgentNoticeItem {
        notice_id: NoticeId::random(),
        user: u.id,
        runner_id,
        request_id,
        kind: AgentNoticeKind::Cancel,
        body_ct: vec![0x33; NOTICE_BODY_CT_LEN],
        key_boxes: vec![ApproverKeyBox {
            approver_id: approver,
            key_box: vec![0x44; KEY_BOX_LEN],
        }],
        created_at: T0,
    };
    assert_eq!(
        store
            .cancel_request(runner_id, request_id, notice.clone(), T0)
            .await,
        Ok(false)
    );

    // A revoked runner keeps no notice and has no spent token.
    store
        .revoke_runner(u.id, runner_id, T0)
        .await
        .expect("revoke");
    store.append_notice(notice).await.expect("append");
    let (notices, _) = store
        .list_notices_for_approver(u.id, approver, 100, None)
        .await
        .expect("notices");
    assert!(notices.is_empty());
    assert!(
        store
            .runner_by_spent_refresh_hash(old)
            .await
            .expect("lookup")
            .is_none()
    );
}

/// A runner's second key: one conditional enrolment, and a rotation that names the hash that
/// was checked.
async fn a_runner_keeps_the_first_second_key(store: &SqlStore) {
    let u = setup_account(store).await;
    let approver = ApproverId::random();
    store
        .enable_account(
            &make_account_state(u.id, 1, 1),
            &[make_approver(u.id, approver, DeviceId::random())],
        )
        .await
        .expect("enable");
    let slot = committed_slot(store, u.id, approver, 0x70).await;
    activate(store, u.id, slot, &[1; 64], 0x70)
        .await
        .expect("activate");
    let runner_id = slot.1;
    let jkt = "jkt-runner-112";
    let (first, other) = ([0xA1; 32], [0xB2; 32]);
    assert_eq!(store.runner_second_key(runner_id).await, Ok(None));

    assert_eq!(
        store
            .enrol_runner_second_key(runner_id, "another key", first)
            .await,
        Ok(false)
    );
    assert_eq!(
        store.enrol_runner_second_key(runner_id, jkt, first).await,
        Ok(true)
    );
    assert_eq!(
        store.enrol_runner_second_key(runner_id, jkt, other).await,
        Ok(false)
    );
    assert_eq!(store.runner_second_key(runner_id).await, Ok(Some(first)));

    // The token `make_runner` gives the runner of this seed.
    let current = [0x71; 32];
    for checked in [None, Some(other)] {
        assert_eq!(
            store
                .rotate_runner_tokens(
                    runner_id, current, [0x81; 32], [0x82; 32], T0, [0x83; 32], T0, checked,
                )
                .await,
            Ok(None)
        );
    }
    store
        .rotate_runner_tokens(
            runner_id,
            current,
            [0x81; 32],
            [0x82; 32],
            T0,
            [0x83; 32],
            T0,
            Some(first),
        )
        .await
        .expect("rotate")
        .expect("current");

    store
        .revoke_runner(u.id, runner_id, T0)
        .await
        .expect("revoke");
    assert_eq!(
        store.enrol_runner_second_key(runner_id, jkt, first).await,
        Ok(false)
    );
}

/// The approving phones change to epoch `epoch`, with a box for `runner`.
async fn change_approvers(
    store: &SqlStore,
    user: UserId,
    bindings: &[ApproverBinding],
    runner: RunnerId,
    epoch: u64,
) -> Result<(), AgentError> {
    let update = RunnerApproverUpdate {
        user,
        runner_id: runner,
        approver_epoch: epoch,
        box_bytes: vec![0x99; 128],
        created_at: T0,
    };
    let state = make_account_state(user, epoch, 7);
    store
        .update_approver_set(user, epoch - 1, &state, bindings, &[update])
        .await
}

async fn a_runner_that_takes_nothing_in_does_not_pile_up_approver_sets(store: &SqlStore) {
    let u = setup_account(store).await;
    let approver = ApproverId::random();
    let bindings = [make_approver(u.id, approver, DeviceId::random())];
    let state1 = make_account_state(u.id, 1, 1);
    store
        .enable_account(&state1, &bindings)
        .await
        .expect("enable");
    let slot = committed_slot(store, u.id, approver, 0xA0).await;
    activate(store, u.id, slot, &state1.approver_set_signed, 0xA0)
        .await
        .expect("activate");
    let update = |epoch: u64| change_approvers(store, u.id, &bindings, slot.1, epoch);
    let most = u64::try_from(MAX_APPROVER_UPDATES_PER_RUNNER).expect("small");
    for epoch in 2..=most + 1 {
        update(epoch).await.expect("room for it");
    }
    assert_eq!(
        update(most + 2).await,
        Err(AgentError::RunnerBacklog(slot.1))
    );
    let inbox = store.runner_inbox(slot.1).await.expect("inbox");
    assert_eq!(
        inbox.approver_updates.len(),
        MAX_APPROVER_UPDATES_PER_RUNNER
    );
    // What waits counts toward the account's storage.
    let used = store
        .storage_of(Owner::User(u.id))
        .await
        .expect("counted")
        .expect("use");
    assert_eq!(used.vault_bytes, most * 128);
    assert!(store.ack_approver_update(slot.1, 2).await.expect("ack"));
    update(most + 2).await.expect("room again");
}

async fn an_account_pairs_only_so_many_runners(store: &SqlStore) {
    let u = setup_account(store).await;
    let approver = ApproverId::random();
    let bindings = [make_approver(u.id, approver, DeviceId::random())];
    let state = make_account_state(u.id, 1, 1);
    store
        .enable_account(&state, &bindings)
        .await
        .expect("enable");
    let most = u8::try_from(MAX_RUNNERS_PER_USER).expect("small");
    let mut first = None;
    for seed in 0xB0..0xB0 + most {
        let slot = committed_slot(store, u.id, approver, seed).await;
        activate(store, u.id, slot, &state.approver_set_signed, seed)
            .await
            .expect("room for it");
        store
            .claim_pairing_slot(slot.0, "jkt", T0)
            .await
            .expect("claim");
        first.get_or_insert(slot.1);
    }
    let seed = 0xB0 + most;
    let slot = committed_slot(store, u.id, approver, seed).await;
    assert_eq!(
        activate(store, u.id, slot, &state.approver_set_signed, seed).await,
        Err(AgentError::TooManyRunners)
    );
    // A revoked runner gives its place back.
    store
        .revoke_runner(u.id, first.expect("paired"), T0)
        .await
        .expect("revoke");
    activate(store, u.id, slot, &state.approver_set_signed, seed)
        .await
        .expect("room again");
}

fn enroll_slot(
    user: UserId,
    seed: u8,
    expires_at: OffsetDateTime,
) -> kemlock_domain::agents::EnrollPhoneSlot {
    kemlock_domain::agents::EnrollPhoneSlot {
        enroll_id: [seed; 32],
        user,
        candidate_device_id: DeviceId::random(),
        candidate_approver_id: ApproverId::random(),
        entry_bytes: vec![1; 16],
        sig: vec![2; 16],
        mac: [3; 32],
        created_at: T0,
        expires_at,
        dpop_jkt: None,
    }
}

async fn an_account_holds_only_so_many_open_slots(store: &SqlStore) {
    let u = setup_account(store).await;
    let approver = ApproverId::random();
    store
        .enable_account(
            &make_account_state(u.id, 1, 1),
            &[make_approver(u.id, approver, DeviceId::random())],
        )
        .await
        .expect("enable");
    let most = u8::try_from(MAX_OPEN_AGENT_SLOTS_PER_USER).expect("small");
    let until = T0 + Duration::seconds(180);
    for seed in 1..=most {
        store
            .create_enroll_slot(&enroll_slot(u.id, seed, until), T0)
            .await
            .expect("room for it");
        store
            .create_pairing_slot(
                &PairingSlot {
                    pairing_id: [seed.wrapping_add(0x40); 32],
                    user: u.id,
                    enrolling_approver_id: approver,
                    poll_verifier: [seed; 32],
                    phone_init_body: vec![1],
                    phone_sig: vec![2],
                    phone_mac: [3; 32],
                    runner_commit_body: None,
                    runner_sig: None,
                    runner_mac: None,
                    runner_id: None,
                    runner_dpop_jkt: None,
                    activated: false,
                    staged_tokens: None,
                    created_at: T0,
                    expires_at: until,
                },
                T0,
            )
            .await
            .expect("room for it");
        let sas_id = [seed.wrapping_add(0x80); 32];
        store
            .create_sas_slot(
                &SasPairingSlot {
                    sas_id,
                    poll_verifier: [seed; 32],
                    user: None,
                    enrolling_approver_id: None,
                    c_phone: None,
                    c_phone_locked: false,
                    runner_commit_body: None,
                    runner_sig: None,
                    r_runner: None,
                    runner_id: None,
                    runner_dpop_jkt: None,
                    phone_init_body: None,
                    phone_sig: None,
                    r_phone: None,
                    activated: false,
                    staged_tokens: None,
                    created_at: T0,
                    expires_at: until,
                },
                T0,
            )
            .await
            .expect("sas slot");
        store
            .set_sas_phone_commit(sas_id, u.id, approver, [seed; 32], T0)
            .await
            .expect("room for it");
    }
    assert_eq!(
        store
            .create_enroll_slot(&enroll_slot(u.id, most + 1, until), T0)
            .await,
        Err(AgentError::TooManySlots)
    );
    assert_eq!(
        store
            .create_pairing_slot(
                &PairingSlot {
                    pairing_id: [0xF1; 32],
                    user: u.id,
                    enrolling_approver_id: approver,
                    poll_verifier: [0xF2; 32],
                    phone_init_body: vec![1],
                    phone_sig: vec![2],
                    phone_mac: [3; 32],
                    runner_commit_body: None,
                    runner_sig: None,
                    runner_mac: None,
                    runner_id: None,
                    runner_dpop_jkt: None,
                    activated: false,
                    staged_tokens: None,
                    created_at: T0,
                    expires_at: until,
                },
                T0,
            )
            .await,
        Err(AgentError::TooManySlots)
    );
    let extra_sas = [0xF3; 32];
    store
        .create_sas_slot(
            &SasPairingSlot {
                sas_id: extra_sas,
                poll_verifier: [0xF4; 32],
                user: None,
                enrolling_approver_id: None,
                c_phone: None,
                c_phone_locked: false,
                runner_commit_body: None,
                runner_sig: None,
                r_runner: None,
                runner_id: None,
                runner_dpop_jkt: None,
                phone_init_body: None,
                phone_sig: None,
                r_phone: None,
                activated: false,
                staged_tokens: None,
                created_at: T0,
                expires_at: until,
            },
            T0,
        )
        .await
        .expect("sas slot");
    assert_eq!(
        store
            .set_sas_phone_commit(extra_sas, u.id, approver, [0xF5; 32], T0)
            .await
            .map(|_| ()),
        Err(AgentError::TooManySlots)
    );
    // Expired slots give their places back.
    let later = until + Duration::seconds(1);
    store
        .create_enroll_slot(
            &enroll_slot(u.id, 0xEE, later + Duration::seconds(180)),
            later,
        )
        .await
        .expect("room again");
}

async fn a_purge_keeps_going_past_one_batch(store: &SqlStore) {
    let u = setup_account(store).await;
    store
        .enable_account(
            &make_account_state(u.id, 1, 1),
            &[make_approver(
                u.id,
                ApproverId::random(),
                DeviceId::random(),
            )],
        )
        .await
        .expect("enable");
    let expired = T0 + Duration::seconds(5);
    for seed in 1..=3 {
        store
            .create_enroll_slot(&enroll_slot(u.id, seed, expired), T0)
            .await
            .expect("enroll slot");
    }
    let gone = store
        .purge_expired(T0 + Duration::seconds(20), 1)
        .await
        .expect("purge");
    assert_eq!(gone, 3);
}

/// The DPoP thumbprint stored for the approver on `device`.
async fn approver_key(store: &SqlStore, user: UserId, device: DeviceId) -> Option<String> {
    store
        .active_approver_for_device(user, device)
        .await
        .expect("lookup")
        .expect("approver")
        .dpop_jkt
}

async fn an_approver_keeps_its_key_until_it_signs_for_another(store: &SqlStore) {
    let u = setup_account(store).await;
    let approver = ApproverId::random();
    let device = DeviceId::random();
    let bindings = [make_approver(u.id, approver, device)];
    let state1 = make_account_state(u.id, 1, 1);
    store
        .enable_account(&state1, &bindings)
        .await
        .expect("enable");
    assert_eq!(
        approver_key(store, u.id, device).await.as_deref(),
        Some("jkt-phone")
    );

    // A change of the set names no key for an approver already there.
    let mut unnamed = make_approver(u.id, approver, device);
    unnamed.dpop_jkt = None;
    let state2 = make_account_state(u.id, 2, 2);
    store
        .update_approver_set(u.id, 1, &state2, &[unnamed], &[])
        .await
        .expect("update");
    assert_eq!(
        approver_key(store, u.id, device).await.as_deref(),
        Some("jkt-phone")
    );

    assert_eq!(
        store
            .bind_approver_session(u.id, approver, DeviceId::random(), "jkt-other")
            .await,
        Ok(false)
    );
    assert_eq!(
        store
            .bind_approver_session(u.id, approver, device, "jkt-new")
            .await,
        Ok(true)
    );
    assert_eq!(
        approver_key(store, u.id, device).await.as_deref(),
        Some("jkt-new")
    );
}

async fn run_all(store: &SqlStore) {
    a_runner_keeps_the_first_second_key(store).await;
    sql_agent_repo_atomic_cas_first_writer_wins_and_fifo_notices(store).await;
    account_rotation_atomically_revokes_runners_and_purges_agent_state(store).await;
    cross_tenant_controls_manifests_composite_pk_cap_and_revoked_at_preservation(store).await;
    activation_needs_the_opening_approver_set_and_every_runner_its_box(store).await;
    old_controls_spent_tokens_and_delivered_requests(store).await;
    a_runner_that_takes_nothing_in_does_not_pile_up_approver_sets(store).await;
    an_account_pairs_only_so_many_runners(store).await;
    an_account_holds_only_so_many_open_slots(store).await;
    an_approver_keeps_its_key_until_it_signs_for_another(store).await;
}

#[tokio::test]
async fn sqlite_in_memory() {
    run_all(&memory().await).await;
}

// Its counts of purged rows need a store of its own.
#[tokio::test]
async fn sqlite_purges_expired_rows() {
    purge_expired_reaps_ephemeral_tables_and_respects_15s_release_transit_grace(&memory().await)
        .await;
    a_purge_keeps_going_past_one_batch(&memory().await).await;
}

#[tokio::test]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        run_all(&store).await;
    }
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        purge_expired_reaps_ephemeral_tables_and_respects_15s_release_transit_grace(&store).await;
        a_purge_keeps_going_past_one_batch(&store).await;
    }
}

#[tokio::test]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        run_all(&store).await;
    }
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        purge_expired_reaps_ephemeral_tables_and_respects_15s_release_transit_grace(&store).await;
        a_purge_keeps_going_past_one_batch(&store).await;
    }
}
