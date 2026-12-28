//! Generates deterministic `test-vectors/agent1/*.json` vectors (Apache-2.0 / CC0) for
//! byte-for-byte cross-language verification between Rust (`kemlock-crypto`, `klavidor-agent`)
//! and Dart (`kemlock-core`, Klavidor mobile app).

use std::{fs, path::Path};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    Error,
    backend::rustcrypto::RustCrypto,
    kx1,
    sig::{SigSigningKey, SigSuite},
    sig2,
    vectors::{hx, render},
    with_seeded_random,
};

use super::{
    CONTROL_BUCKET_SIZE, KxSuite, RELEASE_BUCKET_SIZE, REQUEST_BUCKET_SIZE,
    approver::{
        AgentVaultEnvelope, ApproverEntry, ApproverSetBody, CapabilityManifestBody,
        verify_initial_approver_set_in, verify_next_approver_set_in,
    },
    exec::{
        ActionKind, AgentNoticeBody, AgentReleaseBody, AgentRequestBody, AuditReceiptBody,
        ControlKind, ControlSignerKey, Decision, NoticeKind, PayloadKind, RunnerControlBody,
        SecurityClass, SummaryField, release_flags, request_flags, sign_receipt_batch_in,
        wysiwys_git_sign_digest, wysiwys_http_digest_in, wysiwys_mtls_digest,
        wysiwys_passkey_digest, wysiwys_profile_pin_digest, wysiwys_profile_run_digest,
        wysiwys_ssh_digest, wysiwys_totp_digest,
    },
    pad,
    pairing::{
        EnrollPhoneKeys, PairingKeys, PhonePairInitBody, RunnerPairCommitBody, approver_pk_hash_in,
        pairing_check_code_in, runner_pk_hash_in, sas_phone_commit_in, sas_word_indexes_in,
        sign_enroll_candidate_in,
    },
};

/// Writes all deterministic `agent1` vector files into `out_dir` (e.g. `test-vectors/agent1`).
pub fn write_all(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create dir {}: {e}", out_dir.display()))?;
    let files = generate_all().map_err(|e| format!("generate agent1 vectors: {e}"))?;
    for (name, doc) in files {
        let rendered = render(&doc).map_err(|e| format!("render {name}: {e}"))?;
        let path = out_dir.join(format!("{name}.json"));
        fs::write(&path, rendered).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Generates every `agent1` vector JSON document deterministically using `RustCrypto` + ChaCha20.
pub fn generate_all() -> Result<Vec<(&'static str, Value)>, Error> {
    with_seeded_random([0xA1u8; 32], || {
        type B = RustCrypto;

        let account_id = [0x10u8; 16];
        let runner_id = [0x20u8; 16];
        let agent_id = [0x30u8; 16];
        let connection_id = [0x40u8; 16];
        let request_id = [0x50u8; 16];

        let p1_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[0x11u8; 64]));
        let p1_lease_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[0x12u8; 64]));
        let p1_kx_sk = kx1::PrivateKey::from_bytes(&[0x13u8; 96]);
        let p1_entry = ApproverEntry {
            approver_id: [0xA1u8; 16],
            device_id: [0xD1u8; 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: p1_sk.public_key()?,
            lease_sig_pk: p1_lease_sk.public_key()?,
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: p1_kx_sk.public_key()?,
            device_label: "Primary Phone".to_owned(),
            enrolled_at: 1_800_000_000,
        };

        let p2_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[0x21u8; 64]));
        let p2_lease_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[0x22u8; 64]));
        let p2_kx_sk = kx1::PrivateKey::from_bytes(&[0x23u8; 96]);
        let p2_entry = ApproverEntry {
            approver_id: [0xA2u8; 16],
            device_id: [0xD2u8; 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: p2_sk.public_key()?,
            lease_sig_pk: p2_lease_sk.public_key()?,
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: p2_kx_sk.public_key()?,
            device_label: "Backup Tablet".to_owned(),
            enrolled_at: 1_800_000_100,
        };

        let r_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[0x31u8; 64]));
        let r_kx_sk = kx1::PrivateKey::from_bytes(&[0x32u8; 96]);
        let r_sig_pk = r_sk.public_key()?;
        let r_kx_pk = r_kx_sk.public_key()?;

        // 1. padding.json
        let pad_small = pad(b"agent1-pad-check", CONTROL_BUCKET_SIZE)?;
        let padding_doc = json!({
            "format": "agent1/padding",
            "version": 1,
            "cases": [{
                "name": "control-bucket-8192",
                "bucket_size": CONTROL_BUCKET_SIZE,
                "payload_hex": hex::encode(b"agent1-pad-check"),
                "padded_sha256": hex::encode(crate::hash::sha256(&pad_small)),
                "prefix_hex": hex::encode(&pad_small[..24]),
            }, {
                "name": "bucket-constants",
                "request_bucket": REQUEST_BUCKET_SIZE,
                "release_bucket": RELEASE_BUCKET_SIZE,
                "control_bucket": CONTROL_BUCKET_SIZE,
            }]
        });

        // 2. approver_set.json
        let set1 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 1,
            prev_approver_set_hash: [0u8; 32],
            signer_approver_id: p1_entry.approver_id,
            active: vec![p1_entry.clone()],
            revoked: vec![],
            issued_at: 1_800_000_000,
        };
        let signed1 = set1.sign_in::<B>(&p1_sk)?;
        let (v1, h1) = verify_initial_approver_set_in::<B>(&signed1)?;

        let set2 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 2,
            prev_approver_set_hash: h1,
            signer_approver_id: p1_entry.approver_id,
            active: vec![p1_entry.clone(), p2_entry.clone()],
            revoked: vec![],
            issued_at: 1_800_000_100,
        };
        let signed2 = set2.sign_in::<B>(&p1_sk)?;
        let (_v2, h2) = verify_next_approver_set_in::<B>(&v1, &h1, &signed2)?;

        let approver_set_doc = json!({
            "format": "agent1/approver-set",
            "version": 1,
            "cases": [{
                "name": "epoch-1-to-2-chain",
                "account_id": hx(&account_id),
                "p1_approver_sig_pk": hx(p1_entry.approver_sig_pk.as_bytes()),
                "epoch1_body": hx(&set1.encode()?),
                "epoch1_signed": hx(&signed1),
                "epoch1_hash": hx(&h1),
                "epoch2_body": hx(&set2.encode()?),
                "epoch2_signed": hx(&signed2),
                "epoch2_hash": hx(&h2),
            }]
        });

        // 3. pairing.json & sas_pairing.json & enroll_phone.json
        let pairing_secret = [0x44u8; 32];
        let pk = PairingKeys::derive_in::<B>(&pairing_secret)?;
        let r_hash = runner_pk_hash_in::<B>(&runner_id, &r_sig_pk, &r_kx_pk, "dpop_jkt_vector_1")?;
        let init = PhonePairInitBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://klavidor.example".to_owned(),
            pairing_id: pk.pairing_id,
            account_id,
            account_key_version: 1,
            account_bundle_fingerprint: [0x55u8; 64],
            enrolling_approver_id: p1_entry.approver_id,
            runner_pk_hash: r_hash,
            approver_set_signed: signed1.clone(),
            account_display_name: "Alice".to_owned(),
            phone_display_name: "Primary Phone".to_owned(),
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_120,
        };
        let (init_b, init_sig, init_mac) = init.sign_and_mac_in::<B>(&p1_sk, &pk.k_pair_phone)?;
        let commit = RunnerPairCommitBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://klavidor.example".to_owned(),
            pairing_id: pk.pairing_id,
            account_id,
            runner_id,
            runner_sig_pk: r_sig_pk.clone(),
            kx_suite: KxSuite::Kx1,
            runner_kx_pk: r_kx_pk.clone(),
            dpop_jwk_json: r#"{"crv":"P-256","kty":"EC","x":"AA","y":"BB"}"#.to_owned(),
            runner_hostname: "workstation".to_owned(),
            os_summary: "Amethystora Linux".to_owned(),
            phone_binding_hash: crate::hash::sha256(&init_b),
            issued_at: 1_800_000_005,
        };
        let (com_b, com_sig, com_mac) = commit.sign_and_mac_in::<B>(&r_sk, &pk.k_pair_runner)?;
        let check_code = pairing_check_code_in::<B>(&init_b, &com_b)?;

        let pairing_doc = json!({
            "format": "agent1/pairing",
            "version": 1,
            "cases": [{
                "name": "qr-pairing-sig2",
                "pairing_secret": hx(&pairing_secret),
                "pairing_id": hx(&pk.pairing_id),
                "k_pair_phone": hx(&pk.k_pair_phone),
                "k_pair_runner": hx(&pk.k_pair_runner),
                "k_pair_poll": hx(&pk.k_pair_poll),
                "poll_verifier": hx(&pk.poll_verifier),
                "runner_pk_hash": hx(&r_hash),
                "phone_pair_init_body": hx(&init_b),
                "phone_pair_init_sig": hx(&init_sig),
                "phone_pair_init_mac": hx(&init_mac),
                "runner_pair_commit_body": hx(&com_b),
                "runner_pair_commit_sig": hx(&com_sig),
                "runner_pair_commit_mac": hx(&com_mac),
                "check_code_10_digits": check_code,
            }]
        });

        let r_phone = [0x91u8; 32];
        let r_runner = [0x92u8; 32];
        let c_phone = sas_phone_commit_in::<B>(&init_b, &init_sig, &r_phone)?;
        let sas_words = sas_word_indexes_in::<B>(&c_phone, &r_phone, &r_runner, &init_b, &com_b)?;
        let sas_doc = json!({
            "format": "agent1/sas-pairing",
            "version": 1,
            "cases": [{
                "name": "vaudenay-7-word-sas",
                "r_phone": hx(&r_phone),
                "r_runner": hx(&r_runner),
                "c_phone": hx(&c_phone),
                "word_indexes": sas_words,
            }]
        });

        let enroll_secret = [0x66u8; 32];
        let ek = EnrollPhoneKeys::derive_in::<B>(&enroll_secret)?;
        let p2_hash = approver_pk_hash_in::<B>(&p2_entry)?;
        let (p2_eb, p2_esig, p2_emac) =
            sign_enroll_candidate_in::<B>(&p2_entry, &p2_sk, &ek.k_enroll)?;
        let enroll_doc = json!({
            "format": "agent1/enroll-phone",
            "version": 1,
            "cases": [{
                "name": "enroll-second-phone",
                "enroll_secret": hx(&enroll_secret),
                "enroll_id": hx(&ek.enroll_id),
                "k_enroll": hx(&ek.k_enroll),
                "approver_pk_hash": hx(&p2_hash),
                "entry_bytes": hx(&p2_eb),
                "sig": hx(&p2_esig),
                "mac": hx(&p2_emac),
            }]
        });

        // 4. wysiwys_digest.json
        let http_d = wysiwys_http_digest_in::<B>(
            "post",
            "API.Stripe.COM",
            443,
            "/v1/refunds",
            &[
                ("X-Custom".into(), "  val ".into()),
                ("Authorization".into(), "Bearer ignored".into()),
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
            ],
            Some("authorization"),
            b"amount=4200&charge=ch_123",
        )?;
        let prof_d = wysiwys_profile_run_digest(
            &[0xAAu8; 32],
            br#"{"tag":"latest"}"#,
            "/work",
            &[0xBBu8; 32],
        )?;
        let totp_d = wysiwys_totp_digest(&request_id, "GitHub.com")?;
        let pk_d = wysiwys_passkey_digest("https://github.com", "github.com", b"chal-123")?;
        let ssh_d = wysiwys_ssh_digest(b"ssh-ed25519-hostkey", b"sess-id", "git", "ssh-ed25519")?;
        let git_d = wysiwys_git_sign_digest("commit", b"tree abc\n\nrelease v2.1.0\n")?;
        let mtls_d =
            wysiwys_mtls_digest("Proxmox.LAN", b"leaf-der-bytes", 0x0807, b"transcript-hash")?;
        let pin_d = wysiwys_profile_pin_digest(&[0xCCu8; 32], &[0u8; 32]);
        let wysiwys_doc = json!({
            "format": "agent1/wysiwys-digest",
            "version": 1,
            "cases": [{
                "http_once": hx(&http_d),
                "profile_run": hx(&prof_d),
                "totp_code": hx(&totp_d),
                "passkey_assert": hx(&pk_d),
                "ssh_login": hx(&ssh_d),
                "git_sign": hx(&git_d),
                "mtls_handshake": hx(&mtls_d),
                "profile_pin": hx(&pin_d),
            }]
        });

        // 5. vault_state.json
        let v_env = AgentVaultEnvelope {
            sig_suite: SigSuite::Sig2,
            account_id,
            item_id: [0x77u8; 16],
            item_revision: 3,
            kind: "agent-grant".to_owned(),
            deleted_tombstone: false,
            approver_id: p1_entry.approver_id,
            approver_epoch: 1,
            inner_json: br#"{"handle":"stripe-billing","class":"B"}"#.to_vec(),
        };
        let v_signed = v_env.sign_in::<B>(&p1_sk)?;
        let manifest = CapabilityManifestBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            runner_id,
            approver_id: p1_entry.approver_id,
            approver_epoch: 1,
            manifest_seq: 1,
            issued_at: 1_800_000_010,
            manifest_json: br#"{"agents":[{"slug":"release-bot"}]}"#.to_vec(),
        };
        let manifest_box = manifest.seal_box_in::<B>(&p1_sk, &r_kx_pk)?;
        let vault_state_doc = json!({
            "format": "agent1/vault-state",
            "version": 1,
            "cases": [{
                "envelope_body": hx(&v_env.encode()?),
                "envelope_signed": hx(&v_signed),
                "runner_kx_sk": hx(r_kx_sk.as_bytes()),
                "manifest_body": hx(&manifest.encode()?),
                "manifest_box": hx(&manifest_box),
            }]
        });

        // 6. request_envelope.json & release_envelope.json
        let ot_sk = kx1::PrivateKey::from_bytes(&[0x88u8; 96]);
        let ot_pk = ot_sk.public_key()?;
        let req = AgentRequestBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://klavidor.example".to_owned(),
            account_id,
            runner_id,
            agent_id,
            connection_id,
            request_id,
            runner_approver_epoch: 1,
            action_kind: ActionKind::HttpOnce,
            flags: request_flags::SANDBOX_VERIFIED | request_flags::WYSIWYS_PRESENT,
            parent_request_id: [0u8; 16],
            grant_handle: "stripe-billing".to_owned(),
            verified_target: "api.stripe.com".to_owned(),
            profile_or_policy_hash: [0u8; 32],
            action_digest: http_d,
            summary_fields: vec![
                SummaryField {
                    key: "method".into(),
                    value: "POST".into(),
                },
                SummaryField {
                    key: "amount".into(),
                    value: "4200".into(),
                },
            ],
            requested_duration_sec: 0,
            one_time_kx_suite: KxSuite::Kx1,
            one_time_kx1_public_key: ot_pk.clone(),
            created_at: 1_800_000_000,
            expires_at: 1_800_000_300,
            agent_reason: "Refund duplicate charge #4821".to_owned(),
            self_reported_run_id: "run-vec-1".to_owned(),
            action_payload_kind: 0,
            action_payload_bytes: vec![],
        };
        let (req_env, req_hash) = req.seal_in::<B>(&r_sk, &set1)?;
        let req_doc = json!({
            "format": "agent1/request-envelope",
            "version": 1,
            "cases": [{
                "name": "http-once-stripe-refund",
                "account_id": hx(&account_id),
                "runner_id": hx(&runner_id),
                "request_id": hx(&request_id),
                "approver_id": hx(&p1_entry.approver_id),
                "approver_kx_sk": hx(p1_kx_sk.as_bytes()),
                "runner_sig_pk": hx(r_sig_pk.as_bytes()),
                "request_body": hx(&req.encode()?),
                "request_body_hash": hx(&req_hash),
                "body_ct_len": req_env.body_ct.len(),
                "body_ct": hx(&req_env.body_ct),
                "key_box_len": req_env.key_boxes[0].key_box.len(),
                "key_box": hx(&req_env.key_boxes[0].key_box),
            }]
        });

        let rel_approve = AgentReleaseBody {
            sig_suite: SigSuite::Sig2,
            request_body_hash: req_hash,
            account_id,
            runner_id,
            request_id,
            approver_id: p1_entry.approver_id,
            approver_epoch: 1,
            decision: Decision::Approve,
            security_class: SecurityClass::ClassB,
            item_id: [0x99u8; 16],
            action_digest_bound: http_d,
            narrowed_flags: release_flags::WIPE_ON_LOCK,
            issued_at: 1_800_000_015,
            expires_at: 1_800_000_315,
            narrowed_policy_json: br#"{"hosts":["api.stripe.com"]}"#.to_vec(),
            payload_kind: PayloadKind::HttpSecret,
            payload_bytes: Zeroizing::new(b"sk_test_vector_only".to_vec()),
        };
        let rel_deny = AgentReleaseBody {
            sig_suite: SigSuite::Sig2,
            request_body_hash: req_hash,
            account_id,
            runner_id,
            request_id,
            approver_id: p1_entry.approver_id,
            approver_epoch: 1,
            decision: Decision::Deny,
            security_class: SecurityClass::None,
            item_id: [0u8; 16],
            action_digest_bound: [0u8; 32],
            narrowed_flags: 0,
            issued_at: 1_800_000_015,
            expires_at: 0,
            narrowed_policy_json: vec![],
            payload_kind: PayloadKind::EmptyDeny,
            payload_bytes: Zeroizing::new(vec![]),
        };
        let approve_box = rel_approve.seal_in::<B>(&p1_sk, &ot_pk)?;
        let deny_box = rel_deny.seal_in::<B>(&p1_sk, &ot_pk)?;
        let rel_doc = json!({
            "format": "agent1/release-envelope",
            "version": 1,
            "cases": [{
                "name": "approve-vs-deny-uniform-34397",
                "one_time_kx_sk": hx(ot_sk.as_bytes()),
                "approve_box_len": approve_box.len(),
                "deny_box_len": deny_box.len(),
                "approve_box": hx(&approve_box),
                "deny_box": hx(&deny_box),
            }]
        });

        // 7. control_and_notice.json & audit_chain.json
        let ctrl = RunnerControlBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            runner_id,
            approver_id: p1_entry.approver_id,
            approver_epoch: 1,
            control_id: [0xC1u8; 16],
            control_kind: ControlKind::LeaseRefresh,
            signer_key_kind: ControlSignerKey::LeaseSig,
            target_scope: 0,
            target_id: [0u8; 16],
            reason_code: 0,
            issued_at: 1_800_000_050,
        };
        let ctrl_box = ctrl.seal_in::<B>(&p1_lease_sk, &r_kx_pk)?;

        let receipt1 = AuditReceiptBody {
            sig_suite: SigSuite::Sig2,
            signer_role: 0x01,
            receipt_id: [0xE1u8; 16],
            prev_receipt_hash: [0u8; 32],
            account_id,
            runner_id,
            agent_id,
            request_id,
            approver_id: p1_entry.approver_id,
            action_kind: ActionKind::HttpOnce,
            security_class: SecurityClass::ClassB,
            outcome_code: 0x01,
            calls_made: 1,
            writes_made: 1,
            bytes_uploaded: 128,
            bytes_downloaded: 256,
            started_at: 1_800_000_015,
            ended_at: 1_800_000_017,
            verified_target: "api.stripe.com".to_owned(),
            self_reported_run_id: "run-vec-1".to_owned(),
            action_digest: http_d,
        };
        let r1_hash = receipt1.receipt_hash()?;
        let receipt2 = AuditReceiptBody {
            receipt_id: [0xE2u8; 16],
            prev_receipt_hash: r1_hash,
            ..receipt1.clone()
        };
        let notice = AgentNoticeBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            runner_id,
            agent_id,
            request_id,
            notice_kind: NoticeKind::Result,
            issued_at: 1_800_000_018,
            audit_receipt_bytes: receipt1.encode()?,
            extra_payload_bytes: vec![],
        };
        let notice_env = notice.seal_in::<B>(&r_sk, &set1)?;
        let batch_signed =
            sign_receipt_batch_in::<B>(&p1_sk, &[receipt1.clone(), receipt2.clone()])?;

        let ctrl_notice_doc = json!({
            "format": "agent1/control-and-notice",
            "version": 1,
            "cases": [{
                "control_id": hx(&ctrl.control_id),
                "control_box_len": ctrl_box.len(),
                "control_box": hx(&ctrl_box),
                "notice_body_ct_len": notice_env.body_ct.len(),
                "notice_body_ct": hx(&notice_env.body_ct),
                "notice_key_box": hx(&notice_env.key_boxes[0].key_box),
            }]
        });
        let audit_doc = json!({
            "format": "agent1/audit-chain",
            "version": 1,
            "cases": [{
                "receipt1_body": hx(&receipt1.encode()?),
                "receipt1_hash": hx(&r1_hash),
                "receipt2_body": hx(&receipt2.encode()?),
                "receipt2_hash": hx(&receipt2.receipt_hash()?),
                "batch_signed": hx(&batch_signed),
            }]
        });

        Ok(vec![
            ("padding", padding_doc),
            ("approver_set", approver_set_doc),
            ("pairing", pairing_doc),
            ("sas_pairing", sas_doc),
            ("enroll_phone", enroll_doc),
            ("wysiwys_digest", wysiwys_doc),
            ("vault_state", vault_state_doc),
            ("request_envelope", req_doc),
            ("release_envelope", rel_doc),
            ("control_and_notice", ctrl_notice_doc),
            ("audit_chain", audit_doc),
        ])
    })
}
