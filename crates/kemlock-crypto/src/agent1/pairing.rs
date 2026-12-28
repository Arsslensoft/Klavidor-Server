//! `agent1/pair` (QR + sequential 7-word Vaudenay SAS) and `agent1/enroll-phone` (§4).

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    Error,
    backend::{Active, Backend},
    hash::ct_eq,
    kx1,
    sig::{SigPublicKey, SigSigningKey, SigSuite, context as sig_ctx},
    wire::{Reader, lp},
};

use super::{
    KxSuite, PROTOCOL_VERSION,
    approver::{ApproverEntry, ApproverSetBody, verify_initial_approver_set_in},
    lp16, read_i64, read_lp, read_lp16, validate_printable_utf8, validate_server_origin,
};

/// Signed-and-MACed pairing message triple: `(body_bytes, signature, hmac_sha256)`.
pub type SignedMacTriple = (Vec<u8>, Vec<u8>, [u8; 32]);

const LABEL_PAIR_ID: &[u8] = b"klavidor/v1/agent-pair-id";
const LABEL_PAIR_KEYS: &[u8] = b"klavidor/v1/agent-pair-keys";
const LABEL_PAIR_POLL: &[u8] = b"klavidor/v1/agent-pair-poll";
const LABEL_PAIR_CHECK: &[u8] = b"klavidor/v1/agent-pair-check";
const LABEL_PAIR_COMMIT: &[u8] = b"klavidor/v1/agent-pair-commit";
const LABEL_PAIR_WORDS: &[u8] = b"klavidor/v1/agent-pair-words";
const LABEL_RUNNER_HASH: &[u8] = b"klavidor/v1/agent-runner-hash";
const LABEL_ENROLL_ID: &[u8] = b"klavidor/v1/agent-enroll-id";
const LABEL_ENROLL_KEYS: &[u8] = b"klavidor/v1/agent-enroll-keys";
const LABEL_APPROVER_HASH: &[u8] = b"klavidor/v1/agent-approver-hash";

/// Keys derived from a 32-byte `pairing_secret` (§4.1). Wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairingKeys {
    pub pairing_id: [u8; 32],
    pub k_pair_phone: [u8; 32],
    pub k_pair_runner: [u8; 32],
    pub k_pair_poll: [u8; 32],
    pub poll_verifier: [u8; 32],
}

impl core::fmt::Debug for PairingKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PairingKeys")
            .field("pairing_id", &self.pairing_id)
            .finish_non_exhaustive()
    }
}

/// One 32-byte key derived from `secret` for `info`, wiped when dropped.
fn derive_key_in<B: Backend>(secret: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0u8; 32]);
    B::hkdf_sha256(secret, None, info, &mut *key)?;
    Ok(key)
}

impl PairingKeys {
    pub fn derive(pairing_secret: &[u8; 32]) -> Result<PairingKeys, Error> {
        Self::derive_in::<Active>(pairing_secret)
    }

    pub(crate) fn derive_in<B: Backend>(pairing_secret: &[u8; 32]) -> Result<PairingKeys, Error> {
        let mut id_in = Vec::with_capacity(LABEL_PAIR_ID.len() + 32);
        id_in.extend_from_slice(LABEL_PAIR_ID);
        id_in.extend_from_slice(pairing_secret);
        let pairing_id = B::sha256(&id_in);

        let mut info_phone = LABEL_PAIR_KEYS.to_vec();
        info_phone.extend_from_slice(b"phone");
        let k_pair_phone = derive_key_in::<B>(pairing_secret, &info_phone)?;

        let mut info_runner = LABEL_PAIR_KEYS.to_vec();
        info_runner.extend_from_slice(b"runner");
        let k_pair_runner = derive_key_in::<B>(pairing_secret, &info_runner)?;

        let mut info_poll = LABEL_PAIR_KEYS.to_vec();
        info_poll.extend_from_slice(b"poll");
        let k_pair_poll = derive_key_in::<B>(pairing_secret, &info_poll)?;

        let poll_verifier = poll_verifier_in::<B>(&k_pair_poll);
        Ok(PairingKeys {
            pairing_id,
            k_pair_phone: *k_pair_phone,
            k_pair_runner: *k_pair_runner,
            k_pair_poll: *k_pair_poll,
            poll_verifier,
        })
    }
}

/// Computes `SHA-256("klavidor/v1/agent-pair-poll" ‖ k_pair_poll)`.
pub fn poll_verifier(k_pair_poll: &[u8; 32]) -> [u8; 32] {
    poll_verifier_in::<Active>(k_pair_poll)
}

pub(crate) fn poll_verifier_in<B: Backend>(k_pair_poll: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(LABEL_PAIR_POLL.len() + 32);
    buf.extend_from_slice(LABEL_PAIR_POLL);
    buf.extend_from_slice(k_pair_poll);
    B::sha256(&buf)
}

/// Commits runner public keys and DPoP JWK thumbprint into a 32-byte digest for QR pairing (§4.1).
pub fn runner_pk_hash(
    runner_id: &[u8; 16],
    runner_sig_pk: &SigPublicKey,
    runner_kx_pk: &kx1::PublicKey,
    dpop_jkt_ascii: &str,
) -> Result<[u8; 32], Error> {
    runner_pk_hash_in::<Active>(runner_id, runner_sig_pk, runner_kx_pk, dpop_jkt_ascii)
}

pub(crate) fn runner_pk_hash_in<B: Backend>(
    runner_id: &[u8; 16],
    runner_sig_pk: &SigPublicKey,
    runner_kx_pk: &kx1::PublicKey,
    dpop_jkt_ascii: &str,
) -> Result<[u8; 32], Error> {
    if dpop_jkt_ascii.is_empty() || !dpop_jkt_ascii.is_ascii() {
        return Err(Error::invalid());
    }
    let mut buf = Vec::with_capacity(128 + runner_sig_pk.as_bytes().len() + kx1::PUBLIC_KEY_LEN);
    buf.extend_from_slice(LABEL_RUNNER_HASH);
    buf.extend_from_slice(runner_id);
    buf.push(runner_sig_pk.suite().to_wire_byte());
    lp(&mut buf, runner_sig_pk.as_bytes())?;
    buf.push(KxSuite::Kx1.to_wire_byte());
    lp(&mut buf, runner_kx_pk.as_bytes())?;
    lp(&mut buf, dpop_jkt_ascii.as_bytes())?;
    Ok(B::sha256(&buf))
}

/// Phone's signed + MACed pairing initialization message (§4.3 step 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhonePairInitBody {
    pub sig_suite: SigSuite,
    pub server_origin: String,
    pub pairing_id: [u8; 32],
    pub account_id: [u8; 16],
    pub account_key_version: u32,
    pub account_bundle_fingerprint: [u8; 64],
    pub enrolling_approver_id: [u8; 16],
    pub runner_pk_hash: [u8; 32],
    pub approver_set_signed: Vec<u8>,
    pub account_display_name: String,
    pub phone_display_name: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

impl PhonePairInitBody {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        validate_server_origin(&self.server_origin)?;
        if self.expires_at <= self.issued_at {
            return Err(Error::invalid());
        }
        validate_printable_utf8(self.account_display_name.as_bytes(), 128)?;
        validate_printable_utf8(self.phone_display_name.as_bytes(), 64)?;
        let mut out = Vec::with_capacity(256 + self.approver_set_signed.len());
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        lp16(&mut out, self.server_origin.as_bytes())?;
        out.extend_from_slice(&self.pairing_id);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.account_key_version.to_be_bytes());
        out.extend_from_slice(&self.account_bundle_fingerprint);
        out.extend_from_slice(&self.enrolling_approver_id);
        out.extend_from_slice(&self.runner_pk_hash);
        lp(&mut out, &self.approver_set_signed)?;
        lp16(&mut out, self.account_display_name.as_bytes())?;
        lp16(&mut out, self.phone_display_name.as_bytes())?;
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<PhonePairInitBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let origin_b = read_lp16(&mut r, 255)?;
        let server_origin = core::str::from_utf8(origin_b)
            .map_err(|_| Error::invalid())?
            .to_owned();
        validate_server_origin(&server_origin)?;
        let pairing_id = r.array::<32>()?;
        let account_id = r.array::<16>()?;
        let account_key_version = r.u32()?;
        let account_bundle_fingerprint = r.array::<64>()?;
        let enrolling_approver_id = r.array::<16>()?;
        let runner_pk_hash = r.array::<32>()?;
        let approver_set_signed = read_lp(&mut r, 65_536)?.to_vec();
        let account_display_name =
            validate_printable_utf8(read_lp16(&mut r, 128)?, 128)?.to_owned();
        let phone_display_name = validate_printable_utf8(read_lp16(&mut r, 64)?, 64)?.to_owned();
        let issued_at = read_i64(&mut r)?;
        let expires_at = read_i64(&mut r)?;
        if expires_at <= issued_at {
            return Err(Error::invalid());
        }
        r.finish()?;
        Ok(PhonePairInitBody {
            sig_suite,
            server_origin,
            pairing_id,
            account_id,
            account_key_version,
            account_bundle_fingerprint,
            enrolling_approver_id,
            runner_pk_hash,
            approver_set_signed,
            account_display_name,
            phone_display_name,
            issued_at,
            expires_at,
        })
    }

    /// Signs and MACs `PhonePairInitBody` using `approver_sig` and `k_pair_phone` (QR mode).
    /// Returns `(body_bytes, phone_sig, phone_mac)`.
    pub fn sign_and_mac(
        &self,
        approver_sig: &SigSigningKey,
        k_pair_phone: &[u8; 32],
    ) -> Result<SignedMacTriple, Error> {
        self.sign_and_mac_in::<Active>(approver_sig, k_pair_phone)
    }

    pub(crate) fn sign_and_mac_in<B: Backend>(
        &self,
        approver_sig: &SigSigningKey,
        k_pair_phone: &[u8; 32],
    ) -> Result<SignedMacTriple, Error> {
        if approver_sig.suite() != self.sig_suite {
            return Err(Error::invalid());
        }
        let body = self.encode()?;
        let sig = approver_sig.sign_in::<B>(sig_ctx::AGENT_PAIR_PHONE, &body)?;
        let mac = framed_pair_mac_in::<B>(k_pair_phone, &body, &sig)?;
        Ok((body, sig, mac))
    }

    /// Verifies `phone_mac`, embedded `ApproverSetSigned`, and `phone_sig`.
    pub fn verify_with_mac(
        body_bytes: &[u8],
        phone_sig: &[u8],
        phone_mac: &[u8; 32],
        k_pair_phone: &[u8; 32],
    ) -> Result<(PhonePairInitBody, ApproverSetBody, [u8; 32]), Error> {
        Self::verify_with_mac_in::<Active>(body_bytes, phone_sig, phone_mac, k_pair_phone)
    }

    pub(crate) fn verify_with_mac_in<B: Backend>(
        body_bytes: &[u8],
        phone_sig: &[u8],
        phone_mac: &[u8; 32],
        k_pair_phone: &[u8; 32],
    ) -> Result<(PhonePairInitBody, ApproverSetBody, [u8; 32]), Error> {
        let expected_mac = framed_pair_mac_in::<B>(k_pair_phone, body_bytes, phone_sig)?;
        if !ct_eq(&expected_mac, phone_mac) {
            return Err(Error::invalid());
        }
        let body = PhonePairInitBody::decode(body_bytes)?;
        let (approver_set, set_hash) =
            verify_initial_approver_set_in::<B>(&body.approver_set_signed)?;
        if approver_set.account_id != body.account_id
            || approver_set.account_key_version != body.account_key_version
        {
            return Err(Error::invalid());
        }
        let signer = approver_set
            .find_active(&body.enrolling_approver_id)
            .ok_or_else(Error::invalid)?;
        if signer.approver_sig_pk.suite() != body.sig_suite {
            return Err(Error::invalid());
        }
        signer
            .approver_sig_pk
            .verify_in::<B>(sig_ctx::AGENT_PAIR_PHONE, body_bytes, phone_sig)?;
        Ok((body, approver_set, set_hash))
    }
}

/// Runner's signed + MACed pairing commit message (§4.3 step 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerPairCommitBody {
    pub sig_suite: SigSuite,
    pub server_origin: String,
    pub pairing_id: [u8; 32],
    pub account_id: [u8; 16],
    pub runner_id: [u8; 16],
    pub runner_sig_pk: SigPublicKey,
    pub kx_suite: KxSuite,
    pub runner_kx_pk: kx1::PublicKey,
    pub dpop_jwk_json: String,
    pub runner_hostname: String,
    pub os_summary: String,
    /// `sha256(PhonePairInitBody)` in QR mode, or `C_phone` in sequential Vaudenay SAS mode.
    pub phone_binding_hash: [u8; 32],
    pub issued_at: i64,
}

impl RunnerPairCommitBody {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        validate_server_origin(&self.server_origin)?;
        if self.runner_sig_pk.suite() != self.sig_suite
            || self.dpop_jwk_json.is_empty()
            || self.dpop_jwk_json.len() > 2_048
        {
            return Err(Error::invalid());
        }
        validate_printable_utf8(self.runner_hostname.as_bytes(), 128)?;
        validate_printable_utf8(self.os_summary.as_bytes(), 128)?;
        let mut out =
            Vec::with_capacity(512 + self.runner_sig_pk.as_bytes().len() + kx1::PUBLIC_KEY_LEN);
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        lp16(&mut out, self.server_origin.as_bytes())?;
        out.extend_from_slice(&self.pairing_id);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.runner_id);
        out.push(self.sig_suite.to_wire_byte());
        lp(&mut out, self.runner_sig_pk.as_bytes())?;
        out.push(self.kx_suite.to_wire_byte());
        lp(&mut out, self.runner_kx_pk.as_bytes())?;
        lp(&mut out, self.dpop_jwk_json.as_bytes())?;
        lp16(&mut out, self.runner_hostname.as_bytes())?;
        lp16(&mut out, self.os_summary.as_bytes())?;
        out.extend_from_slice(&self.phone_binding_hash);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<RunnerPairCommitBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let server_origin = core::str::from_utf8(read_lp16(&mut r, 255)?)
            .map_err(|_| Error::invalid())?
            .to_owned();
        validate_server_origin(&server_origin)?;
        let pairing_id = r.array::<32>()?;
        let account_id = r.array::<16>()?;
        let runner_id = r.array::<16>()?;
        let key_suite = SigSuite::from_wire_byte(r.u8()?)?;
        if key_suite != sig_suite {
            return Err(Error::invalid());
        }
        let runner_sig_pk =
            SigPublicKey::from_bytes(sig_suite, read_lp(&mut r, sig_suite.public_key_len())?)?;
        let kx_suite = KxSuite::from_wire_byte(r.u8()?)?;
        let runner_kx_pk = kx1::PublicKey::from_bytes(read_lp(&mut r, kx1::PUBLIC_KEY_LEN)?)?;
        let dpop_jwk_json = core::str::from_utf8(read_lp(&mut r, 2_048)?)
            .map_err(|_| Error::invalid())?
            .to_owned();
        if dpop_jwk_json.is_empty() {
            return Err(Error::invalid());
        }
        let runner_hostname = validate_printable_utf8(read_lp16(&mut r, 128)?, 128)?.to_owned();
        let os_summary = validate_printable_utf8(read_lp16(&mut r, 128)?, 128)?.to_owned();
        let phone_binding_hash = r.array::<32>()?;
        let issued_at = read_i64(&mut r)?;
        r.finish()?;
        Ok(RunnerPairCommitBody {
            sig_suite,
            server_origin,
            pairing_id,
            account_id,
            runner_id,
            runner_sig_pk,
            kx_suite,
            runner_kx_pk,
            dpop_jwk_json,
            runner_hostname,
            os_summary,
            phone_binding_hash,
            issued_at,
        })
    }

    pub fn sign_and_mac(
        &self,
        runner_sig: &SigSigningKey,
        k_pair_runner: &[u8; 32],
    ) -> Result<SignedMacTriple, Error> {
        self.sign_and_mac_in::<Active>(runner_sig, k_pair_runner)
    }

    pub(crate) fn sign_and_mac_in<B: Backend>(
        &self,
        runner_sig: &SigSigningKey,
        k_pair_runner: &[u8; 32],
    ) -> Result<SignedMacTriple, Error> {
        if runner_sig.suite() != self.sig_suite {
            return Err(Error::invalid());
        }
        let body = self.encode()?;
        let sig = runner_sig.sign_in::<B>(sig_ctx::AGENT_PAIR_RUNNER, &body)?;
        let mac = framed_pair_mac_in::<B>(k_pair_runner, &body, &sig)?;
        Ok((body, sig, mac))
    }

    pub fn verify_with_mac(
        body_bytes: &[u8],
        runner_sig: &[u8],
        runner_mac: &[u8; 32],
        k_pair_runner: &[u8; 32],
    ) -> Result<RunnerPairCommitBody, Error> {
        Self::verify_with_mac_in::<Active>(body_bytes, runner_sig, runner_mac, k_pair_runner)
    }

    pub(crate) fn verify_with_mac_in<B: Backend>(
        body_bytes: &[u8],
        runner_sig: &[u8],
        runner_mac: &[u8; 32],
        k_pair_runner: &[u8; 32],
    ) -> Result<RunnerPairCommitBody, Error> {
        let expected_mac = framed_pair_mac_in::<B>(k_pair_runner, body_bytes, runner_sig)?;
        if !ct_eq(&expected_mac, runner_mac) {
            return Err(Error::invalid());
        }
        let body = RunnerPairCommitBody::decode(body_bytes)?;
        body.runner_sig_pk
            .verify_in::<B>(sig_ctx::AGENT_PAIR_RUNNER, body_bytes, runner_sig)?;
        Ok(body)
    }
}

fn framed_pair_mac_in<B: Backend>(
    key: &[u8; 32],
    body: &[u8],
    sig: &[u8],
) -> Result<[u8; 32], Error> {
    let mut mac_in = Vec::with_capacity(8 + body.len() + sig.len());
    lp(&mut mac_in, body)?;
    lp(&mut mac_in, sig)?;
    Ok(B::hmac_sha256(key, &mac_in))
}

/// Exact 10-digit mutual confirmation code (§4.3 step 5):
/// `h = SHA-256("klavidor/v1/agent-pair-check" ‖ lp(phone_init) ‖ lp(runner_commit))`,
/// `format!("{:010}", u64be(h[0..8]) % 10_000_000_000)`.
pub fn pairing_check_code(
    phone_init_body: &[u8],
    runner_commit_body: &[u8],
) -> Result<String, Error> {
    pairing_check_code_in::<Active>(phone_init_body, runner_commit_body)
}

pub(crate) fn pairing_check_code_in<B: Backend>(
    phone_init_body: &[u8],
    runner_commit_body: &[u8],
) -> Result<String, Error> {
    let mut buf = Vec::with_capacity(
        LABEL_PAIR_CHECK.len() + 8 + phone_init_body.len() + runner_commit_body.len(),
    );
    buf.extend_from_slice(LABEL_PAIR_CHECK);
    lp(&mut buf, phone_init_body)?;
    lp(&mut buf, runner_commit_body)?;
    let h = B::sha256(&buf);
    let mut first8 = [0u8; 8];
    first8.copy_from_slice(&h[..8]);
    let num = u64::from_be_bytes(first8) % 10_000_000_000;
    Ok(format!("{num:010}"))
}

/// Sequential Vaudenay SAS commitment `C_phone` for camera-less pairing (§4.4 Step A).
pub fn sas_phone_commit(
    phone_init_body: &[u8],
    phone_sig: &[u8],
    r_phone: &[u8; 32],
) -> Result<[u8; 32], Error> {
    sas_phone_commit_in::<Active>(phone_init_body, phone_sig, r_phone)
}

pub(crate) fn sas_phone_commit_in<B: Backend>(
    phone_init_body: &[u8],
    phone_sig: &[u8],
    r_phone: &[u8; 32],
) -> Result<[u8; 32], Error> {
    let mut buf = Vec::with_capacity(
        LABEL_PAIR_COMMIT.len() + 8 + phone_init_body.len() + phone_sig.len() + 32,
    );
    buf.extend_from_slice(LABEL_PAIR_COMMIT);
    lp(&mut buf, phone_init_body)?;
    lp(&mut buf, phone_sig)?;
    buf.extend_from_slice(r_phone);
    Ok(B::sha256(&buf))
}

/// Computes the 7 EFF wordlist indexes (`0..7776`, ~90.4 bits) directly from the first 91 bits
/// of `sas_hash` without re-hashing `"kemlock approval v1"` (§4.4 Step D).
pub fn sas_word_indexes(
    c_phone: &[u8; 32],
    r_phone: &[u8; 32],
    r_runner: &[u8; 32],
    phone_init_body: &[u8],
    runner_commit_body: &[u8],
) -> Result<[u16; 7], Error> {
    sas_word_indexes_in::<Active>(
        c_phone,
        r_phone,
        r_runner,
        phone_init_body,
        runner_commit_body,
    )
}

pub(crate) fn sas_word_indexes_in<B: Backend>(
    c_phone: &[u8; 32],
    r_phone: &[u8; 32],
    r_runner: &[u8; 32],
    phone_init_body: &[u8],
    runner_commit_body: &[u8],
) -> Result<[u16; 7], Error> {
    let mut buf = Vec::with_capacity(
        LABEL_PAIR_WORDS.len() + 96 + 8 + phone_init_body.len() + runner_commit_body.len(),
    );
    buf.extend_from_slice(LABEL_PAIR_WORDS);
    buf.extend_from_slice(c_phone);
    buf.extend_from_slice(r_phone);
    buf.extend_from_slice(r_runner);
    lp(&mut buf, phone_init_body)?;
    lp(&mut buf, runner_commit_body)?;
    let hash = B::sha256(&buf);
    Ok(extract_seven_13bit_indexes(&hash))
}

/// Extracts seven 13-bit big-endian groups from the first 91 bits of `digest`, reduced mod 7776.
pub fn extract_seven_13bit_indexes(digest: &[u8; 32]) -> [u16; 7] {
    let mut out = [0u16; 7];
    for (i, slot) in out.iter_mut().enumerate() {
        let bit_offset = i * 13;
        let mut group = 0u16;
        for b in 0..13 {
            let pos = bit_offset + b;
            let byte = digest[pos / 8];
            let bit = (byte >> (7 - (pos % 8))) & 1;
            group = (group << 1) | u16::from(bit);
        }
        *slot = group % 7776;
    }
    out
}

/// Phone-to-phone approver enrollment helper (`agent1/enroll-phone`, §4.5).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EnrollPhoneKeys {
    pub enroll_id: [u8; 32],
    pub k_enroll: [u8; 32],
}

impl core::fmt::Debug for EnrollPhoneKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EnrollPhoneKeys")
            .field("enroll_id", &self.enroll_id)
            .finish_non_exhaustive()
    }
}

impl EnrollPhoneKeys {
    pub fn derive(enroll_secret: &[u8; 32]) -> Result<EnrollPhoneKeys, Error> {
        Self::derive_in::<Active>(enroll_secret)
    }

    pub(crate) fn derive_in<B: Backend>(
        enroll_secret: &[u8; 32],
    ) -> Result<EnrollPhoneKeys, Error> {
        let mut id_in = Vec::with_capacity(LABEL_ENROLL_ID.len() + 32);
        id_in.extend_from_slice(LABEL_ENROLL_ID);
        id_in.extend_from_slice(enroll_secret);
        let enroll_id = B::sha256(&id_in);

        let k_enroll = derive_key_in::<B>(enroll_secret, LABEL_ENROLL_KEYS)?;
        Ok(EnrollPhoneKeys {
            enroll_id,
            k_enroll: *k_enroll,
        })
    }
}

/// Computes `pk_hash_2` committing a candidate phone's keys for `agent1/enroll-phone` QR (§4.5).
pub fn approver_pk_hash(entry: &ApproverEntry) -> Result<[u8; 32], Error> {
    approver_pk_hash_in::<Active>(entry)
}

pub(crate) fn approver_pk_hash_in<B: Backend>(entry: &ApproverEntry) -> Result<[u8; 32], Error> {
    let mut buf =
        Vec::with_capacity(128 + entry.approver_sig_pk.as_bytes().len() * 2 + kx1::PUBLIC_KEY_LEN);
    buf.extend_from_slice(LABEL_APPROVER_HASH);
    buf.extend_from_slice(&entry.approver_id);
    buf.extend_from_slice(&entry.device_id);
    buf.push(entry.sig_suite.to_wire_byte());
    lp(&mut buf, entry.approver_sig_pk.as_bytes())?;
    lp(&mut buf, entry.lease_sig_pk.as_bytes())?;
    buf.push(entry.kx_suite.to_wire_byte());
    lp(&mut buf, entry.approver_kx_pk.as_bytes())?;
    Ok(B::sha256(&buf))
}

/// Candidate Phone 2 signs and MACs its encoded `ApproverEntry` for Phone 1 to verify (§4.5).
pub fn sign_enroll_candidate(
    entry: &ApproverEntry,
    candidate_approver_sk: &SigSigningKey,
    k_enroll: &[u8; 32],
) -> Result<SignedMacTriple, Error> {
    sign_enroll_candidate_in::<Active>(entry, candidate_approver_sk, k_enroll)
}

pub(crate) fn sign_enroll_candidate_in<B: Backend>(
    entry: &ApproverEntry,
    candidate_approver_sk: &SigSigningKey,
    k_enroll: &[u8; 32],
) -> Result<SignedMacTriple, Error> {
    if candidate_approver_sk.suite() != entry.sig_suite {
        return Err(Error::invalid());
    }
    let mut entry_bytes = Vec::new();
    entry.encode(&mut entry_bytes)?;
    let sig = candidate_approver_sk.sign_in::<B>(sig_ctx::AGENT_ENROLL_PHONE, &entry_bytes)?;
    let mac = framed_pair_mac_in::<B>(k_enroll, &entry_bytes, &sig)?;
    Ok((entry_bytes, sig, mac))
}

/// Phone 1 verifies Phone 2's enrollment blob against QR's `k_enroll` and `expected_pk_hash`.
pub fn verify_enroll_candidate(
    entry_bytes: &[u8],
    sig: &[u8],
    mac: &[u8; 32],
    k_enroll: &[u8; 32],
    expected_pk_hash: &[u8; 32],
) -> Result<ApproverEntry, Error> {
    verify_enroll_candidate_in::<Active>(entry_bytes, sig, mac, k_enroll, expected_pk_hash)
}

pub(crate) fn verify_enroll_candidate_in<B: Backend>(
    entry_bytes: &[u8],
    sig: &[u8],
    mac: &[u8; 32],
    k_enroll: &[u8; 32],
    expected_pk_hash: &[u8; 32],
) -> Result<ApproverEntry, Error> {
    let expected_mac = framed_pair_mac_in::<B>(k_enroll, entry_bytes, sig)?;
    if !ct_eq(&expected_mac, mac) {
        return Err(Error::invalid());
    }
    let mut r = Reader::new(entry_bytes);
    let entry = ApproverEntry::decode(&mut r)?;
    r.finish()?;
    let actual_hash = approver_pk_hash_in::<B>(&entry)?;
    if !ct_eq(&actual_hash, expected_pk_hash) {
        return Err(Error::invalid());
    }
    entry
        .approver_sig_pk
        .verify_in::<B>(sig_ctx::AGENT_ENROLL_PHONE, entry_bytes, sig)?;
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig2;

    #[test]
    fn qr_pairing_and_sas_and_enroll_phone_round_trip() {
        let pairing_secret = [0x42u8; 32];
        let keys = PairingKeys::derive(&pairing_secret).expect("derive");
        assert_eq!(poll_verifier(&keys.k_pair_poll), keys.poll_verifier);

        let phone_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[1u8; 64]));
        let lease_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[2u8; 64]));
        let phone_kx = kx1::PrivateKey::from_bytes(&[3u8; 96]);
        let runner_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[4u8; 64]));
        let runner_kx = kx1::PrivateKey::from_bytes(&[5u8; 96]);
        let runner_sig_pk = runner_sk.public_key().expect("r pk");
        let runner_kx_pk = runner_kx.public_key().expect("r kx");

        let runner_id = [0x11u8; 16];
        let account_id = [0x22u8; 16];
        let r_hash =
            runner_pk_hash(&runner_id, &runner_sig_pk, &runner_kx_pk, "jkt_thumb").expect("hash");

        let entry = ApproverEntry {
            approver_id: [0x33u8; 16],
            device_id: [0x44u8; 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: phone_sk.public_key().expect("p pk"),
            lease_sig_pk: lease_sk.public_key().expect("l pk"),
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: phone_kx.public_key().expect("p kx"),
            device_label: "iPhone 17".to_owned(),
            enrolled_at: 1_800_000_000,
        };
        let aset = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 1,
            prev_approver_set_hash: [0u8; 32],
            signer_approver_id: entry.approver_id,
            active: vec![entry.clone()],
            revoked: vec![],
            issued_at: 1_800_000_000,
        };
        let aset_signed = aset.sign(&phone_sk).expect("aset sign");

        let init = PhonePairInitBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://klavidor.example".to_owned(),
            pairing_id: keys.pairing_id,
            account_id,
            account_key_version: 1,
            account_bundle_fingerprint: [0x55u8; 64],
            enrolling_approver_id: entry.approver_id,
            runner_pk_hash: r_hash,
            approver_set_signed: aset_signed,
            account_display_name: "Alice".to_owned(),
            phone_display_name: "iPhone 17".to_owned(),
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_120,
        };
        let (init_b, init_sig, init_mac) = init
            .sign_and_mac(&phone_sk, &keys.k_pair_phone)
            .expect("init");
        let (dec_init, dec_aset, _) =
            PhonePairInitBody::verify_with_mac(&init_b, &init_sig, &init_mac, &keys.k_pair_phone)
                .expect("verify init");
        assert_eq!(dec_init, init);
        assert_eq!(dec_aset, aset);

        let commit = RunnerPairCommitBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://klavidor.example".to_owned(),
            pairing_id: keys.pairing_id,
            account_id,
            runner_id,
            runner_sig_pk,
            kx_suite: KxSuite::Kx1,
            runner_kx_pk,
            dpop_jwk_json: r#"{"kty":"EC","crv":"P-256","x":"a","y":"b"}"#.to_owned(),
            runner_hostname: "workstation".to_owned(),
            os_summary: "Amethystora Linux".to_owned(),
            phone_binding_hash: Active::sha256(&init_b),
            issued_at: 1_800_000_010,
        };
        let (com_b, com_sig, com_mac) = commit
            .sign_and_mac(&runner_sk, &keys.k_pair_runner)
            .expect("commit");
        let dec_com =
            RunnerPairCommitBody::verify_with_mac(&com_b, &com_sig, &com_mac, &keys.k_pair_runner)
                .expect("verify commit");
        assert_eq!(dec_com, commit);

        let code = pairing_check_code(&init_b, &com_b).expect("code");
        assert_eq!(code.len(), 10);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));

        // Vaudenay 7-word SAS
        let r_phone = [0xAAu8; 32];
        let r_runner = [0xBBu8; 32];
        let c_phone = sas_phone_commit(&init_b, &init_sig, &r_phone).expect("c_phone");
        let words =
            sas_word_indexes(&c_phone, &r_phone, &r_runner, &init_b, &com_b).expect("words");
        assert!(words.iter().all(|&w| w < 7776));

        // Phone-to-phone enrollment
        let ek = EnrollPhoneKeys::derive(&[0x77u8; 32]).expect("ek");
        let pk_hash = approver_pk_hash(&entry).expect("pk_hash");
        let (eb, esig, emac) =
            sign_enroll_candidate(&entry, &phone_sk, &ek.k_enroll).expect("enroll sign");
        let verified_entry = verify_enroll_candidate(&eb, &esig, &emac, &ek.k_enroll, &pk_hash)
            .expect("enroll verify");
        assert_eq!(verified_entry, entry);
    }
}
