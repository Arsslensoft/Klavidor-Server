//! `agent1` approver lifecycle, phone-signed vault envelopes (`"agent-vault-state"`), and
//! zero-secret `CapabilityManifest` sync containers (`docs/agent-access.md` §§3, 7.1–7.2).

use std::collections::BTreeSet;

use zeroize::Zeroizing;

use crate::{
    Error,
    backend::{Active, Backend},
    kx1, sealed_box,
    sig::{SigPublicKey, SigSigningKey, SigSuite, context as sig_ctx},
    wire::{Reader, lp},
};

use super::{
    KxSuite, MAX_APPROVER_SET_BOX_LEN, MAX_APPROVERS, MAX_MANIFEST_BOX_LEN, MAX_TOMBSTONES,
    PROTOCOL_VERSION, decode_signed_envelope, encode_signed_envelope_in, lp16, read_i64, read_lp,
    read_lp16, read_u16, validate_printable_utf8, verify_signed_envelope_in,
};

/// One enrolled mobile phone inside `ApproverSetBody` (§3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproverEntry {
    pub approver_id: [u8; 16],
    pub device_id: [u8; 16],
    pub sig_suite: SigSuite,
    /// Biometric-gated hardware signing public key.
    pub approver_sig_pk: SigPublicKey,
    /// App-unlock-gated (non-biometric) signing public key authorized ONLY for lease/stop.
    pub lease_sig_pk: SigPublicKey,
    pub kx_suite: KxSuite,
    pub approver_kx_pk: kx1::PublicKey,
    pub device_label: String,
    pub enrolled_at: i64,
}

impl ApproverEntry {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), Error> {
        if self.approver_sig_pk.suite() != self.sig_suite
            || self.lease_sig_pk.suite() != self.sig_suite
            || self.approver_sig_pk == self.lease_sig_pk
            || self.device_label.is_empty()
        {
            return Err(Error::invalid());
        }
        validate_printable_utf8(self.device_label.as_bytes(), 64)?;
        out.extend_from_slice(&self.approver_id);
        out.extend_from_slice(&self.device_id);
        out.push(self.sig_suite.to_wire_byte());
        lp(out, self.approver_sig_pk.as_bytes())?;
        lp(out, self.lease_sig_pk.as_bytes())?;
        out.push(self.kx_suite.to_wire_byte());
        lp(out, self.approver_kx_pk.as_bytes())?;
        lp16(out, self.device_label.as_bytes())?;
        out.extend_from_slice(&self.enrolled_at.to_be_bytes());
        Ok(())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<ApproverEntry, Error> {
        let mut r = Reader::new(bytes);
        let entry = Self::decode(&mut r)?;
        r.finish()?;
        Ok(entry)
    }

    pub(crate) fn decode(r: &mut Reader<'_>) -> Result<ApproverEntry, Error> {
        let approver_id = r.array::<16>()?;
        let device_id = r.array::<16>()?;
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let approver_sig_bytes = read_lp(r, sig_suite.public_key_len())?;
        let approver_sig_pk = SigPublicKey::from_bytes(sig_suite, approver_sig_bytes)?;
        let lease_sig_bytes = read_lp(r, sig_suite.public_key_len())?;
        let lease_sig_pk = SigPublicKey::from_bytes(sig_suite, lease_sig_bytes)?;
        if approver_sig_pk == lease_sig_pk {
            return Err(Error::invalid());
        }
        let kx_suite = KxSuite::from_wire_byte(r.u8()?)?;
        let kx_bytes = read_lp(r, kx1::PUBLIC_KEY_LEN)?;
        let approver_kx_pk = kx1::PublicKey::from_bytes(kx_bytes)?;
        let label_bytes = read_lp16(r, 64)?;
        if label_bytes.is_empty() {
            return Err(Error::invalid());
        }
        let device_label = validate_printable_utf8(label_bytes, 64)?.to_owned();
        let enrolled_at = read_i64(r)?;
        Ok(ApproverEntry {
            approver_id,
            device_id,
            sig_suite,
            approver_sig_pk,
            lease_sig_pk,
            kx_suite,
            approver_kx_pk,
            device_label,
            enrolled_at,
        })
    }
}

/// Hash-chained, epoch-monotone set of active enrolled phones + permanent revoked tombstones (§3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproverSetBody {
    pub sig_suite: SigSuite,
    pub account_id: [u8; 16],
    pub account_key_version: u32,
    pub approver_epoch: u64,
    pub prev_approver_set_hash: [u8; 32],
    pub signer_approver_id: [u8; 16],
    pub active: Vec<ApproverEntry>,
    pub revoked: Vec<[u8; 16]>,
    pub issued_at: i64,
}

impl ApproverSetBody {
    /// Checks structural invariants (sorting, uniqueness, disjointness, epoch-1 genesis hash).
    pub fn validate(&self) -> Result<(), Error> {
        if self.approver_epoch == 0
            || self.active.is_empty()
            || self.active.len() > MAX_APPROVERS
            || self.revoked.len() > MAX_TOMBSTONES
        {
            return Err(Error::invalid());
        }
        if self.approver_epoch == 1 && self.prev_approver_set_hash != [0u8; 32] {
            return Err(Error::invalid());
        }
        if self.approver_epoch > 1 && self.prev_approver_set_hash == [0u8; 32] {
            return Err(Error::invalid());
        }
        // Active entries sorted strictly ascending by approver_id.
        let mut active_ids = BTreeSet::new();
        for pair in self.active.windows(2) {
            if pair[0].approver_id >= pair[1].approver_id {
                return Err(Error::invalid());
            }
        }
        for e in &self.active {
            if e.approver_sig_pk.suite() != e.sig_suite
                || e.lease_sig_pk.suite() != e.sig_suite
                || e.approver_sig_pk == e.lease_sig_pk
            {
                return Err(Error::invalid());
            }
            active_ids.insert(e.approver_id);
        }
        // Revoked tombstones sorted strictly ascending and disjoint from active approvers.
        for pair in self.revoked.windows(2) {
            if pair[0] >= pair[1] {
                return Err(Error::invalid());
            }
        }
        for id in &self.revoked {
            if active_ids.contains(id) {
                return Err(Error::invalid());
            }
        }
        if self.approver_epoch == 1 && !active_ids.contains(&self.signer_approver_id) {
            return Err(Error::invalid());
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = Vec::with_capacity(256 + self.active.len() * 7_000);
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.account_key_version.to_be_bytes());
        out.extend_from_slice(&self.approver_epoch.to_be_bytes());
        out.extend_from_slice(&self.prev_approver_set_hash);
        out.extend_from_slice(&self.signer_approver_id);
        let active_count = u16::try_from(self.active.len()).map_err(|_| Error::invalid())?;
        out.extend_from_slice(&active_count.to_be_bytes());
        for entry in &self.active {
            entry.encode(&mut out)?;
        }
        let revoked_count = u16::try_from(self.revoked.len()).map_err(|_| Error::invalid())?;
        out.extend_from_slice(&revoked_count.to_be_bytes());
        for id in &self.revoked {
            out.extend_from_slice(id);
        }
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<ApproverSetBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let account_id = r.array::<16>()?;
        let account_key_version = r.u32()?;
        let approver_epoch = r.u64()?;
        let prev_approver_set_hash = r.array::<32>()?;
        let signer_approver_id = r.array::<16>()?;
        let active_count = usize::from(read_u16(&mut r)?);
        if active_count == 0 || active_count > MAX_APPROVERS {
            return Err(Error::invalid());
        }
        let mut active = Vec::with_capacity(active_count);
        for _ in 0..active_count {
            active.push(ApproverEntry::decode(&mut r)?);
        }
        let revoked_count = usize::from(read_u16(&mut r)?);
        if revoked_count > MAX_TOMBSTONES {
            return Err(Error::invalid());
        }
        let mut revoked = Vec::with_capacity(revoked_count);
        for _ in 0..revoked_count {
            revoked.push(r.array::<16>()?);
        }
        let issued_at = read_i64(&mut r)?;
        r.finish()?;
        let body = ApproverSetBody {
            sig_suite,
            account_id,
            account_key_version,
            approver_epoch,
            prev_approver_set_hash,
            signer_approver_id,
            active,
            revoked,
            issued_at,
        };
        body.validate()?;
        Ok(body)
    }

    /// SHA-256 of the canonical `ApproverSetBody` bytes (used as `prev_approver_set_hash`).
    pub fn body_hash(&self) -> Result<[u8; 32], Error> {
        Ok(Active::sha256(&self.encode()?))
    }

    /// Looks up an active approver by `approver_id`.
    pub fn find_active(&self, approver_id: &[u8; 16]) -> Option<&ApproverEntry> {
        self.active.iter().find(|e| &e.approver_id == approver_id)
    }

    /// Signs this `ApproverSetBody` with `signer_key` (`approver_sig`, context `"agent-approver-set"`).
    pub fn sign(&self, signer_key: &SigSigningKey) -> Result<Vec<u8>, Error> {
        self.sign_in::<Active>(signer_key)
    }

    pub(crate) fn sign_in<B: Backend>(&self, signer_key: &SigSigningKey) -> Result<Vec<u8>, Error> {
        if signer_key.suite() != self.sig_suite {
            return Err(Error::invalid());
        }
        let body = self.encode()?;
        encode_signed_envelope_in::<B>(signer_key, sig_ctx::AGENT_APPROVER_SET, &body)
    }
}

/// Verifies a genesis (`approver_epoch == 1`) or QR-paired `ApproverSetSigned` envelope against
/// the signer's own key inside the active set, returning `(ApproverSetBody, body_hash)`.
pub fn verify_initial_approver_set(signed: &[u8]) -> Result<(ApproverSetBody, [u8; 32]), Error> {
    verify_initial_approver_set_in::<Active>(signed)
}

pub(crate) fn verify_initial_approver_set_in<B: Backend>(
    signed: &[u8],
) -> Result<(ApproverSetBody, [u8; 32]), Error> {
    let (outer_suite, _sig, body_bytes) = decode_signed_envelope(signed)?;
    let body = ApproverSetBody::decode(body_bytes)?;
    if outer_suite != body.sig_suite {
        return Err(Error::invalid());
    }
    let signer = body
        .find_active(&body.signer_approver_id)
        .ok_or_else(Error::invalid)?;
    verify_signed_envelope_in::<B>(&signer.approver_sig_pk, sig_ctx::AGENT_APPROVER_SET, signed)?;
    Ok((body, B::sha256(body_bytes)))
}

/// Verifies a hash-chained `ApproverSetSigned` update against a runner's currently pinned
/// `(current_set, current_hash)`, enforcing:
/// - same `account_id` and `account_key_version`,
/// - strictly consecutive `approver_epoch == current.approver_epoch + 1`,
/// - `prev_approver_set_hash == current_hash`,
/// - `signer_approver_id` active in `current_set` with valid `approver_sig` signature,
/// - monotonic tombstone superset (`current.revoked ⊆ next.revoked`) disjoint from `next.active`.
pub fn verify_next_approver_set(
    current: &ApproverSetBody,
    current_hash: &[u8; 32],
    next_signed: &[u8],
) -> Result<(ApproverSetBody, [u8; 32]), Error> {
    verify_next_approver_set_in::<Active>(current, current_hash, next_signed)
}

pub(crate) fn verify_next_approver_set_in<B: Backend>(
    current: &ApproverSetBody,
    current_hash: &[u8; 32],
    next_signed: &[u8],
) -> Result<(ApproverSetBody, [u8; 32]), Error> {
    let (outer_suite, _sig, body_bytes) = decode_signed_envelope(next_signed)?;
    let next = ApproverSetBody::decode(body_bytes)?;
    if outer_suite != next.sig_suite {
        return Err(Error::invalid());
    }
    if next.account_id != current.account_id
        || next.account_key_version != current.account_key_version
        || next.approver_epoch
            != current
                .approver_epoch
                .checked_add(1)
                .ok_or_else(Error::invalid)?
        || &next.prev_approver_set_hash != current_hash
    {
        return Err(Error::invalid());
    }
    let signer = current
        .find_active(&next.signer_approver_id)
        .ok_or_else(Error::invalid)?;
    verify_signed_envelope_in::<B>(
        &signer.approver_sig_pk,
        sig_ctx::AGENT_APPROVER_SET,
        next_signed,
    )?;

    // Tombstones are permanent: every previously revoked approver must remain revoked,
    // and every active approver removed from `current.active` must be tombstoned in `next.revoked`.
    let next_active: BTreeSet<[u8; 16]> = next.active.iter().map(|e| e.approver_id).collect();
    let next_revoked: BTreeSet<[u8; 16]> = next.revoked.iter().copied().collect();
    for old_revoked in &current.revoked {
        if !next_revoked.contains(old_revoked) {
            return Err(Error::invalid());
        }
    }
    for old_active in &current.active {
        if !next_active.contains(&old_active.approver_id)
            && !next_revoked.contains(&old_active.approver_id)
        {
            return Err(Error::invalid());
        }
    }
    Ok((next, B::sha256(body_bytes)))
}

fn approver_box_aad(account_id: &[u8; 16], runner_id: &[u8; 16], approver_epoch: u64) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[0..16].copy_from_slice(account_id);
    aad[16..32].copy_from_slice(runner_id);
    aad[32..40].copy_from_slice(&approver_epoch.to_be_bytes());
    aad
}

/// Seals an `ApproverSetSigned` to a runner's static `kx1` public key (`ApproverSetBox`, §2.3).
pub fn seal_approver_set_box(
    runner_kx_pk: &kx1::PublicKey,
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    approver_epoch: u64,
    approver_set_signed: &[u8],
) -> Result<Vec<u8>, Error> {
    seal_approver_set_box_in::<Active>(
        runner_kx_pk,
        account_id,
        runner_id,
        approver_epoch,
        approver_set_signed,
    )
}

pub(crate) fn seal_approver_set_box_in<B: Backend>(
    runner_kx_pk: &kx1::PublicKey,
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    approver_epoch: u64,
    approver_set_signed: &[u8],
) -> Result<Vec<u8>, Error> {
    if approver_set_signed.len() + sealed_box::OVERHEAD > MAX_APPROVER_SET_BOX_LEN {
        return Err(Error::invalid());
    }
    let aad = approver_box_aad(account_id, runner_id, approver_epoch);
    sealed_box::seal_in::<B>(
        runner_kx_pk,
        sealed_box::context::AGENT_APPROVER_BOX,
        &aad,
        approver_set_signed,
    )
}

/// Opens an `ApproverSetBox` with the runner's static `kx1` private key.
pub fn open_approver_set_box(
    runner_kx_sk: &kx1::PrivateKey,
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    approver_epoch: u64,
    box_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    open_approver_set_box_in::<Active>(
        runner_kx_sk,
        account_id,
        runner_id,
        approver_epoch,
        box_bytes,
    )
}

pub(crate) fn open_approver_set_box_in<B: Backend>(
    runner_kx_sk: &kx1::PrivateKey,
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    approver_epoch: u64,
    box_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if box_bytes.len() > MAX_APPROVER_SET_BOX_LEN {
        return Err(Error::invalid());
    }
    let aad = approver_box_aad(account_id, runner_id, approver_epoch);
    sealed_box::open_in::<B>(
        runner_kx_sk,
        sealed_box::context::AGENT_APPROVER_BOX,
        &aad,
        box_bytes,
    )
}

/// Inner phone-authenticated envelope required inside every `agent-*` `kem1` vault item (§7.1).
/// Defeats spoofing by compromised browser extensions or the web vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentVaultEnvelope {
    pub sig_suite: SigSuite,
    pub account_id: [u8; 16],
    pub item_id: [u8; 16],
    pub item_revision: u64,
    pub kind: String,
    pub deleted_tombstone: bool,
    pub approver_id: [u8; 16],
    pub approver_epoch: u64,
    pub inner_json: Vec<u8>,
}

impl AgentVaultEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.item_revision == 0
            || self.approver_epoch == 0
            || self.kind.is_empty()
            || self.kind.len() > 64
            || !self
                .kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(Error::invalid());
        }
        let mut out = Vec::with_capacity(64 + self.kind.len() + self.inner_json.len());
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.item_id);
        out.extend_from_slice(&self.item_revision.to_be_bytes());
        lp16(&mut out, self.kind.as_bytes())?;
        out.push(u8::from(self.deleted_tombstone));
        out.extend_from_slice(&self.approver_id);
        out.extend_from_slice(&self.approver_epoch.to_be_bytes());
        lp(&mut out, &self.inner_json)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<AgentVaultEnvelope, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let account_id = r.array::<16>()?;
        let item_id = r.array::<16>()?;
        let item_revision = r.u64()?;
        if item_revision == 0 {
            return Err(Error::invalid());
        }
        let kind_bytes = read_lp16(&mut r, 64)?;
        let kind = core::str::from_utf8(kind_bytes)
            .map_err(|_| Error::invalid())?
            .to_owned();
        if kind.is_empty()
            || !kind
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(Error::invalid());
        }
        let deleted_tombstone = match r.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::invalid()),
        };
        let approver_id = r.array::<16>()?;
        let approver_epoch = r.u64()?;
        if approver_epoch == 0 {
            return Err(Error::invalid());
        }
        let inner_json = read_lp(&mut r, 1_048_576)?.to_vec();
        r.finish()?;
        Ok(AgentVaultEnvelope {
            sig_suite,
            account_id,
            item_id,
            item_revision,
            kind,
            deleted_tombstone,
            approver_id,
            approver_epoch,
            inner_json,
        })
    }

    pub fn sign(&self, approver_sig_key: &SigSigningKey) -> Result<Vec<u8>, Error> {
        self.sign_in::<Active>(approver_sig_key)
    }

    pub(crate) fn sign_in<B: Backend>(
        &self,
        approver_sig_key: &SigSigningKey,
    ) -> Result<Vec<u8>, Error> {
        if approver_sig_key.suite() != self.sig_suite {
            return Err(Error::invalid());
        }
        let body = self.encode()?;
        encode_signed_envelope_in::<B>(approver_sig_key, sig_ctx::AGENT_VAULT_STATE, &body)
    }

    /// Verifies an `"agent-vault-state"` signed envelope against an active enrolled phone in `approvers`.
    pub fn verify(approvers: &ApproverSetBody, signed: &[u8]) -> Result<AgentVaultEnvelope, Error> {
        Self::verify_in::<Active>(approvers, signed)
    }

    pub(crate) fn verify_in<B: Backend>(
        approvers: &ApproverSetBody,
        signed: &[u8],
    ) -> Result<AgentVaultEnvelope, Error> {
        let (outer_suite, _sig, body_bytes) = decode_signed_envelope(signed)?;
        let env = AgentVaultEnvelope::decode(body_bytes)?;
        if outer_suite != env.sig_suite || env.account_id != approvers.account_id {
            return Err(Error::invalid());
        }
        let signer = approvers
            .find_active(&env.approver_id)
            .ok_or_else(Error::invalid)?;
        verify_signed_envelope_in::<B>(
            &signer.approver_sig_pk,
            sig_ctx::AGENT_VAULT_STATE,
            signed,
        )?;
        Ok(env)
    }
}

/// Phone-signed zero-secret `CapabilityManifest` pushed to a runner for `hello`/`list_allowed` (§7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityManifestBody {
    pub sig_suite: SigSuite,
    pub account_id: [u8; 16],
    pub runner_id: [u8; 16],
    pub approver_id: [u8; 16],
    pub approver_epoch: u64,
    pub manifest_seq: u64,
    pub issued_at: i64,
    /// Canonical JSON containing agent slugs, granted handles, sanitized policy summaries & argSchemas.
    pub manifest_json: Vec<u8>,
}

fn manifest_box_aad(account_id: &[u8; 16], runner_id: &[u8; 16], manifest_seq: u64) -> [u8; 40] {
    let mut aad = [0u8; 40];
    aad[0..16].copy_from_slice(account_id);
    aad[16..32].copy_from_slice(runner_id);
    aad[32..40].copy_from_slice(&manifest_seq.to_be_bytes());
    aad
}

impl CapabilityManifestBody {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.approver_epoch == 0 || self.manifest_seq == 0 || self.manifest_json.len() > 120_000
        {
            return Err(Error::invalid());
        }
        let mut out = Vec::with_capacity(80 + self.manifest_json.len());
        out.push(PROTOCOL_VERSION);
        out.push(self.sig_suite.to_wire_byte());
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.runner_id);
        out.extend_from_slice(&self.approver_id);
        out.extend_from_slice(&self.approver_epoch.to_be_bytes());
        out.extend_from_slice(&self.manifest_seq.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        lp(&mut out, &self.manifest_json)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<CapabilityManifestBody, Error> {
        let mut r = Reader::new(bytes);
        if r.u8()? != PROTOCOL_VERSION {
            return Err(Error::invalid());
        }
        let sig_suite = SigSuite::from_wire_byte(r.u8()?)?;
        let account_id = r.array::<16>()?;
        let runner_id = r.array::<16>()?;
        let approver_id = r.array::<16>()?;
        let approver_epoch = r.u64()?;
        let manifest_seq = r.u64()?;
        if approver_epoch == 0 || manifest_seq == 0 {
            return Err(Error::invalid());
        }
        let issued_at = read_i64(&mut r)?;
        let manifest_json = read_lp(&mut r, 120_000)?.to_vec();
        r.finish()?;
        Ok(CapabilityManifestBody {
            sig_suite,
            account_id,
            runner_id,
            approver_id,
            approver_epoch,
            manifest_seq,
            issued_at,
            manifest_json,
        })
    }

    /// Signs and seals this `CapabilityManifestBody` into a `CapabilityManifestBox`.
    pub fn seal_box(
        &self,
        approver_sig_key: &SigSigningKey,
        runner_kx_pk: &kx1::PublicKey,
    ) -> Result<Vec<u8>, Error> {
        self.seal_box_in::<Active>(approver_sig_key, runner_kx_pk)
    }

    pub(crate) fn seal_box_in<B: Backend>(
        &self,
        approver_sig_key: &SigSigningKey,
        runner_kx_pk: &kx1::PublicKey,
    ) -> Result<Vec<u8>, Error> {
        if approver_sig_key.suite() != self.sig_suite {
            return Err(Error::invalid());
        }
        let body = self.encode()?;
        let signed =
            encode_signed_envelope_in::<B>(approver_sig_key, sig_ctx::AGENT_MANIFEST, &body)?;
        if signed.len() + sealed_box::OVERHEAD > MAX_MANIFEST_BOX_LEN {
            return Err(Error::invalid());
        }
        let aad = manifest_box_aad(&self.account_id, &self.runner_id, self.manifest_seq);
        sealed_box::seal_in::<B>(
            runner_kx_pk,
            sealed_box::context::AGENT_MANIFEST_BOX,
            &aad,
            &signed,
        )
    }

    /// Opens and verifies a `CapabilityManifestBox` on the runner.
    pub fn open_box(
        runner_kx_sk: &kx1::PrivateKey,
        approvers: &ApproverSetBody,
        runner_id: &[u8; 16],
        expected_seq: u64,
        box_bytes: &[u8],
    ) -> Result<CapabilityManifestBody, Error> {
        Self::open_box_in::<Active>(runner_kx_sk, approvers, runner_id, expected_seq, box_bytes)
    }

    pub(crate) fn open_box_in<B: Backend>(
        runner_kx_sk: &kx1::PrivateKey,
        approvers: &ApproverSetBody,
        runner_id: &[u8; 16],
        expected_seq: u64,
        box_bytes: &[u8],
    ) -> Result<CapabilityManifestBody, Error> {
        if box_bytes.len() > MAX_MANIFEST_BOX_LEN {
            return Err(Error::invalid());
        }
        let aad = manifest_box_aad(&approvers.account_id, runner_id, expected_seq);
        let signed = sealed_box::open_in::<B>(
            runner_kx_sk,
            sealed_box::context::AGENT_MANIFEST_BOX,
            &aad,
            box_bytes,
        )?;
        let (outer_suite, _sig, body_bytes) = decode_signed_envelope(&signed)?;
        let body = CapabilityManifestBody::decode(body_bytes)?;
        if outer_suite != body.sig_suite
            || body.account_id != approvers.account_id
            || &body.runner_id != runner_id
            || body.manifest_seq != expected_seq
        {
            return Err(Error::invalid());
        }
        let signer = approvers
            .find_active(&body.approver_id)
            .ok_or_else(Error::invalid)?;
        verify_signed_envelope_in::<B>(&signer.approver_sig_pk, sig_ctx::AGENT_MANIFEST, &signed)?;
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig2;

    fn make_phone(
        id_byte: u8,
        label: &str,
    ) -> (ApproverEntry, SigSigningKey, SigSigningKey, kx1::PrivateKey) {
        let approver_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[id_byte; 64]));
        let lease_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(
            &[id_byte.wrapping_add(100); 64],
        ));
        let kx_sk = kx1::PrivateKey::from_bytes(&[id_byte.wrapping_add(50); 96]);
        let entry = ApproverEntry {
            approver_id: [id_byte; 16],
            device_id: [id_byte.wrapping_add(10); 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: approver_sk.public_key().expect("pk"),
            lease_sig_pk: lease_sk.public_key().expect("lease pk"),
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: kx_sk.public_key().expect("kx pk"),
            device_label: label.to_owned(),
            enrolled_at: 1_800_000_000,
        };
        (entry, approver_sk, lease_sk, kx_sk)
    }

    #[test]
    fn approver_set_hash_chain_prevents_split_brain_and_resurrection() {
        let account_id = [1u8; 16];
        let (p1, p1_sk, _, _) = make_phone(1, "Phone 1");
        let (p2, p2_sk, _, _) = make_phone(2, "Phone 2");

        // Epoch 1: genesis with Phone 1
        let set1 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 1,
            prev_approver_set_hash: [0u8; 32],
            signer_approver_id: p1.approver_id,
            active: vec![p1.clone()],
            revoked: vec![],
            issued_at: 1_800_000_000,
        };
        let signed1 = set1.sign(&p1_sk).expect("sign1");
        let (v1, h1) = verify_initial_approver_set(&signed1).expect("verify1");
        assert_eq!(v1, set1);

        // Epoch 2: Phone 1 adds Phone 2
        let set2 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 2,
            prev_approver_set_hash: h1,
            signer_approver_id: p1.approver_id,
            active: vec![p1.clone(), p2.clone()],
            revoked: vec![],
            issued_at: 1_800_000_100,
        };
        let signed2 = set2.sign(&p1_sk).expect("sign2");
        let (v2, h2) = verify_next_approver_set(&v1, &h1, &signed2).expect("verify2");

        // Epoch 3: Phone 1 revokes Phone 2
        let set3 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 3,
            prev_approver_set_hash: h2,
            signer_approver_id: p1.approver_id,
            active: vec![p1.clone()],
            revoked: vec![p2.approver_id],
            issued_at: 1_800_000_200,
        };
        let signed3 = set3.sign(&p1_sk).expect("sign3");
        let (v3, h3) = verify_next_approver_set(&v2, &h2, &signed3).expect("verify3");

        // Revoked Phone 2 attempting to jump from epoch 2 -> epoch 4 MUST fail (non-consecutive!).
        let evil4 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 4,
            prev_approver_set_hash: h2,
            signer_approver_id: p2.approver_id,
            active: vec![p2.clone()],
            revoked: vec![p1.approver_id],
            issued_at: 1_800_000_300,
        };
        let signed_evil4 = evil4.sign(&p2_sk).expect("sign evil4");
        assert!(verify_next_approver_set(&v2, &h2, &signed_evil4).is_err());

        // Attempting to resurrect revoked Phone 2 in epoch 4 MUST fail.
        let resurrect4 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 4,
            prev_approver_set_hash: h3,
            signer_approver_id: p1.approver_id,
            active: vec![p1.clone(), p2.clone()],
            revoked: vec![],
            issued_at: 1_800_000_400,
        };
        let signed_resurrect = resurrect4.sign(&p1_sk).expect("sign resurrect");
        assert!(verify_next_approver_set(&v3, &h3, &signed_resurrect).is_err());
    }

    #[test]
    fn vault_envelope_and_capability_manifest_round_trip() {
        let account_id = [3u8; 16];
        let runner_id = [4u8; 16];
        let (p1, p1_sk, _, _) = make_phone(7, "Pixel");
        let set1 = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 1,
            prev_approver_set_hash: [0u8; 32],
            signer_approver_id: p1.approver_id,
            active: vec![p1.clone()],
            revoked: vec![],
            issued_at: 1_800_000_000,
        };

        // Inner vault envelope signed by phone succeeds; forged by another key fails.
        let env = AgentVaultEnvelope {
            sig_suite: SigSuite::Sig2,
            account_id,
            item_id: [9u8; 16],
            item_revision: 1,
            kind: "agent-grant".to_owned(),
            deleted_tombstone: false,
            approver_id: p1.approver_id,
            approver_epoch: 1,
            inner_json: br#"{"handle":"github-release"}"#.to_vec(),
        };
        let signed_env = env.sign(&p1_sk).expect("sign env");
        assert_eq!(
            AgentVaultEnvelope::verify(&set1, &signed_env).expect("verify"),
            env
        );

        let rogue_sk = SigSigningKey::Sig2(sig2::SigningKey::from_bytes(&[99u8; 64]));
        let forged = env.sign(&rogue_sk).expect("sign rogue");
        assert!(AgentVaultEnvelope::verify(&set1, &forged).is_err());

        // CapabilityManifestBox round-trips.
        let runner_kx_sk = kx1::PrivateKey::from_bytes(&[22u8; 96]);
        let runner_kx_pk = runner_kx_sk.public_key().expect("runner kx pk");
        let manifest = CapabilityManifestBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            runner_id,
            approver_id: p1.approver_id,
            approver_epoch: 1,
            manifest_seq: 1,
            issued_at: 1_800_000_010,
            manifest_json: br#"{"agents":[{"slug":"release-bot"}]}"#.to_vec(),
        };
        let mbox = manifest
            .seal_box(&p1_sk, &runner_kx_pk)
            .expect("seal manifest");
        let opened = CapabilityManifestBody::open_box(&runner_kx_sk, &set1, &runner_id, 1, &mbox)
            .expect("open manifest");
        assert_eq!(opened, manifest);
        assert!(
            CapabilityManifestBody::open_box(&runner_kx_sk, &set1, &runner_id, 2, &mbox).is_err()
        );
    }
}
