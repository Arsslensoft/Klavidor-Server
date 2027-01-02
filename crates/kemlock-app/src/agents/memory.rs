//! Thread-safe in-memory [`AgentRepo`] implementation (for tests and ephemeral RAM storage).

use super::ports::{AgentError, AgentRepo, ReleaseFetchOutcome, SpentRunnerRefresh};
use crate::ports::StoreError;
use kemlock_domain::agents::{
    AgentAccountState, AgentNoticeItem, ApproverBinding, ApproverNotice, ApproverPendingRequest,
    CONTROL_TTL_SECS, DELIVERED_REQUEST_RETENTION_SECS, EnrollPhoneSlot,
    MAX_APPROVER_UPDATES_PER_RUNNER, MAX_CONTROLS_PER_RUNNER, MAX_GLOBAL_SAS_SLOTS,
    MAX_NOTICE_BYTES_PER_RUNNER, MAX_NOTICES_PAGE_LIMIT, MAX_NOTICES_PER_RUNNER,
    MAX_OPEN_AGENT_SLOTS_PER_USER, MAX_OPEN_REQUESTS_PER_RUNNER, MAX_PENDING_REQUESTS_PAGE_LIMIT,
    MAX_RUNNERS_PER_USER, PairedRunner, PairingSlot, PendingAgentRequest,
    RELEASE_TRANSIT_GRACE_SECS, RunnerApproverUpdate, RunnerControlItem, RunnerInbox,
    RunnerManifest, SasPairingSlot, StagedRunnerTokens,
};
use kemlock_domain::{AgentRequestId, ApproverId, ControlId, DeviceId, NoticeId, RunnerId, UserId};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use time::{Duration, OffsetDateTime};

#[derive(Default)]
struct Inner {
    accounts: HashMap<UserId, AgentAccountState>,
    approvers: HashMap<(UserId, ApproverId), ApproverBinding>,
    runners: HashMap<RunnerId, PairedRunner>,
    /// The hash of each runner's second public key, once one was proved.
    second_keys: HashMap<RunnerId, [u8; 32]>,
    /// The refresh token each runner's current one replaced: its hash, the salt and when.
    spent_refresh: HashMap<RunnerId, ([u8; 32], [u8; 32], OffsetDateTime)>,
    enroll_slots: HashMap<[u8; 32], EnrollPhoneSlot>,
    pairing_slots: HashMap<[u8; 32], PairingSlot>,
    sas_slots: HashMap<[u8; 32], SasPairingSlot>,
    requests: HashMap<AgentRequestId, PendingAgentRequest>,
    notices: HashMap<RunnerId, VecDeque<AgentNoticeItem>>,
    controls: HashMap<(RunnerId, ControlId), RunnerControlItem>,
    approver_updates: HashMap<RunnerId, BTreeMap<u64, RunnerApproverUpdate>>,
    manifests: HashMap<RunnerId, RunnerManifest>,
}

/// In-memory [`AgentRepo`]. Cheap to clone; all clones share state under a single mutex so
/// CAS transitions, first-writer-wins releases, and FIFO notice evictions are strictly atomic.
#[derive(Clone, Default)]
pub struct MemoryAgentRepo(Arc<Mutex<Inner>>);

impl std::fmt::Debug for MemoryAgentRepo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryAgentRepo").finish_non_exhaustive()
    }
}

impl MemoryAgentRepo {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn push_bounded_notice(inner: &mut Inner, notice: AgentNoticeItem) {
    let queue = inner.notices.entry(notice.runner_id).or_default();
    queue.push_back(notice);
    let mut total_bytes: usize = queue.iter().map(AgentNoticeItem::byte_size).sum();
    while queue.len() > MAX_NOTICES_PER_RUNNER
        || (queue.len() > 1 && total_bytes > MAX_NOTICE_BYTES_PER_RUNNER)
    {
        if let Some(evicted) = queue.pop_front() {
            total_bytes = total_bytes.saturating_sub(evicted.byte_size());
        } else {
            break;
        }
    }
}

/// Whether Agent Access is on and `approver_set_signed` is still the account's current set.
fn require_approver_set(
    inner: &Inner,
    user: UserId,
    approver_set_signed: &[u8],
) -> Result<(), AgentError> {
    match inner.accounts.get(&user) {
        Some(s) if s.enabled && s.approver_set_signed == approver_set_signed => Ok(()),
        _ => Err(AgentError::Conflict(
            "agent access or its approver set changed since pairing started",
        )),
    }
}

/// How many full batches of one table one purge run deletes before it stops.
const PURGE_PASSES: u32 = 32;

/// Refuses a new pairing, SAS or enrolment slot past [`MAX_OPEN_AGENT_SLOTS_PER_USER`].
fn require_slot_room(held: usize) -> Result<(), AgentError> {
    if held >= MAX_OPEN_AGENT_SLOTS_PER_USER {
        return Err(AgentError::TooManySlots);
    }
    Ok(())
}

/// Refuses a runner past [`MAX_RUNNERS_PER_USER`].
fn require_runner_room(inner: &Inner, user: UserId) -> Result<(), AgentError> {
    let paired = inner
        .runners
        .values()
        .filter(|r| r.user == user && !r.revoked)
        .count();
    if paired >= MAX_RUNNERS_PER_USER {
        return Err(AgentError::TooManyRunners);
    }
    Ok(())
}

fn purge_runner_state(inner: &mut Inner, runner_id: RunnerId) {
    inner.spent_refresh.remove(&runner_id);
    inner.requests.retain(|_, r| r.runner_id != runner_id);
    inner.notices.remove(&runner_id);
    inner.controls.retain(|(rid, _), _| *rid != runner_id);
    inner.approver_updates.remove(&runner_id);
    inner.manifests.remove(&runner_id);
}

impl AgentRepo for MemoryAgentRepo {
    async fn account_state(&self, user: UserId) -> Result<Option<AgentAccountState>, StoreError> {
        Ok(self.lock().accounts.get(&user).cloned())
    }

    async fn is_account_enabled(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self.lock().accounts.get(&user).is_some_and(|s| s.enabled))
    }

    async fn enable_account(
        &self,
        state: &AgentAccountState,
        approvers: &[ApproverBinding],
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        if inner.accounts.get(&state.user).is_some_and(|s| s.enabled) {
            return Err(AgentError::AlreadyEnabled);
        }
        inner.accounts.insert(state.user, state.clone());
        inner.approvers.retain(|(u, _), _| *u != state.user);
        for binding in approvers {
            inner
                .approvers
                .insert((binding.user, binding.approver_id), binding.clone());
        }
        Ok(())
    }

    async fn disable_account(
        &self,
        user: UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<RunnerId>, StoreError> {
        let mut inner = self.lock();
        if let Some(state) = inner.accounts.get_mut(&user) {
            state.enabled = false;
            state.approver_set_signed.clear();
            state.updated_at = now;
        }
        for binding in inner.approvers.values_mut() {
            if binding.user == user {
                binding.active = false;
            }
        }
        let mut revoked = Vec::new();
        for runner in inner.runners.values_mut() {
            if runner.user == user {
                if !runner.revoked {
                    runner.revoked = true;
                    runner.revoked_at = Some(now);
                    revoked.push(runner.runner_id);
                }
                runner.access_token_hash = [0u8; 32];
                runner.refresh_token_hash = [0u8; 32];
            }
        }
        inner.enroll_slots.retain(|_, s| s.user != user);
        inner.pairing_slots.retain(|_, s| s.user != user);
        inner.sas_slots.retain(|_, s| s.user != Some(user));
        inner.requests.retain(|_, r| r.user != user);
        for runner_id in &revoked {
            inner.spent_refresh.remove(runner_id);
        }
        inner.notices.retain(|_, q| {
            q.retain(|n| n.user != user);
            !q.is_empty()
        });
        inner.controls.retain(|_, c| c.user != user);
        inner.approver_updates.retain(|_, m| {
            m.retain(|_, u| u.user != user);
            !m.is_empty()
        });
        inner.manifests.retain(|_, m| m.user != user);
        Ok(revoked)
    }

    async fn bind_approver_session(
        &self,
        user: UserId,
        approver_id: ApproverId,
        device_id: DeviceId,
        dpop_jkt: &str,
    ) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        let Some(binding) = inner.approvers.values_mut().find(|b| {
            b.user == user && b.approver_id == approver_id && b.device_id == device_id && b.active
        }) else {
            return Ok(false);
        };
        binding.dpop_jkt = Some(dpop_jkt.to_owned());
        Ok(true)
    }

    async fn active_approver_for_device(
        &self,
        user: UserId,
        device_id: DeviceId,
    ) -> Result<Option<ApproverBinding>, StoreError> {
        let inner = self.lock();
        if !inner.accounts.get(&user).is_some_and(|s| s.enabled) {
            return Ok(None);
        }
        Ok(inner
            .approvers
            .values()
            .find(|b| b.user == user && b.device_id == device_id && b.active)
            .cloned())
    }

    async fn active_approver_devices(&self, user: UserId) -> Result<Vec<DeviceId>, StoreError> {
        let inner = self.lock();
        Ok(inner
            .approvers
            .values()
            .filter(|b| b.user == user && b.active)
            .map(|b| b.device_id)
            .collect())
    }

    async fn update_approver_set(
        &self,
        user: UserId,
        expected_epoch: u64,
        next_state: &AgentAccountState,
        next_approvers: &[ApproverBinding],
        runner_boxes: &[RunnerApproverUpdate],
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        let Some(current) = inner.accounts.get(&user) else {
            return Err(AgentError::NotEnabled);
        };
        if !current.enabled {
            return Err(AgentError::NotEnabled);
        }
        if current.current_approver_epoch != expected_epoch {
            return Err(AgentError::Conflict(
                "approver_epoch does not match current_approver_epoch",
            ));
        }
        // Validate all runner boxes belong to active non-revoked runners of this user.
        for rb in runner_boxes {
            let ok = inner
                .runners
                .get(&rb.runner_id)
                .is_some_and(|r| r.user == user && !r.revoked);
            if !ok {
                return Err(AgentError::NotFound);
            }
        }
        let mut missing: Vec<RunnerId> = inner
            .runners
            .values()
            .filter(|r| r.user == user && !r.revoked)
            .map(|r| r.runner_id)
            .filter(|id| !runner_boxes.iter().any(|rb| rb.runner_id == *id))
            .collect();
        if !missing.is_empty() {
            missing.sort_by_key(|id| id.0);
            return Err(AgentError::MissingRunnerBoxes(missing));
        }
        for rb in runner_boxes {
            let waiting = inner
                .approver_updates
                .get(&rb.runner_id)
                .map_or(0, |boxes| {
                    boxes
                        .keys()
                        .filter(|epoch| **epoch != rb.approver_epoch)
                        .count()
                });
            if waiting >= MAX_APPROVER_UPDATES_PER_RUNNER {
                return Err(AgentError::RunnerBacklog(rb.runner_id));
            }
        }
        inner
            .pairing_slots
            .retain(|_, s| s.user != user || s.activated);
        inner
            .sas_slots
            .retain(|_, s| s.user != Some(user) || s.activated);
        inner.accounts.insert(user, next_state.clone());
        for binding in inner.approvers.values_mut() {
            if binding.user == user {
                binding.active = false;
            }
        }
        for binding in next_approvers {
            let mut binding = binding.clone();
            let key = (binding.user, binding.approver_id);
            if binding.dpop_jkt.is_none() {
                binding.dpop_jkt = inner.approvers.get(&key).and_then(|b| b.dpop_jkt.clone());
            }
            inner.approvers.insert(key, binding);
        }
        for rb in runner_boxes {
            inner
                .approver_updates
                .entry(rb.runner_id)
                .or_default()
                .insert(rb.approver_epoch, rb.clone());
        }
        Ok(())
    }

    async fn create_enroll_slot(
        &self,
        slot: &EnrollPhoneSlot,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        inner.enroll_slots.retain(|_, s| s.expires_at > now);
        if inner.enroll_slots.contains_key(&slot.enroll_id) {
            return Err(AgentError::Conflict("enrollment slot already exists"));
        }
        let held = inner
            .enroll_slots
            .values()
            .filter(|s| s.user == slot.user)
            .count();
        require_slot_room(held)?;
        inner.enroll_slots.insert(slot.enroll_id, slot.clone());
        Ok(())
    }

    async fn get_enroll_slot(
        &self,
        user: UserId,
        enroll_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<EnrollPhoneSlot>, StoreError> {
        let mut inner = self.lock();
        inner.enroll_slots.retain(|_, s| s.expires_at > now);
        Ok(inner
            .enroll_slots
            .get(&enroll_id)
            .filter(|s| s.user == user)
            .cloned())
    }

    async fn delete_enroll_slot(
        &self,
        user: UserId,
        enroll_id: [u8; 32],
    ) -> Result<(), StoreError> {
        let mut inner = self.lock();
        if inner
            .enroll_slots
            .get(&enroll_id)
            .is_some_and(|s| s.user == user)
        {
            inner.enroll_slots.remove(&enroll_id);
        }
        Ok(())
    }

    async fn create_pairing_slot(
        &self,
        slot: &PairingSlot,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        inner.pairing_slots.retain(|_, s| s.expires_at > now);
        if inner.pairing_slots.contains_key(&slot.pairing_id) {
            return Err(AgentError::Conflict("pairing slot already exists"));
        }
        let held = inner
            .pairing_slots
            .values()
            .filter(|s| s.user == slot.user)
            .count();
        require_slot_room(held)?;
        inner.pairing_slots.insert(slot.pairing_id, slot.clone());
        Ok(())
    }

    async fn get_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<PairingSlot>, StoreError> {
        let mut inner = self.lock();
        inner.pairing_slots.retain(|_, s| s.expires_at > now);
        Ok(inner.pairing_slots.get(&pairing_id).cloned())
    }

    async fn commit_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        runner_id: RunnerId,
        dpop_jkt: &str,
        commit_body: Vec<u8>,
        runner_sig: Vec<u8>,
        runner_mac: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<PairingSlot, AgentError> {
        let mut inner = self.lock();
        inner.pairing_slots.retain(|_, s| s.expires_at > now);
        if inner.runners.contains_key(&runner_id) {
            return Err(AgentError::Conflict(
                "runner_id is already registered or permanently revoked",
            ));
        }
        let slot = inner
            .pairing_slots
            .get_mut(&pairing_id)
            .ok_or(AgentError::NotFound)?;
        if slot.runner_commit_body.is_some() || slot.activated {
            return Err(AgentError::Conflict("pairing slot already committed"));
        }
        slot.runner_id = Some(runner_id);
        slot.runner_dpop_jkt = Some(dpop_jkt.to_owned());
        slot.runner_commit_body = Some(commit_body);
        slot.runner_sig = Some(runner_sig);
        slot.runner_mac = Some(runner_mac);
        Ok(slot.clone())
    }

    async fn activate_pairing_slot(
        &self,
        user: UserId,
        pairing_id: [u8; 32],
        approver_set_signed: &[u8],
        runner: &PairedRunner,
        staged: &StagedRunnerTokens,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        require_approver_set(&inner, user, approver_set_signed)?;
        require_runner_room(&inner, user)?;
        inner.pairing_slots.retain(|_, s| s.expires_at > now);
        if inner.runners.contains_key(&runner.runner_id) {
            return Err(AgentError::Conflict(
                "runner_id is already registered or permanently revoked",
            ));
        }
        let slot = inner
            .pairing_slots
            .get_mut(&pairing_id)
            .ok_or(AgentError::NotFound)?;
        if slot.user != user {
            return Err(AgentError::NotFound);
        }
        if slot.runner_commit_body.is_none() {
            return Err(AgentError::Conflict("runner has not committed yet"));
        }
        if slot.activated {
            return Err(AgentError::Conflict("pairing slot already activated"));
        }
        slot.activated = true;
        slot.staged_tokens = Some(staged.clone());
        inner.runners.insert(runner.runner_id, runner.clone());
        Ok(())
    }

    async fn claim_pairing_slot(
        &self,
        pairing_id: [u8; 32],
        dpop_jkt: &str,
        now: OffsetDateTime,
    ) -> Result<StagedRunnerTokens, AgentError> {
        let mut inner = self.lock();
        inner.pairing_slots.retain(|_, s| s.expires_at > now);
        let Some(slot) = inner.pairing_slots.get(&pairing_id) else {
            return Err(AgentError::NotFound);
        };
        if !slot.activated {
            return Err(AgentError::Conflict("pairing slot not yet activated"));
        }
        if slot.runner_dpop_jkt.as_deref() != Some(dpop_jkt) {
            return Err(AgentError::Invalid(
                "DPoP key does not match committed runner",
            ));
        }
        let slot = inner
            .pairing_slots
            .remove(&pairing_id)
            .ok_or(AgentError::NotFound)?;
        slot.staged_tokens.ok_or(AgentError::NotFound)
    }

    async fn create_sas_slot(
        &self,
        slot: &SasPairingSlot,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        if inner.sas_slots.len() >= MAX_GLOBAL_SAS_SLOTS {
            return Err(AgentError::Overloaded);
        }
        if inner.sas_slots.contains_key(&slot.sas_id) {
            return Err(AgentError::Conflict("SAS slot already exists"));
        }
        inner.sas_slots.insert(slot.sas_id, slot.clone());
        Ok(())
    }

    async fn get_sas_slot(
        &self,
        sas_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<SasPairingSlot>, StoreError> {
        let mut inner = self.lock();
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        Ok(inner.sas_slots.get(&sas_id).cloned())
    }

    async fn set_sas_phone_commit(
        &self,
        sas_id: [u8; 32],
        user: UserId,
        enrolling_approver_id: ApproverId,
        c_phone: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let mut inner = self.lock();
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        {
            let slot = inner.sas_slots.get(&sas_id).ok_or(AgentError::NotFound)?;
            if slot.c_phone.is_some() || slot.c_phone_locked {
                return Err(AgentError::Conflict("phone commitment already recorded"));
            }
        }
        let held = inner
            .sas_slots
            .iter()
            .filter(|(id, s)| **id != sas_id && s.user == Some(user))
            .count();
        require_slot_room(held)?;
        let slot = inner
            .sas_slots
            .get_mut(&sas_id)
            .ok_or(AgentError::NotFound)?;
        slot.user = Some(user);
        slot.enrolling_approver_id = Some(enrolling_approver_id);
        slot.c_phone = Some(c_phone);
        Ok(slot.clone())
    }

    async fn lock_sas_phone_commit(
        &self,
        sas_id: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let mut inner = self.lock();
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        let slot = inner
            .sas_slots
            .get_mut(&sas_id)
            .ok_or(AgentError::NotFound)?;
        if slot.c_phone.is_some() {
            slot.c_phone_locked = true;
        }
        Ok(slot.clone())
    }

    async fn set_sas_runner_commit(
        &self,
        sas_id: [u8; 32],
        runner_id: RunnerId,
        dpop_jkt: &str,
        commit_body: Vec<u8>,
        runner_sig: Vec<u8>,
        r_runner: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let mut inner = self.lock();
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        if inner.runners.contains_key(&runner_id) {
            return Err(AgentError::Conflict(
                "runner_id is already registered or permanently revoked",
            ));
        }
        let slot = inner
            .sas_slots
            .get_mut(&sas_id)
            .ok_or(AgentError::NotFound)?;
        if !slot.c_phone_locked || slot.c_phone.is_none() {
            return Err(AgentError::Conflict(
                "phone commitment must be fetched and locked before runner commits",
            ));
        }
        if slot.runner_commit_body.is_some() {
            return Err(AgentError::Conflict("runner already committed"));
        }
        slot.runner_id = Some(runner_id);
        slot.runner_dpop_jkt = Some(dpop_jkt.to_owned());
        slot.runner_commit_body = Some(commit_body);
        slot.runner_sig = Some(runner_sig);
        slot.r_runner = Some(r_runner);
        Ok(slot.clone())
    }

    async fn set_sas_phone_reveal(
        &self,
        sas_id: [u8; 32],
        user: UserId,
        phone_init_body: Vec<u8>,
        phone_sig: Vec<u8>,
        r_phone: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<SasPairingSlot, AgentError> {
        let mut inner = self.lock();
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        let slot = inner
            .sas_slots
            .get_mut(&sas_id)
            .ok_or(AgentError::NotFound)?;
        if slot.user != Some(user) {
            return Err(AgentError::NotFound);
        }
        if slot.runner_commit_body.is_none() {
            return Err(AgentError::Conflict(
                "runner must commit before phone reveals commitment",
            ));
        }
        if slot.phone_init_body.is_some() {
            return Err(AgentError::Conflict("phone already revealed"));
        }
        slot.phone_init_body = Some(phone_init_body);
        slot.phone_sig = Some(phone_sig);
        slot.r_phone = Some(r_phone);
        Ok(slot.clone())
    }

    async fn activate_sas_slot(
        &self,
        user: UserId,
        sas_id: [u8; 32],
        approver_set_signed: &[u8],
        runner: &PairedRunner,
        staged: &StagedRunnerTokens,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        require_approver_set(&inner, user, approver_set_signed)?;
        require_runner_room(&inner, user)?;
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        if inner.runners.contains_key(&runner.runner_id) {
            return Err(AgentError::Conflict(
                "runner_id is already registered or permanently revoked",
            ));
        }
        let slot = inner
            .sas_slots
            .get_mut(&sas_id)
            .ok_or(AgentError::NotFound)?;
        if slot.user != Some(user) {
            return Err(AgentError::NotFound);
        }
        if slot.phone_init_body.is_none() || slot.runner_commit_body.is_none() {
            return Err(AgentError::Conflict(
                "SAS commit-reveal steps must complete before activation",
            ));
        }
        if slot.activated {
            return Err(AgentError::Conflict("SAS slot already activated"));
        }
        slot.activated = true;
        slot.staged_tokens = Some(staged.clone());
        inner.runners.insert(runner.runner_id, runner.clone());
        Ok(())
    }

    async fn claim_sas_slot(
        &self,
        sas_id: [u8; 32],
        dpop_jkt: &str,
        now: OffsetDateTime,
    ) -> Result<StagedRunnerTokens, AgentError> {
        let mut inner = self.lock();
        inner.sas_slots.retain(|_, s| s.expires_at > now);
        let Some(slot) = inner.sas_slots.get(&sas_id) else {
            return Err(AgentError::NotFound);
        };
        if !slot.activated {
            return Err(AgentError::Conflict("SAS slot not yet activated"));
        }
        if slot.runner_dpop_jkt.as_deref() != Some(dpop_jkt) {
            return Err(AgentError::Invalid(
                "DPoP key does not match committed runner",
            ));
        }
        let slot = inner
            .sas_slots
            .remove(&sas_id)
            .ok_or(AgentError::NotFound)?;
        slot.staged_tokens.ok_or(AgentError::NotFound)
    }

    async fn runner_by_id(&self, runner_id: RunnerId) -> Result<Option<PairedRunner>, StoreError> {
        Ok(self.lock().runners.get(&runner_id).cloned())
    }

    async fn runner_by_access_hash(
        &self,
        access_hash: [u8; 32],
    ) -> Result<Option<PairedRunner>, StoreError> {
        if access_hash == [0u8; 32] {
            return Ok(None);
        }
        Ok(self
            .lock()
            .runners
            .values()
            .find(|r| !r.revoked && r.access_token_hash == access_hash)
            .cloned())
    }

    async fn runner_by_refresh_hash(
        &self,
        refresh_hash: [u8; 32],
    ) -> Result<Option<PairedRunner>, StoreError> {
        if refresh_hash == [0u8; 32] {
            return Ok(None);
        }
        Ok(self
            .lock()
            .runners
            .values()
            .find(|r| !r.revoked && r.refresh_token_hash == refresh_hash)
            .cloned())
    }

    async fn runner_by_spent_refresh_hash(
        &self,
        refresh_hash: [u8; 32],
    ) -> Result<Option<SpentRunnerRefresh>, StoreError> {
        let inner = self.lock();
        Ok(inner
            .spent_refresh
            .iter()
            .find(|(_, (spent, _, _))| *spent == refresh_hash)
            .and_then(|(runner_id, (_, salt, rotated_at))| {
                let runner = inner.runners.get(runner_id).filter(|r| !r.revoked)?;
                Some(SpentRunnerRefresh {
                    runner: runner.clone(),
                    salt: *salt,
                    rotated_at: *rotated_at,
                })
            }))
    }

    async fn runner_second_key(&self, runner_id: RunnerId) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.lock().second_keys.get(&runner_id).copied())
    }

    async fn enrol_runner_second_key(
        &self,
        runner_id: RunnerId,
        jkt: &str,
        second_key: [u8; 32],
    ) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        let usable = inner
            .runners
            .get(&runner_id)
            .is_some_and(|runner| !runner.revoked && runner.dpop_jkt == jkt);
        if !usable {
            return Ok(false);
        }
        let held = *inner.second_keys.entry(runner_id).or_insert(second_key);
        Ok(held == second_key)
    }

    async fn rotate_runner_tokens(
        &self,
        runner_id: RunnerId,
        old_refresh_hash: [u8; 32],
        new_access_hash: [u8; 32],
        new_refresh_hash: [u8; 32],
        new_access_expires_at: OffsetDateTime,
        salt: [u8; 32],
        now: OffsetDateTime,
        second_key: Option<[u8; 32]>,
    ) -> Result<Option<PairedRunner>, StoreError> {
        let mut inner = self.lock();
        if inner.second_keys.get(&runner_id).copied() != second_key {
            return Ok(None);
        }
        let Some(runner) = inner.runners.get_mut(&runner_id) else {
            return Ok(None);
        };
        if runner.revoked || runner.refresh_token_hash != old_refresh_hash {
            return Ok(None);
        }
        runner.access_token_hash = new_access_hash;
        runner.refresh_token_hash = new_refresh_hash;
        runner.access_expires_at = new_access_expires_at;
        let rotated = runner.clone();
        inner
            .spent_refresh
            .insert(runner_id, (old_refresh_hash, salt, now));
        Ok(Some(rotated))
    }

    async fn revoke_runner(
        &self,
        user: UserId,
        runner_id: RunnerId,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        let Some(runner) = inner.runners.get_mut(&runner_id) else {
            return Ok(false);
        };
        if runner.user != user {
            return Ok(false);
        }
        if !runner.revoked {
            runner.revoked = true;
            runner.revoked_at = Some(now);
        }
        runner.access_token_hash = [0u8; 32];
        runner.refresh_token_hash = [0u8; 32];
        purge_runner_state(&mut inner, runner_id);
        Ok(true)
    }

    async fn create_request(
        &self,
        request: PendingAgentRequest,
        now: OffsetDateTime,
    ) -> Result<(), AgentError> {
        let mut inner = self.lock();
        let active_runner = inner
            .runners
            .get(&request.runner_id)
            .is_some_and(|r| r.user == request.user && !r.revoked);
        if !active_runner {
            return Err(AgentError::NotFound);
        }
        let grace = Duration::seconds(RELEASE_TRANSIT_GRACE_SECS);
        inner.requests.retain(|_, r| {
            if r.release_box.is_some() {
                r.expires_at + grace >= now
            } else {
                r.expires_at > now
            }
        });
        if inner.requests.contains_key(&request.request_id) {
            return Err(AgentError::Conflict("request_id already exists"));
        }
        let open_count = inner
            .requests
            .values()
            .filter(|r| {
                r.runner_id == request.runner_id && r.released_at.is_none() && r.expires_at > now
            })
            .count();
        if open_count >= MAX_OPEN_REQUESTS_PER_RUNNER {
            return Err(AgentError::TooManyOpenRequests);
        }
        inner.requests.insert(request.request_id, request);
        Ok(())
    }

    async fn list_pending_requests_for_approver(
        &self,
        user: UserId,
        approver_id: ApproverId,
        now: OffsetDateTime,
        limit: usize,
    ) -> Result<Vec<ApproverPendingRequest>, StoreError> {
        let cap = limit.clamp(1, MAX_PENDING_REQUESTS_PAGE_LIMIT);
        let mut inner = self.lock();
        let grace = Duration::seconds(RELEASE_TRANSIT_GRACE_SECS);
        inner.requests.retain(|_, r| {
            if r.release_box.is_some() {
                r.expires_at + grace >= now
            } else {
                r.expires_at > now
            }
        });
        let mut out: Vec<ApproverPendingRequest> = inner
            .requests
            .values()
            .filter(|r| r.user == user && r.released_at.is_none() && r.expires_at > now)
            .filter_map(|r| {
                let kb = r
                    .key_boxes
                    .iter()
                    .find(|kb| kb.approver_id == approver_id)?;
                Some(ApproverPendingRequest {
                    request_id: r.request_id,
                    runner_id: r.runner_id,
                    created_at: r.created_at,
                    expires_at: r.expires_at,
                    body_ct: r.body_ct.clone(),
                    key_box: kb.key_box.clone(),
                })
            })
            .collect();
        out.sort_by_key(|r| (r.created_at, r.request_id.0));
        out.truncate(cap);
        Ok(out)
    }

    async fn submit_release(
        &self,
        user: UserId,
        approver_id: ApproverId,
        request_id: AgentRequestId,
        release_box: Vec<u8>,
        now: OffsetDateTime,
    ) -> Result<RunnerId, AgentError> {
        let mut inner = self.lock();
        let Some(req) = inner.requests.get_mut(&request_id) else {
            return Err(AgentError::Conflict(
                "request not open (answered, cancelled, or expired)",
            ));
        };
        if req.user != user || req.released_at.is_some() || req.expires_at <= now {
            return Err(AgentError::Conflict(
                "request not open (answered, cancelled, or expired)",
            ));
        }
        let runner_id = req.runner_id;
        req.release_box = Some(release_box);
        req.released_by = Some(approver_id);
        req.released_at = Some(now);
        req.body_ct.clear();
        req.key_boxes.clear();
        Ok(runner_id)
    }

    async fn runner_owns_request(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
    ) -> Result<bool, StoreError> {
        Ok(self
            .lock()
            .requests
            .get(&request_id)
            .is_some_and(|r| r.runner_id == runner_id))
    }

    async fn take_release(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
        now: OffsetDateTime,
    ) -> Result<ReleaseFetchOutcome, StoreError> {
        let mut inner = self.lock();
        let grace = Duration::seconds(RELEASE_TRANSIT_GRACE_SECS);
        let Some(req) = inner.requests.get_mut(&request_id) else {
            return Ok(ReleaseFetchOutcome::NotFound);
        };
        if req.runner_id != runner_id || (req.released_at.is_some() && req.release_box.is_none()) {
            return Ok(ReleaseFetchOutcome::NotFound);
        }
        if req.release_box.is_some() {
            if now > req.expires_at + grace {
                inner.requests.remove(&request_id);
                return Ok(ReleaseFetchOutcome::Expired);
            }
            req.expires_at = now + Duration::seconds(DELIVERED_REQUEST_RETENTION_SECS);
            return Ok(req
                .release_box
                .take()
                .map_or(ReleaseFetchOutcome::NotFound, ReleaseFetchOutcome::Released));
        }
        if now > req.expires_at {
            inner.requests.remove(&request_id);
            return Ok(ReleaseFetchOutcome::Expired);
        }
        Ok(ReleaseFetchOutcome::Pending)
    }

    async fn cancel_request(
        &self,
        runner_id: RunnerId,
        request_id: AgentRequestId,
        notice: AgentNoticeItem,
        _now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        let existed = inner.requests.get(&request_id).is_some_and(|r| {
            r.runner_id == runner_id && (r.released_at.is_none() || r.release_box.is_some())
        });
        if existed {
            inner.requests.remove(&request_id);
            push_bounded_notice(&mut inner, notice);
        }
        Ok(existed)
    }

    async fn append_notice(&self, notice: AgentNoticeItem) -> Result<(), StoreError> {
        let mut inner = self.lock();
        if inner
            .runners
            .get(&notice.runner_id)
            .is_some_and(|r| r.user == notice.user && !r.revoked)
        {
            push_bounded_notice(&mut inner, notice);
        }
        Ok(())
    }

    async fn list_notices_for_approver(
        &self,
        user: UserId,
        approver_id: ApproverId,
        limit: usize,
        after: Option<NoticeId>,
    ) -> Result<(Vec<ApproverNotice>, bool), StoreError> {
        let cap = limit.clamp(1, MAX_NOTICES_PAGE_LIMIT);
        let inner = self.lock();
        let mut out = Vec::new();
        for queue in inner.notices.values() {
            for item in queue {
                if item.user != user {
                    continue;
                }
                if let Some(kb) = item.key_boxes.iter().find(|k| k.approver_id == approver_id) {
                    out.push(ApproverNotice {
                        notice_id: item.notice_id,
                        runner_id: item.runner_id,
                        request_id: item.request_id,
                        kind: item.kind,
                        created_at: item.created_at,
                        body_ct: item.body_ct.clone(),
                        key_box: kb.key_box.clone(),
                    });
                }
            }
        }
        out.sort_by_key(|n| (n.created_at, n.notice_id.0));
        if let Some(after_id) = after {
            let Some(pos) = out.iter().position(|n| n.notice_id == after_id) else {
                return Ok((Vec::new(), false));
            };
            out.drain(..=pos);
        }
        let has_more = out.len() > cap;
        out.truncate(cap);
        Ok((out, has_more))
    }

    async fn delete_notice(&self, user: UserId, notice_id: NoticeId) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        let mut removed = false;
        for queue in inner.notices.values_mut() {
            let before = queue.len();
            queue.retain(|n| !(n.user == user && n.notice_id == notice_id));
            if queue.len() != before {
                removed = true;
            }
        }
        Ok(removed)
    }

    async fn push_control(&self, item: RunnerControlItem) -> Result<(), AgentError> {
        let mut inner = self.lock();
        let active_runner = inner
            .runners
            .get(&item.runner_id)
            .is_some_and(|r| r.user == item.user && !r.revoked);
        if !active_runner {
            return Err(AgentError::NotFound);
        }
        let cutoff = item.created_at - Duration::seconds(CONTROL_TTL_SECS);
        inner
            .controls
            .retain(|(rid, _), c| *rid != item.runner_id || c.created_at >= cutoff);
        let key = (item.runner_id, item.control_id);
        if inner.controls.contains_key(&key) {
            return Err(AgentError::Conflict("control_id already exists"));
        }
        let count = inner
            .controls
            .keys()
            .filter(|(rid, _)| *rid == item.runner_id)
            .count();
        if count >= MAX_CONTROLS_PER_RUNNER {
            return Err(AgentError::TooManyControls);
        }
        inner.controls.insert(key, item);
        Ok(())
    }

    async fn put_manifest(&self, manifest: RunnerManifest) -> Result<(), AgentError> {
        let mut inner = self.lock();
        let active_runner = inner
            .runners
            .get(&manifest.runner_id)
            .is_some_and(|r| r.user == manifest.user && !r.revoked);
        if !active_runner {
            return Err(AgentError::NotFound);
        }
        if let Some(existing) = inner.manifests.get(&manifest.runner_id)
            && manifest.manifest_seq <= existing.manifest_seq
        {
            return Err(AgentError::Conflict(
                "manifest_seq must be strictly greater than existing manifest_seq",
            ));
        }
        inner.manifests.insert(manifest.runner_id, manifest);
        Ok(())
    }

    async fn runner_inbox(&self, runner_id: RunnerId) -> Result<RunnerInbox, StoreError> {
        let inner = self.lock();
        let mut controls: Vec<RunnerControlItem> = inner
            .controls
            .values()
            .filter(|c| c.runner_id == runner_id)
            .cloned()
            .collect();
        controls.sort_by_key(|c| c.created_at);
        let approver_updates = inner
            .approver_updates
            .get(&runner_id)
            .map(|m| {
                m.values()
                    .take(MAX_APPROVER_UPDATES_PER_RUNNER)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let latest_manifest_seq = inner.manifests.get(&runner_id).map(|m| m.manifest_seq);
        Ok(RunnerInbox {
            controls,
            approver_updates,
            latest_manifest_seq,
        })
    }

    async fn ack_control(
        &self,
        runner_id: RunnerId,
        control_id: ControlId,
    ) -> Result<bool, StoreError> {
        Ok(self
            .lock()
            .controls
            .remove(&(runner_id, control_id))
            .is_some())
    }

    async fn ack_approver_update(
        &self,
        runner_id: RunnerId,
        approver_epoch: u64,
    ) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        let removed = inner
            .approver_updates
            .get_mut(&runner_id)
            .and_then(|m| m.remove(&approver_epoch))
            .is_some();
        Ok(removed)
    }

    async fn get_manifest(
        &self,
        runner_id: RunnerId,
    ) -> Result<Option<RunnerManifest>, StoreError> {
        Ok(self.lock().manifests.get(&runner_id).cloned())
    }

    async fn purge_expired(
        &self,
        now: OffsetDateTime,
        batch_limit: u64,
    ) -> Result<u64, StoreError> {
        let cap = usize::try_from(batch_limit.max(1)).unwrap_or(usize::MAX);
        let grace_cutoff = now - Duration::seconds(RELEASE_TRANSIT_GRACE_SECS);
        let mut inner = self.lock();
        let mut deleted: u64 = 0;

        for _ in 0..PURGE_PASSES {
            let enroll_ids: Vec<[u8; 32]> = inner
                .enroll_slots
                .iter()
                .filter(|(_, s)| s.expires_at <= now)
                .take(cap)
                .map(|(k, _)| *k)
                .collect();
            let found = enroll_ids.len();
            for id in enroll_ids {
                if inner.enroll_slots.remove(&id).is_some() {
                    deleted += 1;
                }
            }
            if found < cap {
                break;
            }
        }

        for _ in 0..PURGE_PASSES {
            let pair_ids: Vec<[u8; 32]> = inner
                .pairing_slots
                .iter()
                .filter(|(_, s)| s.expires_at <= now)
                .take(cap)
                .map(|(k, _)| *k)
                .collect();
            let found = pair_ids.len();
            for id in pair_ids {
                if inner.pairing_slots.remove(&id).is_some() {
                    deleted += 1;
                }
            }
            if found < cap {
                break;
            }
        }

        for _ in 0..PURGE_PASSES {
            let sas_ids: Vec<[u8; 32]> = inner
                .sas_slots
                .iter()
                .filter(|(_, s)| s.expires_at <= now)
                .take(cap)
                .map(|(k, _)| *k)
                .collect();
            let found = sas_ids.len();
            for id in sas_ids {
                if inner.sas_slots.remove(&id).is_some() {
                    deleted += 1;
                }
            }
            if found < cap {
                break;
            }
        }

        for _ in 0..PURGE_PASSES {
            let req_ids: Vec<AgentRequestId> = inner
                .requests
                .iter()
                .filter(|(_, r)| {
                    (r.release_box.is_none() && r.expires_at <= now)
                        || (r.release_box.is_some() && r.expires_at < grace_cutoff)
                })
                .take(cap)
                .map(|(k, _)| *k)
                .collect();
            let found = req_ids.len();
            for id in req_ids {
                if inner.requests.remove(&id).is_some() {
                    deleted += 1;
                }
            }
            if found < cap {
                break;
            }
        }

        let control_cutoff = now - Duration::seconds(CONTROL_TTL_SECS);
        for _ in 0..PURGE_PASSES {
            let control_keys: Vec<(RunnerId, ControlId)> = inner
                .controls
                .iter()
                .filter(|(_, c)| c.created_at < control_cutoff)
                .take(cap)
                .map(|(k, _)| *k)
                .collect();
            let found = control_keys.len();
            for key in control_keys {
                if inner.controls.remove(&key).is_some() {
                    deleted += 1;
                }
            }
            if found < cap {
                break;
            }
        }

        Ok(deleted)
    }
}
