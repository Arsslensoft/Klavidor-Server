//! In-memory fakes for every port, and a `World` that wires use cases to them.
//!
//! The fakes for sealing, hashing, TOTP and OPAQUE wrap the real `kemlock-crypto` functions, so
//! the tests run real OPAQUE registrations and logins with the crate's client functions. The rest
//! are plain maps. Each integration test file includes this module with `mod fakes;`.
#![allow(dead_code, unused_imports)]

use kemlock_app::ports::{
    AccessClaims, ChangePage, Clock, CryptoError, DeviceRepo, EmailConfirmation, Event, EventLog,
    ItemStore, KeyWriteMarks, Notifier, PasswordAuth, Random, RefreshToken, SecretSeal, ServerInfo,
    StoreError, TokenRepo, TokenSigner, Totp, TwoFactor, TwoFactorMethod, TwoFactorRepo,
    TwoFactorWrite, UserRepo, Zeroizing,
};
use kemlock_app::privacy::{NewSignIn, PrivacyLog};
use kemlock_app::register::{
    BUNDLE_LEN, BUNDLE_PREFIX, BUNDLE_SIGNATURE_LEN, FIRST_KEY_VERSION, WRAPPED_ROOT_KEY_LEN,
};
use kemlock_app::sealed::account_mark;
use kemlock_app::spaces::{KeyReplacement, SpaceChanges, SpaceItemInfo, SpaceRepo};
use kemlock_app::sso::{
    MembershipFacts, RequireSso, SpaceMembership, SsoSettings, SsoSettingsRepo, VerifiedDomain,
    VerifiedDomainRepo,
};
use kemlock_app::two_step::{RecoveryCodeRepo, StepFilter};
use kemlock_app::{
    AccountMoveRepo, Actor, AuthConfig, Authenticate, ConfirmTotp, DeviceInfo, EnrolTotp,
    FinishSetup, FirstRun, Hasher, MoveCommit, MoveOutcome, OpaqueFinishInput, OpaqueStartInput,
    Prelogin, PutBatch, PutItem, Refresh, Register, RegisterInput, RegisterStartInput, Registered,
    Sessions, SetupState, SignIn, SignedIn, SyncDelta,
};
use kemlock_crypto::opaque::OpaqueServer;
use kemlock_crypto::seal::ServerSeal;
use kemlock_domain::privacy::{SignInEntry, StoredEvent, truncate_ip};
use kemlock_domain::spaces::{CollectionId, GroupId, KeyCopy, Member, Space, SpaceState};
use kemlock_domain::{
    ChangeId, Device, DeviceId, DeviceKind, Hlc, Item, ItemDraft, ItemId, KdfParams, Owner,
    ServerId, SpaceId, User, UserId, VersionVector,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

pub(crate) mod contract;
pub(crate) mod dedup;
pub(crate) mod profile;
pub(crate) mod unlock;

// ---------------------------------------------------------------------------------------------
// Store: every repository port over one set of maps.

#[derive(Default)]
struct StoreInner {
    /// The account a space counts towards, where a test says.
    charged: HashMap<Owner, UserId>,
    /// The account lookups made since they were last taken, to compare the work of two requests.
    account_reads: Vec<&'static str>,
    /// The running writes to accounts' keys that are marked.
    key_writes: HashSet<(UserId, String)>,
    restore_mark: Option<ServerId>,
    /// The accounts that are copies of another server's.
    copies: HashSet<UserId>,
    sso_sessions: Vec<kemlock_app::sso::SsoSession>,
    device_approvers: HashMap<DeviceId, DeviceId>,
    sign_in_starts: HashMap<String, Starts>,
    sign_in_requests_off: HashSet<UserId>,
    /// When each account's pending change of address runs out, kept by the fake profile port.
    changes_of_address: HashMap<UserId, OffsetDateTime>,
    /// The accounts another server is home to.
    homed_elsewhere: HashSet<UserId>,
    users: HashMap<UserId, User>,
    devices: HashMap<DeviceId, Device>,
    /// The second key of a device, with the DPoP thumbprint it was written for.
    second_keys: HashMap<DeviceId, (String, [u8; 32])>,
    registered_keys: HashMap<DeviceId, String>,
    /// Provider links the account removed, and one it removes as the recovery code is next spent.
    removed_links: Vec<(UserId, String, String)>,
    removed_at_spend: Option<(UserId, String, String)>,
    /// Another server speaks for the accounts here, as at a replica: nothing is enrolled.
    speaks_elsewhere: bool,
    /// What another request does between a renewal's check and its write.
    meanwhile: Option<Meanwhile>,
    tokens: HashMap<[u8; 32], RefreshToken>,
    /// Families that were revoked: a token of one is dead whatever rows it has.
    revoked: HashSet<Uuid>,
    /// The account the first-admin marker names.
    first_admin: Option<UserId>,
    /// The first admin's insert never answers, as one a timeout cuts off.
    first_admin_hangs: bool,
    /// Storing a recovery code fails, as a database error would.
    recovery_code_fails: bool,
    two_factor: Vec<TwoFactor>,
    /// The newest TOTP step accepted per user.
    totp_steps: HashMap<UserId, u64>,
    items: HashMap<ItemId, Item>,
    /// The owners that accept signed writes only.
    signed_owners: HashSet<Owner>,
    events: Vec<Event>,
    /// The address each event was written with, in step with `events`.
    event_ips: Vec<Option<IpAddr>>,
    /// The sign-in log, addresses truncated as the real store keeps them.
    sign_ins: Vec<SignInEntry>,
    seq: u64,
    hlc: Hlc,
    /// The tombstone horizon of each owner.
    purged: HashMap<Owner, VersionVector>,
    /// The spaces each account is a member of, as the Require SSO policy sees them.
    memberships: HashMap<UserId, Vec<SpaceMembership>>,
    sso_settings: Option<SsoSettings>,
    domains: HashMap<String, VerifiedDomain>,
    /// By claim token: when a re-check first missed the record.
    proofs_missing: HashMap<String, time::OffsetDateTime>,
    /// The sealed recovery code of each account.
    recovery: HashMap<UserId, Vec<u8>>,
    /// The accounts that may not sign in.
    disabled: HashSet<UserId>,
    /// Deferred SSO identity touches performed after 2FA completes.
    sso_touches: Vec<(String, String, String)>,
    /// Deferred SSO group assignments applied after 2FA completes.
    sso_groups: Vec<(UserId, Vec<kemlock_app::sso::GroupAssignment>)>,
    secret_key_copies: HashMap<UserId, kemlock_domain::SecretKeyCopy>,
    /// The accounts with at least one confirmed single sign-on identity.
    confirmed_sso: HashSet<UserId>,
    /// The accounts whose deletion is pending (the grace period), with when it is due.
    erasing: HashMap<UserId, OffsetDateTime>,
    /// The second-step attempts each account has reserved.
    second_step: HashMap<UserId, kemlock_app::second_step_guard::Attempts>,
    step_up: HashMap<UserId, kemlock_app::second_step_guard::Attempts>,
    /// The accounts held back until the link mailed to their address is opened: the SHA-256 of the
    /// link's token, when it was made and when it runs out.
    unconfirmed: HashMap<UserId, ([u8; 32], OffsetDateTime, OffsetDateTime)>,
    /// The `settings` table.
    settings: std::collections::BTreeMap<String, String>,
    /// Per-account post-breach resilience metadata (`UserResilience`).
    resilience: HashMap<UserId, kemlock_domain::UserResilience>,
}

/// What happens to a device between a renewal's check of it and its write.
#[derive(Clone, Copy)]
pub(crate) enum Meanwhile {
    /// Another request enrols the key with this hash.
    Enrolled([u8; 32]),
    /// The device is signed out.
    SignedOut,
    /// The database says it wrote no row, as one may for a row that already had the values.
    NotReported,
}

/// What a test runs once, at a chosen point inside another call.
type Once = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

#[derive(Clone)]
pub(crate) struct FakeStore {
    inner: Arc<Mutex<StoreInner>>,
    after_totp_step: Once,
    before_wrap_check: Once,
    unlock: unlock::UnlockState,
    contract: contract::ContractState,
    dedup: dedup::DedupState,
    server: ServerId,
}

impl FakeStore {
    pub(crate) fn new() -> Self {
        FakeStore {
            inner: Arc::new(Mutex::new(StoreInner::default())),
            after_totp_step: Arc::default(),
            before_wrap_check: Arc::default(),
            unlock: unlock::UnlockState::default(),
            contract: contract::ContractState::default(),
            dedup: dedup::DedupState::default(),
            server: ServerId(Uuid::from_u128(0x5e47e4)),
        }
    }

    /// Runs `then` right after the next authenticator code is taken: for a write that lands
    /// between the proof of a request and its own write.
    pub(crate) fn after_totp_step(&self, then: impl FnOnce() + Send + 'static) {
        *self.after_totp_step.lock().expect("the hook lock") = Some(Box::new(then));
    }

    /// Runs `then` as the next wrap of a root key is about to be checked and written: for a
    /// rotation that lands inside the request that writes it.
    pub(crate) fn before_wrap_check(&self, then: impl FnOnce() + Send + 'static) {
        *self.before_wrap_check.lock().expect("the hook lock") = Some(Box::new(then));
    }

    fn lock(&self) -> MutexGuard<'_, StoreInner> {
        self.inner.lock().expect("the store lock isn't poisoned")
    }

    /// The hash of the second key `device` holds for the DPoP key it has now.
    pub(crate) fn second_key_of(&self, device: DeviceId) -> Option<[u8; 32]> {
        let g = self.lock();
        let (jkt, hash) = g.second_keys.get(&device)?;
        let now = g.devices.get(&device)?.dpop_jkt.as_deref()?;
        (now == jkt).then_some(*hash)
    }

    /// From here on another server speaks for the accounts, as at a replica.
    pub(crate) fn speak_elsewhere(&self, elsewhere: bool) {
        self.lock().speaks_elsewhere = elsewhere;
    }

    /// Holds `hash` for `device`, as a record copied from the home leaves it.
    pub(crate) fn hold_second_key(&self, device: DeviceId, hash: [u8; 32]) {
        let mut g = self.lock();
        let jkt = g.devices[&device]
            .dpop_jkt
            .clone()
            .expect("the device has a key");
        g.second_keys.insert(device, (jkt, hash));
    }

    /// Makes `event` happen just before the next write of a renewal.
    pub(crate) fn before_renewal_write(&self, event: Meanwhile) {
        self.lock().meanwhile = Some(event);
    }

    /// The account lookups since this was last asked.
    pub(crate) fn take_reads(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.lock().account_reads)
    }

    /// The devices an SSO sign-in started that a second step finished.
    pub(crate) fn sso_sessions(&self) -> Vec<kemlock_app::sso::SsoSession> {
        self.lock().sso_sessions.clone()
    }

    pub(crate) fn sso_touches(&self) -> Vec<(String, String, String)> {
        self.lock().sso_touches.clone()
    }

    pub(crate) fn sso_groups(&self) -> Vec<(UserId, Vec<kemlock_app::sso::GroupAssignment>)> {
        self.lock().sso_groups.clone()
    }

    pub(crate) fn user(&self, id: UserId) -> Option<User> {
        self.lock().users.get(&id).cloned()
    }

    /// Drops the account, as an erasure does.
    pub(crate) fn remove_user(&self, id: UserId) {
        self.lock().users.remove(&id);
    }

    /// What a credential write does with the stored copy of the Secret Key.
    pub(crate) fn apply_copy(&self, id: UserId, copy: &kemlock_domain::CopyChange) {
        let mut g = self.lock();
        match copy {
            kemlock_domain::CopyChange::Keep => {}
            kemlock_domain::CopyChange::Set(copy) => {
                g.secret_key_copies.insert(id, copy.clone());
            }
            kemlock_domain::CopyChange::Drop => {
                g.secret_key_copies.remove(&id);
            }
        }
    }

    /// Disables or enables the account: `account_disabled` answers for it.
    pub(crate) fn set_recovery_code_fails(&self, fails: bool) {
        self.lock().recovery_code_fails = fails;
    }

    pub(crate) fn set_first_admin_hangs(&self, hangs: bool) {
        self.lock().first_admin_hangs = hangs;
    }

    pub(crate) fn set_account_disabled(&self, id: UserId, disabled: bool) {
        let mut g = self.lock();
        if disabled {
            g.disabled.insert(id);
        } else {
            g.disabled.remove(&id);
        }
    }

    /// Marks whether the account has a confirmed single sign-on identity.
    pub(crate) fn set_copy(&self, id: UserId) {
        self.lock().copies.insert(id);
    }

    pub(crate) fn set_confirmed_sso(&self, id: UserId, confirmed: bool) {
        let mut g = self.lock();
        if confirmed {
            g.confirmed_sso.insert(id);
        } else {
            g.confirmed_sso.remove(&id);
        }
    }

    /// Puts the account's deletion on the schedule, sign-in is refused.
    pub(crate) fn set_erasure_pending(&self, id: UserId, pending: bool) {
        let mut g = self.lock();
        if pending {
            g.erasing.insert(id, datetime!(2030-01-01 0:00 UTC));
        } else {
            g.erasing.remove(&id);
        }
    }

    pub(crate) fn user_by_email(&self, email: &str) -> Option<User> {
        self.lock()
            .users
            .values()
            .find(|u| u.email.as_str() == email)
            .cloned()
    }

    pub(crate) fn put_user(&self, user: User) {
        self.lock().users.insert(user.id, user);
    }

    /// The conditional write of the profile port: the sign-in records of `after` (and its address,
    /// when `address`) go over the account's row only while the row still is as `before` read it,
    /// the same `updated_at` and security stamp. `false` when it is not, `Duplicate` when
    /// another account has the address.
    pub(crate) fn update_credentials_if(
        &self,
        before: &User,
        after: &User,
        address: bool,
    ) -> Result<bool, StoreError> {
        self.update_credentials_and_resilience_if(before, after, address, None)
    }

    /// Like [`update_credentials_if`], and updates the credential resilience fields
    /// (`opaque_epoch`, `auth_protocol_version`, `secret_key_version`) under the same lock without
    /// touching `allow_web_vault`.
    pub(crate) fn update_credentials_and_resilience_if(
        &self,
        before: &User,
        after: &User,
        address: bool,
        resilience: Option<kemlock_domain::UserResilience>,
    ) -> Result<bool, StoreError> {
        let mut g = self.lock();
        if address
            && g.users
                .values()
                .any(|u| u.id != before.id && u.email == after.email)
        {
            return Err(StoreError::Duplicate);
        }
        let Some(row) = g.users.get_mut(&before.id) else {
            return Ok(false);
        };
        if row.updated_at != before.updated_at || row.security_stamp != before.security_stamp {
            return Ok(false);
        }
        row.opaque_record = after.opaque_record.clone();
        row.kdf = after.kdf.clone();
        row.wrapped_root_key = after.wrapped_root_key.clone();
        row.security_stamp = after.security_stamp;
        row.updated_at = after.updated_at;
        if address {
            row.email = after.email.clone();
        }
        if let Some(res) = resilience {
            let entry = g.resilience.entry(before.id).or_default();
            entry.secret_key_version = res.secret_key_version;
            entry.opaque_epoch = res.opaque_epoch.max(1);
            entry.auth_protocol_version = res.auth_protocol_version.max(1);
        }
        Ok(true)
    }

    /// The name write of the profile port: only the name changes. `false` when there is no such
    /// account.
    pub(crate) fn set_user_name(&self, id: UserId, name: Option<&str>) -> bool {
        match self.lock().users.get_mut(&id) {
            Some(row) => {
                row.name = name.map(str::to_owned);
                true
            }
            None => false,
        }
    }

    /// Notes the account's pending change of address, or that it has none.
    pub(crate) fn note_change_of_address(&self, user: UserId, expires_at: Option<OffsetDateTime>) {
        let mut g = self.lock();
        match expires_at {
            Some(expires_at) => g.changes_of_address.insert(user, expires_at),
            None => g.changes_of_address.remove(&user),
        };
    }

    /// Makes another server the account's home.
    pub(crate) fn home_elsewhere(&self, user: UserId) {
        self.lock().homed_elsewhere.insert(user);
    }

    /// Another request writes the account: its `updated_at` moves on, as any write of the row does.
    pub(crate) fn touch_user(&self, id: UserId) {
        if let Some(row) = self.lock().users.get_mut(&id) {
            row.updated_at += Duration::seconds(1);
        }
    }

    pub(crate) fn devices_of(&self, user: UserId) -> Vec<Device> {
        self.lock()
            .devices
            .values()
            .filter(|d| d.user == user)
            .cloned()
            .collect()
    }

    pub(crate) fn two_factor_of(&self, user: UserId) -> Vec<TwoFactor> {
        self.lock()
            .two_factor
            .iter()
            .filter(|t| t.user == user)
            .cloned()
            .collect()
    }

    pub(crate) fn refresh_tokens(&self) -> Vec<RefreshToken> {
        self.lock().tokens.values().cloned().collect()
    }

    pub(crate) fn events(&self) -> Vec<Event> {
        self.lock().events.clone()
    }

    /// The sign-in log, oldest first.
    pub(crate) fn sign_ins(&self) -> Vec<SignInEntry> {
        self.lock().sign_ins.clone()
    }

    /// The address each event was written with, truncated, in the order the events were written.
    pub(crate) fn event_ips(&self) -> Vec<Option<String>> {
        self.lock()
            .event_ips
            .iter()
            .map(|ip| ip.map(truncate_ip))
            .collect()
    }

    fn stored_events(&self, keep: impl Fn(&Event) -> bool) -> Vec<StoredEvent> {
        let g = self.lock();
        g.events
            .iter()
            .zip(g.event_ips.iter())
            .filter(|(e, _)| keep(e))
            .map(|(e, ip)| StoredEvent {
                id: Uuid::new_v4(),
                actor: e.actor,
                device: e.device,
                action: e.action.to_owned(),
                target: e.target.clone(),
                at: e.at,
                ip: ip.map(truncate_ip),
            })
            .collect()
    }

    pub(crate) fn item(&self, id: ItemId) -> Option<Item> {
        self.lock().items.get(&id).cloned()
    }

    pub(crate) fn admin_count(&self) -> usize {
        self.lock().users.values().filter(|u| u.is_admin()).count()
    }

    pub(crate) fn set_purged(&self, owner: Owner, purged: VersionVector) {
        self.lock().purged.insert(owner, purged);
    }

    /// Says which account `owner`'s storage counts towards.
    pub(crate) fn set_charged(&self, owner: Owner, account: UserId) {
        self.lock().charged.insert(owner, account);
    }

    pub(crate) fn server(&self) -> ServerId {
        self.server
    }

    /// The store is now one that was restored from a backup, under `mark`.
    pub(crate) fn mark_restore(&self, mark: ServerId) {
        self.lock().restore_mark = Some(mark);
    }

    /// Says which spaces `user` belongs to, for the Require SSO check.
    pub(crate) fn set_memberships(&self, user: UserId, spaces: Vec<SpaceMembership>) {
        self.lock().memberships.insert(user, spaces);
    }

    /// Sets the SSO provider up.
    pub(crate) fn set_sso(&self, settings: SsoSettings) {
        self.lock().sso_settings = Some(settings);
    }

    /// Records a domain whose DNS proof is in.
    pub(crate) fn add_verified_domain(&self, domain: &str, at: OffsetDateTime) {
        self.lock().domains.insert(
            domain.to_owned(),
            VerifiedDomain {
                domain: domain.to_owned(),
                token: "already-proven".to_owned(),
                created_at: at,
                verified_at: Some(at),
            },
        );
    }

    fn stored_change(&self, g: &mut StoreInner, now: OffsetDateTime) -> ChangeId {
        g.seq += 1;
        let millis = u64::try_from(now.unix_timestamp_nanos() / 1_000_000).unwrap_or(0);
        g.hlc = g.hlc.tick(millis);
        ChangeId {
            origin: self.server,
            seq: g.seq,
            hlc: g.hlc,
        }
    }

    fn check_draft(g: &StoreInner, draft: &ItemDraft) -> Result<(), StoreError> {
        let current = g.items.get(&draft.id).map(|i| i.revision);
        if current != draft.expected {
            return Err(StoreError::Conflict {
                item: draft.id,
                current,
            });
        }
        Ok(())
    }
}

impl ServerInfo for FakeStore {
    fn server_id(&self) -> ServerId {
        self.server
    }
}

impl KeyWriteMarks for FakeStore {
    async fn mark_key_write(&self, user: UserId, write: &str) -> Result<(), StoreError> {
        self.lock().key_writes.insert((user, write.to_owned()));
        Ok(())
    }

    async fn keep_key_write(&self, _user: UserId, _write: &str) -> Result<(), StoreError> {
        Ok(())
    }

    async fn unmark_key_write(&self, user: UserId, write: &str) -> Result<(), StoreError> {
        self.forget_key_write(user, write);
        Ok(())
    }

    fn forget_key_write(&self, user: UserId, write: &str) {
        self.lock().key_writes.remove(&(user, write.to_owned()));
    }
}

impl AccountMoveRepo for FakeStore {
    async fn email_change_waits(
        &self,
        user: UserId,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        Ok(self
            .lock()
            .changes_of_address
            .get(&user)
            .is_some_and(|expires_at| *expires_at > now))
    }

    async fn account_homed_here(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(!self.lock().homed_elsewhere.contains(&user))
    }

    async fn commit_move(&self, commit: &MoveCommit) -> Result<MoveOutcome, StoreError> {
        let mut g = self.lock();
        let held = g.resilience.get(&commit.user).copied().unwrap_or_default();
        let Some(user) = g.users.get(&commit.user).cloned() else {
            return Ok(MoveOutcome::Refused);
        };
        if user.opaque_record.as_ref() == Some(&commit.record)
            && user.wrapped_root_key == commit.wrapped_root_key
            && held.auth_protocol_version == 2
            && held.opaque_epoch == commit.epoch
        {
            return Ok(MoveOutcome::AlreadyDone);
        }
        if account_mark(&user) != commit.account_mark
            || user.key_version != commit.key_version
            || g.changes_of_address
                .get(&commit.user)
                .is_some_and(|expires_at| *expires_at > commit.now)
            || g.homed_elsewhere.contains(&commit.user)
            || g.disabled.contains(&commit.user)
            || g.erasing.contains_key(&commit.user)
            || commit.epoch != commit.active_epoch
            || (held.auth_protocol_version == 2 && held.opaque_epoch >= commit.epoch)
        {
            return Ok(MoveOutcome::Refused);
        }
        if let Some(row) = g.users.get_mut(&commit.user) {
            row.opaque_record = Some(commit.record.clone());
            row.wrapped_root_key = commit.wrapped_root_key.clone();
            row.updated_at = commit.now;
        }
        let row = g.resilience.entry(commit.user).or_default();
        row.auth_protocol_version = 2;
        row.opaque_epoch = commit.epoch;
        Ok(MoveOutcome::Written)
    }
}

impl UserRepo for FakeStore {
    async fn key_write_running(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(self.lock().key_writes.iter().any(|(of, _)| *of == user))
    }

    async fn by_id(&self, id: UserId) -> Result<Option<User>, StoreError> {
        Ok(self.lock().users.get(&id).cloned())
    }

    async fn copy_of_another_server(&self, id: UserId) -> Result<bool, StoreError> {
        let held = self.lock();
        Ok(held.copies.contains(&id) || held.homed_elsewhere.contains(&id))
    }

    async fn by_email(&self, email: &kemlock_domain::Email) -> Result<Option<User>, StoreError> {
        self.lock().account_reads.push("by_email");
        Ok(self
            .lock()
            .users
            .values()
            .find(|u| u.email == *email)
            .cloned())
    }

    async fn insert(&self, user: &User) -> Result<(), StoreError> {
        let mut g = self.lock();
        if g.users.contains_key(&user.id) || g.users.values().any(|u| u.email == user.email) {
            return Err(StoreError::Duplicate);
        }
        g.users.insert(user.id, user.clone());
        Ok(())
    }

    async fn insert_with_resilience(
        &self,
        user: &User,
        resilience: kemlock_domain::UserResilience,
        copy: Option<&kemlock_domain::SecretKeyCopy>,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        if g.users.contains_key(&user.id) || g.users.values().any(|u| u.email == user.email) {
            return Err(StoreError::Duplicate);
        }
        g.users.insert(user.id, user.clone());
        g.resilience.insert(user.id, resilience);
        if let Some(copy) = copy {
            g.secret_key_copies.insert(user.id, copy.clone());
        }
        Ok(())
    }

    async fn insert_held_with_resilience(
        &self,
        user: &User,
        resilience: kemlock_domain::UserResilience,
        copy: Option<&kemlock_domain::SecretKeyCopy>,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        if g.users.contains_key(&user.id) || g.users.values().any(|u| u.email == user.email) {
            return Err(StoreError::Duplicate);
        }
        g.users.insert(user.id, user.clone());
        g.resilience.insert(user.id, resilience);
        if let Some(copy) = copy {
            g.secret_key_copies.insert(user.id, copy.clone());
        }
        g.unconfirmed
            .insert(user.id, (token_hash, requested_at, expires_at));
        Ok(())
    }

    async fn update(&self, user: &User) -> Result<(), StoreError> {
        let mut g = self.lock();
        match g.users.get_mut(&user.id) {
            Some(slot) => {
                *slot = user.clone();
                Ok(())
            }
            None => Err(StoreError::NotFound),
        }
    }

    async fn count_admins(&self) -> Result<u64, StoreError> {
        Ok(self.lock().users.values().filter(|u| u.is_admin()).count() as u64)
    }

    async fn allow_device_requests(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(!self.lock().sign_in_requests_off.contains(&id))
    }

    async fn set_allow_device_requests(&self, id: UserId, allow: bool) -> Result<(), StoreError> {
        let mut g = self.lock();
        if allow {
            g.sign_in_requests_off.remove(&id);
        } else {
            g.sign_in_requests_off.insert(id);
        }
        Ok(())
    }

    async fn sealed_secret_key(
        &self,
        id: UserId,
    ) -> Result<Option<kemlock_domain::SecretKeyCopy>, StoreError> {
        Ok(self.lock().secret_key_copies.get(&id).cloned())
    }

    async fn set_sealed_secret_key(
        &self,
        id: UserId,
        copy: &kemlock_domain::SecretKeyCopy,
    ) -> Result<(), StoreError> {
        self.lock().secret_key_copies.insert(id, copy.clone());
        Ok(())
    }

    async fn account_disabled(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(self.lock().disabled.contains(&id))
    }

    async fn has_confirmed_sso(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(self.lock().confirmed_sso.contains(&id))
    }

    async fn erasure_pending(&self, id: UserId) -> Result<Option<OffsetDateTime>, StoreError> {
        Ok(self.lock().erasing.get(&id).copied())
    }

    async fn email_unconfirmed(&self, id: UserId) -> Result<bool, StoreError> {
        Ok(self.lock().unconfirmed.contains_key(&id))
    }

    async fn hold_unconfirmed(
        &self,
        id: UserId,
        token_hash: [u8; 32],
        requested_at: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.lock()
            .unconfirmed
            .insert(id, (token_hash, requested_at, expires_at));
        Ok(())
    }

    async fn confirmation_of(&self, id: UserId) -> Result<Option<EmailConfirmation>, StoreError> {
        Ok(self
            .lock()
            .unconfirmed
            .get(&id)
            .map(|(_, requested_at, expires_at)| EmailConfirmation {
                user: id,
                requested_at: *requested_at,
                expires_at: *expires_at,
            }))
    }

    async fn spend_confirmation(
        &self,
        token_hash: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Option<UserId>, StoreError> {
        let mut g = self.lock();
        let found = g
            .unconfirmed
            .iter()
            .find(|(_, (hash, _, expires_at))| *hash == token_hash && *expires_at > now)
            .map(|(id, _)| *id);
        if let Some(id) = found {
            g.unconfirmed.remove(&id);
        }
        Ok(found)
    }

    async fn resilience(&self, id: UserId) -> Result<kemlock_domain::UserResilience, StoreError> {
        self.lock().account_reads.push("resilience");
        Ok(self.lock().resilience.get(&id).copied().unwrap_or_default())
    }

    async fn set_resilience(
        &self,
        id: UserId,
        resilience: kemlock_domain::UserResilience,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        let entry = g.resilience.entry(id).or_default();
        entry.secret_key_version = resilience.secret_key_version;
        entry.opaque_epoch = resilience.opaque_epoch.max(1);
        entry.auth_protocol_version = resilience.auth_protocol_version.max(1);
        Ok(())
    }

    async fn set_allow_web_vault(&self, id: UserId, allow: bool) -> Result<bool, StoreError> {
        let mut g = self.lock();
        if !g.users.contains_key(&id) {
            return Ok(false);
        }
        g.resilience.entry(id).or_default().allow_web_vault = allow;
        Ok(true)
    }

    async fn opaque2_record(&self, id: UserId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .lock()
            .users
            .get(&id)
            .and_then(|u| u.opaque_record.clone())
            .filter(|b| kemlock_domain::is_opaque2_record(b)))
    }
}

impl kemlock_app::FirstAdminRepo for FakeStore {
    async fn insert_first_admin(&self, user: &User) -> Result<(), StoreError> {
        let resilience = kemlock_domain::UserResilience::default();
        self.insert_first_admin_with_resilience(user, resilience, None)
            .await
    }

    async fn insert_first_admin_with_resilience(
        &self,
        user: &User,
        resilience: kemlock_domain::UserResilience,
        copy: Option<&kemlock_domain::SecretKeyCopy>,
    ) -> Result<(), StoreError> {
        if self.lock().first_admin_hangs {
            std::future::pending::<()>().await;
        }
        let mut g = self.lock();
        if g.first_admin.is_some_and(|id| g.users.contains_key(&id)) {
            return Err(StoreError::Duplicate);
        }
        if g.users.contains_key(&user.id) || g.users.values().any(|u| u.email == user.email) {
            return Err(StoreError::Duplicate);
        }
        g.users.insert(user.id, user.clone());
        g.resilience.insert(user.id, resilience);
        if let Some(copy) = copy {
            g.secret_key_copies.insert(user.id, copy.clone());
        }
        g.first_admin = Some(user.id);
        Ok(())
    }

    async fn first_admin(&self) -> Result<Option<UserId>, StoreError> {
        let g = self.lock();
        Ok(g.first_admin.filter(|id| g.users.contains_key(id)))
    }
}

impl DeviceRepo for FakeStore {
    async fn get(&self, id: DeviceId) -> Result<Option<Device>, StoreError> {
        Ok(self.lock().devices.get(&id).cloned())
    }

    async fn upsert(&self, device: &Device) -> Result<(), StoreError> {
        self.lock().devices.insert(device.id, device.clone());
        Ok(())
    }

    async fn register_with_second_key(
        &self,
        device: &Device,
        second_key: Option<[u8; 32]>,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.devices.insert(device.id, device.clone());
        if let Some(jkt) = &device.dpop_jkt {
            g.registered_keys.insert(device.id, jkt.clone());
        }
        match (second_key, &device.dpop_jkt) {
            (Some(hash), Some(jkt)) => {
                g.second_keys.insert(device.id, (jkt.clone(), hash));
            }
            _ => {
                g.second_keys.remove(&device.id);
            }
        }
        Ok(())
    }

    async fn registered_key(&self, id: DeviceId) -> Result<Option<String>, StoreError> {
        Ok(self.lock().registered_keys.get(&id).cloned())
    }

    async fn second_key(&self, id: DeviceId) -> Result<Option<[u8; 32]>, StoreError> {
        Ok(self.second_key_of(id))
    }

    async fn touch_seen_with_second_key(
        &self,
        id: DeviceId,
        user: UserId,
        jkt: &str,
        second_key: Option<[u8; 32]>,
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut g = self.lock();
        match g.meanwhile.take() {
            Some(Meanwhile::Enrolled(hash)) => {
                g.second_keys.insert(id, (jkt.to_owned(), hash));
            }
            Some(Meanwhile::SignedOut) => {
                g.devices.remove(&id);
            }
            Some(Meanwhile::NotReported) => return Ok(false),
            None => {}
        }
        let held = g
            .second_keys
            .get(&id)
            .filter(|(of, _)| of == jkt)
            .map(|(_, hash)| *hash);
        if held.is_some() && held != second_key {
            return Ok(false);
        }
        let speaks = !g.speaks_elsewhere;
        match g.devices.get_mut(&id) {
            Some(device) if device.user == user && device.dpop_jkt.as_deref() == Some(jkt) => {
                device.last_seen_at = at;
            }
            _ => return Ok(false),
        }
        if let Some(hash) = second_key
            && speaks
        {
            g.second_keys.insert(id, (jkt.to_owned(), hash));
        }
        Ok(true)
    }

    async fn list(&self, user: UserId) -> Result<Vec<Device>, StoreError> {
        Ok(self.devices_of(user))
    }

    async fn remove(&self, id: DeviceId) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.devices.remove(&id);
        g.tokens.retain(|_, t| t.device != id);
        Ok(())
    }

    async fn record_sso_session(
        &self,
        session: &kemlock_app::sso::SsoSession,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        if g.removed_links.contains(&(
            session.user,
            session.issuer.clone(),
            session.subject.clone(),
        )) {
            return Err(StoreError::SignInRemoved);
        }
        g.sso_sessions.retain(|s| s.device != session.device);
        g.sso_sessions.push(session.clone());
        Ok(())
    }

    async fn touch_sso_identity(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        _at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.lock()
            .sso_touches
            .push((issuer.to_owned(), subject.to_owned(), email.to_owned()));
        Ok(())
    }

    async fn apply_sso_groups(
        &self,
        user: UserId,
        assignments: &[kemlock_app::sso::GroupAssignment],
        _at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.lock().sso_groups.push((user, assignments.to_vec()));
        Ok(())
    }

    async fn sso_session_of(
        &self,
        id: DeviceId,
    ) -> Result<Option<kemlock_app::sso::SsoSession>, StoreError> {
        Ok(self
            .lock()
            .sso_sessions
            .iter()
            .find(|s| s.device == id)
            .cloned())
    }

    async fn forget_sso_session(&self, id: DeviceId) -> Result<(), StoreError> {
        self.lock().sso_sessions.retain(|s| s.device != id);
        Ok(())
    }

    async fn set_approved_by(
        &self,
        id: DeviceId,
        approver: Option<DeviceId>,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        match approver {
            Some(approver) => g.device_approvers.insert(id, approver),
            None => g.device_approvers.remove(&id),
        };
        Ok(())
    }

    async fn approvals_of(&self, user: UserId) -> Result<Vec<(DeviceId, DeviceId)>, StoreError> {
        let approvers = self.lock().device_approvers.clone();
        Ok(self
            .devices_of(user)
            .into_iter()
            .filter_map(|device| Some((device.id, *approvers.get(&device.id)?)))
            .collect())
    }
}

impl TokenRepo for FakeStore {
    async fn insert(&self, token: &RefreshToken) -> Result<(), StoreError> {
        let mut g = self.lock();
        if g.revoked.contains(&token.family) {
            return Err(StoreError::NotFound);
        }
        if g.tokens.contains_key(&token.hash) {
            return Err(StoreError::Duplicate);
        }
        g.tokens.insert(token.hash, token.clone());
        Ok(())
    }

    async fn take(
        &self,
        hash: [u8; 32],
        now: OffsetDateTime,
        salt: [u8; 32],
    ) -> Result<Option<RefreshToken>, StoreError> {
        let mut g = self.lock();
        let revoked = g.revoked.clone();
        Ok(g.tokens.get_mut(&hash).map(|t| {
            let before = t.clone();
            if t.used_at.is_none() {
                t.used_at = Some(now);
                t.successor_salt = Some(salt);
            }
            if revoked.contains(&before.family) {
                return RefreshToken {
                    used_at: before.used_at.or(Some(now)),
                    successor_salt: None,
                    ..before
                };
            }
            before
        }))
    }

    async fn find(&self, hash: [u8; 32]) -> Result<Option<RefreshToken>, StoreError> {
        Ok(self.lock().tokens.get(&hash).cloned())
    }

    async fn replace_successor(
        &self,
        hash: [u8; 32],
        was: [u8; 32],
        salt: [u8; 32],
        retired: &RefreshToken,
        now: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut g = self.lock();
        let used = g
            .tokens
            .get(&retired.hash)
            .is_some_and(|t| t.used_at.is_some());
        let held = g.tokens.get(&hash).and_then(|t| t.successor_salt);
        if used || held != Some(was) {
            return Ok(false);
        }
        g.tokens
            .entry(retired.hash)
            .and_modify(|t| t.used_at = Some(now))
            .or_insert_with(|| retired.clone());
        if let Some(token) = g.tokens.get_mut(&hash) {
            token.successor_salt = Some(salt);
            token.used_at = Some(now);
        }
        Ok(true)
    }

    async fn revoke_family(&self, family: Uuid) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.revoked.insert(family);
        g.tokens.retain(|_, t| t.family != family);
        Ok(())
    }

    async fn family_revoked(&self, family: Uuid) -> Result<bool, StoreError> {
        Ok(self.lock().revoked.contains(&family))
    }

    async fn revoke_device(&self, device: DeviceId) -> Result<(), StoreError> {
        self.lock().tokens.retain(|_, t| t.device != device);
        Ok(())
    }

    async fn device_tokens(&self, device: DeviceId) -> Result<Vec<RefreshToken>, StoreError> {
        Ok(self
            .lock()
            .tokens
            .values()
            .filter(|t| t.device == device)
            .cloned()
            .collect())
    }
}

impl TwoFactorRepo for FakeStore {
    async fn list(&self, user: UserId) -> Result<Vec<TwoFactor>, StoreError> {
        // A real read waits for the database: two requests overlap here.
        tokio::task::yield_now().await;
        Ok(self.two_factor_of(user))
    }

    async fn put(&self, two_factor: &TwoFactor) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.two_factor
            .retain(|t| !(t.user == two_factor.user && t.method == two_factor.method));
        g.two_factor.push(two_factor.clone());
        Ok(())
    }

    async fn update_method<R, E, F>(
        &self,
        user: UserId,
        method: TwoFactorMethod,
        edit: F,
    ) -> Result<R, E>
    where
        F: FnOnce(Option<TwoFactor>) -> Result<(TwoFactorWrite, R), E> + Send,
        R: Send,
        E: From<StoreError> + Send,
    {
        let mut g = self.lock();
        let current = g
            .two_factor
            .iter()
            .find(|t| t.user == user && t.method == method)
            .cloned();
        let (write, out) = edit(current)?;
        match write {
            TwoFactorWrite::Keep => {}
            TwoFactorWrite::Put(row) => {
                g.two_factor
                    .retain(|t| !(t.user == row.user && t.method == row.method));
                g.two_factor.push(row);
            }
            TwoFactorWrite::Remove => {
                g.two_factor
                    .retain(|t| !(t.user == user && t.method == method));
                if method == TwoFactorMethod::Totp {
                    g.totp_steps.remove(&user);
                }
            }
        }
        Ok(out)
    }

    async fn replace_if_sealed(&self, from: &[u8], to: &TwoFactor) -> Result<bool, StoreError> {
        let mut g = self.lock();
        match g
            .two_factor
            .iter_mut()
            .find(|t| t.user == to.user && t.method == to.method && t.sealed_secret == from)
        {
            Some(row) => {
                *row = to.clone();
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn remove(&self, user: UserId, method: TwoFactorMethod) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.two_factor
            .retain(|t| !(t.user == user && t.method == method));
        if method == TwoFactorMethod::Totp {
            g.totp_steps.remove(&user);
        }
        Ok(())
    }

    async fn accept_totp_step(&self, user: UserId, step: u64) -> Result<bool, StoreError> {
        let mut g = self.lock();
        let enrolled = g
            .two_factor
            .iter()
            .any(|t| t.user == user && t.method == TwoFactorMethod::Totp);
        if !enrolled || g.totp_steps.get(&user).is_some_and(|last| *last >= step) {
            return Ok(false);
        }
        g.totp_steps.insert(user, step);
        drop(g);
        let then = self.after_totp_step.lock().expect("the hook lock").take();
        if let Some(then) = then {
            then();
        }
        Ok(true)
    }
}

impl FakeStore {
    /// The account removes this provider link now.
    pub(crate) fn remove_link(&self, user: UserId, issuer: &str, subject: &str) {
        self.lock()
            .removed_links
            .push((user, issuer.to_owned(), subject.to_owned()));
    }

    /// The account removes this provider link just after its recovery code is next spent.
    pub(crate) fn remove_link_at_spend(&self, user: UserId, issuer: &str, subject: &str) {
        self.lock().removed_at_spend = Some((user, issuer.to_owned(), subject.to_owned()));
    }
}

impl RecoveryCodeRepo for FakeStore {
    async fn recovery_code(&self, user: UserId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.lock().recovery.get(&user).cloned())
    }

    async fn put_recovery_code_if_absent(
        &self,
        user: UserId,
        sealed: &[u8],
        _at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut g = self.lock();
        if g.recovery_code_fails {
            return Err(StoreError::Backend("the database is away".to_owned()));
        }
        if g.recovery.contains_key(&user) {
            return Ok(false);
        }
        g.recovery.insert(user, sealed.to_vec());
        Ok(true)
    }

    async fn replace_recovery_code(
        &self,
        user: UserId,
        was: Option<&[u8]>,
        sealed: &[u8],
        _at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut g = self.lock();
        if g.recovery_code_fails {
            return Err(StoreError::Backend("the database is away".to_owned()));
        }
        if g.recovery.get(&user).map(Vec::as_slice) != was {
            return Ok(false);
        }
        g.recovery.insert(user, sealed.to_vec());
        Ok(true)
    }

    async fn remove_recovery_code(&self, user: UserId) -> Result<bool, StoreError> {
        let mut g = self.lock();
        Ok(g.recovery.remove(&user).is_some())
    }

    async fn spend_recovery_code(&self, user: UserId, sealed: &[u8]) -> Result<bool, StoreError> {
        let mut g = self.lock();
        if g.recovery.get(&user).map(Vec::as_slice) != Some(sealed) {
            return Ok(false);
        }
        g.recovery.remove(&user);
        g.two_factor.retain(|t| t.user != user);
        if let Some(removed) = g.removed_at_spend.take() {
            g.removed_links.push(removed);
        }
        Ok(true)
    }

    async fn spend_recovery_code_from(
        &self,
        user: UserId,
        sealed: &[u8],
        issuer: &str,
        subject: &str,
    ) -> Result<bool, StoreError> {
        let removed = (user, issuer.to_owned(), subject.to_owned());
        if self.lock().removed_links.contains(&removed) {
            return Err(StoreError::SignInRemoved);
        }
        self.spend_recovery_code(user, sealed).await
    }
}

impl ItemStore for FakeStore {
    /// The items alone: enough for the limits on growth.
    async fn storage_of(
        &self,
        owner: Owner,
    ) -> Result<Option<kemlock_app::quota::StorageUse>, StoreError> {
        let held = self.lock();
        let bytes: usize = held
            .items
            .values()
            .filter(|i| i.owner == owner)
            .map(|i| {
                i.ciphertext.as_ref().map_or(0, Vec::len) + i.item_key.as_ref().map_or(0, Vec::len)
            })
            .sum();
        let history: u64 = held
            .items
            .values()
            .filter(|i| i.owner == owner && !i.is_tombstone())
            .map(|i| i.revision.0.min(kemlock_app::quota::LOG_KEPT))
            .sum::<u64>()
            .saturating_mul(kemlock_app::quota::CHANGE_ROW_BYTES);
        Ok(Some(kemlock_app::quota::StorageUse {
            vault_bytes: bytes as u64,
            own_vault_bytes: if matches!(owner, Owner::User(_)) {
                bytes as u64
            } else {
                0
            },
            history_bytes: history,
            ..Default::default()
        }))
    }

    async fn charged_account(&self, owner: Owner) -> Result<Option<UserId>, StoreError> {
        Ok(match owner {
            Owner::User(user) => Some(user),
            Owner::Space(_) => self.lock().charged.get(&owner).copied(),
        })
    }

    async fn restore_mark(&self) -> Result<Option<ServerId>, StoreError> {
        Ok(self.lock().restore_mark)
    }

    async fn get(&self, id: ItemId) -> Result<Option<Item>, StoreError> {
        Ok(self.item(id))
    }

    async fn put(&self, draft: ItemDraft) -> Result<Item, StoreError> {
        let mut g = self.lock();
        Self::check_draft(&g, &draft)?;
        let change = self.stored_change(&mut g, draft.updated_at);
        let item = draft.into_item(change);
        g.items.insert(item.id, item.clone());
        self.dedup.clear(item.id);
        Ok(item)
    }

    async fn put_batch(&self, drafts: Vec<ItemDraft>) -> Result<Vec<Item>, StoreError> {
        let mut g = self.lock();
        for draft in &drafts {
            Self::check_draft(&g, draft)?;
        }
        let mut stored = Vec::with_capacity(drafts.len());
        for draft in drafts {
            let change = self.stored_change(&mut g, draft.updated_at);
            let item = draft.into_item(change);
            g.items.insert(item.id, item.clone());
            self.dedup.clear(item.id);
            stored.push(item);
        }
        Ok(stored)
    }

    async fn changes_since(
        &self,
        owners: &[Owner],
        since: &VersionVector,
        limit: u32,
    ) -> Result<ChangePage, StoreError> {
        let g = self.lock();
        let mut matching: Vec<&Item> = g
            .items
            .values()
            .filter(|i| owners.contains(&i.owner) && !since.covers(&i.change))
            .collect();
        matching.sort_by_key(|i| (i.change.origin, i.change.seq));
        let limit = limit as usize;
        let more = matching.len() > limit;
        matching.truncate(limit);
        let mut next = since.clone();
        for item in &matching {
            next.observe(&item.change);
        }
        Ok(ChangePage {
            items: matching.into_iter().cloned().collect(),
            next,
            more,
        })
    }

    async fn latest(&self, owners: &[Owner]) -> Result<VersionVector, StoreError> {
        let g = self.lock();
        let mut latest = VersionVector::new();
        for item in g.items.values().filter(|i| owners.contains(&i.owner)) {
            latest.observe(&item.change);
        }
        Ok(latest)
    }

    async fn purged_through(&self, owners: &[Owner]) -> Result<VersionVector, StoreError> {
        let g = self.lock();
        let mut horizon = VersionVector::new();
        for owner in owners {
            if let Some(purged) = g.purged.get(owner) {
                horizon.merge(purged);
            }
        }
        Ok(horizon)
    }

    async fn signed_writes_required(&self, owner: Owner) -> Result<bool, StoreError> {
        Ok(self.lock().signed_owners.contains(&owner))
    }

    async fn require_signed_writes_once_signed(
        &self,
        owner: Owner,
        _at: OffsetDateTime,
    ) -> Result<u64, StoreError> {
        let mut g = self.lock();
        if g.signed_owners.contains(&owner) {
            return Ok(0);
        }
        let unsigned = g
            .items
            .values()
            .filter(|i| i.owner == owner && i.ciphertext.is_some() && i.signature.is_none())
            .count() as u64;
        if unsigned == 0 {
            g.signed_owners.insert(owner);
        }
        Ok(unsigned)
    }

    async fn require_signed_writes(
        &self,
        owner: Owner,
        _at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.lock().signed_owners.insert(owner);
        Ok(())
    }

    async fn clear_signed_writes(&self, owner: Owner) -> Result<(), StoreError> {
        self.lock().signed_owners.remove(&owner);
        Ok(())
    }

    async fn purge_tombstones(&self, before: OffsetDateTime) -> Result<u64, StoreError> {
        let mut g = self.lock();
        let doomed: Vec<ItemId> = g
            .items
            .values()
            .filter(|i| i.deleted_at.is_some_and(|d| d < before))
            .map(|i| i.id)
            .collect();
        for id in &doomed {
            if let Some(item) = g.items.remove(id) {
                g.purged
                    .entry(item.owner)
                    .or_default()
                    .observe(&item.change);
            }
        }
        Ok(doomed.len() as u64)
    }
}

impl EventLog for FakeStore {
    async fn record(&self, event: Event) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.events.push(event);
        g.event_ips.push(None);
        Ok(())
    }
}

impl PrivacyLog for FakeStore {
    async fn record_event(&self, event: Event, ip: Option<IpAddr>) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.events.push(event);
        g.event_ips.push(ip);
        Ok(())
    }

    async fn record_sign_in(&self, entry: NewSignIn) -> Result<(), StoreError> {
        self.lock().sign_ins.push(SignInEntry {
            id: Uuid::new_v4(),
            user: entry.user,
            device: entry.device,
            method: entry.method.to_owned(),
            outcome: entry.outcome,
            at: entry.at,
            ip: entry.ip.map(truncate_ip),
        });
        Ok(())
    }

    async fn events_of(&self, user: UserId) -> Result<Vec<StoredEvent>, StoreError> {
        Ok(self.stored_events(|e| e.actor == Some(user)))
    }

    async fn sign_ins_of(&self, user: UserId) -> Result<Vec<SignInEntry>, StoreError> {
        Ok(self
            .lock()
            .sign_ins
            .iter()
            .filter(|s| s.user == Some(user))
            .cloned()
            .collect())
    }

    async fn events_between(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<StoredEvent>, StoreError> {
        Ok(self.stored_events(|e| e.at >= from && e.at < to))
    }

    async fn sign_ins_between(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<SignInEntry>, StoreError> {
        Ok(self
            .lock()
            .sign_ins
            .iter()
            .filter(|s| s.at >= from && s.at < to)
            .cloned()
            .collect())
    }
}

// ---------------------------------------------------------------------------------------------
// Time, randomness, hashing.

#[derive(Clone)]
pub(crate) struct FakeClock(Arc<Mutex<OffsetDateTime>>);

impl FakeClock {
    pub(crate) fn new() -> Self {
        FakeClock(Arc::new(Mutex::new(datetime!(2026-03-01 12:00 UTC))))
    }

    pub(crate) fn advance(&self, by: Duration) {
        let mut now = self.0.lock().expect("the clock lock isn't poisoned");
        *now += by;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().expect("the clock lock isn't poisoned")
    }
}

/// splitmix64: repeatable, and different at every call.
#[derive(Clone)]
pub(crate) struct FakeRandom(Arc<Mutex<u64>>);

impl FakeRandom {
    pub(crate) fn new() -> Self {
        FakeRandom(Arc::new(Mutex::new(0x1234_5678_9abc_def0)))
    }
}

impl Random for FakeRandom {
    fn fill(&self, buf: &mut [u8]) {
        let mut state = self.0.lock().expect("the random lock isn't poisoned");
        for chunk in buf.chunks_mut(8) {
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
    }
}

/// Clock, randomness and hashing in one value: `kemlock_app::Platform`.
#[derive(Clone)]
pub(crate) struct FakeEnv {
    pub(crate) clock: FakeClock,
    pub(crate) random: FakeRandom,
}

impl FakeEnv {
    pub(crate) fn new() -> Self {
        FakeEnv {
            clock: FakeClock::new(),
            random: FakeRandom::new(),
        }
    }
}

impl Clock for FakeEnv {
    fn now(&self) -> OffsetDateTime {
        self.clock.now()
    }
}

impl Random for FakeEnv {
    fn fill(&self, buf: &mut [u8]) {
        self.random.fill(buf);
    }
}

impl Hasher for FakeEnv {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        kemlock_crypto::hash::sha256(data)
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        kemlock_crypto::hash::hmac_sha256(key, data)
    }
}

// ---------------------------------------------------------------------------------------------
// Crypto ports.

#[derive(Clone)]
pub(crate) struct FakeSeal(Arc<ServerSeal>);

impl FakeSeal {
    pub(crate) fn new() -> Self {
        FakeSeal(Arc::new(ServerSeal::new(&[7u8; 32])))
    }
}

impl SecretSeal for FakeSeal {
    fn seal(&self, purpose: &str, value: &[u8]) -> Vec<u8> {
        self.0.seal(purpose, value)
    }

    fn open(&self, purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.0
            .open(purpose, sealed)
            .map_err(|_| CryptoError::Invalid)
    }
}

type EpochMap = std::collections::BTreeMap<u32, Arc<OpaqueServer>>;
type Epoch2Map = std::collections::BTreeMap<
    u32,
    (
        Arc<kemlock_crypto::opaque2::Opaque2ServerSetup>,
        Vec<u8>,
        Vec<u8>,
    ),
>;

struct FakePasswordInner {
    active: u32,
    epochs: EpochMap,
    epochs2: Epoch2Map,
    sig2_signing: Arc<kemlock_crypto::sig2::SigningKey>,
    sig2_public: Vec<u8>,
    /// The login exchanges answered since they were last taken, as `(protocol, epoch)`: each is
    /// one OPRF evaluation and, for `opaque2`, its KEM operations.
    logins: Vec<(u8, u32)>,
}

#[derive(Clone)]
pub(crate) struct FakePassword(Arc<Mutex<FakePasswordInner>>);

impl FakePassword {
    pub(crate) fn new() -> Self {
        let sig2_signing = kemlock_crypto::sig2::SigningKey::from_bytes(&[0x77; 64]);
        let sig2_public = sig2_signing
            .public_key()
            .expect("sig2 pk")
            .as_bytes()
            .to_vec();
        let mut map = std::collections::BTreeMap::new();
        map.insert(1, Arc::new(OpaqueServer::generate()));
        let s2 = kemlock_crypto::opaque2::Opaque2ServerSetup::generate(1).expect("opaque2 setup");
        let pk_bytes = s2.server_kx1_public().as_bytes().to_vec();
        let sig = kemlock_crypto::opaque2::sign_server_kx1_public(
            1,
            s2.server_kx1_public(),
            &sig2_signing,
        )
        .expect("sig2 sign");
        let mut map2 = std::collections::BTreeMap::new();
        map2.insert(1, (Arc::new(s2), pk_bytes, sig));
        FakePassword(Arc::new(Mutex::new(FakePasswordInner {
            active: 1,
            epochs: map,
            epochs2: map2,
            sig2_signing: Arc::new(sig2_signing),
            sig2_public,
            logins: Vec::new(),
        })))
    }

    /// The login exchanges since this was last asked.
    pub(crate) fn take_logins(&self) -> Vec<(u8, u32)> {
        std::mem::take(&mut self.0.lock().expect("the password lock").logins)
    }

    pub(crate) fn rotate_epoch(&self) -> u32 {
        let mut g = self.0.lock().expect("the password lock");
        let next = g.active + 1;
        g.epochs.insert(next, Arc::new(OpaqueServer::generate()));
        let s2 =
            kemlock_crypto::opaque2::Opaque2ServerSetup::generate(next).expect("opaque2 setup");
        let pk_bytes = s2.server_kx1_public().as_bytes().to_vec();
        let sig = kemlock_crypto::opaque2::sign_server_kx1_public(
            next,
            s2.server_kx1_public(),
            &g.sig2_signing,
        )
        .expect("sig2 sign");
        g.epochs2.insert(next, (Arc::new(s2), pk_bytes, sig));
        g.active = next;
        next
    }

    /// Unloads an epoch's keys, as a restart after `opaque-epoch purge` does.
    pub(crate) fn evict_epoch(&self, epoch: u32) {
        let mut g = self.0.lock().expect("the password lock");
        g.epochs.remove(&epoch);
        g.epochs2.remove(&epoch);
    }

    fn server_at(&self, epoch: u32) -> Result<Arc<OpaqueServer>, CryptoError> {
        let g = self.0.lock().expect("the password lock");
        g.epochs.get(&epoch).cloned().ok_or(CryptoError::Invalid)
    }

    fn server2_at(
        &self,
        epoch: u32,
    ) -> Result<Arc<kemlock_crypto::opaque2::Opaque2ServerSetup>, CryptoError> {
        let g = self.0.lock().expect("the password lock");
        g.epochs2
            .get(&epoch)
            .map(|(s, _, _)| Arc::clone(s))
            .ok_or(CryptoError::Invalid)
    }
}

impl PasswordAuth for FakePassword {
    fn active_epoch(&self) -> u32 {
        self.0.lock().expect("the password lock").active
    }

    fn live_epochs(&self) -> Vec<u32> {
        let g = self.0.lock().expect("the password lock");
        g.epochs2
            .keys()
            .rev()
            .copied()
            .filter(|epoch| *epoch <= g.active)
            .collect()
    }

    fn registration_response(
        &self,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.registration_response_at(self.active_epoch(), credential_id, request)
    }

    fn registration_response_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.server_at(epoch)?
            .registration_response(credential_id, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn registration_record(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        OpaqueServer::registration_record(upload).map_err(|_| CryptoError::Invalid)
    }

    fn login_start(
        &self,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.login_start_at(self.active_epoch(), credential_id, record, request)
    }

    fn login_start_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.0
            .lock()
            .expect("the password lock")
            .logins
            .push((1, epoch));
        self.server_at(epoch)?
            .login_start(credential_id, record, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn login_finish(
        &self,
        state: &[u8],
        finalization: &[u8],
    ) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
        let key =
            OpaqueServer::login_finish(state, finalization).map_err(|_| CryptoError::Invalid)?;
        <[u8; 64]>::try_from(key.as_slice())
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Invalid)
    }

    fn server_sig2_public(&self) -> Option<Vec<u8>> {
        Some(
            self.0
                .lock()
                .expect("the password lock")
                .sig2_public
                .clone(),
        )
    }

    fn opaque2_server_key(&self, epoch: u32) -> Option<(Vec<u8>, Vec<u8>, u8)> {
        let g = self.0.lock().expect("the password lock");
        let (_, pk, sig) = g.epochs2.get(&epoch).or_else(|| g.epochs2.get(&g.active))?;
        Some((
            pk.clone(),
            sig.clone(),
            kemlock_crypto::opaque2::OPRF_SUITE_RISTRETTO255_SHA512,
        ))
    }

    fn opaque2_has_epoch(&self, epoch: u32) -> bool {
        self.0
            .lock()
            .expect("the password lock")
            .epochs2
            .contains_key(&epoch)
    }

    fn opaque2_registration_response_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.server2_at(epoch)?
            .registration_response(credential_id, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn opaque2_registration_record(&self, upload: &[u8]) -> Result<Vec<u8>, CryptoError> {
        kemlock_crypto::opaque2::Opaque2ServerSetup::registration_record(upload)
            .map_err(|_| CryptoError::Invalid)
    }

    fn opaque2_login_start_at(
        &self,
        epoch: u32,
        credential_id: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.0
            .lock()
            .expect("the password lock")
            .logins
            .push((2, epoch));
        self.server2_at(epoch)?
            .login_start(credential_id, record, request)
            .map_err(|_| CryptoError::Invalid)
    }

    fn opaque2_login_finish(
        &self,
        state: &[u8],
        client_mac: &[u8],
    ) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
        kemlock_crypto::opaque2::Opaque2ServerSetup::login_finish(state, client_mac)
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Invalid)
    }
}

#[derive(Clone)]
pub(crate) struct FakeTotp;

impl Totp for FakeTotp {
    fn verify_step(&self, secret: &[u8], code: &str, now: OffsetDateTime) -> Option<u64> {
        kemlock_crypto::totp::verify_step(secret, code, unix(now))
    }
}

pub(crate) fn unix(now: OffsetDateTime) -> u64 {
    u64::try_from(now.unix_timestamp()).unwrap_or(0)
}

/// Access tokens that are random names for claims kept in a map.
#[derive(Clone, Default)]
pub(crate) struct FakeTokenSigner(Arc<Mutex<HashMap<String, AccessClaims>>>);

impl TokenSigner for FakeTokenSigner {
    fn sign(&self, claims: &AccessClaims) -> String {
        let mut tokens = self.0.lock().expect("the signer lock isn't poisoned");
        let token = format!("fake-access-token-{}", tokens.len() + 1);
        tokens.insert(token.clone(), claims.clone());
        token
    }

    fn verify(&self, token: &str, now: OffsetDateTime) -> Result<AccessClaims, CryptoError> {
        let claims = self
            .0
            .lock()
            .expect("the signer lock isn't poisoned")
            .get(token)
            .cloned()
            .ok_or(CryptoError::Invalid)?;
        if claims.expires_at <= now {
            return Err(CryptoError::Invalid);
        }
        Ok(claims)
    }
}

#[derive(Clone, Default)]
pub(crate) struct FakeNotifier(Arc<Mutex<Vec<(Owner, ChangeId)>>>);

impl FakeNotifier {
    pub(crate) fn calls(&self) -> Vec<(Owner, ChangeId)> {
        self.0
            .lock()
            .expect("the notifier lock isn't poisoned")
            .clone()
    }
}

impl Notifier for FakeNotifier {
    async fn sync_now(&self, owner: Owner, change: ChangeId) {
        self.0
            .lock()
            .expect("the notifier lock isn't poisoned")
            .push((owner, change));
    }
}

// ---------------------------------------------------------------------------------------------
// The wiring.

pub(crate) type FakeSessions =
    Sessions<FakeStore, FakeStore, FakeTokenSigner, FakeEnv, FakeStore, FakeStore>;
pub(crate) type FakeSignIn = SignIn<
    FakeStore,
    FakeStore,
    FakeStore,
    FakeStore,
    FakePassword,
    FakeSeal,
    FakeTotp,
    FakeTokenSigner,
    FakeEnv,
    FakeStore,
    FakeStore,
>;
pub(crate) type FakeRefresh =
    Refresh<FakeStore, FakeStore, FakeStore, FakeTokenSigner, FakeEnv, FakeStore, FakeStore>;

/// Every fake, and a method per use case that builds it over them.
pub(crate) struct World {
    pub(crate) store: FakeStore,
    pub(crate) env: FakeEnv,
    pub(crate) password: FakePassword,
    pub(crate) seal: FakeSeal,
    pub(crate) totp: FakeTotp,
    pub(crate) signer: FakeTokenSigner,
    pub(crate) notifier: FakeNotifier,
    pub(crate) setup: Arc<SetupState>,
    pub(crate) config: AuthConfig,
    pub(crate) prelogin_secret: [u8; 32],
    /// The hash of the second key the next sign-in proved, if it proved one.
    pub(crate) second_key: Option<[u8; 32]>,
}

impl World {
    pub(crate) fn new() -> Self {
        World {
            store: FakeStore::new(),
            env: FakeEnv::new(),
            password: FakePassword::new(),
            seal: FakeSeal::new(),
            totp: FakeTotp,
            signer: FakeTokenSigner::default(),
            notifier: FakeNotifier::default(),
            setup: SetupState::new(),
            config: AuthConfig::default(),
            prelogin_secret: [9u8; 32],
            second_key: None,
        }
    }

    pub(crate) fn with_signups(mut self) -> Self {
        self.config.signups_allowed = true;
        self
    }

    /// With "verify the email of a new account" on: a held account is refused.
    pub(crate) fn with_email_verification(mut self) -> Self {
        self.config.signups_verify = true;
        self
    }

    pub(crate) fn first_run(&self) -> FirstRun<FakeStore, FakeEnv> {
        FirstRun {
            users: self.store.clone(),
            env: self.env.clone(),
            setup: self.setup.clone(),
            config: self.config,
        }
    }

    pub(crate) fn prelogin(&self) -> Prelogin<FakeStore, FakeEnv> {
        Prelogin {
            users: self.store.clone(),
            hasher: self.env.clone(),
            secret: self.prelogin_secret,
        }
    }

    pub(crate) fn register(&self) -> Register<FakeStore, FakePassword, FakeEnv> {
        Register {
            users: self.store.clone(),
            auth: self.password.clone(),
            env: self.env.clone(),
            setup: self.setup.clone(),
            config: self.config,
        }
    }

    pub(crate) fn enrol_totp(&self) -> EnrolTotp<FakeStore, FakeStore, FakeSeal, FakeEnv> {
        EnrolTotp {
            users: self.store.clone(),
            two_factor: self.store.clone(),
            seal: self.seal.clone(),
            env: self.env.clone(),
        }
    }

    pub(crate) fn confirm_totp(&self) -> ConfirmTotp<FakeStore, FakeSeal, FakeTotp, FakeEnv> {
        ConfirmTotp {
            two_factor: self.store.clone(),
            seal: self.seal.clone(),
            totp: self.totp.clone(),
            env: self.env.clone(),
        }
    }

    pub(crate) fn finish_setup(&self) -> FinishSetup<FakeStore, FakeStore, FakeEnv> {
        FinishSetup {
            users: self.store.clone(),
            two_factor: self.store.clone(),
            setup: self.setup.clone(),
            clock: self.env.clone(),
        }
    }

    pub(crate) fn sessions(&self) -> FakeSessions {
        Sessions {
            devices: self.store.clone(),
            tokens: self.store.clone(),
            signer: self.signer.clone(),
            env: self.env.clone(),
            events: self.store.clone(),
            two_factor: self.store.clone(),
            config: self.config,
            second_key: self.second_key,
        }
    }

    pub(crate) fn sign_in(&self) -> FakeSignIn {
        self.sign_in_listing(StepFilter::everything())
    }

    /// A sign-in that lists only the second-step methods `steps` lets through.
    pub(crate) fn sign_in_listing(&self, steps: StepFilter) -> FakeSignIn {
        SignIn {
            users: self.store.clone(),
            two_factor: self.store.clone(),
            auth: self.password.clone(),
            seal: self.seal.clone(),
            totp: self.totp.clone(),
            sessions: self.sessions(),
            sso: RequireSso {
                membership: self.store.clone(),
            },
            steps,
        }
    }

    pub(crate) fn refresh(&self) -> FakeRefresh {
        Refresh {
            users: self.store.clone(),
            sessions: self.sessions(),
        }
    }

    pub(crate) fn authenticate(
        &self,
    ) -> Authenticate<FakeStore, FakeStore, FakeStore, FakeStore, FakeTokenSigner, FakeEnv> {
        Authenticate {
            users: self.store.clone(),
            devices: self.store.clone(),
            tokens: self.store.clone(),
            two_factor: self.store.clone(),
            signer: self.signer.clone(),
            clock: self.env.clone(),
            verify_email: self.config.signups_verify,
        }
    }

    pub(crate) fn put_item(
        &self,
    ) -> PutItem<FakeStore, FakeStore, FakeNotifier, FakeEnv, FakeStore> {
        PutItem {
            items: self.store.clone(),
            events: self.store.clone(),
            push: self.notifier.clone(),
            clock: self.env.clone(),
            users: self.store.clone(),
            config: self.config,
        }
    }

    pub(crate) fn put_batch(
        &self,
    ) -> PutBatch<FakeStore, FakeStore, FakeNotifier, FakeEnv, FakeStore> {
        PutBatch {
            items: self.store.clone(),
            events: self.store.clone(),
            push: self.notifier.clone(),
            clock: self.env.clone(),
            users: self.store.clone(),
            config: self.config,
        }
    }

    pub(crate) fn sync_delta(&self) -> SyncDelta<FakeStore, NoSpaceStore> {
        SyncDelta {
            items: self.store.clone(),
            spaces: NoSpaceStore,
        }
    }
}

/// A space store with no spaces, for the tests of an account that belongs to none.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NoSpaceStore;

impl SpaceRepo for NoSpaceStore {
    async fn load(&self, _: SpaceId) -> Result<Option<SpaceState>, StoreError> {
        Ok(None)
    }

    async fn memberships(&self, _: UserId) -> Result<Vec<Member>, StoreError> {
        Ok(Vec::new())
    }

    async fn spaces(&self, _: &[SpaceId]) -> Result<Vec<Space>, StoreError> {
        Ok(Vec::new())
    }

    async fn collection_space(&self, _: CollectionId) -> Result<Option<SpaceId>, StoreError> {
        Ok(None)
    }

    async fn group_space(&self, _: GroupId) -> Result<Option<SpaceId>, StoreError> {
        Ok(None)
    }

    async fn key_copies(&self, _: SpaceId, _: UserId) -> Result<Vec<KeyCopy>, StoreError> {
        Ok(Vec::new())
    }

    async fn holders(&self, _: SpaceId) -> Result<Vec<(CollectionId, UserId)>, StoreError> {
        Ok(Vec::new())
    }

    async fn space_items(&self, _: SpaceId) -> Result<Vec<SpaceItemInfo>, StoreError> {
        Ok(Vec::new())
    }

    async fn item_collections(
        &self,
        _: &[ItemId],
    ) -> Result<Vec<(ItemId, CollectionId)>, StoreError> {
        Ok(Vec::new())
    }

    async fn create(&self, _: SpaceChanges) -> Result<(), StoreError> {
        Err(StoreError::NotFound)
    }

    async fn apply(&self, _: SpaceChanges) -> Result<(), StoreError> {
        Err(StoreError::NotFound)
    }

    async fn put_item(&self, _: UserId, _: ItemDraft, _: CollectionId) -> Result<Item, StoreError> {
        Err(StoreError::NotFound)
    }

    async fn require_sso_of(&self, _: &[SpaceId]) -> Result<Vec<SpaceId>, StoreError> {
        Ok(Vec::new())
    }

    async fn set_require_sso(&self, _: SpaceId, _: bool) -> Result<(), StoreError> {
        Err(StoreError::NotFound)
    }

    async fn put_items(
        &self,
        _: UserId,
        _: Vec<(ItemDraft, Option<CollectionId>)>,
    ) -> Result<Vec<Item>, StoreError> {
        Err(StoreError::NotFound)
    }

    async fn replace_keys(&self, _: KeyReplacement) -> Result<Vec<Item>, StoreError> {
        Err(StoreError::NotFound)
    }
}

// ---------------------------------------------------------------------------------------------
// A client's side of registration and sign-in, with real OPAQUE.

/// The password input OPAQUE takes: a 32-byte master key (docs/crypto.md).
pub(crate) const PASSWORD: [u8; 32] = [5u8; 32];

/// The `sig1` key behind every fake account's bundle.
pub(crate) fn bundle_key() -> kemlock_crypto::sig1::SigningKey {
    kemlock_crypto::sig1::SigningKey::from_bytes(&[0x5a; 64])
}

/// A public-key bundle for `user` with docs/crypto.md's layout, `signing`'s public key and a
/// filler exchange key, and the signature `signing` makes of it (the server checks it).
pub(crate) fn signed_bundle(
    user: UserId,
    signing: &kemlock_crypto::sig1::SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let bundle = kemlock_crypto::bundle::Bundle {
        account_id: *user.as_bytes(),
        key_version: FIRST_KEY_VERSION,
        kx1_public: kemlock_crypto::kx1::PublicKey::from_bytes(&[0x42; 1600]).expect("a length"),
        sig_public: signing.public_key().expect("a public key").into(),
    };
    let signature = bundle.sign(signing).expect("the bundle signs");
    (bundle.to_bytes(), signature)
}

/// A signed public-key bundle for `user`; see [`bundle_signature`] for its signature.
pub(crate) fn bundle(user: UserId) -> Vec<u8> {
    signed_bundle(user, &bundle_key()).0
}

/// [`bundle`] and its signature, for a registration.
pub(crate) fn bundle_and_signature(user: UserId) -> (Vec<u8>, Vec<u8>) {
    (bundle(user), bundle_signature(user))
}

/// The signature of [`bundle`]`(user)`. ML-DSA signing may be hedged, so the first one made for a
/// user is kept: a test that sends it and reads it back sees the same bytes.
pub(crate) fn bundle_signature(user: UserId) -> Vec<u8> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static SIGNATURES: OnceLock<Mutex<HashMap<[u8; 16], Vec<u8>>>> = OnceLock::new();
    let mut known = SIGNATURES
        .get_or_init(Mutex::default)
        .lock()
        .expect("no test panics holding this");
    known
        .entry(*user.as_bytes())
        .or_insert_with(|| signed_bundle(user, &bundle_key()).1)
        .clone()
}

pub(crate) fn register_input(
    user: UserId,
    email: &str,
    upload: Vec<u8>,
    setup_grant: Option<String>,
) -> RegisterInput {
    RegisterInput {
        user,
        email: email.to_owned(),
        name: Some("Test Person".to_owned()),
        upload,
        kdf: KdfParams::new_account([4u8; 16]),
        public_bundle: bundle(user),
        bundle_signature: bundle_signature(user),
        sealed_private_keys: vec![0x22; 64],
        wrapped_root_key: vec![0x33; WRAPPED_ROOT_KEY_LEN],
        setup_grant,
        secret_key_version: 0,
        opaque_epoch: None,
        sealed_secret_key: None,
    }
}

/// Registers `email` with [`PASSWORD`] through both registration messages.
pub(crate) async fn register_account(
    world: &World,
    email: &str,
    setup_grant: Option<String>,
) -> Result<Registered, kemlock_app::AppError> {
    let (state, request) =
        kemlock_crypto::opaque::client_registration_start(&PASSWORD).expect("client start");
    let response = world
        .register()
        .start(RegisterStartInput {
            email: email.to_owned(),
            request,
            setup_grant: setup_grant.clone(),
        })
        .await?;
    let (upload, _export_key) =
        kemlock_crypto::opaque::client_registration_finish(state, &PASSWORD, &response)
            .expect("client finish");
    world
        .register()
        .finish(register_input(UserId::random(), email, upload, setup_grant))
        .await
}

pub(crate) fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        id: None,
        name: name.to_owned(),
        kind: DeviceKind::KemlockAndroid,
        client_features: None,
    }
}

/// Both OPAQUE login messages of a client with `password`: the server's sealed login state and
/// the client's finalization, ready for `SignIn::finish`.
pub(crate) async fn login_messages(
    world: &World,
    email: &str,
    password: &[u8],
    jkt: &str,
) -> Result<(Vec<u8>, Vec<u8>), kemlock_app::AppError> {
    let (state, request) =
        kemlock_crypto::opaque::client_login_start(password).expect("client login start");
    let started = world
        .sign_in()
        .start(OpaqueStartInput {
            email: email.to_owned(),
            request,
            jkt: jkt.to_owned(),
        })
        .await?;
    let (finalization, _session_key, _export_key) =
        kemlock_crypto::opaque::client_login_finish(state, password, &started.response)
            .expect("client login finish");
    Ok((started.login_state, finalization))
}

/// Runs both OPAQUE login messages with `password` and returns the server's answer to the last.
pub(crate) async fn sign_in_with(
    world: &World,
    email: &str,
    password: &[u8],
    device: DeviceInfo,
    jkt: &str,
) -> Result<SignedIn, kemlock_app::AppError> {
    sign_in_listing_with(
        world,
        StepFilter::everything(),
        email,
        password,
        device,
        jkt,
    )
    .await
}

/// [`sign_in_with`] for a server that lists only the second-step methods `steps` lets through.
pub(crate) async fn sign_in_listing_with(
    world: &World,
    steps: StepFilter,
    email: &str,
    password: &[u8],
    device: DeviceInfo,
    jkt: &str,
) -> Result<SignedIn, kemlock_app::AppError> {
    let (login_state, finalization) = login_messages(world, email, password, jkt).await?;
    world
        .sign_in_listing(steps)
        .finish(OpaqueFinishInput {
            email: email.to_owned(),
            login_state,
            finalization,
            device,
            jkt: jkt.to_owned(),
        })
        .await
}

/// A current TOTP code for the user's stored secret.
pub(crate) fn totp_code(world: &World, user: UserId) -> String {
    let row = world
        .store
        .two_factor_of(user)
        .into_iter()
        .find(|t| t.method == TwoFactorMethod::Totp)
        .expect("the user has a TOTP enrolment");
    // Sealed to the account, or the old way under the bare purpose, as a test may leave it.
    let secret = kemlock_app::sealed::open_bound(&world.seal, "totp", user, &row.sealed_secret)
        .expect("the secret opens")
        .value;
    kemlock_crypto::totp::code_at(&secret, unix(world.env.now()))
}

/// Registers an ordinary account (signups must be on) and returns its id.
pub(crate) async fn make_user(world: &World, email: &str) -> UserId {
    register_account(world, email, None)
        .await
        .expect("registration succeeds")
        .user
}

/// An actor for `user` on a made-up device.
pub(crate) fn actor(user: UserId) -> Actor {
    Actor {
        user,
        device: DeviceId::random(),
        admin: false,
    }
}

/// A sealed-looking value of `len` bytes.
pub(crate) fn filler(len: usize, byte: u8) -> Vec<u8> {
    vec![byte; len]
}

pub(crate) fn write(
    owner: UserId,
    id: ItemId,
    expected: Option<u64>,
    revision: u64,
) -> kemlock_domain::ItemWrite {
    kemlock_domain::ItemWrite {
        id,
        owner: Owner::User(owner),
        kind: kemlock_domain::ItemKind::try_from("login".to_owned()).expect("a valid kind"),
        format: kemlock_domain::ItemFormat::Kem1,
        expected: expected.map(kemlock_domain::Revision),
        revision: kemlock_domain::Revision(revision),
        key_version: 1,
        sealed: Some(kemlock_domain::Sealed {
            ciphertext: filler(64, 0xaa),
            item_key: filler(kemlock_domain::item::ITEM_KEY_LEN, 0xbb),
        }),
        signature: None,
    }
}

pub(crate) fn delete(
    owner: UserId,
    id: ItemId,
    expected: u64,
    revision: u64,
) -> kemlock_domain::ItemWrite {
    kemlock_domain::ItemWrite {
        sealed: None,
        ..write(owner, id, Some(expected), revision)
    }
}

impl MembershipFacts for FakeStore {
    async fn spaces_of(&self, user: UserId) -> Result<Vec<SpaceMembership>, StoreError> {
        Ok(self
            .lock()
            .memberships
            .get(&user)
            .cloned()
            .unwrap_or_default())
    }
}

impl SsoSettingsRepo for FakeStore {
    async fn sso_settings(&self) -> Result<Option<SsoSettings>, StoreError> {
        Ok(self.lock().sso_settings.clone())
    }

    async fn put_sso_settings(&self, settings: &SsoSettings) -> Result<(), StoreError> {
        self.lock().sso_settings = Some(settings.clone());
        Ok(())
    }
}

impl VerifiedDomainRepo for FakeStore {
    async fn domain_claim(&self, domain: &str) -> Result<Option<VerifiedDomain>, StoreError> {
        Ok(self.lock().domains.get(domain).cloned())
    }

    async fn domain_claims(&self) -> Result<Vec<VerifiedDomain>, StoreError> {
        Ok(self.lock().domains.values().cloned().collect())
    }

    async fn put_domain_claim(&self, claim: &VerifiedDomain) -> Result<(), StoreError> {
        self.lock()
            .domains
            .insert(claim.domain.clone(), claim.clone());
        Ok(())
    }

    async fn update_domain_claim(&self, claim: &VerifiedDomain) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        match inner.domains.get_mut(&claim.domain) {
            Some(stored) if stored.token == claim.token => {
                stored.verified_at = claim.verified_at;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn domain_proof_missing_since(
        &self,
        token: &str,
    ) -> Result<Option<time::OffsetDateTime>, StoreError> {
        Ok(self.lock().proofs_missing.get(token).copied())
    }

    async fn set_domain_proof_missing_since(
        &self,
        token: &str,
        since: Option<time::OffsetDateTime>,
    ) -> Result<(), StoreError> {
        let mut inner = self.lock();
        match since {
            Some(since) => inner.proofs_missing.insert(token.to_owned(), since),
            None => inner.proofs_missing.remove(token),
        };
        Ok(())
    }

    async fn remove_domain_claim(&self, domain: &str) -> Result<(), StoreError> {
        self.lock().domains.remove(domain);
        Ok(())
    }
}

impl FakeStore {
    /// The value saved under `key` in the `settings` table.
    pub(crate) fn saved_setting(&self, key: &str) -> Option<String> {
        self.lock().settings.get(key).cloned()
    }
}

impl kemlock_app::admin::SettingsRepo for FakeStore {
    async fn settings_with_prefix(
        &self,
        prefix: &str,
    ) -> Result<Vec<(String, String)>, StoreError> {
        Ok(self
            .lock()
            .settings
            .iter()
            .filter(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }

    async fn put_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.lock()
            .settings
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    async fn delete_setting(&self, key: &str) -> Result<(), StoreError> {
        self.lock().settings.remove(key);
        Ok(())
    }
}

/// One address's unfinished password sign-ins, as `sign_in_starts` keeps them.
#[derive(Clone, Copy, Debug, Default)]
struct Starts {
    user: Option<UserId>,
    window_start: i64,
    count: i64,
    alerted_at: Option<i64>,
}

impl kemlock_app::second_step_guard::SecondStepGuard for FakeStore {
    async fn reserve_second_step(
        &self,
        user: UserId,
        now: i64,
        limit: u32,
        window_secs: i64,
    ) -> Result<kemlock_app::second_step_guard::Reservation, StoreError> {
        let mut g = self.lock();
        let before = g.second_step.get(&user).copied().unwrap_or_default();
        let (after, reservation) = before.reserve(now, limit, window_secs);
        g.second_step.insert(user, after);
        Ok(reservation)
    }

    async fn clear_second_step(&self, user: UserId) -> Result<(), StoreError> {
        self.lock().second_step.remove(&user);
        Ok(())
    }

    async fn reserve_step_up(
        &self,
        user: UserId,
        now: i64,
        limit: u32,
        window_secs: i64,
    ) -> Result<kemlock_app::second_step_guard::Reservation, StoreError> {
        let mut g = self.lock();
        let before = g.step_up.get(&user).copied().unwrap_or_default();
        let (after, reservation) = before.reserve(now, limit, window_secs);
        g.step_up.insert(user, after);
        Ok(reservation)
    }

    async fn clear_step_up(&self, user: UserId) -> Result<(), StoreError> {
        self.lock().step_up.remove(&user);
        Ok(())
    }

    async fn count_start(
        &self,
        subject: &str,
        user: Option<UserId>,
        now: i64,
        window_secs: i64,
    ) -> Result<i64, StoreError> {
        let mut g = self.lock();
        let starts = g.sign_in_starts.entry(subject.to_owned()).or_default();
        if starts.window_start <= now - window_secs {
            starts.window_start = now;
            starts.count = 0;
        }
        starts.user = user;
        starts.count += 1;
        Ok(starts.count)
    }

    async fn finish_start(&self, subject: &str) -> Result<(), StoreError> {
        if let Some(starts) = self.lock().sign_in_starts.get_mut(subject) {
            starts.count = (starts.count - 1).max(0);
        }
        Ok(())
    }

    async fn take_start_alerts(
        &self,
        ceiling: i64,
        now: i64,
        window_secs: i64,
    ) -> Result<Vec<UserId>, StoreError> {
        let mut told = Vec::new();
        for starts in self.lock().sign_in_starts.values_mut() {
            let fresh = starts.window_start > now - window_secs;
            let untold = starts.alerted_at.is_none_or(|at| at <= now - window_secs);
            if fresh
                && untold
                && starts.count > ceiling
                && let Some(user) = starts.user
            {
                starts.alerted_at = Some(now);
                told.push(user);
            }
        }
        Ok(told)
    }
}
