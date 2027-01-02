//! `GET /kem/v1/live`: a WebSocket that sends `{"type":"sync"}` when one of the account's items
//! changed, or `{"type":"agent_wake"}` for authenticated `agent-runner` tokens (`docs/agent-access.md`
//! §6.4).
//!
//! Uses per-`Owner` and per-`RunnerId` sharded channels for O(1) fanout (zero `Lagged` thundering
//! herds), sends 30-second server Ping frames to keep reverse-proxy connections alive, and
//! push-invalidates revoked runners immediately without waiting for periodic DB polling.

use axum::extract::Request;
use axum::extract::ws::{Message, WebSocket};
use axum::http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use kemlock_app::notices::Notices;
use kemlock_app::ports::Notifier;
use kemlock_app::push::{FanoutEvent, Nudge};
use kemlock_domain::{ChangeId, Owner, RunnerId, UserId};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, broadcast, mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use uuid::Uuid;

/// Handle inserted into HTTP request extensions by the server's TCP listener allowing an
/// authenticated, admitted `/kem/v1/live` WebSocket upgrade to release its pre-auth per-IP TCP
/// permit (while retaining its global connection permit until close).
#[derive(Clone)]
pub struct IpPermitReleaser(Arc<dyn Fn() + Send + Sync>);

impl std::fmt::Debug for IpPermitReleaser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpPermitReleaser").finish_non_exhaustive()
    }
}

impl IpPermitReleaser {
    pub fn new(release: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(release))
    }

    pub fn release(&self) {
        (self.0)();
    }
}

/// The text frame sent for a vault/account nudge.
pub const SYNC_FRAME: &str = r#"{"type":"sync"}"#;

/// The text frame sent to an authenticated `agent-runner` when a release, control, approver update,
/// or manifest is ready.
pub const RUNNER_WAKE_FRAME: &str = r#"{"type":"agent_wake"}"#;

/// The subprotocol a web page opens the socket with, and the one the server answers.
pub const PAGE_PROTOCOL: &str = "kemlock-live";

/// What a page puts before its access token and its DPoP proof, each offered as a subprotocol.
const PAGE_ACCESS: &str = "kemlock-access.";
const PAGE_PROOF: &str = "kemlock-proof.";

/// How often the server sends a WebSocket Ping frame so reverse proxies (nginx, HAProxy) keep idle
/// live connections open (`docs/agent-access.md` §6.4).
pub const PING_EVERY: Duration = Duration::from_secs(30);

/// The credentials a page offered among its subprotocols, as the headers every other client sends.
fn page_headers(headers: &HeaderMap) -> Option<(HeaderValue, HeaderValue)> {
    let mut access = None;
    let mut proof = None;
    for value in headers.get_all(SEC_WEBSOCKET_PROTOCOL) {
        for offered in value.to_str().ok()?.split(',').map(str::trim) {
            if let Some(token) = offered.strip_prefix(PAGE_ACCESS) {
                access = Some(HeaderValue::from_str(&format!("DPoP {token}")).ok()?);
            } else if let Some(token) = offered.strip_prefix(PAGE_PROOF) {
                proof = Some(HeaderValue::from_str(token).ok()?);
            }
        }
    }
    let (mut access, mut proof) = (access?, proof?);
    access.set_sensitive(true);
    proof.set_sensitive(true);
    Some((access, proof))
}

/// Lets a web page authenticate its socket. A page can't set a header on a WebSocket, only the
/// subprotocols it offers, so it offers its access token and DPoP proof there. They become the
/// headers the request is then checked by, like any other. A request that has either header
/// already is left as it came.
pub(crate) async fn page_credentials(mut request: Request, next: Next) -> Response {
    let headers = request.headers_mut();
    if !headers.contains_key(AUTHORIZATION)
        && !headers.contains_key("dpop")
        && let Some((access, proof)) = page_headers(headers)
    {
        headers.insert(AUTHORIZATION, access);
        headers.insert("dpop", proof);
    }
    next.run(request).await
}

/// What the broadcast of [`LiveHub::subscribe`] says when every socket should sync (a replica lost
/// its link to the others and can't know what it missed). Only that broadcast reads it: a nudge
/// for this owner reaches this owner's sockets and no others.
const EVERYONE: Owner = Owner::User(UserId(Uuid::nil()));

/// The most sockets one account may hold open at once on a replica.
pub const MAX_SOCKETS_PER_ACCOUNT: usize = 16;

/// The most live sockets one paired `agent-runner` may hold open at once (§6.4).
pub const MAX_SOCKETS_PER_RUNNER: usize = kemlock_domain::agents::MAX_SOCKETS_PER_RUNNER;

/// How many sockets each account and each runner holds open on this replica.
#[derive(Debug, Default)]
pub struct LiveSockets {
    open: Arc<Mutex<HashMap<UserId, usize>>>,
    runners: Arc<Mutex<HashMap<RunnerId, usize>>>,
}

impl LiveSockets {
    /// A place for one more socket of `user`, or `None` when it holds `cap` already.
    pub fn admit(&self, user: UserId, cap: usize) -> Option<SocketSlot> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let held = open.entry(user).or_insert(0);
        if *held >= cap {
            return None;
        }
        *held += 1;
        Some(SocketSlot {
            open: Arc::clone(&self.open),
            user,
        })
    }

    /// How many sockets `user` holds open.
    pub fn held(&self, user: UserId) -> usize {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.get(&user).copied().unwrap_or(0)
    }

    /// A place for one more socket of `runner`, or `None` when it holds `cap` already.
    pub fn admit_runner(&self, runner: RunnerId, cap: usize) -> Option<RunnerSocketSlot> {
        let mut open = self.runners.lock().unwrap_or_else(PoisonError::into_inner);
        let held = open.entry(runner).or_insert(0);
        if *held >= cap {
            return None;
        }
        *held += 1;
        Some(RunnerSocketSlot {
            open: Arc::clone(&self.runners),
            runner,
        })
    }

    /// How many sockets `runner` holds open.
    pub fn held_runner(&self, runner: RunnerId) -> usize {
        let open = self.runners.lock().unwrap_or_else(PoisonError::into_inner);
        open.get(&runner).copied().unwrap_or(0)
    }
}

/// One open account socket's place in [`LiveSockets`]. Dropping it frees the place.
#[derive(Debug)]
pub struct SocketSlot {
    open: Arc<Mutex<HashMap<UserId, usize>>>,
    user: UserId,
}

impl Drop for SocketSlot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = open.get_mut(&self.user) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                open.remove(&self.user);
            }
        }
    }
}

/// One open runner socket's place in [`LiveSockets`]. Dropping it frees the place.
#[derive(Debug)]
pub struct RunnerSocketSlot {
    open: Arc<Mutex<HashMap<RunnerId, usize>>>,
    runner: RunnerId,
}

impl Drop for RunnerSocketSlot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = open.get_mut(&self.runner) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                open.remove(&self.runner);
            }
        }
    }
}

/// Signal delivered over a runner's sharded live channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunnerWake {
    /// A release, control, approver update, or manifest is ready to fetch.
    Wake,
    /// The runner (or its account) was revoked/rotated: terminate the WebSocket immediately.
    Revoked,
}

#[derive(Debug)]
struct RunnerSub {
    id: u64,
    user: UserId,
    wake: Arc<Notify>,
    revoked: watch::Sender<bool>,
}

/// Where a commit's nudge goes when it isn't delivered locally.
type Outbound = Arc<dyn Fn(Owner, Nudge) + Send + Sync>;
/// Where Agent Access cross-replica events go when not delivered locally.
type AgentOutbound = Arc<dyn Fn(FanoutEvent) + Send + Sync>;

type OwnerWaiter = (u64, mpsc::Sender<()>);

#[derive(Debug)]
struct Shards {
    next_id: AtomicU64,
    owners: Mutex<HashMap<Owner, Vec<OwnerWaiter>>>,
    /// Lock ordering invariant: always lock `runners` before `user_runners`.
    runners: Mutex<HashMap<RunnerId, Vec<RunnerSub>>>,
    /// Secondary index mapping each user to their connected runners for O(user's runners)
    /// revocation without scanning every runner on the replica.
    user_runners: Mutex<HashMap<UserId, HashSet<RunnerId>>>,
    everyone: broadcast::Sender<()>,
    /// Legacy broadcast channel retained only for callers of [`LiveHub::subscribe`].
    legacy: broadcast::Sender<Owner>,
}

/// Fans nudges out to open account and runner WebSockets in O(1) via sharded channels. Cheap to
/// clone.
#[derive(Clone)]
pub struct LiveHub {
    shards: Arc<Shards>,
    notices: Notices,
    outbound: Option<Outbound>,
    agent_outbound: Option<AgentOutbound>,
}

impl std::fmt::Debug for LiveHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveHub")
            .field("outbound", &self.outbound.is_some())
            .field("agent_outbound", &self.agent_outbound.is_some())
            .field("notices", &self.notices)
            .finish_non_exhaustive()
    }
}

impl Default for LiveHub {
    fn default() -> Self {
        LiveHub::new()
    }
}

/// Subscription handle for one account WebSocket, sharded by each `Owner` it follows.
#[derive(Debug)]
pub struct OwnerSubscription {
    shards: Arc<Shards>,
    id: u64,
    owners: Vec<Owner>,
    tx: mpsc::Sender<()>,
    rx: mpsc::Receiver<()>,
    everyone: broadcast::Receiver<()>,
}

impl OwnerSubscription {
    /// Waits for either a sharded owner nudge or a global `nudge_all` wake.
    pub async fn recv(&mut self) -> Option<()> {
        tokio::select! {
            res = self.rx.recv() => res,
            all = self.everyone.recv() => match all {
                Ok(()) | Err(broadcast::error::RecvError::Lagged(_)) => Some(()),
                Err(broadcast::error::RecvError::Closed) => None,
            },
        }
    }

    /// Replaces the set of owners this socket follows (e.g. after space membership changes).
    pub fn set_owners(&mut self, next: Vec<Owner>) {
        if self.owners == next {
            return;
        }
        let mut map = self
            .shards
            .owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for old in &self.owners {
            if !next.contains(old)
                && let Some(list) = map.get_mut(old)
            {
                list.retain(|(id, _)| *id != self.id);
                if list.is_empty() {
                    map.remove(old);
                }
            }
        }
        for owner in &next {
            if !self.owners.contains(owner) {
                map.entry(*owner)
                    .or_default()
                    .push((self.id, self.tx.clone()));
            }
        }
        self.owners = next;
    }
}

impl Drop for OwnerSubscription {
    fn drop(&mut self) {
        let mut map = self
            .shards
            .owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for owner in &self.owners {
            if let Some(list) = map.get_mut(owner) {
                list.retain(|(id, _)| *id != self.id);
                if list.is_empty() {
                    map.remove(owner);
                }
            }
        }
    }
}

/// Subscription handle for one `agent-runner` WebSocket, scoped strictly to that `runner_id`.
/// Uses a lossless coalescing [`Notify`] for wakes and a prioritized [`watch::Receiver`] for
/// revocation so a burst of wakes can never starve or drop `Revoked`.
#[derive(Debug)]
pub struct RunnerSubscription {
    shards: Arc<Shards>,
    id: u64,
    runner_id: RunnerId,
    user: UserId,
    wake: Arc<Notify>,
    revoked: watch::Receiver<bool>,
}

impl RunnerSubscription {
    pub async fn recv(&mut self) -> Option<RunnerWake> {
        if *self.revoked.borrow() {
            return Some(RunnerWake::Revoked);
        }
        tokio::select! {
            biased;
            changed = self.revoked.changed() => {
                let _ = changed;
                Some(RunnerWake::Revoked)
            }
            () = self.wake.notified() => {
                if *self.revoked.borrow() {
                    Some(RunnerWake::Revoked)
                } else {
                    Some(RunnerWake::Wake)
                }
            }
        }
    }
}

impl Drop for RunnerSubscription {
    fn drop(&mut self) {
        let mut map = self
            .shards
            .runners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let removed_runner = if let Some(list) = map.get_mut(&self.runner_id) {
            list.retain(|sub| sub.id != self.id);
            if list.is_empty() {
                map.remove(&self.runner_id);
                true
            } else {
                false
            }
        } else {
            false
        };
        if removed_runner {
            let mut by_user = self
                .shards
                .user_runners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(set) = by_user.get_mut(&self.user) {
                set.remove(&self.runner_id);
                if set.is_empty() {
                    by_user.remove(&self.user);
                }
            }
        }
    }
}

impl LiveHub {
    pub fn new() -> Self {
        let (everyone, _) = broadcast::channel(16);
        let (legacy, _) = broadcast::channel(256);
        LiveHub {
            shards: Arc::new(Shards {
                next_id: AtomicU64::new(1),
                owners: Mutex::new(HashMap::new()),
                runners: Mutex::new(HashMap::new()),
                user_runners: Mutex::new(HashMap::new()),
                everyone,
                legacy,
            }),
            notices: Notices::logging(),
            outbound: None,
            agent_outbound: None,
        }
    }

    /// Sends a commit's nudge to `outbound` instead of straight to this hub's sockets.
    #[must_use]
    pub fn with_outbound(
        mut self,
        outbound: impl Fn(Owner, Nudge) + Send + Sync + 'static,
    ) -> Self {
        self.outbound = Some(Arc::new(outbound));
        self
    }

    /// Sends Agent Access cross-replica events (runner wakes/revocations and WS-only user wakes)
    /// to `outbound` instead of straight to this hub's sockets.
    #[must_use]
    pub fn with_agent_outbound(
        mut self,
        outbound: impl Fn(FanoutEvent) + Send + Sync + 'static,
    ) -> Self {
        self.agent_outbound = Some(Arc::new(outbound));
        self
    }

    /// Sets the sender of the emails the use cases raise (approval requests, emergency access).
    #[must_use]
    pub fn with_notices(mut self, notices: Notices) -> Self {
        self.notices = notices;
        self
    }

    /// The sender of the emails the use cases raise. Its nudges go to this hub.
    pub fn notices(&self) -> Notices {
        let hub = self.clone();
        self.notices
            .clone()
            .with_nudge(move |user, nudge| hub.wake_for(Owner::User(user), nudge))
    }

    /// Nudges every socket of `owner` on this replica in O(1) time.
    pub fn nudge(&self, owner: Owner) {
        if self.shards.legacy.receiver_count() > 0 {
            let _ = self.shards.legacy.send(owner);
        }
        let mut map = self
            .shards
            .owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = map.get_mut(&owner) {
            list.retain(|(_, tx)| match tx.try_send(()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(())) => true,
                Err(mpsc::error::TrySendError::Closed(())) => false,
            });
            if list.is_empty() {
                map.remove(&owner);
            }
        }
    }

    /// Tells `owner`'s devices to sync, as a commit does: through the outbound fan-out and push
    /// when there is one, else to this hub's own sockets.
    pub fn wake(&self, owner: Owner) {
        self.wake_for(owner, Nudge::Sync);
    }

    /// [`wake`](Self::wake), saying what for.
    pub fn wake_for(&self, owner: Owner, nudge: Nudge) {
        match &self.outbound {
            Some(outbound) => outbound(owner, nudge),
            None => self.nudge(owner),
        }
    }

    /// Nudges every open account socket on this replica (never wakes unrelated runner channels).
    pub fn nudge_all(&self) {
        if self.shards.legacy.receiver_count() > 0 {
            let _ = self.shards.legacy.send(EVERYONE);
        }
        let _ = self.shards.everyone.send(());
    }

    /// Subscribes an account socket to a set of owners via sharded channels (O(1) delivery).
    pub fn subscribe_owners(&self, owners: Vec<Owner>) -> OwnerSubscription {
        let id = self.shards.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(8);
        let mut unique = Vec::with_capacity(owners.len());
        for owner in owners {
            if !unique.contains(&owner) {
                unique.push(owner);
            }
        }
        {
            let mut map = self
                .shards
                .owners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for owner in &unique {
                map.entry(*owner).or_default().push((id, tx.clone()));
            }
        }
        OwnerSubscription {
            shards: Arc::clone(&self.shards),
            id,
            owners: unique,
            tx,
            rx,
            everyone: self.shards.everyone.subscribe(),
        }
    }

    /// Subscribes a runner socket strictly to wakes/revocations for `runner_id`.
    pub fn subscribe_runner(&self, runner_id: RunnerId, user: UserId) -> RunnerSubscription {
        let id = self.shards.next_id.fetch_add(1, Ordering::Relaxed);
        let wake = Arc::new(Notify::new());
        let (revoked_tx, revoked_rx) = watch::channel(false);
        {
            let mut map = self
                .shards
                .runners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            map.entry(runner_id).or_default().push(RunnerSub {
                id,
                user,
                wake: Arc::clone(&wake),
                revoked: revoked_tx,
            });
            let mut by_user = self
                .shards
                .user_runners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            by_user.entry(user).or_default().insert(runner_id);
        }
        RunnerSubscription {
            shards: Arc::clone(&self.shards),
            id,
            runner_id,
            user,
            wake,
            revoked: revoked_rx,
        }
    }

    /// Nudges `user`'s open phone WebSockets across every replica without entering the 1-second
    /// `sync` push dispatcher (used for Agent Access events that use the dedicated fast-path push).
    pub fn nudge_user_ws(&self, user: UserId) {
        match &self.agent_outbound {
            Some(outbound) => outbound(FanoutEvent::UserWs(user)),
            None => self.nudge(Owner::User(user)),
        }
    }

    /// Wakes every open socket for `runner_id` on this replica only (called by cross-replica fanout).
    pub fn deliver_runner_wake(&self, runner_id: RunnerId) {
        let mut map = self
            .shards
            .runners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(list) = map.get_mut(&runner_id) {
            list.retain(|sub| !sub.revoked.is_closed());
            for sub in list.iter() {
                sub.wake.notify_one();
            }
            if list.is_empty() {
                map.remove(&runner_id);
            }
        }
    }

    /// Immediately push-invalidates every open WebSocket of `runner_id` on this replica only.
    pub fn deliver_runner_revoke(&self, runner_id: RunnerId) {
        let removed = {
            let mut map = self
                .shards
                .runners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let removed = map.remove(&runner_id);
            // A runner's sockets are all of one user.
            if let Some(sub) = removed.as_ref().and_then(|list| list.first()) {
                let mut by_user = self
                    .shards
                    .user_runners
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(set) = by_user.get_mut(&sub.user) {
                    set.remove(&runner_id);
                    if set.is_empty() {
                        by_user.remove(&sub.user);
                    }
                }
            }
            removed
        };
        if let Some(list) = removed {
            for sub in list {
                let _ = sub.revoked.send(true);
            }
        }
    }

    /// Immediately push-invalidates every open runner WebSocket belonging to `user` on this replica
    /// in O(user's runners) time via the `user_runners` index.
    pub fn deliver_user_runners_revoke(&self, user: UserId) {
        let mut evicted = Vec::new();
        {
            let mut map = self
                .shards
                .runners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let runner_ids = {
                let mut by_user = self
                    .shards
                    .user_runners
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                by_user.remove(&user)
            };
            if let Some(runner_ids) = runner_ids {
                for runner_id in runner_ids {
                    if let Some(list) = map.remove(&runner_id) {
                        evicted.extend(list);
                    }
                }
            }
        }
        for sub in evicted {
            let _ = sub.revoked.send(true);
        }
    }

    /// Wakes every open socket for `runner_id` across every replica (via fanout when configured,
    /// else locally in O(1)).
    pub fn wake_runner(&self, runner_id: RunnerId) {
        match &self.agent_outbound {
            Some(outbound) => outbound(FanoutEvent::RunnerWake(runner_id)),
            None => self.deliver_runner_wake(runner_id),
        }
    }

    /// Immediately push-invalidates every open WebSocket of `runner_id` across every replica.
    pub fn revoke_runner(&self, runner_id: RunnerId) {
        match &self.agent_outbound {
            Some(outbound) => outbound(FanoutEvent::RunnerRevoke(runner_id)),
            None => self.deliver_runner_revoke(runner_id),
        }
    }

    /// Immediately push-invalidates every open runner WebSocket belonging to `user` across every
    /// replica (e.g. on `POST /kem/v1/agents/disable`, `POST /kem/v1/account/rotation`, admin
    /// disable, or account erasure).
    pub fn revoke_user_runners(&self, user: UserId) {
        match &self.agent_outbound {
            Some(outbound) => outbound(FanoutEvent::UserRunnersRevoke(user)),
            None => self.deliver_user_runners_revoke(user),
        }
    }

    /// Legacy broadcast receiver for tests inspecting global nudges.
    pub fn subscribe(&self) -> broadcast::Receiver<Owner> {
        self.shards.legacy.subscribe()
    }
}

impl Notifier for LiveHub {
    async fn sync_now(&self, owner: Owner, _change: ChangeId) {
        self.wake(owner);
    }
}

/// Replaces the owners a socket follows with what `current_owners` gives now.
async fn refresh_owners<G, Own>(sub: &mut OwnerSubscription, current_owners: &mut G)
where
    G: FnMut() -> Own + Send,
    Own: Future<Output = Option<Vec<Owner>>> + Send,
{
    if let Some(now) = current_owners().await {
        sub.set_owners(now);
    }
}

/// How often an open socket checks that its session is still good.
pub const RECHECK_EVERY: Duration = Duration::from_secs(60);

/// The most a frame or message from the client may hold, in bytes.
pub const MAX_CLIENT_MESSAGE_BYTES: usize = 4 * 1024;

/// Whether a frame is only a ping or a pong: all a client may send besides a close.
fn is_control(message: &Message) -> bool {
    matches!(message, Message::Ping(_) | Message::Pong(_))
}

/// How long a socket opened with a token that expires at `expires_at` (Unix seconds) may stay
/// open at `now`; zero when the token is already past it.
pub fn until_expiry(expires_at: i64, now: i64) -> Duration {
    Duration::from_secs(u64::try_from(expires_at.saturating_sub(now)).unwrap_or(0))
}

/// Serves one account WebSocket using O(1) sharded owner channels, 30s server Ping frames, and
/// half-open dead-peer detection (`awaiting_pong`).
pub async fn serve_socket<F, Fut, G, Own>(
    mut socket: WebSocket,
    hub: LiveHub,
    owners: Vec<Owner>,
    lifetime: Duration,
    mut still_valid: F,
    mut current_owners: G,
) where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = bool> + Send,
    G: FnMut() -> Own + Send,
    Own: Future<Output = Option<Vec<Owner>>> + Send,
{
    let mut sub = hub.subscribe_owners(owners);
    let expiry = tokio::time::sleep(lifetime);
    tokio::pin!(expiry);
    let mut recheck = tokio::time::interval_at(Instant::now() + RECHECK_EVERY, RECHECK_EVERY);
    recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ping = tokio::time::interval_at(Instant::now() + PING_EVERY, PING_EVERY);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut awaiting_pong = false;
    loop {
        tokio::select! {
            () = &mut expiry => break,
            _ = ping.tick() => {
                if awaiting_pong {
                    break;
                }
                awaiting_pong = true;
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            _ = recheck.tick() => {
                if !still_valid().await {
                    break;
                }
                refresh_owners(&mut sub, &mut current_owners).await;
            }
            nudge = sub.recv() => {
                match nudge {
                    Some(()) => {
                        if socket.send(Message::Text(SYNC_FRAME.into())).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_) | Ok(Message::Close(_))) => break,
                    Some(Ok(Message::Pong(_))) => {
                        awaiting_pong = false;
                    }
                    Some(Ok(message)) if is_control(&message) => {}
                    Some(Ok(_)) => break,
                }
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

/// Serves one authenticated `agent-runner` WebSocket on `/kem/v1/live`, scoped strictly to wakes
/// for `runner_id`, with 30s Ping frames, dead-peer detection, and instant push-revocation.
pub async fn serve_runner_socket<F, Fut>(
    mut socket: WebSocket,
    hub: LiveHub,
    runner_id: RunnerId,
    user: UserId,
    lifetime: Duration,
    mut still_valid: F,
) where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = bool> + Send,
{
    let mut sub = hub.subscribe_runner(runner_id, user);
    let expiry = tokio::time::sleep(lifetime);
    tokio::pin!(expiry);
    let mut recheck = tokio::time::interval_at(Instant::now() + RECHECK_EVERY, RECHECK_EVERY);
    recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ping = tokio::time::interval_at(Instant::now() + PING_EVERY, PING_EVERY);
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut awaiting_pong = false;
    loop {
        tokio::select! {
            () = &mut expiry => break,
            _ = ping.tick() => {
                if awaiting_pong {
                    break;
                }
                awaiting_pong = true;
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            _ = recheck.tick() => {
                if !still_valid().await {
                    break;
                }
            }
            signal = sub.recv() => {
                match signal {
                    Some(RunnerWake::Wake) => {
                        if socket.send(Message::Text(RUNNER_WAKE_FRAME.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(RunnerWake::Revoked) | None => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_) | Ok(Message::Close(_))) => break,
                    Some(Ok(Message::Pong(_))) => {
                        awaiting_pong = false;
                    }
                    Some(Ok(message)) if is_control(&message) => {}
                    Some(Ok(_)) => break,
                }
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_domain::{Hlc, ServerId, UserId};

    #[test]
    fn a_page_offers_its_credentials_as_subprotocols() {
        let offered = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(value));
            page_headers(&headers)
        };
        let (access, proof) =
            offered("kemlock-live, kemlock-access.a.b-c_d, kemlock-proof.x.y.z").expect("both");
        assert_eq!(access, "DPoP a.b-c_d");
        assert_eq!(proof, "x.y.z");
        assert!(access.is_sensitive() && proof.is_sensitive());
        assert!(offered("kemlock-live, kemlock-access.a").is_none());
        assert!(offered("kemlock-live, kemlock-proof.x").is_none());
        assert!(offered("kemlock-live").is_none());
        assert!(page_headers(&HeaderMap::new()).is_none());
    }

    fn change() -> ChangeId {
        ChangeId {
            origin: ServerId::random(),
            seq: 1,
            hlc: Hlc(1),
        }
    }

    #[tokio::test]
    async fn a_nudge_reaches_subscribers() {
        let hub = LiveHub::new();
        let mut rx = hub.subscribe();
        let owner = Owner::User(UserId::random());
        hub.sync_now(owner, change()).await;
        assert_eq!(rx.recv().await.expect("a nudge"), owner);
    }

    #[tokio::test]
    async fn sharded_owner_and_runner_channels_isolate_and_push_revoke() {
        let hub = LiveHub::new();
        let user_a = UserId::random();
        let user_b = UserId::random();
        let runner_a = RunnerId::random();
        let runner_b = RunnerId::random();

        let mut owner_sub = hub.subscribe_owners(vec![Owner::User(user_a)]);
        let mut runner_a_sub = hub.subscribe_runner(runner_a, user_a);
        let mut runner_b_sub = hub.subscribe_runner(runner_b, user_b);

        // Owner nudge reaches owner_sub only, never runners.
        hub.nudge(Owner::User(user_a));
        assert_eq!(owner_sub.recv().await, Some(()));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), runner_a_sub.recv())
                .await
                .is_err()
        );

        // Runner wake reaches only runner_a.
        hub.wake_runner(runner_a);
        assert_eq!(runner_a_sub.recv().await, Some(RunnerWake::Wake));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), runner_b_sub.recv())
                .await
                .is_err()
        );

        // Revoking user_a's runners pushes Revoked immediately to runner_a, not runner_b.
        hub.revoke_user_runners(user_a);
        assert_eq!(runner_a_sub.recv().await, Some(RunnerWake::Revoked));
        hub.wake_runner(runner_b);
        assert_eq!(runner_b_sub.recv().await, Some(RunnerWake::Wake));
    }

    #[tokio::test]
    async fn a_revoked_runner_leaves_its_users_list() {
        let hub = LiveHub::new();
        let user = UserId::random();
        let first = RunnerId::random();
        let second = RunnerId::random();
        let _first_sub = hub.subscribe_runner(first, user);
        let _second_sub = hub.subscribe_runner(second, user);
        let listed = |hub: &LiveHub| {
            hub.shards
                .user_runners
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&user)
                .cloned()
        };

        hub.revoke_runner(first);
        assert_eq!(listed(&hub), Some(HashSet::from([second])));
        hub.revoke_runner(second);
        assert_eq!(listed(&hub), None);
    }

    #[test]
    fn a_socket_lives_until_its_token_expires() {
        assert_eq!(until_expiry(1_000, 400), Duration::from_secs(600));
        assert_eq!(until_expiry(1_000, 1_000), Duration::ZERO);
        assert_eq!(until_expiry(1_000, 5_000), Duration::ZERO);
        assert_eq!(until_expiry(i64::MIN, i64::MAX), Duration::ZERO);
    }

    #[test]
    fn a_client_may_send_pings_and_pongs_and_nothing_else() {
        assert!(is_control(&Message::Ping(Vec::<u8>::new().into())));
        assert!(is_control(&Message::Pong(Vec::<u8>::new().into())));
        assert!(!is_control(&Message::Text("x".into())));
        assert!(!is_control(&Message::Binary(vec![1].into())));
        assert!(!is_control(&Message::Close(None)));
    }

    #[tokio::test]
    async fn a_removed_members_space_stops_nudging_their_socket_at_the_next_check() {
        let hub = LiveHub::new();
        let user = Owner::User(UserId::random());
        let space = Owner::Space(kemlock_domain::SpaceId::random());
        let mut sub = hub.subscribe_owners(vec![user, space]);

        hub.nudge(space);
        assert_eq!(sub.recv().await, Some(()));

        // Remove space membership.
        let mut now = move || async move { Some(vec![user]) };
        refresh_owners(&mut sub, &mut now).await;

        hub.nudge(space);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), sub.recv())
                .await
                .is_err(),
            "removed space no longer reaches the socket"
        );
        hub.nudge(user);
        assert_eq!(sub.recv().await, Some(()));
        hub.nudge_all();
        assert_eq!(sub.recv().await, Some(()));
    }

    #[test]
    fn an_account_and_runner_hold_only_so_many_sockets() {
        let sockets = LiveSockets::default();
        let ana = UserId::random();
        let bob = UserId::random();
        let slots: Vec<_> = (0..3)
            .map(|_| sockets.admit(ana, 3).expect("a place"))
            .collect();
        assert!(sockets.admit(ana, 3).is_none(), "the fourth is refused");
        assert_eq!(sockets.held(ana), 3);
        let _bobs = sockets.admit(bob, 3).expect("a place for another account");
        drop(slots);
        assert_eq!(sockets.held(ana), 0);
        assert!(sockets.admit(ana, 3).is_some());
        assert_eq!(sockets.held(bob), 1);

        let r1 = RunnerId::random();
        let _s1 = sockets
            .admit_runner(r1, MAX_SOCKETS_PER_RUNNER)
            .expect("slot 1");
        let _s2 = sockets
            .admit_runner(r1, MAX_SOCKETS_PER_RUNNER)
            .expect("slot 2");
        assert!(sockets.admit_runner(r1, MAX_SOCKETS_PER_RUNNER).is_none());
        assert_eq!(sockets.held_runner(r1), 2);
    }

    #[tokio::test]
    async fn a_nudge_with_nobody_listening_is_fine() {
        let hub = LiveHub::new();
        hub.sync_now(Owner::User(UserId::random()), change()).await;
    }

    #[tokio::test]
    async fn with_an_outbound_a_commit_goes_there_and_not_to_the_sockets() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hub = LiveHub::new().with_outbound({
            let seen = seen.clone();
            move |owner, nudge| seen.lock().expect("lock").push((owner, nudge))
        });
        let mut rx = hub.subscribe();
        let owner = Owner::User(UserId::random());
        hub.sync_now(owner, change()).await;
        assert_eq!(*seen.lock().expect("lock"), vec![(owner, Nudge::Sync)]);
        assert!(rx.try_recv().is_err(), "the sockets wait for the fan-out");
        hub.nudge(owner);
        assert_eq!(rx.recv().await.expect("a nudge"), owner);
    }

    #[tokio::test]
    async fn a_sign_in_request_goes_out_as_one_and_the_sockets_only_sync() {
        use kemlock_app::devices::DeviceNotices;

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let user = UserId::random();
        let expires_at = time::OffsetDateTime::UNIX_EPOCH;
        let out = LiveHub::new().with_outbound({
            let seen = seen.clone();
            move |owner, nudge| seen.lock().expect("lock").push((owner, nudge))
        });
        out.notices().nudge_approval(user, expires_at);
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![(Owner::User(user), Nudge::Approval { expires_at })]
        );
        let hub = LiveHub::new();
        let mut rx = hub.subscribe();
        hub.notices().nudge_approval(user, expires_at);
        assert_eq!(rx.recv().await.expect("a nudge"), Owner::User(user));
    }

    #[tokio::test]
    async fn a_nudge_for_everyone_reaches_every_subscriber() {
        let hub = LiveHub::new();
        let mut rx = hub.subscribe();
        hub.nudge_all();
        assert_eq!(rx.recv().await.expect("a nudge"), EVERYONE);
    }

    #[tokio::test]
    async fn a_nudge_for_one_owner_is_never_one_for_everyone() {
        let hub = LiveHub::new();
        let mut other = hub.subscribe_owners(vec![Owner::User(UserId::random())]);
        hub.nudge(Owner::User(UserId(Uuid::nil())));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), other.recv())
                .await
                .is_err()
        );
    }

    #[test]
    fn the_hub_logs_notices_until_a_sender_is_set() {
        assert!(format!("{:?}", LiveHub::new()).contains("mail: false"));
    }
}
