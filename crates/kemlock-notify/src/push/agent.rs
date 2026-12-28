//! Dedicated fast-path [`AgentPushSender`] bypassing the 1,000 ms `sync` gather delay
//! (`docs/agent-access.md` §6.4).
//!
//! Micro-batches `agent_alert` and silent `agent_cancel` / `lease_wake` pushes over a 50–100 ms
//! window (default 75 ms), dispatching up to 500 tokens per Push Relay call and using APNs
//! `apns-push-type: alert` / `apns-priority: 10` (`AGENT_REQUEST_WAITING`) or empty-body
//! UnifiedPush (`Urgency: high`, `TTL: 300`).

use super::{DirectSenders, PushTarget, RelayClient, RelayError, SendOutcome, open_installation};
use kemlock_app::ports::SecretSeal;
use kemlock_app::push::{PushKind, PushRegistration, PushRepo};
use kemlock_domain::{DeviceId, UserId};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;

/// Fast-path micro-batch window for Agent Access pushes (50–100 ms per §6.4).
pub const DEFAULT_AGENT_WINDOW: Duration = Duration::from_millis(75);
/// Default APNs / UnifiedPush TTL for an Agent Access approval alert (seconds).
pub const AGENT_ALERT_DEFAULT_EXPIRATION_SEC: u32 = 300;
/// Maximum deadline for one flush's UnifiedPush sends.
const UNIFIEDPUSH_DEADLINE: Duration = Duration::from_secs(10);
/// Bounded capacity of the Agent Access push queue (prevents OOM under floods).
const QUEUE_CAPACITY: usize = 4096;
/// Maximum concurrent micro-batch flushes so slow APNs/Relay RTTs never head-of-line block
/// the 75 ms micro-batcher.
const MAX_CONCURRENT_FLUSHES: usize = 16;

#[derive(Debug)]
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone, Debug)]
enum Event {
    Alert {
        user: UserId,
        target_devices: Vec<DeviceId>,
        collapse_id: String,
        expiration_sec: u32,
    },
    Cancel {
        user: UserId,
        target_devices: Vec<DeviceId>,
        /// `Some(id)` for a request cancel (suppresses only a pending alert with the exact same
        /// `collapse_id` in this batch); `None` for `lease_wake` (never suppresses any alert).
        collapse_id: Option<String>,
    },
}

/// Fast-path Agent Access push dispatcher. Cheap to clone; stops when the last clone drops.
#[derive(Clone, Debug)]
pub struct AgentPushSender {
    queue: mpsc::Sender<Event>,
    _task: Arc<Task>,
}

impl AgentPushSender {
    pub fn start<R, S>(
        repo: R,
        seal: S,
        relay: RelayClient,
        direct: DirectSenders,
        window: Duration,
    ) -> AgentPushSender
    where
        R: PushRepo + 'static,
        S: SecretSeal + 'static,
    {
        let (queue, rx) = mpsc::channel(QUEUE_CAPACITY);
        let worker = Arc::new(Worker {
            repo: Arc::new(repo),
            seal,
            relay,
            direct,
            flush_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_FLUSHES)),
        });
        let task = tokio::spawn(worker.run(rx, window));
        AgentPushSender {
            queue,
            _task: Arc::new(Task(task)),
        }
    }

    /// Enqueues a high-priority `agent_alert` push for `user`'s active enrolled approver phones.
    /// `collapse_id` MUST be an opaque random string (never an account/runner/request identifier).
    pub fn notify_alert(
        &self,
        user: UserId,
        target_devices: Vec<DeviceId>,
        collapse_id: String,
        expiration_sec: u32,
    ) {
        if target_devices.is_empty() {
            return;
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = self.queue.try_send(Event::Alert {
            user,
            target_devices,
            collapse_id,
            expiration_sec: expiration_sec.clamp(1, 900),
        }) {
            tracing::warn!("agent push queue full; dropping agent_alert push");
        }
    }

    /// Enqueues a silent background wake for `AgentCancel` so the phone dismisses the prompt
    /// without buzzing a second time. Only suppresses a pending alert in the same micro-batch
    /// when `collapse_id` matches exactly.
    pub fn notify_cancel(&self, user: UserId, target_devices: Vec<DeviceId>, collapse_id: String) {
        if target_devices.is_empty() {
            return;
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = self.queue.try_send(Event::Cancel {
            user,
            target_devices,
            collapse_id: Some(collapse_id),
        }) {
            tracing::warn!("agent push queue full; dropping agent_cancel push");
        }
    }

    /// Enqueues a silent background wake for `POST /kem/v1/agents/runner/lease-wake`.
    /// Never suppresses any pending `agent_alert` push.
    pub fn notify_lease_wake(&self, user: UserId, target_devices: Vec<DeviceId>) {
        if target_devices.is_empty() {
            return;
        }
        if let Err(mpsc::error::TrySendError::Full(_)) = self.queue.try_send(Event::Cancel {
            user,
            target_devices,
            collapse_id: None,
        }) {
            tracing::warn!("agent push queue full; dropping lease_wake push");
        }
    }
}

struct Worker<R, S> {
    repo: Arc<R>,
    seal: S,
    relay: RelayClient,
    direct: DirectSenders,
    flush_permits: Arc<Semaphore>,
}

#[derive(Clone, Debug, Default)]
struct AccountBatch {
    /// Pending alerts keyed by opaque `collapse_id` -> `(expiration_sec, target_devices)`.
    alerts: HashMap<String, (u32, HashSet<DeviceId>)>,
    /// Devices that need a silent background wake (unmatched cancels / lease-wake).
    cancel_devices: HashSet<DeviceId>,
}

impl<R: PushRepo + 'static, S: SecretSeal + 'static> Worker<R, S> {
    async fn run(self: Arc<Self>, mut queue: mpsc::Receiver<Event>, window: Duration) {
        while let Some(first) = queue.recv().await {
            let mut batch: HashMap<UserId, AccountBatch> = HashMap::new();
            Self::merge(&mut batch, first);
            let deadline = Instant::now() + window;
            let mut open = true;
            while open {
                match tokio::time::timeout_at(deadline, queue.recv()).await {
                    Ok(Some(event)) => Self::merge(&mut batch, event),
                    Ok(None) => open = false,
                    Err(_) => break,
                }
            }
            if !batch.is_empty() {
                match self.flush_permits.clone().try_acquire_owned() {
                    Ok(permit) => {
                        let worker = Arc::clone(&self);
                        tokio::spawn(async move {
                            let _permit = permit;
                            worker.flush(batch).await;
                        });
                    }
                    Err(_) => {
                        // All concurrent flush slots are busy: wait for one permit so pushes remain
                        // bounded while still keeping up to MAX_CONCURRENT_FLUSHES in flight.
                        if let Ok(permit) = self.flush_permits.clone().acquire_owned().await {
                            let worker = Arc::clone(&self);
                            tokio::spawn(async move {
                                let _permit = permit;
                                worker.flush(batch).await;
                            });
                        }
                    }
                }
            }
            if !open {
                return;
            }
        }
    }

    fn merge(batch: &mut HashMap<UserId, AccountBatch>, event: Event) {
        match event {
            Event::Alert {
                user,
                target_devices,
                collapse_id,
                expiration_sec,
            } => {
                if target_devices.is_empty() {
                    return;
                }
                let entry = batch.entry(user).or_default();
                let slot = entry
                    .alerts
                    .entry(collapse_id)
                    .or_insert_with(|| (expiration_sec, HashSet::new()));
                slot.0 = slot.0.max(expiration_sec);
                slot.1.extend(target_devices);
            }
            Event::Cancel {
                user,
                target_devices,
                collapse_id,
            } => {
                if target_devices.is_empty() {
                    return;
                }
                let entry = batch.entry(user).or_default();
                if let Some(cid) = collapse_id
                    && entry.alerts.remove(&cid).is_some()
                {
                    // Exact matching Alert and Cancel arrived in the same 75 ms window before the
                    // alert left the server: suppress both without disturbing any other runner's
                    // pending alert or wake.
                    return;
                }
                entry.cancel_devices.extend(target_devices);
            }
        }
    }

    async fn flush(&self, batch: HashMap<UserId, AccountBatch>) {
        let active_users: Vec<UserId> = batch
            .iter()
            .filter(|(_, a)| !a.alerts.is_empty() || !a.cancel_devices.is_empty())
            .map(|(u, _)| *u)
            .collect();
        if active_users.is_empty() {
            return;
        }
        let registrations = match self.repo.registrations_for(&active_users).await {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(%error, "couldn't read push tokens for agent alert");
                return;
            }
        };

        // Partition registrations into alert vs silent cancel targets, strictly fail-closed on
        // each alert/cancel's target devices (never broadcast to unenrolled devices!).
        let mut apns_alerts: Vec<(PushRegistration, String, u32)> = Vec::new();
        let mut apns_cancels: Vec<PushRegistration> = Vec::new();
        let mut up_alerts: HashMap<UserId, (u32, Vec<PushRegistration>)> = HashMap::new();
        let mut up_cancels: HashMap<UserId, Vec<PushRegistration>> = HashMap::new();

        for reg in registrations {
            let Some(account) = batch.get(&reg.user) else {
                continue;
            };
            let matching_alerts: Vec<(&String, u32)> = account
                .alerts
                .iter()
                .filter(|(_, (_, devs))| devs.contains(&reg.device))
                .map(|(cid, (exp, _))| (cid, *exp))
                .collect();
            let wants_cancel = account.cancel_devices.contains(&reg.device);
            if matching_alerts.is_empty() && !wants_cancel {
                continue;
            }
            match reg.kind {
                PushKind::Apns => {
                    if !matching_alerts.is_empty() {
                        for (collapse_id, exp) in matching_alerts {
                            apns_alerts.push((reg.clone(), collapse_id.clone(), exp));
                        }
                    } else if wants_cancel {
                        apns_cancels.push(reg);
                    }
                }
                PushKind::UnifiedPush => {
                    if let Some(max_exp) = matching_alerts.iter().map(|(_, e)| *e).max() {
                        let entry = up_alerts
                            .entry(reg.user)
                            .or_insert_with(|| (max_exp, Vec::new()));
                        entry.0 = entry.0.max(max_exp);
                        entry.1.push(reg);
                    } else if wants_cancel {
                        up_cancels.entry(reg.user).or_default().push(reg);
                    }
                }
                PushKind::Fcm => {}
            }
        }

        // Launch UnifiedPush tasks first so they never wait behind APNs/Relay RTTs.
        for (account, (exp, regs)) in up_alerts {
            self.spawn_unifiedpush(account, regs, Some(exp));
        }
        for (account, regs) in up_cancels {
            self.spawn_unifiedpush(account, regs, None);
        }

        // Dispatch APNs alerts and APNs cancels concurrently.
        let alerts_fut = async {
            if !apns_alerts.is_empty() {
                self.send_apns_alerts(&apns_alerts).await;
            }
        };
        let cancels_fut = async {
            if !apns_cancels.is_empty() {
                self.send_apns_cancels(&apns_cancels).await;
            }
        };
        tokio::join!(alerts_fut, cancels_fut);
    }

    async fn send_apns_alerts(&self, alerts: &[(PushRegistration, String, u32)]) {
        // Group by (collapse_id, expiration_sec) for BOTH direct APNs and Push Relay so each
        // account's opaque collapse id and TTL never bleeds onto another account in the batch.
        let mut grouped: HashMap<(String, u32), Vec<PushRegistration>> = HashMap::new();
        for (reg, collapse_id, exp) in alerts {
            grouped
                .entry((collapse_id.clone(), *exp))
                .or_default()
                .push(reg.clone());
        }

        if let Some(apns) = &self.direct.apns {
            let mut sends = JoinSet::new();
            for ((collapse_id, exp), group) in grouped {
                let apns = apns.clone();
                let repo = Arc::clone(&self.repo);
                sends.spawn(async move {
                    let tokens: Vec<String> = group.iter().map(|r| r.token.clone()).collect();
                    let outcome = apns.send_agent_alert(&tokens, &collapse_id, exp).await;
                    forget(&repo, &group, &outcome).await;
                });
            }
            while sends.join_next().await.is_some() {}
            return;
        }

        let installation = match open_installation(&*self.repo, &self.seal).await {
            Ok(Some(installation)) => Arc::new(installation),
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(%error, "couldn't read push installation for agent alert");
                return;
            }
        };
        let mut sends = JoinSet::new();
        for ((collapse_id, exp), group) in grouped {
            let relay = self.relay.clone();
            let installation = Arc::clone(&installation);
            let repo = Arc::clone(&self.repo);
            sends.spawn(async move {
                let targets: Vec<PushTarget> = group
                    .iter()
                    .map(|r| PushTarget {
                        kind: r.kind,
                        token: r.token.clone(),
                    })
                    .collect();
                match relay
                    .send_agent_alert(
                        &installation,
                        &targets,
                        (!collapse_id.is_empty()).then_some(collapse_id.as_str()),
                        Some(exp),
                    )
                    .await
                {
                    Ok(outcome) => forget(&repo, &group, &outcome).await,
                    Err(RelayError::Unauthorized) => {
                        tracing::warn!(
                            "the push relay refused this installation during agent alert"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(%error, "couldn't send agent alert via push relay");
                    }
                }
            });
        }
        while sends.join_next().await.is_some() {}
    }

    async fn send_apns_cancels(&self, cancels: &[PushRegistration]) {
        if let Some(apns) = &self.direct.apns {
            let tokens: Vec<String> = cancels.iter().map(|r| r.token.clone()).collect();
            let outcome = apns.send_agent_cancel(&tokens).await;
            forget(&self.repo, cancels, &outcome).await;
            return;
        }
        let installation = match open_installation(&*self.repo, &self.seal).await {
            Ok(Some(installation)) => installation,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(%error, "couldn't read push installation for agent cancel");
                return;
            }
        };
        let targets: Vec<PushTarget> = cancels
            .iter()
            .map(|r| PushTarget {
                kind: r.kind,
                token: r.token.clone(),
            })
            .collect();
        match self.relay.send_agent_cancel(&installation, &targets).await {
            Ok(outcome) => forget(&self.repo, cancels, &outcome).await,
            Err(error) => tracing::warn!(%error, "couldn't send agent cancel via push relay"),
        }
    }

    fn spawn_unifiedpush(
        &self,
        account: UserId,
        regs: Vec<PushRegistration>,
        alert_expiration: Option<u32>,
    ) {
        let repo = self.repo.clone();
        let sender = self.direct.unified_push.clone();
        tokio::spawn(async move {
            let endpoints: Vec<String> = regs.iter().map(|r| r.token.clone()).collect();
            let fut = async {
                match alert_expiration {
                    Some(exp) => sender.send_agent_alert_for(account, &endpoints, exp).await,
                    None => sender.send_agent_cancel_for(account, &endpoints).await,
                }
            };
            match tokio::time::timeout(UNIFIEDPUSH_DEADLINE, fut).await {
                Ok(outcome) => forget(&repo, &regs, &outcome).await,
                Err(_) => {
                    tracing::warn!("UnifiedPush agent push timed out");
                }
            }
        });
    }
}

async fn forget<R: PushRepo + 'static>(
    repo: &Arc<R>,
    sent: &[PushRegistration],
    outcome: &SendOutcome,
) {
    if outcome.rejected.is_empty() {
        return;
    }
    let rejected: HashSet<&str> = outcome.rejected.iter().map(String::as_str).collect();
    let dead_devices: HashSet<DeviceId> = sent
        .iter()
        .filter(|r| rejected.contains(r.token.as_str()))
        .map(|r| r.device)
        .collect();
    let mut deletes = JoinSet::new();
    for device in dead_devices {
        let repo = Arc::clone(repo);
        deletes.spawn(async move {
            if let Err(error) = repo.remove_registration(device).await {
                tracing::warn!(%error, "couldn't forget a dead push token");
            }
        });
    }
    while deletes.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::{AGENT_ALERT_LOC_KEY, ApnsSender, Installation, UnifiedPushSender};
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use kemlock_app::ports::{CryptoError, SecretSeal, StoreError, Zeroizing};
    use kemlock_app::push::PushInstallation;
    use kemlock_domain::{DeviceId, UserId};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use time::OffsetDateTime;

    #[derive(Clone, Debug)]
    struct Captured {
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    #[derive(Default)]
    struct MockState {
        calls: Mutex<Vec<Captured>>,
        fail_first_n: AtomicUsize,
    }

    async fn mock_capture(
        State(state): State<Arc<MockState>>,
        uri: axum::http::Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> axum::response::Response {
        let mut hmap = HashMap::new();
        for (k, v) in &headers {
            if let Ok(s) = v.to_str() {
                hmap.insert(k.as_str().to_ascii_lowercase(), s.to_owned());
            }
        }
        let path = uri.path().to_owned();
        state.calls.lock().expect("lock").push(Captured {
            path: path.clone(),
            headers: hmap,
            body: body.to_vec(),
        });
        let left = state.fail_first_n.load(Ordering::SeqCst);
        if left > 0
            && state
                .fail_first_n
                .compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        if path == "/v1/push" {
            return (
                StatusCode::OK,
                axum::Json(serde_json::json!({ "accepted": 1, "rejected": [] })),
            )
                .into_response();
        }
        StatusCode::OK.into_response()
    }

    async fn start_mock(fail_first_n: usize) -> (String, Arc<MockState>) {
        let state = Arc::new(MockState {
            calls: Mutex::new(Vec::new()),
            fail_first_n: AtomicUsize::new(fail_first_n),
        });
        let app = Router::new()
            .route("/3/device/{token}", post(mock_capture))
            .route("/v1/push", post(mock_capture))
            .route("/up/{id}", post(mock_capture))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state)
    }

    fn test_apns_config() -> crate::push::ApnsConfig {
        super::super::apns::test_config()
    }

    #[tokio::test]
    async fn apns_agent_alert_and_cancel_format_and_headers_match_spec() {
        let (base, state) = start_mock(0).await;
        let sender = ApnsSender::with_base(test_apns_config(), &base).expect("apns");

        let outcome = sender
            .send_agent_alert(&["aabb01".to_owned()], "opaque-collapse-123", 300)
            .await;
        assert_eq!(outcome.accepted, 1);

        let cancel = sender.send_agent_cancel(&["aabb01".to_owned()]).await;
        assert_eq!(cancel.accepted, 1);

        let calls = state.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2);

        // Alert push: apns-push-type: alert, apns-priority: 10, collapse-id, fixed payload.
        assert_eq!(
            calls[0].headers.get("apns-push-type").map(String::as_str),
            Some("alert")
        );
        assert_eq!(
            calls[0].headers.get("apns-priority").map(String::as_str),
            Some("10")
        );
        assert_eq!(
            calls[0].headers.get("apns-collapse-id").map(String::as_str),
            Some("opaque-collapse-123")
        );
        assert!(calls[0].headers.contains_key("apns-expiration"));
        let alert_json: serde_json::Value = serde_json::from_slice(&calls[0].body).expect("json");
        assert_eq!(alert_json["aps"]["alert"]["loc-key"], AGENT_ALERT_LOC_KEY);
        assert_eq!(alert_json["aps"]["sound"], "default");
        assert_eq!(alert_json["aps"]["interruption-level"], "time-sensitive");
        assert_eq!(alert_json["kind"], "agent_alert");

        // Cancel push: silent background wake.
        assert_eq!(
            calls[1].headers.get("apns-push-type").map(String::as_str),
            Some("background")
        );
        assert_eq!(
            calls[1].headers.get("apns-priority").map(String::as_str),
            Some("5")
        );
    }

    #[tokio::test]
    async fn relay_agent_alert_retries_once_and_sends_agent_alert_type() {
        let (base, state) = start_mock(1).await;
        let relay = RelayClient::new(&base).expect("relay");
        let installation = Installation {
            id: uuid::Uuid::new_v4().to_string(),
            key: Zeroizing::new("test-relay-key".to_owned()),
        };
        let targets = vec![PushTarget {
            kind: PushKind::Apns,
            token: "ios-tok-1".to_owned(),
        }];
        let outcome = relay
            .send_agent_alert(&installation, &targets, Some("opaque-cid"), Some(300))
            .await
            .expect("retry succeeds");
        assert_eq!(outcome.accepted, 1);

        let calls = state.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2, "1 transient 503 retry");
        let body: serde_json::Value = serde_json::from_slice(&calls[1].body).expect("json");
        assert_eq!(body["type"], "agent_alert");
        assert_eq!(body["collapseId"], "opaque-cid");
        assert_eq!(body["expirationSec"], 300);
        assert_eq!(body["tokens"][0]["token"], "ios-tok-1");
    }

    #[tokio::test]
    async fn unifiedpush_agent_alert_is_empty_body_urgency_high_and_cancel_is_normal() {
        let (base, state) = start_mock(0).await;
        let up = UnifiedPushSender::allowing_local();
        let endpoint = format!("{base}/up/device1");
        let user = UserId::random();

        let alert = up
            .send_agent_alert_for(user, std::slice::from_ref(&endpoint), 300)
            .await;
        assert_eq!(alert.accepted, 1);

        let cancel = up
            .send_agent_cancel_for(user, std::slice::from_ref(&endpoint))
            .await;
        assert_eq!(cancel.accepted, 1);

        let calls = state.calls.lock().expect("lock");
        assert_eq!(calls.len(), 2);
        assert!(calls[0].body.is_empty(), "empty body per RFC 8030 & §6.4");
        assert_eq!(
            calls[0].headers.get("urgency").map(String::as_str),
            Some("high")
        );
        assert_eq!(calls[0].headers.get("ttl").map(String::as_str), Some("300"));
        assert!(calls[1].body.is_empty());
        assert_eq!(
            calls[1].headers.get("urgency").map(String::as_str),
            Some("normal")
        );
        assert_eq!(calls[1].headers.get("ttl").map(String::as_str), Some("300"));
    }

    #[derive(Clone, Default)]
    struct MemPushRepo {
        regs: Arc<Mutex<Vec<PushRegistration>>>,
        inst: Arc<Mutex<Option<PushInstallation>>>,
    }

    impl PushRepo for MemPushRepo {
        async fn put_registration(
            &self,
            registration: &PushRegistration,
        ) -> Result<(), StoreError> {
            self.regs.lock().expect("lock").push(registration.clone());
            Ok(())
        }
        async fn remove_registration(&self, device: DeviceId) -> Result<(), StoreError> {
            self.regs
                .lock()
                .expect("lock")
                .retain(|r| r.device != device);
            Ok(())
        }
        async fn registrations_for(
            &self,
            users: &[UserId],
        ) -> Result<Vec<PushRegistration>, StoreError> {
            Ok(self
                .regs
                .lock()
                .expect("lock")
                .iter()
                .filter(|r| users.contains(&r.user))
                .cloned()
                .collect())
        }
        async fn installation(&self) -> Result<Option<PushInstallation>, StoreError> {
            Ok(self.inst.lock().expect("lock").clone())
        }
        async fn set_installation(
            &self,
            installation: &PushInstallation,
        ) -> Result<(), StoreError> {
            *self.inst.lock().expect("lock") = Some(installation.clone());
            Ok(())
        }
        async fn clear_installation(&self) -> Result<(), StoreError> {
            *self.inst.lock().expect("lock") = None;
            Ok(())
        }
    }

    #[derive(Clone)]
    struct NoopSeal;

    impl SecretSeal for NoopSeal {
        fn seal(&self, _purpose: &str, value: &[u8]) -> Vec<u8> {
            value.to_vec()
        }
        fn open(&self, _purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
            Ok(Zeroizing::new(sealed.to_vec()))
        }
    }

    #[tokio::test]
    async fn agent_push_sender_filters_to_enrolled_target_devices_within_fast_window() {
        let (base, state) = start_mock(0).await;
        let repo = MemPushRepo::default();
        let user = UserId::random();
        let enrolled_dev = DeviceId::random();
        let unenrolled_dev = DeviceId::random();
        repo.put_registration(&PushRegistration {
            device: enrolled_dev,
            user,
            kind: PushKind::Apns,
            token: "ee01aa01".to_owned(),
            keys: None,
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("put");
        repo.put_registration(&PushRegistration {
            device: unenrolled_dev,
            user,
            kind: PushKind::Apns,
            token: "ff02bb02".to_owned(),
            keys: None,
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("put");

        let direct = DirectSenders {
            apns: Some(ApnsSender::with_base(test_apns_config(), &base).expect("apns")),
            unified_push: UnifiedPushSender::allowing_local(),
        };
        let sender = AgentPushSender::start(
            repo,
            NoopSeal,
            RelayClient::new("").expect("empty"),
            direct,
            Duration::from_millis(50),
        );
        sender.notify_alert(user, vec![enrolled_dev], "cid-fast".to_owned(), 300);

        tokio::time::sleep(Duration::from_millis(200)).await;
        let calls = state.calls.lock().expect("lock");
        assert_eq!(
            calls.len(),
            1,
            "only enrolled target device must be alerted"
        );
        assert_eq!(calls[0].path, "/3/device/ee01aa01");
    }

    #[tokio::test]
    async fn empty_target_devices_fails_closed_and_sends_nothing() {
        let (base, state) = start_mock(0).await;
        let repo = MemPushRepo::default();
        let user = UserId::random();
        let dev = DeviceId::random();
        repo.put_registration(&PushRegistration {
            device: dev,
            user,
            kind: PushKind::Apns,
            token: "aa11bb22".to_owned(),
            keys: None,
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("put");

        let direct = DirectSenders {
            apns: Some(ApnsSender::with_base(test_apns_config(), &base).expect("apns")),
            unified_push: UnifiedPushSender::allowing_local(),
        };
        let sender = AgentPushSender::start(
            repo,
            NoopSeal,
            RelayClient::new("").expect("empty"),
            direct,
            Duration::from_millis(40),
        );
        sender.notify_alert(user, Vec::new(), "cid-empty".to_owned(), 300);
        sender.notify_cancel(user, Vec::new(), "cid-empty".to_owned());

        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            state.calls.lock().expect("lock").is_empty(),
            "empty target_devices must fail closed and never broadcast"
        );
    }

    #[tokio::test]
    async fn alert_followed_by_cancel_in_same_window_suppresses_both() {
        let (base, state) = start_mock(0).await;
        let repo = MemPushRepo::default();
        let user = UserId::random();
        let dev = DeviceId::random();
        repo.put_registration(&PushRegistration {
            device: dev,
            user,
            kind: PushKind::Apns,
            token: "cc33dd44".to_owned(),
            keys: None,
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("put");

        let direct = DirectSenders {
            apns: Some(ApnsSender::with_base(test_apns_config(), &base).expect("apns")),
            unified_push: UnifiedPushSender::allowing_local(),
        };
        let sender = AgentPushSender::start(
            repo,
            NoopSeal,
            RelayClient::new("").expect("empty"),
            direct,
            Duration::from_millis(80),
        );
        sender.notify_alert(user, vec![dev], "cid-cancel-race".to_owned(), 300);
        sender.notify_cancel(user, vec![dev], "cid-cancel-race".to_owned());

        tokio::time::sleep(Duration::from_millis(220)).await;
        assert!(
            state.calls.lock().expect("lock").is_empty(),
            "alert cancelled with matching collapse_id before flush must send zero pushes"
        );
    }

    #[tokio::test]
    async fn unrelated_runner_cancel_or_lease_wake_does_not_suppress_alert() {
        let (base, state) = start_mock(0).await;
        let repo = MemPushRepo::default();
        let user = UserId::random();
        let dev = DeviceId::random();
        repo.put_registration(&PushRegistration {
            device: dev,
            user,
            kind: PushKind::Apns,
            token: "ee55ff66".to_owned(),
            keys: None,
            updated_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("put");

        let direct = DirectSenders {
            apns: Some(ApnsSender::with_base(test_apns_config(), &base).expect("apns")),
            unified_push: UnifiedPushSender::allowing_local(),
        };
        let sender = AgentPushSender::start(
            repo,
            NoopSeal,
            RelayClient::new("").expect("empty"),
            direct,
            Duration::from_millis(80),
        );
        // Runner A sends an alert; Runner B sends an unrelated cancel AND a lease-wake in the same
        // micro-batch window. Runner A's alert must still be delivered!
        sender.notify_alert(user, vec![dev], "cid-runner-a".to_owned(), 300);
        sender.notify_cancel(user, vec![dev], "cid-runner-b".to_owned());
        sender.notify_lease_wake(user, vec![dev]);

        tokio::time::sleep(Duration::from_millis(220)).await;
        let calls = state.calls.lock().expect("lock");
        assert_eq!(
            calls.len(),
            1,
            "Runner A's alert must not be suppressed by Runner B's cancel or lease-wake"
        );
        assert_eq!(
            calls[0].headers.get("apns-push-type").map(String::as_str),
            Some("alert")
        );
        assert_eq!(
            calls[0].headers.get("apns-collapse-id").map(String::as_str),
            Some("cid-runner-a")
        );
    }

    #[tokio::test]
    async fn push_relay_groups_alerts_by_collapse_id_and_expiration_without_bleed() {
        let (base, state) = start_mock(0).await;
        let repo = MemPushRepo::default();
        repo.set_installation(&PushInstallation {
            id: uuid::Uuid::new_v4().to_string(),
            sealed_key: b"relay-secret".to_vec(),
        })
        .await
        .expect("set installation");

        let user_a = UserId::random();
        let dev_a = DeviceId::random();
        let user_b = UserId::random();
        let dev_b = DeviceId::random();
        for (user, dev, tok) in [(user_a, dev_a, "tok-user-a"), (user_b, dev_b, "tok-user-b")] {
            repo.put_registration(&PushRegistration {
                device: dev,
                user,
                kind: PushKind::Apns,
                token: tok.to_owned(),
                keys: None,
                updated_at: OffsetDateTime::now_utc(),
            })
            .await
            .expect("put");
        }

        let direct = DirectSenders {
            apns: None,
            unified_push: UnifiedPushSender::allowing_local(),
        };
        let sender = AgentPushSender::start(
            repo,
            NoopSeal,
            RelayClient::new(&base).expect("relay"),
            direct,
            Duration::from_millis(60),
        );
        sender.notify_alert(user_a, vec![dev_a], "cid-alpha".to_owned(), 120);
        sender.notify_alert(user_b, vec![dev_b], "cid-beta".to_owned(), 300);

        tokio::time::sleep(Duration::from_millis(220)).await;
        let calls = state.calls.lock().expect("lock");
        assert_eq!(
            calls.len(),
            2,
            "distinct (collapseId, expirationSec) pairs must be sent in separate relay calls"
        );
        let mut pairs: Vec<(String, u64, String)> = calls
            .iter()
            .map(|c| {
                let body: serde_json::Value = serde_json::from_slice(&c.body).expect("json");
                (
                    body["collapseId"].as_str().expect("cid").to_owned(),
                    body["expirationSec"].as_u64().expect("exp"),
                    body["tokens"][0]["token"].as_str().expect("tok").to_owned(),
                )
            })
            .collect();
        pairs.sort();
        assert_eq!(
            pairs,
            vec![
                ("cid-alpha".to_owned(), 120, "tok-user-a".to_owned()),
                ("cid-beta".to_owned(), 300, "tok-user-b".to_owned()),
            ]
        );
    }
}
