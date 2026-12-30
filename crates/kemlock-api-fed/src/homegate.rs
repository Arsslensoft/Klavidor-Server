//! The fence at the Klavidor API: what only a federated space's home may change.
//!
//! Members, roles, policies, groups, collections, grants and key replacement are home-only writes
//! (`docs/federation.md`, "Home epochs, promotion and the fence"). [`home_gate`] is a middleware for
//! the merged router. For a write to `/kem/v1/spaces/{id}/{members, collections, groups, grants,
//! key-replacement, reseal, policies, chain, report-meta}`, to `/kem/v1/spaces/{id}/items/{item}/
//! change-password-request`, or to the admin console's `/admin/v1/spaces/{id}/owner`, or a `DELETE`
//! of a whole space (`/kem/v1/spaces/{id}`, `/admin/v1/spaces/{id}`), of a space this server
//! federates:
//!
//! - at a server that is **not** the home (a replica, or an old home that was promoted over) the
//!   write is refused with `409` and the home's address, in the problem body and in the
//!   `X-Kemlock-Home` header, so the device can send it there;
//! - at the home the write goes through, and when it succeeded the home makes the home records for
//!   what changed (members, roles, groups, collections, key copies, policies) and tells its
//!   replicas, so they follow at once instead of at their next visit. A deleted space has no
//!   records left to make: its replicas are only told, so the queued erasure goes out soon.
//!
//! Two reads are home-only too: `GET /kem/v1/spaces/{id}/report-meta` and `.../change-password-requests`.
//! Nothing replicates the sealed report data or the change-password requests, so a replica has none
//! and would answer `200` with empty data; it answers `409` with the same problem and header instead,
//! and the device asks the home. At the home the reads pass.
//!
//! Reads and writes of anything else pass untouched, and so does everything for a space that is
//! not federated here. A write whose space id can't be read is refused with `400`, and one the gate
//! can't check (the vault's settings can't be read) with `503`, never passed on.

use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kemlock_domain::{Owner, ServerId, SpaceId, UserId};
use kemlock_federation::home::Policy;
use kemlock_federation::{FedStore, Replica};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// The header that names the home's address in a refusal.
pub const HOME_HEADER: &str = "x-kemlock-home";

/// The parts of `/kem/v1/spaces/{id}/…` only the home may write. `chain` is the space's signed
/// chain: appending to it changes members, roles and keys. `report-meta` is the sealed blob the
/// space reports keep their settings in.
const HOME_ONLY: [&str; 9] = [
    "members",
    "collections",
    "groups",
    "grants",
    "key-replacement",
    "reseal",
    "policies",
    "chain",
    "report-meta",
];

/// Authorizes a caller before a replica reveals `409` and the vault's home server address.
///
/// Without this check, probing `/kem/v1/spaces/{uuid}/…` or `/kem/v1/owners/{owner}/signed-writes`
/// on a replica without credentials (or as a non-member) would reveal which vaults are federated
/// and where their home servers live.
pub trait HomeAuth: Send + Sync {
    fn check<'a>(
        &'a self,
        parts: &'a Parts,
        vault: Owner,
        admin_route: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), Response>> + Send + 'a>>;
}

/// What the gate needs: the engine, and what to call when the home changed something so the
/// replicas are visited soon (the server passes the replication job's `mark_dirty`).
pub struct HomeGate<S> {
    replica: Arc<Replica<S>>,
    changed: Arc<dyn Fn(ServerId) + Send + Sync>,
    wrote: Arc<dyn Fn() + Send + Sync>,
    auth: Option<Arc<dyn HomeAuth>>,
}

impl<S> Clone for HomeGate<S> {
    fn clone(&self) -> Self {
        HomeGate {
            replica: self.replica.clone(),
            changed: self.changed.clone(),
            wrote: self.wrote.clone(),
            auth: self.auth.clone(),
        }
    }
}

impl<S> std::fmt::Debug for HomeGate<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HomeGate").finish_non_exhaustive()
    }
}

impl<S: FedStore> HomeGate<S> {
    pub fn new(
        replica: Arc<Replica<S>>,
        changed: Arc<dyn Fn(ServerId) + Send + Sync>,
    ) -> HomeGate<S> {
        HomeGate {
            replica,
            changed,
            wrote: Arc::new(|| {}),
            auth: None,
        }
    }

    /// What to call after any request that may have changed an account, a device, a member or a
    /// right (the server passes the replication job's `note_write`).
    #[must_use]
    pub fn on_write(mut self, wrote: Arc<dyn Fn() + Send + Sync>) -> HomeGate<S> {
        self.wrote = wrote;
        self
    }

    /// Requires caller authentication and vault authorization before a replica emits `409` and
    /// `X-Kemlock-Home`.
    #[must_use]
    pub fn with_auth(mut self, auth: Arc<dyn HomeAuth>) -> HomeGate<S> {
        self.auth = Some(auth);
        self
    }
}

/// Whether a request may change what a home record says. Items travel by their own vectors, and
/// their writes are the frequent ones; a token refresh, the most frequent of all, changes nothing
/// a record holds.
fn changes_records(method: &Method, path: &str) -> bool {
    let space_item = matches!(
        path.split('/').collect::<Vec<_>>().as_slice(),
        ["", "kem", "v1", "spaces", _, "items", ..]
    );
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
        && !space_item
        && path != "/kem/v1/auth/token"
        && !["/kem/v1/items", "/kem/v1/manifests", "/kem/v1/duplicates"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
}

/// What a request that writes home-only state names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HomeTarget {
    /// The space it writes.
    Space(SpaceId),
    /// The space it deletes whole.
    SpaceDeletion(SpaceId),
    /// An owner whose `signed-writes` requirement it changes (`PUT`/`DELETE /kem/v1/owners/{owner}/signed-writes`).
    SignedWrites(Owner),
    /// A request for the home-only part of a vault whose id this middleware can't read: it is
    /// refused rather than passed, because the handler might read the same text another way.
    Malformed,
}

fn parse_owner(raw: &str) -> Option<Owner> {
    if let Some(rest) = raw.strip_prefix("user:") {
        uuid::Uuid::parse_str(rest)
            .ok()
            .map(|u| Owner::User(UserId(u)))
    } else if let Some(rest) = raw.strip_prefix("space:") {
        uuid::Uuid::parse_str(rest)
            .ok()
            .map(|u| Owner::Space(SpaceId(u)))
    } else {
        None
    }
}

/// A path parameter as the router hands it to a handler: percent-decoded. `None` for a `%` that
/// isn't followed by two hex digits, or for bytes that aren't UTF-8.
fn decode_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let pair = bytes.get(at + 1..at + 3)?;
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let text = std::str::from_utf8(pair).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// What a request writes home-only state of, if it is such a write: `/kem/v1/spaces/{id}/…`,
/// `/kem/v1/owners/{owner}/signed-writes`, the admin console's `/admin/v1/spaces/{id}/owner`, and a
/// `DELETE` of `/kem/v1/spaces/{id}` or `/admin/v1/spaces/{id}`.
/// The router matches the literal parts of a path as they came and decodes its parameters, so
/// ids are decoded here too: `%30` is `0` to the handler.
pub fn home_only_target(method: &Method, path: &str) -> Option<HomeTarget> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return None;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if let ["", "kem", "v1", "owners", owner, "signed-writes"] = segments.as_slice() {
        if !matches!(*method, Method::PUT | Method::DELETE) {
            return None;
        }
        return Some(
            decode_segment(owner)
                .and_then(|raw| parse_owner(&raw))
                .map_or(HomeTarget::Malformed, HomeTarget::SignedWrites),
        );
    }
    if *method == Method::DELETE
        && let ["", "kem" | "admin", "v1", "spaces", id] = segments.as_slice()
    {
        return Some(space_target(id, HomeTarget::SpaceDeletion));
    }
    let id = match segments.as_slice() {
        ["", "kem", "v1", "spaces", id, section, ..] if HOME_ONLY.contains(section) => id,
        // A manager's ask that an item's password be changed is kept at the home too.
        [
            "",
            "kem",
            "v1",
            "spaces",
            id,
            "items",
            _,
            "change-password-request",
        ] => id,
        ["", "admin", "v1", "spaces", id, "owner", ..] => id,
        _ => return None,
    };
    Some(space_target(id, HomeTarget::Space))
}

/// `target` of the space the path segment `id` names, or `Malformed` when it can't be read.
fn space_target(id: &str, target: fn(SpaceId) -> HomeTarget) -> HomeTarget {
    decode_segment(id)
        .and_then(|id| uuid::Uuid::parse_str(&id).ok())
        .map_or(HomeTarget::Malformed, |id| target(SpaceId(id)))
}

/// The space a read of home-only data is about: `GET` or `HEAD` of `/kem/v1/spaces/{id}/report-meta`
/// or `.../change-password-requests`, which only the home keeps. An id that can't be read is
/// `None`: a read is passed on, and the handler refuses it.
pub fn home_only_read_target(method: &Method, path: &str) -> Option<SpaceId> {
    if !matches!(*method, Method::GET | Method::HEAD) {
        return None;
    }
    let segments: Vec<&str> = path.split('/').collect();
    let [
        "",
        "kem",
        "v1",
        "spaces",
        id,
        "report-meta" | "change-password-requests",
    ] = segments.as_slice()
    else {
        return None;
    };
    decode_segment(id)
        .and_then(|id| uuid::Uuid::parse_str(&id).ok())
        .map(SpaceId)
}

/// The `400` of a home-only write whose space id can't be read.
fn malformed() -> Response {
    problem_response(
        StatusCode::BAD_REQUEST,
        "urn:kemlock:problem:bad-request",
        "The space in the address isn't a valid id",
    )
}

/// The `503` of a home-only write when the vault's settings couldn't be read: the write is not
/// passed on, because the fence can't say whether this server may take it.
fn unavailable() -> Response {
    problem_response(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:kemlock:problem:unavailable",
        "This change can't be checked against the vault's home right now: try again shortly",
    )
}

fn problem_response(status: StatusCode, kind: &str, title: &str) -> Response {
    let body = serde_json::json!({
        "type": kind,
        "title": title,
        "status": status.as_u16(),
    });
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        body.to_string(),
    )
        .into_response()
}

/// The `409` of a home-only write, or read of home-only data, at a server that isn't the home.
fn refusal(home: ServerId, address: Option<String>, read: bool) -> Response {
    let detail = if read {
        "the sealed report data and the change-password requests of a federated vault are kept at its home server"
    } else {
        "members, roles, policies and keys of a federated vault are changed at its home server"
    };
    let body = serde_json::json!({
        "type": "urn:kemlock:problem:home-only",
        "title": "This change is made at the vault's home",
        "status": 409,
        "detail": detail,
        "home": {
            "server": home,
            "address": address,
        },
    });
    let mut response = (
        StatusCode::CONFLICT,
        [(header::CONTENT_TYPE, "application/problem+json")],
        body.to_string(),
    )
        .into_response();
    if let Some(value) = address.and_then(|a| HeaderValue::from_str(&a).ok()) {
        response.headers_mut().insert(HOME_HEADER, value);
    }
    response
}

/// The middleware. Layer it on the router that serves the Klavidor API with
/// `axum::middleware::from_fn_with_state(gate, home_gate::<S>)`.
pub async fn home_gate<S: FedStore + 'static>(
    State(gate): State<HomeGate<S>>,
    request: Request,
    next: Next,
) -> Response {
    let writes = changes_records(request.method(), request.uri().path());
    let wrote = gate.wrote.clone();
    let response = fence(gate, request, next).await;
    if writes && response.status().is_success() {
        wrote();
    }
    response
}

/// What the home publishes after a write of its own went through.
enum Publish {
    /// The members and records of a space.
    Space,
    /// An owner's signed-writes flag.
    SignedWrites,
    /// Nothing: the space is gone, and its erasure is already queued for the replicas.
    Nothing,
}

/// Refuses a home-only request at a server that isn't the home.
async fn fence<S: FedStore + 'static>(gate: HomeGate<S>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let admin_route = path.starts_with("/admin/");
    let (vault, read, publish) = match home_only_target(request.method(), path) {
        Some(HomeTarget::Malformed) => return malformed(),
        Some(HomeTarget::Space(space)) => (Owner::Space(space), false, Publish::Space),
        Some(HomeTarget::SpaceDeletion(space)) => (Owner::Space(space), false, Publish::Nothing),
        Some(HomeTarget::SignedWrites(owner)) => (owner, false, Publish::SignedWrites),
        None => match home_only_read_target(request.method(), path) {
            Some(space) => (Owner::Space(space), true, Publish::Nothing),
            None => return next.run(request).await,
        },
    };
    let me = gate.replica.server_id();
    let store = gate.replica.store();
    let settings = match store.get_vault(vault).await {
        Ok(Some(s)) if s.policy == Policy::Federated && s.holds(me) => s,
        Ok(_) => return next.run(request).await,
        Err(e) => {
            tracing::warn!(error = %e, "the home check of a space write could not read the vault");
            return unavailable();
        }
    };
    if settings.home != me {
        if let Some(auth) = &gate.auth {
            let (parts, _body) = request.into_parts();
            if let Err(response) = auth.check(&parts, vault, admin_route).await {
                return response;
            }
        }
        let address = match store.get_peer(settings.home).await {
            Ok(peer) => peer.and_then(|p| p.addresses.first().cloned()),
            Err(_) => None,
        };
        return refusal(settings.home, address, read);
    }
    if read {
        return next.run(request).await;
    }
    let response = next.run(request).await;
    if response.status().is_success() {
        match publish {
            Publish::SignedWrites => {
                if let Err(e) = gate.replica.publish_signed_writes(vault).await {
                    tracing::warn!(error = %e, "an owner's signed-writes flag could not be published");
                }
            }
            Publish::Space => {
                if let Err(e) = gate.replica.publish_members(vault).await {
                    tracing::warn!(error = %e, "the member accounts of a space could not be published");
                }
                if let Err(e) = gate.replica.publish_space_state(vault).await {
                    tracing::warn!(error = %e, "a space's home records could not be published");
                }
            }
            Publish::Nothing => {}
        }
        for peer in &settings.replicas {
            (gate.changed)(*peer);
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::middleware::from_fn_with_state;
    use axum::routing::{delete, get, post};
    use kemlock_federation::memory::MemoryStore;
    use kemlock_federation::ports::VaultRepo;
    use kemlock_federation::testing::{identity, space_snapshot};
    use kemlock_federation::{Suite, unix_now};
    use std::sync::Mutex;
    use tower::ServiceExt as _;

    #[test]
    fn a_token_refresh_or_an_item_write_changes_no_record() {
        let id = uuid::Uuid::new_v4();
        for path in [
            "/kem/v1/auth/token".to_owned(),
            format!("/kem/v1/items/{id}"),
            format!("/kem/v1/spaces/{id}/items/{id}/change-password-request"),
        ] {
            assert!(!changes_records(&Method::POST, &path), "{path}");
        }
        for path in [
            "/kem/v1/auth/sign-out".to_owned(),
            "/kem/v1/auth/device-key/verify".to_owned(),
            format!("/kem/v1/spaces/{id}/members"),
        ] {
            assert!(changes_records(&Method::POST, &path), "{path}");
        }
    }

    #[test]
    fn only_writes_to_the_home_only_parts_of_a_space_are_targeted() {
        let id = uuid::Uuid::new_v4();
        let space = Some(HomeTarget::Space(SpaceId(id)));
        let target = |method: Method, path: String| home_only_target(&method, &path);
        for section in HOME_ONLY {
            assert_eq!(
                target(Method::POST, format!("/kem/v1/spaces/{id}/{section}")),
                space,
                "{section}"
            );
            assert_eq!(
                target(Method::GET, format!("/kem/v1/spaces/{id}/{section}")),
                None,
                "a read is made anywhere"
            );
        }
        assert_eq!(
            target(
                Method::PUT,
                format!("/kem/v1/spaces/{id}/members/{id}/role")
            ),
            space
        );
        assert_eq!(target(Method::POST, "/kem/v1/spaces".to_owned()), None);
        assert_eq!(
            target(Method::POST, format!("/kem/v1/spaces/{id}/items")),
            None
        );
        assert_eq!(target(Method::POST, format!("/kem/v1/items/{id}")), None);
    }

    #[test]
    fn a_change_password_request_is_a_home_only_write() {
        let id = uuid::Uuid::new_v4();
        let item = uuid::Uuid::new_v4();
        let space = Some(HomeTarget::Space(SpaceId(id)));
        let path = format!("/kem/v1/spaces/{id}/items/{item}/change-password-request");
        assert_eq!(home_only_target(&Method::POST, &path), space);
        assert_eq!(home_only_target(&Method::DELETE, &path), space);
        assert_eq!(
            home_only_target(&Method::GET, &path),
            None,
            "a read is made anywhere"
        );
        assert_eq!(
            home_only_target(
                &Method::GET,
                &format!("/kem/v1/spaces/{id}/change-password-requests")
            ),
            None
        );
        // An id that can't be read is refused, not passed.
        assert_eq!(
            home_only_target(
                &Method::POST,
                &format!("/kem/v1/spaces/nope/items/{item}/change-password-request")
            ),
            Some(HomeTarget::Malformed)
        );
        // Other things under an item are not fenced.
        assert_eq!(
            home_only_target(
                &Method::POST,
                &format!("/kem/v1/spaces/{id}/items/{item}/x")
            ),
            None
        );
    }

    #[test]
    fn a_read_of_the_report_data_or_the_requests_is_a_home_only_read() {
        let id = uuid::Uuid::new_v4();
        let space = Some(SpaceId(id));
        for section in ["report-meta", "change-password-requests"] {
            let path = format!("/kem/v1/spaces/{id}/{section}");
            assert_eq!(
                home_only_read_target(&Method::GET, &path),
                space,
                "{section}"
            );
            assert_eq!(
                home_only_read_target(&Method::HEAD, &path),
                space,
                "{section}"
            );
            assert_eq!(
                home_only_read_target(&Method::POST, &path),
                None,
                "{section}"
            );
            // An id that can't be read is passed on; the handler answers `400`.
            assert_eq!(
                home_only_read_target(&Method::GET, &format!("/kem/v1/spaces/nope/{section}")),
                None
            );
        }
        // Other reads of a space are made anywhere.
        for path in [
            format!("/kem/v1/spaces/{id}/members"),
            format!("/kem/v1/spaces/{id}/items/{id}/change-password-request"),
            format!("/kem/v1/spaces/{id}/report-meta/x"),
        ] {
            assert_eq!(home_only_read_target(&Method::GET, &path), None, "{path}");
        }
    }

    #[test]
    fn the_admin_owner_route_is_fenced_too() {
        let id = uuid::Uuid::new_v4();
        let space = Some(HomeTarget::Space(SpaceId(id)));
        let target = |method: Method, path: String| home_only_target(&method, &path);
        assert_eq!(
            target(Method::PUT, format!("/admin/v1/spaces/{id}/owner")),
            space
        );
        // Other admin routes are not home-only writes.
        assert_eq!(target(Method::POST, format!("/admin/v1/spaces/{id}")), None);
    }

    #[test]
    fn deleting_a_whole_space_is_a_home_only_write() {
        let id = uuid::Uuid::new_v4();
        let deletion = Some(HomeTarget::SpaceDeletion(SpaceId(id)));
        for path in [
            format!("/kem/v1/spaces/{id}"),
            format!("/admin/v1/spaces/{id}"),
        ] {
            assert_eq!(home_only_target(&Method::DELETE, &path), deletion, "{path}");
            for method in [Method::GET, Method::POST, Method::PUT] {
                assert_eq!(home_only_target(&method, &path), None, "{method} {path}");
            }
        }
        // An id that can't be read is refused, not passed.
        assert_eq!(
            home_only_target(&Method::DELETE, "/kem/v1/spaces/nope"),
            Some(HomeTarget::Malformed)
        );
        // Deleting something in a space is not deleting the space.
        assert_eq!(
            home_only_target(&Method::DELETE, &format!("/kem/v1/spaces/{id}/items/{id}")),
            None
        );
    }

    #[tokio::test]
    async fn deleting_a_space_is_refused_at_a_replica_and_the_home_only_tells_its_replicas() {
        let home = server(7);
        let replica = server(8);
        let now = unix_now();
        home.pin_peer(&replica.identity().descriptor, now)
            .await
            .expect("pin");
        replica
            .pin_peer(&home.identity().descriptor, now)
            .await
            .expect("pin");
        let space = SpaceId::random();
        let vault = Owner::Space(space);
        home.federate(vault, vec![replica.server_id()])
            .await
            .expect("federate");
        replica
            .accept_vault(vault, home.server_id(), vec![replica.server_id()])
            .await
            .expect("accept");
        home.store().set_space_snapshot(space_snapshot(space));
        let path = format!("/kem/v1/spaces/{}", space.0);

        let told_replica = Arc::new(Mutex::new(Vec::new()));
        let at_replica = app(&replica, &told_replica);
        let (status, _, body) = send(&at_replica, "DELETE", &path).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(told_replica.lock().expect("lock").is_empty());

        let told_home = Arc::new(Mutex::new(Vec::new()));
        let at_home = app(&home, &told_home);
        let (status, _, _) = send(&at_home, "DELETE", &path).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert!(
            home.store()
                .home_records(vault, 0, 100)
                .await
                .expect("records")
                .is_empty(),
            "nothing is published of a space that is gone"
        );
        assert_eq!(*told_home.lock().expect("lock"), vec![replica.server_id()]);
    }

    #[test]
    fn the_space_id_is_read_as_the_router_hands_it_to_the_handler() {
        let id = uuid::Uuid::new_v4();
        let space = Some(HomeTarget::Space(SpaceId(id)));
        // `%30` is `0` and `%61` is `a`: an encoded digit is still the same space.
        let text = id.to_string();
        let mut encoded = text.clone();
        let first = encoded.remove(0);
        encoded.insert_str(0, &format!("%{:02X}", u32::from(first)));
        assert_eq!(
            home_only_target(&Method::POST, &format!("/kem/v1/spaces/{encoded}/members")),
            space
        );
        // An id that can't be read is refused by the gate, not passed on.
        for bad in ["me", "%zz", "%FF", "%2", "not-a-space"] {
            assert_eq!(
                home_only_target(&Method::POST, &format!("/kem/v1/spaces/{bad}/members")),
                Some(HomeTarget::Malformed),
                "{bad}"
            );
        }
    }

    type Server = Arc<Replica<MemoryStore>>;

    fn server(seed: u8) -> Server {
        let id = identity(seed, unix_now(), &Suite::IMPLEMENTED);
        Arc::new(Replica::new(MemoryStore::new(id.server), Arc::new(id)))
    }

    fn app(replica: &Server, told: &Arc<Mutex<Vec<ServerId>>>) -> Router {
        let told = told.clone();
        let gate = HomeGate::new(
            replica.clone(),
            Arc::new(move |peer| told.lock().expect("lock").push(peer)),
        );
        Router::new()
            .route(
                "/kem/v1/spaces/{id}",
                delete(|| async { StatusCode::NO_CONTENT }),
            )
            .route(
                "/kem/v1/spaces/{id}/members",
                post(|| async { "ok" }).get(|| async { "list" }),
            )
            .route(
                "/kem/v1/spaces/{id}/items",
                post(|| async { StatusCode::CREATED }),
            )
            .route(
                "/kem/v1/spaces/{id}/report-meta",
                get(|| async { "meta" }).put(|| async { "put" }),
            )
            .route(
                "/kem/v1/spaces/{id}/change-password-requests",
                get(|| async { "requests" }),
            )
            .layer(from_fn_with_state(gate, home_gate::<MemoryStore>))
    }

    async fn send(
        app: &Router,
        method: &str,
        path: &str,
    ) -> (StatusCode, axum::http::HeaderMap, String) {
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("a response");
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("a body");
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    #[tokio::test]
    async fn a_write_that_may_change_a_record_is_reported_and_a_read_or_an_item_is_not() {
        let server = server(1);
        let wrote = Arc::new(Mutex::new(0));
        let count = wrote.clone();
        let gate = HomeGate::new(server, Arc::new(|_| {}))
            .on_write(Arc::new(move || *count.lock().expect("lock") += 1));
        let app = Router::new()
            .route("/kem/v1/auth/opaque/finish", post(|| async { "ok" }))
            .route("/kem/v1/items", post(|| async { "ok" }))
            .route("/kem/v1/account", get(|| async { "ok" }))
            .route(
                "/admin/v1/users/{id}/sign-out",
                post(|| async { StatusCode::NO_CONTENT }),
            )
            .route("/refused", post(|| async { StatusCode::FORBIDDEN }))
            .layer(from_fn_with_state(gate, home_gate::<MemoryStore>));
        for (method, path, total) in [
            ("POST", "/kem/v1/auth/opaque/finish", 1),
            ("POST", "/admin/v1/users/u/sign-out", 2),
            ("POST", "/kem/v1/items", 2),
            ("GET", "/kem/v1/account", 2),
            ("POST", "/refused", 2),
        ] {
            send(&app, method, path).await;
            assert_eq!(*wrote.lock().expect("lock"), total, "{method} {path}");
        }
    }

    #[tokio::test]
    async fn a_replica_refuses_with_the_homes_address_and_the_home_publishes_after_a_write() {
        let home = server(1);
        let replica = server(2);
        let now = unix_now();
        home.pin_peer(&replica.identity().descriptor, now)
            .await
            .expect("pin");
        replica
            .pin_peer(&home.identity().descriptor, now)
            .await
            .expect("pin");
        let space = SpaceId::random();
        let vault = Owner::Space(space);
        home.federate(vault, vec![replica.server_id()])
            .await
            .expect("federate");
        replica
            .accept_vault(vault, home.server_id(), vec![replica.server_id()])
            .await
            .expect("accept");
        home.store().set_space_snapshot(space_snapshot(space));

        // At the replica: refused, and told where the home is.
        let told_replica = Arc::new(Mutex::new(Vec::new()));
        let at_replica = app(&replica, &told_replica);
        let (status, headers, body) = send(
            &at_replica,
            "POST",
            &format!("/kem/v1/spaces/{}/members", space.0),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        let problem: serde_json::Value = serde_json::from_str(&body).expect("JSON");
        assert_eq!(problem["type"], "urn:kemlock:problem:home-only");
        assert_eq!(problem["home"]["server"], home.server_id().to_string());
        let address = home.identity().descriptor.descriptor.addresses[0].clone();
        assert_eq!(problem["home"]["address"], address);
        assert_eq!(
            headers.get(HOME_HEADER).and_then(|v| v.to_str().ok()),
            Some(address.as_str())
        );
        assert!(told_replica.lock().expect("lock").is_empty());
        // Reads, and writes of other things, pass at the replica.
        let (status, _, _) = send(
            &at_replica,
            "GET",
            &format!("/kem/v1/spaces/{}/members", space.0),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = send(
            &at_replica,
            "POST",
            &format!("/kem/v1/spaces/{}/items", space.0),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        // A space that isn't federated here is nobody's business.
        let (status, _, _) = send(
            &at_replica,
            "POST",
            &format!("/kem/v1/spaces/{}/members", uuid::Uuid::new_v4()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // At the home: the write goes through, the home records are made and the replica is told.
        let told_home = Arc::new(Mutex::new(Vec::new()));
        let at_home = app(&home, &told_home);
        assert_eq!(
            home.store()
                .home_records(vault, 0, 100)
                .await
                .expect("records")
                .len(),
            0
        );
        let (status, _, _) = send(
            &at_home,
            "POST",
            &format!("/kem/v1/spaces/{}/members", space.0),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            home.store()
                .home_records(vault, 0, 100)
                .await
                .expect("records")
                .len(),
            8,
            "the space, two members, a group, two collections, a key set and the policies"
        );
        assert_eq!(*told_home.lock().expect("lock"), vec![replica.server_id()]);
    }

    #[tokio::test]
    async fn a_replica_refuses_the_reads_of_data_only_the_home_keeps() {
        let home = server(5);
        let replica = server(6);
        let now = unix_now();
        home.pin_peer(&replica.identity().descriptor, now)
            .await
            .expect("pin");
        replica
            .pin_peer(&home.identity().descriptor, now)
            .await
            .expect("pin");
        let space = SpaceId::random();
        let vault = Owner::Space(space);
        home.federate(vault, vec![replica.server_id()])
            .await
            .expect("federate");
        replica
            .accept_vault(vault, home.server_id(), vec![replica.server_id()])
            .await
            .expect("accept");
        home.store().set_space_snapshot(space_snapshot(space));
        let address = home.identity().descriptor.descriptor.addresses[0].clone();

        let told_replica = Arc::new(Mutex::new(Vec::new()));
        let at_replica = app(&replica, &told_replica);
        for section in ["report-meta", "change-password-requests"] {
            let (status, headers, body) = send(
                &at_replica,
                "GET",
                &format!("/kem/v1/spaces/{}/{section}", space.0),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{section}: {body}");
            let problem: serde_json::Value = serde_json::from_str(&body).expect("JSON");
            assert_eq!(
                problem["type"], "urn:kemlock:problem:home-only",
                "{section}"
            );
            assert_eq!(problem["home"]["server"], home.server_id().to_string());
            assert_eq!(problem["home"]["address"], address);
            assert_eq!(
                headers.get(HOME_HEADER).and_then(|v| v.to_str().ok()),
                Some(address.as_str()),
                "{section}"
            );
        }
        // A space that isn't federated here is read here.
        let (status, _, _) = send(
            &at_replica,
            "GET",
            &format!("/kem/v1/spaces/{}/report-meta", uuid::Uuid::new_v4()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        // At the home the reads pass, and are not writes: nothing is published or told.
        let told_home = Arc::new(Mutex::new(Vec::new()));
        let at_home = app(&home, &told_home);
        for section in ["report-meta", "change-password-requests"] {
            let (status, _, _) = send(
                &at_home,
                "GET",
                &format!("/kem/v1/spaces/{}/{section}", space.0),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{section}");
        }
        assert!(told_home.lock().expect("lock").is_empty());
        assert_eq!(
            home.store()
                .home_records(vault, 0, 100)
                .await
                .expect("records")
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn a_write_for_a_space_the_gate_cannot_read_is_refused_not_passed() {
        let home = server(4);
        let told = Arc::new(Mutex::new(Vec::new()));
        let app = app(&home, &told);
        for path in [
            "/kem/v1/spaces/%6De/members",
            "/kem/v1/spaces/%zz/members",
            "/kem/v1/spaces/not-a-space/members",
        ] {
            let (status, _, body) = send(&app, "POST", path).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        }
        // A read of the same address passes: only writes are fenced.
        let (status, _, _) = send(&app, "GET", "/kem/v1/spaces/not-a-space/members").await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_failed_write_at_the_home_publishes_nothing() {
        let home = server(3);
        let space = SpaceId::random();
        let vault = Owner::Space(space);
        let other = ServerId::random();
        home.federate(vault, vec![other]).await.expect("federate");
        home.store().set_space_snapshot(space_snapshot(space));
        let told = Arc::new(Mutex::new(Vec::new()));
        let gate = HomeGate::new(home.clone(), {
            let told = told.clone();
            Arc::new(move |peer| told.lock().expect("lock").push(peer))
        });
        let app = Router::new()
            .route(
                "/kem/v1/spaces/{id}/members",
                post(|| async { StatusCode::FORBIDDEN }),
            )
            .layer(from_fn_with_state(gate, home_gate::<MemoryStore>));
        let (status, _, _) =
            send(&app, "POST", &format!("/kem/v1/spaces/{}/members", space.0)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            home.store()
                .home_records(vault, 0, 100)
                .await
                .expect("records")
                .len(),
            0
        );
        assert!(told.lock().expect("lock").is_empty());
    }

    #[test]
    fn signed_writes_put_and_delete_are_fenced_for_users_and_spaces() {
        let uid = uuid::Uuid::new_v4();
        let sid = uuid::Uuid::new_v4();
        let user_owner = Owner::User(UserId(uid));
        let space_owner = Owner::Space(SpaceId(sid));

        for method in [Method::PUT, Method::DELETE] {
            assert_eq!(
                home_only_target(&method, &format!("/kem/v1/owners/user:{uid}/signed-writes")),
                Some(HomeTarget::SignedWrites(user_owner))
            );
            assert_eq!(
                home_only_target(
                    &method,
                    &format!("/kem/v1/owners/user%3A{uid}/signed-writes")
                ),
                Some(HomeTarget::SignedWrites(user_owner))
            );
            assert_eq!(
                home_only_target(
                    &method,
                    &format!("/kem/v1/owners/space:{sid}/signed-writes")
                ),
                Some(HomeTarget::SignedWrites(space_owner))
            );
            for bad in [
                "/kem/v1/owners/nope/signed-writes",
                "/kem/v1/owners/user:not-a-uuid/signed-writes",
                "/kem/v1/owners/space:%zz/signed-writes",
                "/kem/v1/owners/other:00000000-0000-0000-0000-000000000000/signed-writes",
            ] {
                assert_eq!(
                    home_only_target(&method, bad),
                    Some(HomeTarget::Malformed),
                    "{method} {bad}"
                );
            }
        }
        assert_eq!(
            home_only_target(
                &Method::GET,
                &format!("/kem/v1/owners/space:{sid}/signed-writes")
            ),
            None
        );
    }

    #[tokio::test]
    async fn signed_writes_are_fenced_at_replica_and_published_at_home() {
        use axum::routing::put;

        let home = server(7);
        let replica = server(8);
        let now = unix_now();
        home.pin_peer(&replica.identity().descriptor, now)
            .await
            .expect("pin");
        replica
            .pin_peer(&home.identity().descriptor, now)
            .await
            .expect("pin");

        for vault in [
            Owner::User(UserId::random()),
            Owner::Space(SpaceId::random()),
        ] {
            home.federate(vault, vec![replica.server_id()])
                .await
                .expect("federate");
            replica
                .accept_vault(vault, home.server_id(), vec![replica.server_id()])
                .await
                .expect("accept");

            let path = format!("/kem/v1/owners/{vault}/signed-writes");

            let told_replica = Arc::new(Mutex::new(Vec::new()));
            let gate_replica = HomeGate::new(replica.clone(), {
                let t = told_replica.clone();
                Arc::new(move |peer| t.lock().expect("lock").push(peer))
            });
            let at_replica = Router::new()
                .route(
                    "/kem/v1/owners/{owner}/signed-writes",
                    put(|| async { StatusCode::NO_CONTENT })
                        .delete(|| async { StatusCode::NO_CONTENT }),
                )
                .layer(from_fn_with_state(gate_replica, home_gate::<MemoryStore>));
            for method in ["PUT", "DELETE"] {
                let (status, headers, body) = send(&at_replica, method, &path).await;
                assert_eq!(status, StatusCode::CONFLICT, "{vault} {method}: {body}");
                assert!(headers.get(HOME_HEADER).is_some());
            }
            assert!(told_replica.lock().expect("lock").is_empty());

            let told_home = Arc::new(Mutex::new(Vec::new()));
            let gate_home = HomeGate::new(home.clone(), {
                let t = told_home.clone();
                Arc::new(move |peer| t.lock().expect("lock").push(peer))
            });
            let store_for_put = home.store().clone();
            let store_for_del = home.store().clone();
            let at_home = Router::new()
                .route(
                    "/kem/v1/owners/{owner}/signed-writes",
                    put(move || {
                        let s = store_for_put.clone();
                        async move {
                            s.set_signed_only(vault, true);
                            StatusCode::NO_CONTENT
                        }
                    })
                    .delete(move || {
                        let s = store_for_del.clone();
                        async move {
                            s.set_signed_only(vault, false);
                            StatusCode::NO_CONTENT
                        }
                    }),
                )
                .layer(from_fn_with_state(gate_home, home_gate::<MemoryStore>));
            let (status, _, _) = send(&at_home, "PUT", &path).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
            let records = home
                .store()
                .home_records(vault, 0, 100)
                .await
                .expect("records");
            assert!(
                records.iter().any(|r| r.record.kind == "signed-writes"),
                "{vault}: signed-writes record must be published"
            );
            assert_eq!(*told_home.lock().expect("lock"), vec![replica.server_id()]);
        }
    }

    #[tokio::test]
    async fn home_auth_prevents_unauthenticated_and_outsider_topology_oracle() {
        struct MockAuth;
        impl HomeAuth for MockAuth {
            fn check<'a>(
                &'a self,
                parts: &'a Parts,
                _vault: Owner,
                _admin_route: bool,
            ) -> Pin<Box<dyn Future<Output = Result<(), Response>> + Send + 'a>> {
                let auth = parts
                    .headers
                    .get("x-test-caller")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                Box::pin(async move {
                    match auth.as_deref() {
                        None => Err(StatusCode::UNAUTHORIZED.into_response()),
                        Some("outsider") => Err(StatusCode::NOT_FOUND.into_response()),
                        Some("member") => Ok(()),
                        _ => Err(StatusCode::FORBIDDEN.into_response()),
                    }
                })
            }
        }

        let home = server(9);
        let replica = server(10);
        let now = unix_now();
        home.pin_peer(&replica.identity().descriptor, now)
            .await
            .expect("pin");
        replica
            .pin_peer(&home.identity().descriptor, now)
            .await
            .expect("pin");
        let space = SpaceId::random();
        let vault = Owner::Space(space);
        home.federate(vault, vec![replica.server_id()])
            .await
            .expect("federate");
        replica
            .accept_vault(vault, home.server_id(), vec![replica.server_id()])
            .await
            .expect("accept");

        let gate = HomeGate::new(replica.clone(), Arc::new(|_| {})).with_auth(Arc::new(MockAuth));
        let app = Router::new()
            .route(
                "/kem/v1/spaces/{id}/members",
                post(|| async { StatusCode::OK }),
            )
            .layer(from_fn_with_state(gate, home_gate::<MemoryStore>));
        let path = format!("/kem/v1/spaces/{}/members", space.0);

        let call = |caller: Option<&str>| {
            let app = app.clone();
            let path = path.clone();
            let caller = caller.map(str::to_owned);
            async move {
                let mut builder = axum::http::Request::builder().method("POST").uri(&path);
                if let Some(c) = caller {
                    builder = builder.header("x-test-caller", c);
                }
                let resp = app
                    .oneshot(builder.body(Body::empty()).expect("req"))
                    .await
                    .expect("resp");
                let status = resp.status();
                let has_home = resp.headers().contains_key(HOME_HEADER);
                (status, has_home)
            }
        };

        assert_eq!(call(None).await, (StatusCode::UNAUTHORIZED, false));
        assert_eq!(call(Some("outsider")).await, (StatusCode::NOT_FOUND, false));
        assert_eq!(call(Some("member")).await, (StatusCode::CONFLICT, true));
    }
}
