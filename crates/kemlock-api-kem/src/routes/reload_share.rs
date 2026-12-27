//! The server's half of the key a web page seals its vault key with across a reload: kept for a
//! few minutes, per device and session, in memory only, and answered once. The page seals under
//! this share together with a key of its own, so neither opens anything alone, and a page that
//! finds no share asks to unlock.

use crate::dto::decode;
use crate::extract::{Authed, Body};
use crate::openapi::ProblemDoc;
use crate::problem::Problem;
use crate::state::{Api, Crypto, Store};
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::put;
use axum::{Json, Router};
use kemlock_app::b64url;
use kemlock_app::ports::TokenSigner;
use kemlock_domain::{DeviceId, UserId};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;
use zeroize::Zeroizing;

/// How long a share is kept after the page last put it.
const LIFETIME_SECS: i64 = 180;
const SHARE_LEN: usize = 32;
/// The most sessions that may hold a share at once.
const MAX_SHARES: usize = 100_000;
/// The most sessions of one account among them: past it, the one nearest its end makes room.
const MAX_PER_ACCOUNT: usize = 32;
/// How often what ran out is swept away, so that a put doesn't walk every share.
const SWEEP_SECS: i64 = 30;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Session {
    user: UserId,
    device: DeviceId,
    family: Option<Uuid>,
}

impl Session {
    fn of(authed: &Authed) -> Self {
        Session {
            user: authed.actor.user,
            device: authed.actor.device,
            family: authed.family,
        }
    }
}

/// A device and the sign-in it holds its share in.
type Seat = (DeviceId, Option<Uuid>);

/// One share and when it runs out. The share is wiped as it is dropped.
struct Share {
    share: Zeroizing<[u8; SHARE_LEN]>,
    until: i64,
}

#[derive(Default)]
struct Held {
    accounts: HashMap<UserId, HashMap<Seat, Share>>,
    /// The shares of all accounts together.
    count: usize,
    swept_at: i64,
}

impl Held {
    fn sweep(&mut self, now: i64) {
        self.accounts.retain(|_, seats| {
            seats.retain(|_, share| share.until > now);
            !seats.is_empty()
        });
        self.count = self.accounts.values().map(HashMap::len).sum();
        self.swept_at = now;
    }
}

/// The shares held now. Nothing of it is stored: a restart drops them all.
#[derive(Default)]
pub(crate) struct ReloadShares(Mutex<Held>);

impl std::fmt::Debug for ReloadShares {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadShares").finish_non_exhaustive()
    }
}

impl ReloadShares {
    fn held(&self) -> std::sync::MutexGuard<'_, Held> {
        // A panic elsewhere leaves the map usable: the count is put right at the next sweep.
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `false` when no more can be held.
    fn put(&self, session: Session, share: [u8; SHARE_LEN], now: i64) -> bool {
        let share = Share {
            share: Zeroizing::new(share),
            until: now + LIFETIME_SECS,
        };
        let seat = (session.device, session.family);
        let mut held = self.held();
        if now - held.swept_at >= SWEEP_SECS {
            held.sweep(now);
        }
        let Held {
            accounts, count, ..
        } = &mut *held;
        let seats = accounts.get(&session.user);
        if !seats.is_some_and(|seats| seats.contains_key(&seat)) {
            let oldest = seats
                .filter(|seats| seats.len() >= MAX_PER_ACCOUNT)
                .and_then(|seats| seats.iter().min_by_key(|(_, share)| share.until))
                .map(|(seat, _)| *seat);
            if let Some(oldest) = oldest {
                if let Some(seats) = accounts.get_mut(&session.user) {
                    seats.remove(&oldest);
                }
            } else if *count >= MAX_SHARES {
                return false;
            } else {
                *count += 1;
            }
        }
        accounts
            .entry(session.user)
            .or_default()
            .insert(seat, share);
        true
    }

    fn take(&self, session: Session, now: i64) -> Option<[u8; SHARE_LEN]> {
        let mut held = self.held();
        let seats = held.accounts.get_mut(&session.user)?;
        let share = seats.remove(&(session.device, session.family))?;
        if seats.is_empty() {
            held.accounts.remove(&session.user);
        }
        held.count = held.count.saturating_sub(1);
        (share.until > now).then(|| *share.share)
    }

    /// Drops what `user`'s sessions on the named devices hold.
    pub(crate) fn drop_devices(&self, user: UserId, which: impl Fn(DeviceId) -> bool) {
        let mut held = self.held();
        let Some(seats) = held.accounts.get_mut(&user) else {
            return;
        };
        let before = seats.len();
        seats.retain(|(device, _), _| !which(*device));
        let dropped = before - seats.len();
        if seats.is_empty() {
            held.accounts.remove(&user);
        }
        held.count = held.count.saturating_sub(dropped);
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReloadShare {
    /// 32 random bytes, base64url.
    pub(crate) share: String,
}

/// `PUT /kem/v1/session/reload-share`: keeps the share for three more minutes.
async fn handle_put<S, P, K>(
    State(api): State<Api<S, P, K>>,
    authed: Authed,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let request: ReloadShare = body.json()?;
    let share: [u8; SHARE_LEN] = decode("share", &request.share)?
        .try_into()
        .map_err(|_| Problem::bad_request("the share is 32 bytes"))?;
    if !api
        .reload_shares
        .put(Session::of(&authed), share, api.now())
    {
        return Err(Problem::overloaded());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /kem/v1/session/reload-share`: answers the share once and forgets it.
async fn handle_take<S, P, K>(
    State(api): State<Api<S, P, K>>,
    authed: Authed,
) -> Result<impl IntoResponse, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let share = api
        .reload_shares
        .take(Session::of(&authed), api.now())
        .ok_or_else(Problem::not_found)?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(ReloadShare {
            share: b64url::encode(&share),
        }),
    ))
}

/// `DELETE /kem/v1/session/reload-share`: the page locked.
async fn handle_drop<S, P, K>(State(api): State<Api<S, P, K>>, authed: Authed) -> StatusCode
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    api.reload_shares.take(Session::of(&authed), api.now());
    StatusCode::NO_CONTENT
}

/// The routes of this module. Merged into the main router by `service::router`.
pub(crate) fn router<S, P, K>() -> Router<Api<S, P, K>>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    Router::new().route(
        "/kem/v1/session/reload-share",
        put(handle_put::<S, P, K>)
            .get(handle_take::<S, P, K>)
            .delete(handle_drop::<S, P, K>),
    )
}

#[utoipa::path(
    put, path = "/kem/v1/session/reload-share", tag = "account",
    security(("dpop" = [])),
    request_body = ReloadShare,
    responses(
        (status = 204, description = "Kept for three minutes, for this device and session"),
        (status = 400, description = "Not 32 bytes", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_reload_share_put() {}

#[utoipa::path(
    get, path = "/kem/v1/session/reload-share", tag = "account",
    security(("dpop" = [])),
    responses(
        (status = 200, description = "The share, answered once", body = ReloadShare),
        (status = 404, description = "None is held: ask to unlock", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_reload_share_take() {}

#[utoipa::path(
    delete, path = "/kem/v1/session/reload-share", tag = "account",
    security(("dpop" = [])),
    responses((status = 204, description = "Forgotten"))
)]
#[allow(dead_code)]
fn doc_reload_share_drop() {}

#[derive(Debug, OpenApi)]
#[openapi(
    paths(doc_reload_share_put, doc_reload_share_take, doc_reload_share_drop),
    components(schemas(ProblemDoc, ReloadShare))
)]
pub(crate) struct ReloadShareDoc;

#[cfg(test)]
mod tests {
    use super::*;

    fn session(device: u128) -> Session {
        Session {
            user: UserId(Uuid::from_u128(1)),
            device: DeviceId(Uuid::from_u128(device)),
            family: Some(Uuid::from_u128(9)),
        }
    }

    #[test]
    fn a_share_is_answered_once_to_its_own_session_and_runs_out() {
        let shares = ReloadShares::default();
        assert!(shares.put(session(1), [7; SHARE_LEN], 1000));
        assert_eq!(shares.take(session(2), 1001), None);
        assert_eq!(shares.take(session(1), 1001), Some([7; SHARE_LEN]));
        assert_eq!(shares.take(session(1), 1001), None);
        assert!(shares.put(session(1), [7; SHARE_LEN], 1000));
        assert_eq!(shares.take(session(1), 1000 + LIFETIME_SECS), None);
    }

    #[test]
    fn one_account_holds_only_so_many_shares() {
        let shares = ReloadShares::default();
        for device in 0..=MAX_PER_ACCOUNT {
            let now = i64::try_from(device).expect("small");
            assert!(shares.put(session(device as u128), [1; SHARE_LEN], now));
        }
        assert_eq!(shares.held().count, MAX_PER_ACCOUNT);
        // The one nearest its end made room, and the newest is there.
        assert_eq!(shares.take(session(0), 40), None);
        let newest = session(MAX_PER_ACCOUNT as u128);
        assert_eq!(shares.take(newest, 40), Some([1; SHARE_LEN]));
        assert_eq!(shares.held().count, MAX_PER_ACCOUNT - 1);
    }

    #[test]
    fn signing_a_device_out_drops_its_share() {
        let shares = ReloadShares::default();
        assert!(shares.put(session(1), [1; SHARE_LEN], 0));
        assert!(shares.put(session(2), [2; SHARE_LEN], 0));
        shares.drop_devices(UserId(Uuid::from_u128(1)), |device| {
            device == session(1).device
        });
        assert_eq!(shares.take(session(1), 1), None);
        assert_eq!(shares.take(session(2), 1), Some([2; SHARE_LEN]));
    }
}
